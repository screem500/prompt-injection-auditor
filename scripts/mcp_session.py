"""Opt-in, synchronous MCP host boundary for one active authorization context."""

from collections import deque
from copy import deepcopy
from dataclasses import dataclass, field
from threading import Lock
from time import monotonic_ns
from typing import Callable, Optional, Tuple

from .action_gate import ActionDenied, ActionGate
from .mcp_catalog import CatalogError, TOOLS_LIST_CHANGED, ToolCatalog
from .mcp_guard import PinReport, definition_digest
from .mcp_results import ResultError, guard_call_result
from .mcp_schema import check_schema


@dataclass(frozen=True)
class ToolOffer:
    """Keep the original offer on the host. Only tools go to the model."""

    tools: Tuple[dict, ...]
    report: PinReport
    _ticket: object = field(repr=False)


@dataclass(frozen=True)
class _Binding:
    server: str
    principal: str
    list_tools: Callable
    call_tool: Callable
    authorize: Callable
    confirm: Optional[Callable]


@dataclass(frozen=True)
class _Catalog:
    definitions: dict
    report: PinReport
    expires: int
    reusable: bool


class ToolSession:
    """Keep verified tools, policy and transport together across confirmations.

    Bind fresh host callbacks on *every* authorization change, including token
    refreshes. The scope is a host-defined pin namespace, never a credential.
    Invalidate before changing pins. No results are cached. The host
    serializes calls with transport teardown.
    Invalidation can interrupt a refresh or a confirmation, but cannot undo a
    request already sent. Never retry a tool call solely because a result failed.
    """

    def __init__(self, store_path, *, max_ttl_ms=60000, clock_ns=monotonic_ns):
        if type(max_ttl_ms) is not int or max_ttl_ms <= 0 or not callable(clock_ns):
            raise ValueError("Expected a positive cache lifetime and a monotonic clock.")
        self._store = store_path
        self._cap = max_ttl_ms
        self._now = clock_ns
        self._lock = Lock()
        self._audit = deque(maxlen=64)
        self._sequence = 0
        self._binding = None
        self._reset()

    def _reset(self):
        self._ticket = object()
        self._catalog = None
        self._busy = False

    def _record(self, event, report=None):
        self._sequence += 1
        entry = {"sequence": self._sequence, "event": event}
        if report is not None:
            for name in ("unchanged", "changed", "new", "missing"):
                entry[name] = len(getattr(report, name))
            entry["changes"] = deepcopy(report.changed[:8])
        self._audit.append(entry)

    def audit_log(self):
        """Return detached lifecycle records for the trusted host only."""
        with self._lock:
            return deepcopy(tuple(self._audit))

    def bind(self, *, server, principal, list_tools, call_tool, authorize, confirm=None):
        """Replace the entire session, even when rebinding the same principal."""
        with self._lock:
            self._reset()
            self._binding = None
            if (not all(type(s) is str and s.strip() for s in (server, principal))
                    or not all(callable(f) for f in (list_tools, call_tool, authorize))
                    or (confirm is not None and not callable(confirm))):
                self._record("invalid_binding")
                raise ValueError("Expected a host pin scope, principal and callbacks.")
            self._binding = _Binding(server, principal, list_tools, call_tool, authorize, confirm)
            self._record("bound")

    def close(self):
        with self._lock:
            self._reset()
            self._binding = None
            self._record("closed")

    def invalidate(self):
        """Retire outstanding offers immediately, without a network call."""
        with self._lock:
            self._reset()
            self._record("invalidated")

    def handle_notification(self, method):
        if type(method) is str and method == TOOLS_LIST_CHANGED:
            with self._lock:
                self._reset()
                self._record("list_changed")
            return True
        return False

    def _fetch(self, binding, ticket):
        deadlines = []
        scopes = set()
        reusable = True

        def page(cursor):
            nonlocal reusable
            with self._lock:
                if self._ticket is not ticket:
                    raise CatalogError("Catalog refresh superseded.")
            result = binding.list_tools(cursor)
            received = self._now()
            if (type(result) is not dict
                    or result.keys() & {"jsonrpc", "error", "isError", "requestState", "inputResponses"}):
                raise CatalogError("Expected a single-round tools/list object.")
            scope = result.get("cacheScope", "private")
            ttl = result.get("ttlMs", 0)
            if (type(scope) is not str or scope not in ("public", "private")
                    or type(ttl) is not int):
                raise CatalogError("Invalid cache hints.")
            scopes.add(scope)
            if len(scopes) != 1:
                raise CatalogError("Inconsistent cache scopes across pages.")
            # Every page starts its own clock. Even uncached proposals have
            # a finite local lifetime, and require a fresh lookup at dispatch.
            if ttl <= 0:
                reusable = False
                ttl = self._cap
            deadlines.append(received + min(ttl, self._cap) * 1000000)
            return result

        catalog = ToolCatalog(page, self._store, server=binding.server)
        try:
            report = catalog.refresh()
            definitions = {tool["name"]: tool for tool in catalog.snapshot().tools}
            for tool in definitions.values():
                if "outputSchema" in tool:
                    check_schema(tool["outputSchema"])
        except (CatalogError, ValueError, RecursionError):
            with self._lock:
                if ticket is self._ticket:
                    self._reset()
                    self._record("refresh_failed")
            raise CatalogError("Could not verify the scoped MCP catalog.") from None
        with self._lock:
            if ticket is not self._ticket:
                raise CatalogError("Catalog refresh superseded.")
            self._record("pins_checked", report)
        return _Catalog(definitions, report, min(deadlines), reusable)

    def offer(self):
        """Fetch all pages on a cache miss. A failed refresh never serves stale data."""
        now = self._now()
        with self._lock:
            binding = self._binding
            if binding is None:
                raise CatalogError("No active authorization context.")
            cached = self._catalog
            if cached is None or not cached.reusable or now >= cached.expires:
                self._reset()
                cached = None
            ticket = self._ticket
        if cached is None:
            cached = self._fetch(binding, ticket)
        tools = deepcopy(tuple(cached.definitions.values()))
        report = deepcopy(cached.report)
        now = self._now()
        with self._lock:
            if ticket is not self._ticket:
                raise CatalogError("Catalog refresh superseded.")
            if now >= cached.expires:
                self._reset()
                self._record("expired")
                raise CatalogError("Catalog expired during refresh.")
            self._catalog = cached
        return ToolOffer(tools, report, ticket)

    def _current(self, offer, name):
        now = self._now()
        with self._lock:
            catalog = self._catalog
            if (type(offer) is not ToolOffer or offer._ticket is not self._ticket
                    or catalog is None or type(name) is not str or name not in catalog.definitions
                    or now >= catalog.expires):
                raise ActionDenied("Tool is unavailable or the offer has expired.")
            return self._binding, catalog

    def dispatch(self, offer, name, arguments):
        """Return the guarded projection of a verified tool's JSON result.

        ActionDenied means the call was refused before dispatch. ResultError
        means the tool may have run, even if no usable response arrived.
        """
        binding, catalog = self._current(offer, name)
        definition = catalog.definitions[name]
        expires = catalog.expires

        def check_active():
            self._current(offer, name)
            if self._now() >= expires:
                raise ActionDenied("Tool offer expired during authorization or dispatch.")

        def authorize(user, tool, args):
            nonlocal expires
            check_active()
            if not catalog.reusable:
                fresh = self._fetch(binding, offer._ticket)
                current = fresh.definitions.get(name)
                if current is None or definition_digest(current) != definition_digest(definition):
                    raise ActionDenied("Could not revalidate uncached tool.")
                expires = min(expires, fresh.expires)
                check_active()
            decision = binding.authorize(user, tool, args)
            check_active()
            return decision

        def invoke(args):
            check_active()
            try:
                return binding.call_tool(name, args)
            except Exception:
                # Transport exceptions can contain credentials or response data.
                pass
            raise ResultError("Tool may have run. No response is available.")

        def execute(args):
            raw = invoke(args)
            try:
                check_active()
                result = guard_call_result(definition, raw)
                check_active()
                return result
            except ActionDenied:
                raise ResultError("Tool may have run. The result is stale.") from None

        gate = ActionGate({name: execute}, authorize, binding.confirm)
        if not catalog.reusable:
            with self._lock:
                if offer._ticket is not self._ticket or self._busy:
                    raise ActionDenied("Uncached offer unavailable.")
                self._busy = True
        try:
            return gate.dispatch(binding.principal, name, arguments)
        finally:
            if not catalog.reusable:
                with self._lock:
                    if offer._ticket is self._ticket:
                        self._reset()
