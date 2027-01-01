"""Opt-in, synchronous MCP host boundary for one active authorization context."""

import json
import re
from collections import deque
from copy import deepcopy
from dataclasses import dataclass, field
from hashlib import sha256
from itertools import count
from secrets import token_hex
from threading import Lock, get_ident
from time import monotonic_ns
from typing import Callable, Optional, Tuple

from .action_gate import ActionDenied, ActionGate
from .mcp_catalog import CatalogError, MAX_BYTES, MAX_TOOLS, TOOLS_LIST_CHANGED, ToolCatalog, _MAX_CURSOR_LENGTH, _TOOL_NAME, _encode_definition, _preflight_json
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


@dataclass(frozen=True)
class SessionToolSelection:
    """Compatible subset for host pinning and tools excluded with short reasons.

    ``list_problem`` is empty, or says why a session refuses the list that the
    server gave, whatever is pinned. Bind select_session_pages() then.
    """

    tools: Tuple[dict, ...]
    excluded: Tuple[dict, ...]
    list_problem: str = ""


class _Selection:
    """What was kept so far: names, number and size, as one catalog counts them."""

    def __init__(self, before=None):
        self.names = set(before.names) if before else set()
        self.count, self.room = (before.count, before.room) if before else (0, MAX_BYTES)

    def problem(self, tool):
        """A reason when this definition would block or fail offer(), or None when it is kept."""
        name = tool.get("name")
        if len(self.names) >= 8 * MAX_TOOLS:  # do not read a list without an end
            return "no room left: too many tools for one catalog"
        if type(name) is str:
            if name in self.names:
                return "duplicate tool name in catalog"
            self.names.add(name)
        if type(name) is not str or not _TOOL_NAME.fullmatch(name):
            return "invalid or missing tool name"
        if type(tool.get("inputSchema")) is not dict:
            return "inputSchema must be a JSON object"
        try:
            snapshot = json.loads(json.dumps(tool, ensure_ascii=False, allow_nan=False))
            _preflight_json(snapshot, float("inf"))
        except (CatalogError, ValueError, TypeError, RecursionError, OverflowError):
            return "definition is not within bounded JSON catalog limits"
        try:
            size = MAX_BYTES - _encode_definition(snapshot, MAX_BYTES)[1]
        except CatalogError:
            return "definition exceeds single-tool catalog size limit"
        if "outputSchema" in snapshot:
            try:
                check_schema(snapshot["outputSchema"])
            except (ValueError, TypeError, RecursionError):
                return "outputSchema uses keywords outside the guarded result profile"
        if size > self.room:
            return "no room left: all definitions together exceed the catalog size limit"
        if self.count == MAX_TOOLS:
            return "no room left: too many tools for one catalog"
        self.count, self.room = self.count + 1, self.room - size
        return None


def _list_problem(items):
    """What a session says about the whole list, before it looks at the pins."""
    try:
        ToolCatalog(lambda cursor: {"tools": items}, "", server="selection")._read_definitions(0)
    except (CatalogError, ValueError, TypeError, RecursionError, OverflowError) as error:
        return str(error) if type(error) is CatalogError else "Tool definitions are not within bounded JSON catalog limits."
    return ""


def select_session_tools(tools):
    """Opt-in subset-pinning helper for ToolSession's restricted output profile.

    An unfiltered server catalog can fail ToolSession.offer() entirely when one
    pinned tool carries an unsupported outputSchema. Pass selection.tools to
    pin_tool_definitions(..., exact=True) after reviewing them so offer()
    presents only verified, result-compatible tools; omitted tools remain listed
    in report.new and are never offered to the model. Without exact=True a tool
    that an earlier batch pinned stays approved, and can still make offer()
    fail. The input list is never mutated, and returned
    tool definitions are detached JSON snapshots.

    Pass the tools of all pages. A session reads the whole list of the server,
    also tools that are not pinned. It refuses all of it for one malformed or
    repeated definition, or when the list is too large. selection.list_problem
    says so, and select_session_pages() leaves such tools out of the session.
    """
    if isinstance(tools, (str, bytes, dict)):
        raise ValueError("expected a list of tool definition objects")
    try:
        items = list(tools)
    except TypeError as exc:
        raise ValueError("expected a list of tool definition objects") from exc
    selected, excluded, kept = [], [], _Selection()
    for tool in items:
        if type(tool) is not dict:
            raise ValueError("each tool definition must be a JSON object")
        reason = kept.problem(tool)
        if reason is None:
            selected.append(json.loads(json.dumps(tool, ensure_ascii=False, allow_nan=False)))
        else:
            name = tool.get("name")
            excluded.append({"name": name if type(name) is str else "", "reason": reason})
    return SessionToolSelection(tuple(selected), tuple(excluded), _list_problem(items))


_MARK = re.compile(r"~[0-9a-f]{8}\.\d+\Z")  # what select_session_pages() writes behind the cursor of a server
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}(?=~)")  # and what stands in the place of a cursor that is too long for a mark


@dataclass
class _Following:
    """A page that a host can ask for, and what the pages in front of it kept."""

    cursor: str
    number: int
    kept: _Selection
    thread: int
    used: bool = False


def select_session_pages(fetch_page):
    """Return a list_tools callback that keeps what select_session_tools() keeps.

    ``fetch_page(cursor)`` is the host's own request for one page. Names, number
    and size count over all pages of a list together. Filtering each page alone
    is not enough, because a session refuses two pages that only fit one by one.

    Ask for the next page with the ``nextCursor`` that this callback returned.
    It is the cursor of the server with a mark that says which list it belongs
    to, and fetch_page() gets it without the mark. So several lists can be read
    at the same time, by any thread, and a page can be asked for again. A digest
    stands in the place of a cursor that leaves no room for the mark. Use one
    callback per session.
    """
    if not callable(fetch_page):
        raise TypeError("fetch_page must be callable")
    lock, token, numbers, given = Lock(), token_hex(4), count(1), {}

    def asked(cursor):
        """What is known about the page that a host asks for."""
        here = given.get(cursor)
        if here is None and _DIGEST.match(cursor) and _MARK.search(cursor):
            raise ValueError("This page was forgotten. Read the list again from its first page.")
        if here is None and _MARK.search(cursor):  # so old that it is forgotten. It starts from nothing, and the session still counts.
            return _Following(_MARK.sub("", cursor), next(numbers), _Selection(), get_ident())
        if here is None:  # a cursor without the mark. Take the newest list of a thread, and first one that still waits for this page.
            newest = {other.thread: other for other in given.values() if other.cursor == cursor}
            here = max(reversed(list(newest.values())), key=lambda other: (not other.used, other.thread == get_ident()), default=None)
        return here or _Following(cursor, next(numbers), _Selection(), get_ident())

    def list_tools(cursor):
        with lock:
            here = asked(cursor) if type(cursor) is str else _Following(cursor, next(numbers), _Selection(), get_ident())
        page = fetch_page(here.cursor)
        if type(page) is not dict or type(page.get("tools")) is not list:
            return page  # the session refuses it, like an entry that is no object
        here.used, kept, following = True, _Selection(here.kept), page.get("nextCursor")
        tools = [tool for tool in page["tools"] if type(tool) is not dict or kept.problem(tool) is None]
        if type(following) is not str or len(following) > _MAX_CURSOR_LENGTH:  # the session refuses it
            return {**page, "tools": tools}
        mark = f"~{token}.{here.number}"
        fits = len(following) + len(mark) <= _MAX_CURSOR_LENGTH
        marked = (following if fits else f"sha256:{sha256(following.encode('utf-8', 'surrogatepass')).hexdigest()}") + mark
        with lock:
            given.pop(marked, None)
            given[marked] = _Following(following, here.number, kept, get_ident())
            if len(given) > 256:  # forget the oldest page that its list has left behind, or else the oldest one
                last = {other.number: place for place, other in given.items()}
                del given[next((place for place, other in given.items() if last[other.number] != place), next(iter(given)))]
        return {**page, "tools": tools, "nextCursor": marked}

    return list_tools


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
