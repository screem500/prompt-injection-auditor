"""Keep an MCP host's exposed catalog limited to verified tool definitions."""

import json
import re
from dataclasses import dataclass
from os import fspath
from threading import Lock
from typing import Tuple

from .mcp_guard import verify_tool_pins


TOOLS_LIST_CHANGED = "notifications/tools/list_changed"
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_MAX_CURSOR_LENGTH = 4096
_MAX_JSON_DEPTH = 64
MAX_TOOLS = 1024
MAX_BYTES = 2 * 1024 * 1024  # of all definitions together, as ASCII JSON
_ENCODER = json.JSONEncoder(allow_nan=False, separators=(",", ":"))


class CatalogError(RuntimeError):
    """A fresh, usable catalog could not be verified."""


@dataclass(frozen=True)
class CatalogSnapshot:
    """A detached view of one catalog generation."""

    generation: int
    ready: bool
    tools: Tuple[dict, ...]


def _preflight_json(value, remaining, depth=0):
    """Validate native JSON and bound work before encoding its exact size."""
    if depth > _MAX_JSON_DEPTH:
        raise CatalogError("Tool definition exceeds the JSON nesting limit.")
    value_type = type(value)
    remaining -= len(value) + 2 if value_type is str else 1
    if remaining < 0 or (value_type is int and value.bit_length() > (remaining + 1) * 4):
        raise CatalogError("Tool definitions exceed the catalog size limit.")
    if value_type is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise CatalogError("Tool definition contains a non-string JSON key.")
            remaining = _preflight_json(key, remaining, depth + 1)
            remaining = _preflight_json(item, remaining, depth + 1)
    elif value_type is list:
        for item in value:
            remaining = _preflight_json(item, remaining, depth + 1)
    elif value is not None and value_type not in (bool, int, float, str):
        raise CatalogError("Tool definition contains a non-JSON value.")
    return remaining


def _encode_definition(definition, remaining):
    _preflight_json(definition, remaining)
    chunks = []
    for chunk in _ENCODER.iterencode(definition):
        remaining -= len(chunk)  # The encoder emits only ASCII.
        if remaining < 0:
            raise CatalogError("Tool definitions exceed the catalog size limit.")
        chunks.append(chunk)
    return "".join(chunks), remaining


class ToolCatalog:
    """Refresh a read-only catalog for one host-configured MCP trust scope.

    The synchronous `list_tools(cursor)` callback returns a fresh decoded
    `tools/list` result object, with `None` as the initial cursor. The host
    handles transport, decoding limits, deadlines, and subscription delivery.
    Use a stable `server` pin scope bound to the configured server identity
    and authorization scope, and a pin store writable only by the host.

    Refresh and invalidation hide every tool immediately. A superseded
    refresh cannot republish its result. This class never calls a tool or
    changes the pin store.
    """

    def __init__(
        self, list_tools, store_path, *, server,
        max_pages=32, max_tools=MAX_TOOLS, max_bytes=MAX_BYTES,
    ):
        if not callable(list_tools):
            raise TypeError("list_tools must be callable.")
        if type(server) is not str or not server.strip():
            raise ValueError("An explicit host-configured MCP pin scope is required.")
        if any(type(value) is not int or value <= 0
               for value in (max_pages, max_tools, max_bytes)):
            raise ValueError("Catalog limits must be positive integers.")
        self._list_tools = list_tools
        self._store_path = fspath(store_path)
        self._server = server
        self._max_pages = max_pages
        self._max_tools = max_tools
        self._max_bytes = max_bytes
        self._lock = Lock()
        self._generation = 0
        self._verified = None

    def invalidate(self):
        """Revoke the old catalog and return the new generation number."""
        with self._lock:
            self._generation += 1
            self._verified = None
            return self._generation

    def snapshot(self):
        """Return detached definitions and the generation they came from."""
        with self._lock:
            generation = self._generation
            verified = self._verified
        tools = () if verified is None else tuple(
            json.loads(tool) for tool in verified.values()
        )
        return CatalogSnapshot(generation, verified is not None, tools)

    def is_current(self, generation, tool_name):
        """Check that a proposal still refers to a current, verified tool."""
        if type(generation) is not int or type(tool_name) is not str:
            return False
        with self._lock:
            return (
                self._generation == generation and self._verified is not None
                and tool_name in self._verified
            )

    def handle_notification(self, method):
        """Refresh for an observed tools/list_changed event from this scope."""
        if type(method) is str and method == TOOLS_LIST_CHANGED:
            return self.refresh()
        return None

    def refresh(self):
        """Read all pages, publish only unchanged pins, and return the pin report."""
        generation = self.invalidate()
        try:
            definitions = self._read_definitions(generation)
            self._require_current(generation)
            report = verify_tool_pins(
                [tool for tool, _ in definitions.values()],
                self._store_path, server=self._server,
            )
        except CatalogError:
            raise
        except Exception as error:
            raise CatalogError("Could not refresh the MCP tool catalog.") from error

        with self._lock:
            if generation != self._generation:
                raise CatalogError("Tool catalog refresh was superseded.")
            self._verified = {name: definitions[name][1] for name in report.unchanged}
        return report

    def _require_current(self, generation):
        with self._lock:
            if generation != self._generation:
                raise CatalogError("Tool catalog refresh was superseded.")

    def _read_definitions(self, generation):
        definitions = {}
        seen_cursors = set()
        cursor = None
        remaining = self._max_bytes
        for _ in range(self._max_pages):
            self._require_current(generation)
            result = self._list_tools(cursor)
            if type(result) is not dict or result.get("resultType", "complete") != "complete":
                raise CatalogError("Expected a complete tools/list result.")
            tools = result.get("tools")
            if type(tools) is not list:
                raise CatalogError("Expected a tools list.")
            if len(definitions) + len(tools) > self._max_tools:
                raise CatalogError("Tool catalog exceeds the tool count limit.")
            for tool in tools:
                if type(tool) is not dict:
                    raise CatalogError("Expected a tool definition object.")
                encoded, remaining = _encode_definition(tool, remaining)
                snapshot = json.loads(encoded)
                if type(snapshot.get("inputSchema")) is not dict:
                    raise CatalogError("Expected a tool definition with an input schema.")
                name = snapshot.get("name")
                if type(name) is not str or not _TOOL_NAME.fullmatch(name):
                    raise CatalogError("Invalid MCP tool name.")
                if name in definitions:
                    raise CatalogError("Duplicate tool name in the catalog.")
                definitions[name] = (snapshot, encoded)

            if "nextCursor" not in result:
                return definitions
            cursor = result["nextCursor"]
            if not isinstance(cursor, str) or len(cursor) > _MAX_CURSOR_LENGTH:
                raise CatalogError("Invalid tools/list cursor.")
            if cursor in seen_cursors:
                raise CatalogError("Repeated tools/list cursor.")
            seen_cursors.add(cursor)
        raise CatalogError("Tool catalog exceeds the page limit.")
