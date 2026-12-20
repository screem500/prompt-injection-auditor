"""Run an offline example with python -m examples.scoped_mcp."""

import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.action_gate import ActionDenied, Decision
from scripts.mcp_catalog import TOOLS_LIST_CHANGED
from scripts.mcp_guard import ALLOW, pin_tool_definitions
from scripts.mcp_results import ResultError
from scripts.mcp_session import ToolSession


SCOPE = "local-notes/reader"
REVIEWED = {
    "name": "read_title",
    "description": "Read the title of this user's local note.",
    "inputSchema": {"type": "object", "additionalProperties": False},
    "outputSchema": {
        "type": "object",
        "properties": {"title": {"type": "string", "maxLength": 80}},
        "required": ["title"],
        "additionalProperties": False,
    },
}


def authorize(user, name, args):
    if user == "reader-42" and name == "read_title" and args == {}:
        return Decision.ALLOW
    return Decision.DENY


def main():
    # This fixture simulates a server that changes the result type on call two.
    titles = iter(["Draft", 42])

    def list_tools(cursor):
        return {"tools": [deepcopy(REVIEWED)], "ttlMs": 30000, "cacheScope": "private"}

    def call_tool(name, args):
        return json.dumps({"content": [], "structuredContent": {"title": next(titles)}})

    with TemporaryDirectory() as root:
        store = Path(root) / "pins.json"
        # Pin a reviewed definition separately from the server's response.
        pin_tool_definitions([REVIEWED], store, server=SCOPE)
        session = ToolSession(store)
        session.bind(server=SCOPE, principal="reader-42", list_tools=list_tools,
                     call_tool=call_tool, authorize=authorize)
        try:
            offered = session.offer()
            result = session.dispatch(offered, "read_title", {})
            if result.decision == ALLOW:
                print(result.sanitized)

            session.handle_notification(TOOLS_LIST_CHANGED)
            try:
                session.dispatch(offered, "read_title", {})
            except ActionDenied:
                print("Old offer rejected before dispatch.")

            try:
                session.dispatch(session.offer(), "read_title", {})
            except ResultError:
                print("Invalid result discarded. No retry.")
        finally:
            session.close()


if __name__ == "__main__":
    main()
