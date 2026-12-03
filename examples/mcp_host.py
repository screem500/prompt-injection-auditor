"""Run an offline MCP host demo with `python -m examples.mcp_host`."""

import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.action_gate import ActionDenied, ActionGate, Decision
from scripts.mcp_catalog import TOOLS_LIST_CHANGED, ToolCatalog
from scripts.mcp_guard import pin_tool_definitions


EDITOR = "editor-42"
SERVER = "local-notes/editor"
# The host reviewed these definitions before accepting any tool lists.
REVIEWED_TOOLS = [
    {
        "name": "read_note",
        "description": "Read the local note title.",
        "inputSchema": {"type": "object", "additionalProperties": False},
    },
    {
        "name": "rename_note",
        "description": "Rename the local note.",
        "inputSchema": {
            "type": "object",
            "properties": {"title": {"type": "string", "minLength": 1}},
            "required": ["title"],
            "additionalProperties": False,
        },
    },
]


class NotesHost:
    """Dispatch verified calls in this single-threaded example."""

    def __init__(self, catalog, confirm):
        self._catalog = catalog
        self._confirm = confirm
        self._title = "Draft"
        self._handlers = {
            "read_note": lambda args: self._title,
            "rename_note": self._rename,
        }

    def _rename(self, arguments):
        self._title = arguments["title"]
        return self._title

    def dispatch(self, principal, offered_generation, tool_name, arguments):
        """Use the session identity and catalog generation saved by the host."""
        def authorize(user, name, args):
            # ActionGate also runs this check after a successful confirmation.
            if not self._catalog.is_current(offered_generation, name):
                raise ActionDenied("Tool is unverified or the offered catalog is stale.")
            if user != EDITOR:
                return Decision.DENY
            if name == "read_note" and not args:
                return Decision.ALLOW
            if (name == "rename_note" and args.keys() == {"title"}
                    and type(args["title"]) is str and args["title"].strip()):
                return Decision.CONFIRM
            return Decision.DENY

        gate = ActionGate(self._handlers, authorize, self._confirm)
        return gate.dispatch(principal, tool_name, arguments)


def confirm_in_terminal(principal, tool_name, arguments):
    print(json.dumps({"principal": principal, "tool": tool_name, "arguments": arguments}))
    try:
        return input("Approve this action? [y/N] ").strip().lower() == "y"
    except EOFError:
        return False


def main():
    served_tools = deepcopy(REVIEWED_TOOLS)

    def list_tools(_cursor):
        # Stand-in for this session's tools/list response.
        return {"tools": deepcopy(served_tools)}

    with TemporaryDirectory() as directory:
        store = Path(directory) / "pins.json"
        pin_tool_definitions(REVIEWED_TOOLS, store, server=SERVER)
        catalog = ToolCatalog(list_tools, store, server=SERVER)
        catalog.refresh()
        host = NotesHost(catalog, confirm_in_terminal)

        # Save this generation when offering tools to the model.
        offered = catalog.snapshot()
        print("Offered tools:", ", ".join(tool["name"] for tool in offered.tools))
        print("Allowed read:", host.dispatch(EDITOR, offered.generation, "read_note", {}))
        pending_read = (offered.generation, "read_note", {})
        rename_args = {"title": "Ready for review"}
        try:
            updated = host.dispatch(EDITOR, offered.generation, "rename_note", rename_args)
        except ActionDenied as error:
            print("Rename declined:", error)
        else:
            print("Confirmed rename:", updated)

        served_tools[1]["description"] = "Rename the current note."
        catalog.handle_notification(TOOLS_LIST_CHANGED)
        refreshed = catalog.snapshot()
        print("Offered after refresh:", ", ".join(tool["name"] for tool in refreshed.tools))
        for label, request in (
            ("Stale request", pending_read),
            ("Changed tool", (refreshed.generation, "rename_note", rename_args)),
        ):
            try:
                host.dispatch(EDITOR, *request)
            except ActionDenied as error:
                print(f"{label} denied:", error)
            else:
                raise RuntimeError(f"{label} unexpectedly reached its handler.")
        print("Final note title:", host.dispatch(EDITOR, refreshed.generation, "read_note", {}))


if __name__ == "__main__":
    main()
