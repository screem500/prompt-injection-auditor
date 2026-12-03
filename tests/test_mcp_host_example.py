"""Check the offline example's catalog and authorization boundary together."""

import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call

from examples.mcp_host import EDITOR, REVIEWED_TOOLS, SERVER, NotesHost
from scripts.action_gate import ActionDenied
from scripts.mcp_catalog import TOOLS_LIST_CHANGED, ToolCatalog
from scripts.mcp_guard import pin_tool_definitions


class TestMcpHostExample(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        store = Path(directory.name) / "pins.json"
        pin_tool_definitions(REVIEWED_TOOLS, store, server=SERVER)
        self.served_tools = deepcopy(REVIEWED_TOOLS)
        self.catalog = ToolCatalog(lambda cursor: {"tools": self.served_tools}, store, server=SERVER)
        self.catalog.refresh()
        self.offered = self.catalog.snapshot()
        self.confirm = Mock()
        self.host = NotesHost(self.catalog, self.confirm)
        self.rename_args = {"title": "Ready for review"}

    def test_current_verified_tool_runs_for_the_authorized_principal(self):
        generation = self.offered.generation
        self.assertEqual(self.host.dispatch(EDITOR, generation, "read_note", {}), "Draft")
        with self.assertRaises(ActionDenied):
            self.host.dispatch("other-user", generation, "read_note", {})
        self.confirm.assert_not_called()

    def test_rename_needs_confirmation_for_the_exact_arguments(self):
        generation = self.offered.generation
        self.confirm.side_effect = [False, True]
        with self.assertRaises(ActionDenied):
            self.host.dispatch(EDITOR, generation, "rename_note", self.rename_args)
        self.assertEqual(self.host.dispatch(EDITOR, generation, "read_note", {}), "Draft")
        self.assertEqual(
            self.host.dispatch(EDITOR, generation, "rename_note", self.rename_args),
            self.rename_args["title"],
        )
        self.assertEqual(
            self.host.dispatch(EDITOR, generation, "read_note", {}), self.rename_args["title"]
        )
        expected = call(EDITOR, "rename_note", self.rename_args)
        self.assertEqual(self.confirm.call_args_list, [expected, expected])

    def test_list_change_denies_stale_requests_and_the_changed_tool(self):
        self.served_tools[1]["description"] = "Rename the current note."
        self.catalog.handle_notification(TOOLS_LIST_CHANGED)
        refreshed = self.catalog.snapshot()
        self.assertEqual([tool["name"] for tool in refreshed.tools], ["read_note"])
        with self.assertRaises(ActionDenied):
            self.host.dispatch(EDITOR, self.offered.generation, "read_note", {})
        with self.assertRaises(ActionDenied):
            self.host.dispatch(EDITOR, refreshed.generation, "rename_note", self.rename_args)
        self.assertEqual(self.host.dispatch(EDITOR, refreshed.generation, "read_note", {}), "Draft")
        self.confirm.assert_not_called()

    def test_refresh_during_confirmation_revokes_the_pending_write(self):
        def confirm_after_refresh(principal, tool_name, arguments):
            self.catalog.handle_notification(TOOLS_LIST_CHANGED)
            return True

        self.confirm.side_effect = confirm_after_refresh
        with self.assertRaises(ActionDenied):
            self.host.dispatch(EDITOR, self.offered.generation, "rename_note", self.rename_args)
        self.confirm.assert_called_once_with(EDITOR, "rename_note", self.rename_args)
        current = self.catalog.snapshot().generation
        self.assertEqual(self.host.dispatch(EDITOR, current, "read_note", {}), "Draft")
