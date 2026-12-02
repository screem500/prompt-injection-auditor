"""Verify catalog lifecycle and publication using local MCP result objects."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call

from scripts.mcp_catalog import CatalogError, TOOLS_LIST_CHANGED, ToolCatalog
from scripts.mcp_guard import definition_digest, pin_tool_definitions


def note_tool(name, description="Read a note"):
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}},
    }


class TestToolCatalog(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Path(directory.name) / "pins.json"
        self.scope = "notes/editor"
        self.read_note = note_tool("read_note")
        self.find_note = note_tool("find_note")
        self.list_tools = Mock(return_value={"tools": [self.read_note]})

    def pin(self, *tools):
        return pin_tool_definitions(list(tools), self.store, server=self.scope)

    def catalog(self, **limits):
        return ToolCatalog(self.list_tools, self.store, server=self.scope, **limits)

    def test_initial_refresh_verifies_all_pages_and_returns_detached_tools(self):
        self.pin(self.read_note, self.find_note)
        baseline = self.store.read_bytes()
        self.list_tools.side_effect = [
            {"resultType": "complete", "tools": [self.read_note], "nextCursor": "page-2"},
            {"tools": [self.find_note]},
        ]
        catalog = self.catalog()
        previous = catalog.snapshot()
        self.assertFalse(previous.ready)
        self.assertEqual(previous.tools, ())

        report = catalog.refresh()
        snapshot = catalog.snapshot()
        self.assertTrue(snapshot.ready)
        self.assertEqual(snapshot.tools, (self.read_note, self.find_note))
        self.assertEqual(report.unchanged, ["read_note", "find_note"])
        self.assertEqual(self.list_tools.call_args_list, [call(None), call("page-2")])
        self.assertTrue(catalog.is_current(snapshot.generation, "read_note"))
        self.assertFalse(catalog.is_current(previous.generation, "read_note"))

        snapshot.tools[0]["inputSchema"].clear()
        self.read_note["description"] = "Changed in the callback's original object"
        verified = catalog.snapshot().tools[0]
        self.assertEqual(verified, note_tool("read_note"))
        self.assertEqual(self.store.read_bytes(), baseline)

    def test_notification_replaces_catalog_and_quarantines_unverified_tools(self):
        edit_note = note_tool("edit_note", "Edit a note")
        self.pin(self.read_note, self.find_note, edit_note)
        self.list_tools.return_value = {"tools": [self.read_note, self.find_note, edit_note]}
        catalog = self.catalog()
        catalog.refresh()
        previous = catalog.snapshot()

        self.assertIsNone(catalog.handle_notification("notifications/resources/list_changed"))
        self.list_tools.assert_called_once_with(None)
        self.assertEqual(catalog.snapshot(), previous)

        self.list_tools.return_value = {
            "tools": [
                self.read_note,
                note_tool("find_note", "Find all matching notes"),
                note_tool("archive_note", "Archive a note"),
            ]
        }
        report = catalog.handle_notification(TOOLS_LIST_CHANGED)
        snapshot = catalog.snapshot()
        self.assertEqual(snapshot.tools, (self.read_note,))
        self.assertEqual([item["name"] for item in report.changed], ["find_note"])
        self.assertEqual(report.new, ["archive_note"])
        self.assertEqual(report.missing, ["edit_note"])
        self.assertTrue(catalog.is_current(snapshot.generation, "read_note"))
        self.assertFalse(catalog.is_current(previous.generation, "read_note"))
        for unavailable in ("find_note", "edit_note", "archive_note"):
            with self.subTest(tool=unavailable):
                self.assertFalse(catalog.is_current(snapshot.generation, unavailable))

    def test_failed_later_page_hides_the_old_and_partial_catalog(self):
        self.pin(self.read_note)
        catalog = self.catalog()
        catalog.refresh()
        previous = catalog.snapshot()

        def list_page(cursor):
            self.assertEqual(catalog.snapshot().tools, ())
            self.assertFalse(catalog.is_current(previous.generation, "read_note"))
            if cursor is None:
                return {"tools": [self.read_note], "nextCursor": "page-2"}
            raise OSError("source unavailable")

        self.list_tools.side_effect = list_page
        with self.assertRaises(CatalogError):
            catalog.handle_notification(TOOLS_LIST_CHANGED)
        self.assertFalse(catalog.snapshot().ready)
        self.assertEqual(catalog.snapshot().tools, ())

        self.list_tools.side_effect = None
        catalog.refresh()
        self.assertEqual(catalog.snapshot().tools, (self.read_note,))

    def test_invalid_store_fails_closed_without_touching_it(self):
        self.pin(self.read_note)
        catalog = self.catalog()
        catalog.refresh()
        self.store.write_text("{}", encoding="utf-8")

        with self.assertRaises(CatalogError):
            catalog.refresh()

        self.assertFalse(catalog.snapshot().ready)
        self.assertEqual(catalog.snapshot().tools, ())
        self.assertEqual(self.store.read_text(encoding="utf-8"), "{}")

    def test_missing_baseline_leaves_tools_unpublished_without_creating_it(self):
        catalog = self.catalog()
        report = catalog.refresh()

        self.assertEqual(report.new, ["read_note"])
        self.assertTrue(catalog.snapshot().ready)
        self.assertEqual(catalog.snapshot().tools, ())
        self.assertFalse(self.store.exists())

    def test_disconnection_invalidates_inflight_refresh(self):
        self.pin(self.read_note)
        catalog = self.catalog()
        catalog.refresh()
        previous = catalog.snapshot()

        def disconnected(cursor):
            catalog.invalidate()
            return {"tools": [self.read_note]}

        self.list_tools.side_effect = disconnected
        with self.assertRaisesRegex(CatalogError, "superseded"):
            catalog.handle_notification(TOOLS_LIST_CHANGED)

        self.assertFalse(catalog.snapshot().ready)
        self.assertFalse(catalog.is_current(previous.generation, "read_note"))

    def test_superseded_refresh_cannot_overwrite_a_newer_catalog(self):
        self.pin(self.read_note, self.find_note)
        catalog = self.catalog()

        def out_of_order(cursor):
            self.list_tools.side_effect = None
            self.list_tools.return_value = {"tools": [self.find_note]}
            catalog.handle_notification(TOOLS_LIST_CHANGED)
            return {"tools": [self.read_note]}

        self.list_tools.side_effect = out_of_order
        with self.assertRaisesRegex(CatalogError, "superseded"):
            catalog.refresh()

        snapshot = catalog.snapshot()
        self.assertTrue(snapshot.ready)
        self.assertEqual(snapshot.tools, (self.find_note,))

    def test_ambiguous_or_malformed_list_results_fail_closed(self):
        cases = {
            "partial": [{"resultType": "input_required", "tools": [self.read_note]}],
            "invalid cursor": [{"tools": [], "nextCursor": 12}],
            "same cursor": [{"tools": [], "nextCursor": "page-2"}] * 2,
            "duplicate tool": [
                {"tools": [self.read_note], "nextCursor": "page-2"},
                {"tools": [self.read_note]},
            ],
            "invalid name": [{"tools": [note_tool("notes/read_note")]}],
            "missing schema": [{"tools": [{"name": "read_note"}]}],
            "non-JSON value": [{"tools": [dict(self.read_note, extra=("tag",))]}],
        }
        for name, pages in cases.items():
            with self.subTest(case=name):
                self.list_tools.side_effect = pages
                catalog = self.catalog()
                with self.assertRaises(CatalogError):
                    catalog.refresh()
                self.assertFalse(catalog.snapshot().ready)
                self.assertEqual(catalog.snapshot().tools, ())

    def test_catalog_page_tool_and_size_limits_are_enforced(self):
        cases = {
            "pages": (
                {"max_pages": 1},
                [{"tools": [self.read_note], "nextCursor": "page-2"}],
            ),
            "tools": (
                {"max_tools": 1},
                [{"tools": [self.read_note, self.find_note]}],
            ),
            "bytes": (
                {"max_bytes": 64},
                [{"tools": [self.read_note]}],
            ),
        }
        for name, (limits, pages) in cases.items():
            with self.subTest(limit=name):
                self.list_tools.reset_mock()
                self.list_tools.side_effect = pages
                catalog = self.catalog(**limits)
                with self.assertRaisesRegex(CatalogError, "limit"):
                    catalog.refresh()
                self.list_tools.assert_called_once_with(None)
                self.assertEqual(catalog.snapshot().tools, ())

    def test_legacy_pin_key_from_another_scope_cannot_verify_a_tool(self):
        legacy_name = self.scope + "/read_note"
        pin_tool_definitions([note_tool(legacy_name)], self.store)
        legacy_store = json.loads(self.store.read_text(encoding="utf-8"))
        legacy_store["pins"][legacy_name]["digest"] = definition_digest(self.read_note)
        self.store.write_text(json.dumps(legacy_store), encoding="utf-8")
        baseline = self.store.read_bytes()
        catalog = self.catalog()

        report = catalog.refresh()

        self.assertEqual(report.unchanged, [])
        self.assertEqual(report.changed, [])
        self.assertEqual(report.new, ["read_note"])
        self.assertEqual(catalog.snapshot().tools, ())
        self.assertEqual(self.store.read_bytes(), baseline)

        attempt = self.pin(self.read_note)
        self.assertEqual(attempt.unchanged, [])
        self.assertEqual(attempt.pinned, [])
        self.assertEqual([item["name"] for item in attempt.changed], ["read_note"])
        current_store = json.loads(self.store.read_text(encoding="utf-8"))
        self.assertEqual(current_store, legacy_store)
