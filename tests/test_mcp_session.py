"""Local transport doubles for catalog freshness, policy and result handling."""

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call

from examples import scoped_mcp
from scripts.action_gate import ActionDenied, Decision
from scripts.mcp_catalog import CatalogError, TOOLS_LIST_CHANGED
from scripts.mcp_guard import ALLOW, definition_digest, pin_tool_definitions
from scripts.mcp_results import ResultError
from scripts.mcp_session import ToolSession


class ExampleTests(unittest.TestCase):
    def test_offline_demo(self):
        output = StringIO()
        with redirect_stdout(output):
            scoped_mcp.main()
        log = output.getvalue()
        self.assertIn('"title": "Draft"', log)
        self.assertIn("Old offer rejected before dispatch.", log)
        self.assertIn("Invalid result discarded. No retry.", log)
        self.assertNotIn("42", log)


class SessionTests(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.store = Path(root.name) / "pins.json"
        self.tool = {"name": "read", "description": "Read title",
                     "inputSchema": {"type": "object"},
                     "outputSchema": {"type": "string", "maxLength": 16}}
        self.server = "notes/editor"
        pin_tool_definitions([self.tool], self.store, server=self.server)
        self.t = 0
        self.page = {"tools": [self.tool], "ttlMs": 1000, "cacheScope": "private"}
        self.listing = Mock(return_value=self.page)
        self.invoke = Mock(return_value='{"content":[],"structuredContent":"عنوان"}')
        self.authorize = Mock(return_value=Decision.ALLOW)
        self.options = dict(server=self.server, principal="editor-42", list_tools=self.listing,
                            call_tool=self.invoke, authorize=self.authorize)
        self.session = ToolSession(self.store, clock_ns=lambda: self.t * 1000000, max_ttl_ms=500)
        self.session.bind(**self.options)

    def denied(self, offer):
        with self.assertRaises(ActionDenied):
            self.session.dispatch(offer, "read", {})
        self.invoke.assert_not_called()

    def test_detached_offer_cached_locally_with_host_ttl_cap(self):
        offer = self.session.offer()
        offer.tools[0]["description"] = "tampered"
        offer.report.unchanged.clear()
        self.t = 499
        again = self.session.offer()
        self.assertEqual(again.tools, (self.tool,))
        self.assertEqual(again.report.unchanged, ["read"])
        self.listing.assert_called_once_with(None)
        self.t = 500
        self.denied(offer)
        self.session.offer()
        self.assertEqual(self.listing.call_count, 2)
        self.denied(again)

    def test_private_or_public_offers_never_cross_contexts(self):
        for scope in ("private", "public"):
            self.page["cacheScope"] = scope
            self.session.bind(**self.options)
            old = self.session.offer()
            other = ToolSession(self.store)
            other.bind(**self.options)
            foreign = other.offer()
            self.denied(foreign)
            self.session.bind(**dict(self.options, server="notes/viewer", principal="viewer"))
            viewer = self.session.offer()
            self.assertEqual(viewer.tools, ())
            self.denied(old)
            self.denied(viewer)
            self.session.bind(**self.options)
            self.session.offer()
            self.denied(old)

    def test_token_rotation_and_failed_rebinding_retire_old_offer(self):
        old = self.session.offer()
        self.session.bind(**self.options)
        current = self.session.offer()
        self.denied(old)
        with self.assertRaises(ValueError):
            self.session.bind(**dict(self.options, principal=""))
        self.denied(current)
        with self.assertRaises(CatalogError):
            self.session.offer()

    def test_each_page_uses_its_receipt_time_and_refresh_restarts(self):
        def page(cursor):
            if cursor is None:
                return dict(self.page, ttlMs=200, nextCursor="two")
            self.t += 40
            return dict(self.page, ttlMs=15, tools=[])

        self.listing.side_effect = page
        first = self.session.offer()
        self.t = 54
        self.session.offer()
        self.assertEqual(self.listing.call_args_list, [call(None), call("two")])
        self.t = 55
        self.denied(first)
        self.session.offer()
        self.assertEqual(self.listing.call_args_list, [call(None), call("two")] * 2)

    def test_first_page_expires_before_last_page(self):
        def page(cursor):
            if cursor is None:
                return dict(self.page, ttlMs=5, nextCursor="two")
            self.t += 5
            return dict(self.page, tools=[])

        self.listing.side_effect = page
        with self.assertRaises(CatalogError):
            self.session.offer()
        self.assertEqual(self.session.audit_log()[-1]["event"], "expired")

    def test_mixed_scopes_bad_hints_and_partial_results_rejected(self):
        first = dict(self.page, nextCursor="two")
        for fields in ({"cacheScope": "public"}, {"cacheScope": "unknown"},
                       {"ttlMs": True}, {"ttlMs": 1.0}, {"ttlMs": None},
                       {"resultType": "input_required"}, {"requestState": "opaque"},
                       {"jsonrpc": "2.0"}, {"error": {}}, {"isError": True},
                       {"inputResponses": []}):
            with self.subTest(fields=fields):
                self.listing.side_effect = [first, dict(self.page, tools=[], **fields)]
                with self.assertRaises(CatalogError):
                    self.session.offer()
        self.invoke.assert_not_called()

    def test_missing_zero_and_negative_lifetimes_are_one_shot(self):
        for ttl in (None, 0, -1):
            page = {"tools": [self.tool]}
            if ttl is not None:
                page["ttlMs"] = ttl
            self.listing.return_value = page
            self.listing.reset_mock()
            self.invoke.reset_mock()
            offer = self.session.offer()
            result = self.session.dispatch(offer, "read", {})
            self.assertEqual(result.decision, ALLOW)
            self.assertIn("عنوان", result.sanitized)
            self.assertEqual(self.listing.call_args_list, [call(None), call(None)])
            self.invoke.assert_called_once_with("read", {})
            self.invoke.reset_mock()
            self.denied(offer)

    def test_uncached_page_rechecked_after_confirmation(self):
        self.page["ttlMs"] = 0
        self.authorize.return_value = Decision.CONFIRM

        def confirm(*args):
            self.page["tools"] = []
            return True

        self.session.bind(**self.options, confirm=confirm)
        self.denied(self.session.offer())
        self.assertEqual(self.listing.call_count, 3)

    def test_uncached_offer_cannot_be_used_reentrantly(self):
        self.page["ttlMs"] = 0
        offer = self.session.offer()

        def authorize(*args):
            self.denied(offer)
            return Decision.ALLOW

        self.authorize.side_effect = authorize
        self.session.dispatch(offer, "read", {})
        self.invoke.assert_called_once()

    def test_earlier_deadline_on_revalidation_is_respected(self):
        self.listing.side_effect = [dict(self.page, ttlMs=0), dict(self.page, ttlMs=1)]
        offer = self.session.offer()

        def authorize(*args):
            self.t = 1
            return Decision.ALLOW

        self.authorize.side_effect = authorize
        self.denied(offer)

    def test_failed_refresh_does_not_fall_back(self):
        offer = self.session.offer()
        self.t = 500
        self.listing.side_effect = OSError("internal detail")
        with self.assertRaises(CatalogError) as error:
            self.session.offer()
        self.assertNotIn("internal detail", str(error.exception))
        self.assertEqual(self.session.audit_log()[-1]["event"], "refresh_failed")
        self.denied(offer)

    def test_notification_immediately_revokes_and_records_pin_drift(self):
        original = self.store.read_bytes()
        offer = self.session.offer()
        self.assertFalse(self.session.handle_notification("notifications/resources/list_changed"))
        self.session.offer()
        self.listing.assert_called_once()
        self.assertTrue(self.session.handle_notification(TOOLS_LIST_CHANGED))
        self.denied(offer)
        self.listing.assert_called_once()
        altered = dict(self.tool, outputSchema={"type": "integer"})
        self.page["tools"] = [altered]
        refreshed = self.session.offer()
        self.assertEqual(refreshed.tools, ())
        self.denied(refreshed)
        self.assertEqual(self.store.read_bytes(), original)
        event = self.session.audit_log()[-1]
        self.assertEqual(event["changed"], 1)
        self.assertEqual(event["changes"][0]["new_digest"], definition_digest(altered))
        event["changes"].clear()
        self.assertTrue(self.session.audit_log()[-1]["changes"])

    def test_rebinding_during_refresh_cannot_publish_old_catalog(self):
        def page(cursor):
            self.session.bind(**dict(self.options, list_tools=lambda _: self.page))
            self.session.offer()
            return self.page

        self.listing.side_effect = page
        with self.assertRaises(CatalogError):
            self.session.offer()
        self.assertEqual(self.session.offer().tools, (self.tool,))

    def test_change_notification_during_confirmation_prevents_call(self):
        self.authorize.return_value = Decision.CONFIRM
        self.session.bind(**self.options, confirm=lambda *args: self.session.handle_notification(
            TOOLS_LIST_CHANGED))
        self.denied(self.session.offer())
        self.authorize.assert_called_once_with("editor-42", "read", {})

    def test_permission_is_rechecked_after_confirmation(self):
        self.authorize.side_effect = [Decision.CONFIRM, Decision.DENY]
        self.session.bind(**self.options, confirm=lambda *args: True)
        self.denied(self.session.offer())
        self.assertEqual(self.authorize.call_count, 2)

    def test_closed_while_awaiting_result_does_not_expose_or_retry(self):
        def tool(*args):
            self.session.close()
            return self.invoke.return_value

        self.invoke.side_effect = tool
        with self.assertRaises(ResultError):
            self.session.dispatch(self.session.offer(), "read", {})
        self.invoke.assert_called_once()
        with self.assertRaises(CatalogError):
            self.session.offer()

    def test_expired_during_call_is_not_a_pre_dispatch_denial(self):
        def slow(*args):
            self.t = 500
            return self.invoke.return_value

        self.invoke.side_effect = slow
        with self.assertRaises(ResultError):
            self.session.dispatch(self.session.offer(), "read", {})
        self.invoke.assert_called_once()

    def test_transport_failure_is_private_and_never_retried(self):
        self.invoke.side_effect = TimeoutError("private transport detail")
        with self.assertRaises(ResultError) as caught:
            self.session.dispatch(self.session.offer(), "read", {})
        self.assertNotIn("private", str(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        self.invoke.assert_called_once()

    def test_rebind_during_confirmation_prevents_call_even_for_same_user(self):
        def confirm(*args):
            self.session.bind(**self.options)
            self.session.offer()
            return True

        self.authorize.return_value = Decision.CONFIRM
        self.session.bind(**self.options, confirm=confirm)
        self.denied(self.session.offer())

    def test_invalidating_before_pin_removal_stops_existing_offers(self):
        offer = self.session.offer()
        self.session.invalidate()
        self.store.unlink()
        self.denied(offer)
        self.assertEqual(self.session.offer().tools, ())

    def test_result_schema_comes_from_pin_not_offered_copy(self):
        offered = self.session.offer()
        offered.tools[0]["outputSchema"].clear()
        self.invoke.return_value = json.dumps({"content": [], "structuredContent": 123})
        with self.assertRaises(ResultError):
            self.session.dispatch(offered, "read", {})
        self.invoke.assert_called_once()

    def test_unsupported_pinned_schema_fails_before_dispatch(self):
        tool = dict(self.tool, name="other", outputSchema={"$ref": "#/unsupported"})
        pin_tool_definitions([tool], self.store, server=self.server)
        self.page["tools"] = [tool]
        with self.assertRaises(CatalogError):
            self.session.offer()
        self.invoke.assert_not_called()

    def test_bounded_audit_contains_no_user_or_proposal_values(self):
        self.session.dispatch(self.session.offer(), "read", {"title": "sensitive"})
        self.assertNotIn("sensitive", str(self.session.audit_log()))
        self.assertNotIn("editor-42", str(self.session.audit_log()))
        for _ in range(70):
            self.session.invalidate()
        events = self.session.audit_log()
        self.assertEqual(len(events), 64)
        self.assertEqual(events[-1]["sequence"] - events[0]["sequence"], 63)
