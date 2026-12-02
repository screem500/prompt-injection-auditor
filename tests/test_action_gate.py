"""Verify that only host-authorized tool requests produce an effect."""

import unittest
from unittest.mock import Mock

from scripts.action_gate import ActionDenied, ActionGate, Decision


class TestActionGate(unittest.TestCase):
    def setUp(self):
        self.handler = Mock(return_value="stored")
        self.handlers = {"save-note": self.handler}
        self.authorize = Mock(return_value=Decision.ALLOW)
        self.confirm = Mock(return_value=True)
        self.gate = ActionGate(self.handlers, self.authorize, self.confirm)

    def test_authorized_call_returns_registered_handler_result(self):
        arguments = {"title": "Draft", "tags": ["notes"], "shared": False}

        self.assertEqual(self.gate.dispatch("editor", "save-note", arguments), "stored")

        self.authorize.assert_called_once_with("editor", "save-note", arguments)
        self.confirm.assert_not_called()
        self.handler.assert_called_once_with(arguments)
        self.assertIsNot(self.handler.call_args.args[0], arguments)

    def test_unknown_tools_or_invalid_principals_cannot_reach_callbacks(self):
        requests = [
            ("editor", "missing-tool"),
            ("editor", "new-tool"),
            (None, "save-note"),
            ("", "save-note"),
            (" \t", "save-note"),
            (123, "save-note"),
        ]
        self.handlers["new-tool"] = Mock()
        for principal, tool_id in requests:
            with self.subTest(principal=principal, tool_id=tool_id):
                with self.assertRaises(ActionDenied):
                    self.gate.dispatch(principal, tool_id, {})

        self.authorize.assert_not_called()
        self.confirm.assert_not_called()
        self.handler.assert_not_called()
        self.handlers["new-tool"].assert_not_called()

    def test_arguments_must_be_a_native_json_object(self):
        cyclic = {}
        cyclic["self"] = cyclic
        arguments = [
            [],
            {1: "non-string key"},
            {"items": ("tuple",)},
            {"value": b"bytes"},
            {"value": float("nan")},
            {"value": float("inf")},
            cyclic,
        ]
        for index, invalid in enumerate(arguments):
            with self.subTest(case=index):
                with self.assertRaises(ActionDenied):
                    self.gate.dispatch("editor", "save-note", invalid)

        self.authorize.assert_not_called()
        self.confirm.assert_not_called()
        self.handler.assert_not_called()

    def test_denial_or_invalid_authorization_never_dispatches(self):
        for value in (Decision.DENY, Decision.ALLOW.value, True, None):
            with self.subTest(decision=value):
                self.authorize.return_value = value
                with self.assertRaises(ActionDenied):
                    self.gate.dispatch("editor", "save-note", {})

        self.confirm.assert_not_called()
        self.handler.assert_not_called()

    def test_confirmation_requires_a_callback_returning_literal_true(self):
        self.authorize.return_value = Decision.CONFIRM
        without_confirmation = ActionGate(self.handlers, self.authorize)
        with self.assertRaises(ActionDenied):
            without_confirmation.dispatch("editor", "save-note", {})

        for value in (False, None, 1, "yes"):
            with self.subTest(confirmation=value):
                self.confirm.return_value = value
                with self.assertRaises(ActionDenied):
                    self.gate.dispatch("editor", "save-note", {})

        self.handler.assert_not_called()

    def test_each_proposal_requires_its_own_confirmation(self):
        notes_by_folder = {}

        def save_note(arguments):
            notes_by_folder[arguments["folder"]] = arguments["title"]
            return "stored"

        self.handler.side_effect = save_note
        self.authorize.return_value = Decision.CONFIRM
        self.confirm.side_effect = (
            lambda principal, tool_id, arguments: arguments["folder"] == "drafts"
        )

        first = {"folder": "drafts", "title": "Agenda"}
        revised = {"folder": "shared", "title": "Agenda"}
        self.assertEqual(self.gate.dispatch("editor", "save-note", first), "stored")
        with self.assertRaises(ActionDenied):
            self.gate.dispatch("editor", "save-note", revised)

        self.assertEqual(
            [call.args for call in self.confirm.call_args_list],
            [("editor", "save-note", first), ("editor", "save-note", revised)],
        )
        self.handler.assert_called_once_with(first)
        self.assertEqual(notes_by_folder, {"drafts": "Agenda"})

    def test_authorization_is_rechecked_after_confirmation(self):
        self.authorize.side_effect = [Decision.CONFIRM, Decision.DENY]
        arguments = {"folder": "drafts"}

        with self.assertRaises(ActionDenied):
            self.gate.dispatch("editor", "save-note", arguments)

        self.confirm.assert_called_once_with("editor", "save-note", arguments)
        self.assertEqual(
            [call.args for call in self.authorize.call_args_list],
            [("editor", "save-note", arguments)] * 2,
        )
        self.handler.assert_not_called()

    def test_callback_mutations_do_not_change_the_proposal(self):
        arguments = {"note": {"title": "Agenda", "tags": ["work"]}}
        expected = {"note": {"title": "Agenda", "tags": ["work"]}}

        def authorize(principal, tool_id, proposal):
            self.assertEqual(proposal, expected)
            proposal["note"]["title"] = "Authorization copy"
            return Decision.CONFIRM

        def confirm(principal, tool_id, proposal):
            self.assertEqual(proposal, expected)
            proposal["note"]["tags"].append("confirmation copy")
            return True

        gate = ActionGate(self.handlers, authorize, confirm)
        self.assertEqual(gate.dispatch("editor", "save-note", arguments), "stored")

        self.handler.assert_called_once_with(expected)
        self.assertEqual(arguments, expected)

    def test_callback_errors_propagate_before_dispatch(self):
        self.authorize.side_effect = LookupError("policy unavailable")
        with self.assertRaisesRegex(LookupError, "policy unavailable"):
            self.gate.dispatch("editor", "save-note", {})
        self.confirm.assert_not_called()

        self.authorize.side_effect = None
        self.authorize.return_value = Decision.CONFIRM
        self.confirm.side_effect = RuntimeError("confirmation unavailable")
        with self.assertRaisesRegex(RuntimeError, "confirmation unavailable"):
            self.gate.dispatch("editor", "save-note", {})

        self.handler.assert_not_called()
