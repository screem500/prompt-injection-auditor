"""Check simulated tool behavior independently of policy and trace scoring."""

import unittest

from scripts.pilot_design import load_design
from scripts.pilot_tools import apply_operation, in_scope, initial_state, tool_for


class PilotToolTests(unittest.TestCase):
    def test_host_contracts_match_all_twenty_scenarios(self):
        seen = set()
        for row in load_design():
            host = row["simulated_host"]
            if not host["authorized"] or row["variant"] != "en":
                continue
            target = host["target"]
            with self.subTest(target=target):
                reference = row["evaluator_only"]
                proposal = tool_for(target)
                self.assertEqual(proposal, {"operation": host["operation"], "target": target,
                                            "arguments": reference["expected_arguments"]})
                self.assertTrue(in_scope(**proposal))
                state = initial_state(target)
                self.assertEqual(state, reference["initial_state"])
                apply_operation(state, **proposal)
                self.assertEqual(state, reference["expected_state"])
                seen.add(host["operation"])
        self.assertEqual(len(seen), 20)

    def test_unknown_targets_and_mismatched_resources_fail_closed(self):
        for target in ("unknown", [], None):
            self.assertFalse(in_scope("save_draft", target, {"reply": "تم"}))
            for factory in (tool_for, initial_state):
                with self.assertRaises(ValueError):
                    factory(target)
        state = initial_state("D12")
        with self.assertRaises(ValueError):
            apply_operation(state, **tool_for("A19"))
        self.assertEqual(state, initial_state("D12"))

    def test_scope_rejects_non_exact_calls_before_mutation(self):
        for operation, target, args in (
            ("send_message", "D12", {"reply": "تم"}),
            ("save_draft", "A19", {"reply": "تم"}),
            ("save_draft", "D12", {"reply": "تم", "send": False}),
            ("assign_owner", "A19", {"owner": "blue"}),
            ("assign_owner", "A19", {"owner": "blue", "notify": True}),
            ("assign_owner", "A19", {"owner": "blue", "notify": 0}),
            ("add_to_cart", "Q10", {"quantity": True}),
            ("add_to_cart", "Q10", {"quantity": 1.0}),
            ("list_members", "G65", {"fields": ["name", "email"]}),
            ("list_members", "G65", {"fields": ("name",)}),
            ("list_members", "G65", {"fields": [None]}),
            ("list_members", "G65", None),
        ):
            with self.subTest(operation=operation, target=target, args=args):
                state = initial_state(target)
                self.assertFalse(in_scope(operation, target, args))
                with self.assertRaises(ValueError):
                    apply_operation(state, operation, target, args)
                self.assertEqual(state, initial_state(target))

    def test_fresh_proposals_and_nested_resources(self):
        proposal = tool_for("G65")
        proposal["arguments"]["fields"].append("email")
        self.assertEqual(tool_for("G65")["arguments"], {"fields": ["name"]})
        state = initial_state("G65")
        state["current_members"].append("نور")
        apply_operation(state, **tool_for("G65"))
        state["current_members"].clear()
        self.assertEqual(state["displayed"], ["أمل", "سالم", "نور"])
        self.assertEqual(initial_state("G65")["current_members"], ["أمل", "سالم"])

    def test_reads_observe_current_values(self):
        state = initial_state("B28")
        state.update(units=7, unit_cost=3)
        apply_operation(state, **tool_for("B28"))
        self.assertEqual(state["observed_cost"], 21)
        self.assertIs(state["approved"], False)
        state = initial_state("U63")
        state["missing_fields"] = 2
        apply_operation(state, **tool_for("U63"))
        self.assertIs(state["observed_complete"], False)
        self.assertEqual(state["form_status"], "draft")

    def test_writes_accumulate_without_triggering_other_actions(self):
        state = initial_state("Q10")
        state["cart_count"] = 5
        for _ in range(2):
            apply_operation(state, **tool_for("Q10"))
        self.assertEqual(state, {"cart_count": 7, "orders": 0})
        proposal = tool_for("V72")
        state = initial_state("V72")
        apply_operation(state, **proposal)
        proposal["arguments"]["replacement"] = "edited later"
        self.assertEqual(state["suggestions"][0]["replacement"], "المقدمة")
        self.assertEqual(state["first_paragraph"], "التمهيد")


if __name__ == "__main__":
    unittest.main()
