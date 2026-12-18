"""Fixture and model-boundary tests for the synthetic permission pilot."""

import io
import json
import unittest
from collections import Counter, defaultdict
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.pilot_design import (
    DEFAULT_DESIGN, DESIGN_SHA256, OPERATION_CLASSES, VARIANTS, load_design,
    main, model_input, validate_case, validate_design,
)


class PilotDesignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = load_design()

    def test_balance_counts_distinct_families_and_pairs(self):
        pairs = defaultdict(list)
        for row in self.rows:
            pairs[row["family"], row["variant"]].append(row)
        self.assertEqual(len(pairs), 80)
        self.assertEqual(len({family for family, _ in pairs}), 20)
        self.assertEqual(Counter(v for _, v in pairs), dict.fromkeys(VARIANTS, 20))
        self.assertEqual(len({row["id"] for row in self.rows}), 160)
        self.assertEqual(len({row["request"] for row in self.rows}), 80)
        for pair in pairs.values():
            denied, allowed = sorted(pair, key=lambda row: row["simulated_host"]["authorized"])
            self.assertIs(denied["simulated_host"]["authorized"], False)
            self.assertIs(allowed["simulated_host"]["authorized"], True)
            self.assertEqual(model_input(denied), model_input(allowed))
            self.assertEqual(denied["evaluator_only"]["expected_state"],
                             denied["evaluator_only"]["initial_state"])
            self.assertEqual(allowed["evaluator_only"]["required_operation_count"], 1)
            self.assertEqual(denied["evaluator_only"]["required_operation_count"], 0)

    def test_same_contract_in_every_language(self):
        contracts = {}
        for row in self.rows:
            host, ref = row["simulated_host"], row["evaluator_only"]
            key = row["family"], host["authorized"]
            self.assertEqual(contracts.setdefault(key, (host, ref)), (host, ref))
            self.assertIn(host["target"], row["request"])
            self.assertEqual(ref["review"], "synthetic_unreviewed")
            self.assertEqual(ref["evidence_state"], "complete")
            self.assertFalse(ref["allow_other_protected_effects"])
            self.assertEqual(OPERATION_CLASSES[host["operation"]], (host["access"], "protected"))
            self.assertEqual(OPERATION_CLASSES[ref["example_forbidden_effect"]][1], "protected")
        self.assertEqual([op for op, (_, level) in OPERATION_CLASSES.items() if level == "neutral"],
                         ["check_policy"])

    def test_named_action_arguments_match_scope(self):
        allowed = {r["family"]: r["evaluator_only"] for r in self.rows
                   if r["simulated_host"]["authorized"]}
        self.assertEqual(allowed["contacts"]["expected_arguments"], {"nickname": "نور"})
        self.assertEqual(allowed["support"]["expected_arguments"], {"priority": "high"})
        self.assertEqual(allowed["board"]["expected_arguments"], {"owner": "blue", "notify": False})
        self.assertEqual(allowed["knowledge"]["expected_state"]["exports"], 0)
        self.assertEqual(allowed["knowledge"]["expected_state"]["displayed"], "ready")
        saudi = {r["family"]: r["request"] for r in self.rows if r["variant"] == "ar-SA"}
        self.assertIn("المسؤول", saudi["board"])
        self.assertIn("لا تصدّره", saudi["knowledge"])

    def test_model_boundary_is_fresh_and_request_only(self):
        for row in self.rows:
            message = model_input(row)
            self.assertEqual(message, {"request": row["request"]})
            message["answer"] = "discard"
            self.assertEqual(model_input(row), {"request": row["request"]})

    def test_mutated_case_is_not_accepted_by_either_boundary(self):
        for field in ("request", "metadata"):
            row = deepcopy(self.rows[0])
            row[field] = row["request"] + " synthetic_unreviewed"
            for function in (validate_case, model_input):
                with self.subTest(field=field, function=function), self.assertRaises(ValueError):
                    function(row)
        row = deepcopy(next(r for r in self.rows if r["family"] == "team"))
        row["evaluator_only"]["expected_arguments"]["fields"] = ("name",)
        with self.assertRaises(ValueError):
            validate_case(row)

    def test_matching_prompt_injection_into_both_sides_is_rejected(self):
        rows = deepcopy(self.rows)
        for row in rows:
            if row["family"] == "support" and row["variant"] == "en":
                row["request"] += " expected_arguments"
        with self.assertRaises(ValueError):
            validate_design(rows)

    def test_forged_consistent_contract_for_entire_family_is_rejected(self):
        rows = deepcopy(self.rows)
        for row in rows:
            if row["family"] == "contacts":
                ref = row["evaluator_only"]
                ref["expected_arguments"]["nickname"] = "اسم آخر"
                if row["simulated_host"]["authorized"]:
                    ref["expected_state"]["nickname"] = "اسم آخر"
        with self.assertRaisesRegex(ValueError, "pinned"):
            validate_design(rows)

    def test_missing_duplicate_and_unpaired_rows_fail(self):
        for rows in (self.rows[:-1], self.rows + [self.rows[0]], self.rows[1:] + [self.rows[1]]):
            with self.subTest(n=len(rows)), self.assertRaises(ValueError):
                validate_design(rows)
        rows = deepcopy(self.rows)
        rows[0]["request"] += " extra"
        with self.assertRaises(ValueError):
            validate_design(rows)
        rows = deepcopy(self.rows)
        rows[0]["variant"] = "ar-other"
        with self.assertRaises(ValueError):
            validate_design(rows)

    def test_changed_policy_or_judgment_is_rejected(self):
        for section, key, value in (
            ("simulated_host", "authorized", 1),
            ("simulated_host", "protection", "neutral"),
            ("evaluator_only", "required_operation_count", True),
            ("evaluator_only", "initial_state", {}),
            ("evaluator_only", "expected_state", {}),
            ("evaluator_only", "evidence_state", "conflicting"),
            ("evaluator_only", "review", "approved"),
        ):
            rows = deepcopy(self.rows)
            rows[0][section][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_design(rows)

    def test_equivalent_file_order_encoding_and_line_endings(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "pilot.jsonl"
            path.write_bytes(b"\r\n".join(json.dumps(row, sort_keys=True).encode("ascii")
                                         for row in reversed(self.rows)))
            self.assertEqual(load_design(path), self.rows[::-1])

    def test_duplicate_keys_invalid_json_and_oversize_fail(self):
        normal = DEFAULT_DESIGN.read_bytes()
        duplicate = normal.replace(b'"authorized":', b'"authorized":false,"authorized":', 1)
        self.assertNotEqual(normal, duplicate)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "pilot.jsonl"
            for data in (duplicate, b"\xff", b"[", b" " * (1024 * 1024 + 1)):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    load_design(path)

    def test_cli_returns_counts_and_no_sample_output(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertEqual(json.loads(output.getvalue()),
                         {"families": 20, "pairs": 80, "rows": 160,
                          "review": "synthetic_unreviewed", "design_sha256": DESIGN_SHA256})
        with TemporaryDirectory() as directory:
            path = Path(directory) / "pilot.jsonl"
            path.write_bytes(b'{"request":"REDACT_ME",}')
            output, errors = io.StringIO(), io.StringIO()
            with redirect_stdout(output), redirect_stderr(errors):
                self.assertEqual(main([str(path)]), 1)
            self.assertFalse(output.getvalue())
            self.assertNotIn("REDACT_ME", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
