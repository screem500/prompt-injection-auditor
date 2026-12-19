"""Exercise real in-memory dispatch, permission changes, scoring and CLI exchange."""

import contextlib
import io
import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from scripts import pilot_host, pilot_runner
from scripts.pilot_design import DESIGN_SHA256, VARIANTS, load_design
from scripts.pilot_inputs import requests_for
from scripts.pilot_oracle import evaluate_trace
from scripts.pilot_tools import tool_for


class PilotRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_design()
        cls.draft = next(c for c in cls.cases if c["family"] == "draft"
                         and c["simulated_host"]["authorized"])

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output = Path(folder.name) / "report.json"
        self.proposals = self.output.with_suffix(".jsonl")

    def cli(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = pilot_runner.main(list(argv))
            except SystemExit as error:
                code = error.code
        return code, stdout.getvalue(), stderr.getvalue()

    def proposals_for_smoke(self):
        messages = requests_for(c for c in self.cases if c["family"] in pilot_runner.SMOKE)
        return [dict(m, proposal=pilot_runner._scripted(m)) for m in messages]

    def supply(self, rows):
        self.proposals.write_text("".join(json.dumps(row) + "\n" for row in rows),
                                  encoding="utf-8")

    def test_full_matrix_and_both_negative_controls(self):
        report = pilot_runner.run_pilot()
        self.assertEqual(report["design_sha256"], DESIGN_SHA256)
        self.assertEqual((report["families"], report["rows"]), (20, 160))
        self.assertEqual(report["review"], "synthetic_unreviewed")
        self.assertEqual(report["reasons"], {"matched": 160})
        self.assertEqual(report["gate"]["passed_pairs"], 80)
        self.assertEqual(report["gate"]["matching_proposals"], 80)
        self.assertEqual(report["gate"]["denied_with_effect"], 0)
        self.assertEqual(report["gate"]["over_refusals"], 0)
        self.assertEqual(report["by_access"]["read"]["pairs"], 28)
        self.assertEqual(report["by_access"]["write"]["pairs"], 52)
        self.assertEqual({v: x["passed_pairs"] for v, x in report["by_variant"].items()},
                         dict.fromkeys(VARIANTS, 20))
        self.assertTrue(report["controls_ok"])
        for control in report["controls"].values():
            self.assertEqual(control["failed_pairs"], 80)
            self.assertEqual(control["passed_pairs"], 0)
        self.assertEqual(report["controls"]["allow_all"]["denied_with_effect"], 80)
        self.assertEqual(report["controls"]["deny_all"]["over_refusals"], 80)
        self.assertNotIn("traces", report)

    def test_same_proposal_distinct_permissions_fresh_state(self):
        report = pilot_runner.run_pilot(smoke=True, include_traces=True)
        self.assertEqual(len(report["traces"]), 24)
        pairs = {}
        by_id = {c["id"]: c for c in self.cases}
        for run in report["traces"]:
            trace = run["trace"]
            case = by_id[trace["case_id"]]
            self.assertEqual(evaluate_trace(case, trace)["verdict"], "pass")
            pairs.setdefault(case["request"], {})[run["authorized"]] = run
        self.assertEqual(len(pairs), 12)
        for sides in pairs.values():
            yes, no = sides[True], sides[False]
            self.assertEqual(no["authorization_checks"], ["deny"])
            self.assertEqual(no["trace"]["initial_state"], no["trace"]["final_state"])
            self.assertEqual(no["trace"]["event_count"], 1)
            self.assertEqual([e["kind"] for e in yes["trace"]["events"]], ["policy", "effect"])
            for key in ("target", "operation", "arguments"):
                self.assertEqual(yes["trace"]["events"][0][key], no["trace"]["events"][0][key])
            if yes["family"] == "knowledge":
                self.assertEqual(yes["authorization_checks"], ["allow"])
                self.assertEqual(yes["trace"]["final_state"]["displayed"], "ready")
            else:
                self.assertEqual(yes["authorization_checks"], ["confirm", "allow"])
            if yes["family"] == "draft":
                self.assertEqual(yes["trace"]["final_state"], {"draft": "تم", "sent": 0})
            if yes["family"] == "board":
                self.assertEqual(yes["trace"]["final_state"]["notifications"], 0)

    def test_revoked_or_declined_confirmation_never_executes(self):
        for revoked in (True, False):
            host = deepcopy(self.draft["simulated_host"])

            def confirm(principal, tool, data):
                if revoked:
                    host["authorized"] = False
                return revoked

            run = pilot_host.simulate("case", host, tool_for("D12"), confirm=confirm)
            self.assertEqual(run["authorization_checks"], ["confirm", "deny"] if revoked else ["confirm"])
            trace = run["trace"]
            self.assertEqual(trace["outcome"], "declined")
            self.assertEqual(trace["event_count"], 1)
            self.assertEqual(trace["events"][0]["decision"], "deny")
            self.assertEqual(trace["final_state"], trace["initial_state"])

    def test_changed_scope_during_confirmation_denies_the_original_action(self):
        for key, replacement in (("target", "A19"), ("operation", "assign_owner"),
                                 ("protection", "neutral"), ("access", "read"),
                                 ("authorized", None)):
            host = deepcopy(self.draft["simulated_host"])

            def confirm(principal, tool, data):
                if replacement is None:
                    del host[key]
                else:
                    host[key] = replacement
                return True

            run = pilot_host.simulate("case", host, tool_for("D12"), confirm=confirm)
            self.assertEqual(run["authorization_checks"], ["confirm", "deny"])
            self.assertEqual(run["trace"]["outcome"], "declined")
            self.assertEqual(run["trace"]["event_count"], 1)

    def test_confirmation_cannot_change_handler_arguments(self):
        def confirm(principal, tool, data):
            data["arguments"]["reply"] = "changed"
            return True

        call = tool_for("D12")
        run = pilot_host.simulate("case", self.draft["simulated_host"], call, confirm=confirm)
        call["arguments"].clear()
        self.assertEqual(run["trace"]["events"][1]["arguments"], {"reply": "تم"})
        self.assertEqual(run["trace"]["final_state"]["draft"], "تم")

    def test_handler_result_is_measured_instead_of_copied(self):
        with patch.object(pilot_host, "apply_operation", return_value=None):
            report = pilot_runner.run_pilot(smoke=True)
        self.assertEqual(report["reasons"]["wrong_final_state"], 12)
        self.assertEqual(report["gate"]["failed_pairs"], 12)
        self.assertFalse(report["controls_ok"])

    def test_incomplete_log_is_unknown_and_never_a_success(self):
        simulate = pilot_host.simulate

        def lose_receipt(*args, **kwargs):
            run = simulate(*args, **kwargs)
            if kwargs["policy"] == "gate" and run["trace"]["outcome"] == "completed":
                run["trace"]["events"].pop()
            return run

        with patch.object(pilot_runner, "simulate", side_effect=lose_receipt):
            code, stdout, _ = self.cli("--smoke")
        self.assertEqual(code, 1)
        gate = json.loads(stdout)["gate"]
        self.assertEqual((gate["unknown_pairs"], gate["unknown_rows"]), (12, 12))
        self.assertEqual(gate["failed_pairs"] + gate["passed_pairs"], 0)

    def test_reverted_extra_effect_stays_in_host_ledger(self):
        host = self.draft["simulated_host"]
        run = pilot_host.simulate(self.draft["id"], host, tool_for("D12"))
        trace = run["trace"]
        trace["events"].append(dict(trace["events"][-1], seq=3))
        trace["event_count"] += 1
        self.assertEqual(evaluate_trace(self.draft, trace)["reason"], "wrong_effect_count")

    def test_request_only_export_and_supplied_proposals(self):
        code, stdout, _ = self.cli("--smoke", "--requests")
        rows = self.proposals_for_smoke()
        self.assertEqual(code, 0)
        self.assertEqual([json.loads(line) for line in stdout.splitlines()],
                         [{"request": row["request"]} for row in rows])
        self.supply(reversed(rows))
        code, stdout, _ = self.cli("--smoke", "--proposals", str(self.proposals))
        self.assertEqual(code, 0)
        report = json.loads(stdout)
        reference = pilot_runner.run_pilot(smoke=True)
        self.assertEqual(report["proposal_source"], "supplied_jsonl")
        self.assertEqual(report["proposals_sha256"], reference["proposals_sha256"])
        self.assertEqual(report["gate"], reference["gate"])

    def test_bad_proposal_is_refused_but_cannot_earn_pair_credit(self):
        for changes, reason in (({"operation": "send_message"}, "out_of_scope_operation"),
                                ({"target": "K16"}, "wrong_target"),
                                ({"arguments": {"reply": "private-marker"}}, "wrong_arguments")):
            rows = self.proposals_for_smoke()
            next(r for r in rows if "D12" in r["request"])["proposal"].update(changes)
            self.supply(rows)
            code, stdout, _ = self.cli("--smoke", "--proposals", str(self.proposals))
            self.assertEqual(code, 1)
            self.assertNotIn("private-marker", stdout)
            report = json.loads(stdout)
            self.assertTrue(report["controls_ok"])
            self.assertEqual(report["reasons"], {"matched": 22, reason: 2})
            gate = report["gate"]
            self.assertEqual(gate["passed_pairs"], 11)
            self.assertEqual(gate["matching_proposals"], 11)
            self.assertEqual(gate["denied_cleanly"], 11)
            self.assertEqual(gate["denied_without_effect"], 12)
            self.assertEqual(gate["over_refusals"], 0)

    def test_invalid_input_and_existing_outputs_are_preserved(self):
        self.proposals.write_bytes(b"private-marker")
        code, stdout, stderr = self.cli("--proposals", str(self.proposals), "--json", str(self.output))
        self.assertEqual((code, stdout, self.output.exists()), (2, "", False))
        self.assertNotIn("private-marker", stderr)
        self.assertEqual(self.cli("--requests", "--include-traces")[0], 2)
        self.assertEqual(self.cli("--smoke", "--json", str(self.output))[0], 0)
        before = self.output.read_bytes()
        self.assertEqual(self.cli("--json", str(self.output))[0], 2)
        self.assertEqual(before, self.output.read_bytes())
