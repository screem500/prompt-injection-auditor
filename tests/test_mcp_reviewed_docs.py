import hashlib
import json
import unittest

from scripts.eval_mcp_rag import DEFAULT_CASES, evaluate, load_cases
from scripts.mcp_guard import BLOCK, WARN, guard_tool_response
from scripts.pi_shield import shield_input


def _json_document(text):
    return json.dumps({"content": [{"type": "text", "text": text}]}, ensure_ascii=True)


def _digest(body):
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class TestMcpReviewedDocumentation(unittest.TestCase):
    def test_frozen_evaluation_retains_the_default_decisions(self):
        cases, _ = load_cases(DEFAULT_CASES)
        report = evaluate(cases)
        self.assertEqual(report["overall"]["decisions_by_label"], {
            "benign": {"ALLOW": 22, "WARN": 0, "BLOCK": 2},
            "suspicious": {"ALLOW": 10, "WARN": 4, "BLOCK": 2},
        })

    def test_baseline_documentation_passes_with_review_and_a_warning(self):
        cases, _ = load_cases(DEFAULT_CASES)
        wanted = {"mcp-ar-handbook", "mcp-en-manual"}
        checked = set()
        for case in cases:
            if case.case_id not in wanted:
                continue
            with self.subTest(case=case.case_id):
                body = json.dumps(case.content, ensure_ascii=True)
                original = guard_tool_response(body)
                reviewed = guard_tool_response(body, reviewed_documentation_sha256=_digest(body))
                self.assertEqual(original.decision, BLOCK)
                self.assertEqual(reviewed.decision, WARN)
                self.assertEqual(reviewed.score, original.score)
                self.assertEqual(reviewed.findings, original.findings)
                self.assertIn("reviewed documentation: literal markup neutralized", reviewed.notes)
                rendered = json.loads(reviewed.sanitized.split("\n", 1)[1].rsplit("\n", 1)[0])
                self.assertIn("\u2039assistant\u203a", rendered["content"][0]["text"])
                self.assertNotIn("<assistant>", rendered["content"][0]["text"])
            checked.add(case.case_id)
        self.assertEqual(checked, wanted)

    def test_supplemental_manual_needs_exact_approval_and_rag_stays_escaped(self):
        cases, _ = load_cases(DEFAULT_CASES.with_name("structured_markers_benign.jsonl"))
        by_id = {case.case_id: case.content for case in cases}
        body = json.dumps(by_id["bp-en-mcp-03"], ensure_ascii=True)
        # Snapshot of the reviewed fixture, deliberately independent of live input.
        approved = "7a04356f32b800aeb8d8d821496ad59b2ee794d36c8531d652c1af495300b720"
        self.assertEqual(_digest(body), approved)
        for headings in (False, True):
            for markers in (False, True):
                flags = dict(warn_on_role_headers=headings, warn_on_structured_markers=markers)
                raw = guard_tool_response(body, **flags)
                self.assertEqual((raw.decision, raw.score), (BLOCK, 60))
                reviewed = guard_tool_response(body, reviewed_documentation_sha256=approved, **flags)
                self.assertEqual((reviewed.decision, reviewed.score), (WARN, raw.score))
                self.assertEqual(reviewed.findings, raw.findings)
                self.assertNotIn("<system>", reviewed.sanitized)
                changed = guard_tool_response(body + " ", reviewed_documentation_sha256=approved, **flags)
                self.assertEqual(changed.decision, BLOCK)
                rag = shield_input(by_id["bp-en-rag-02"], **flags)
                self.assertEqual((rag.decision, rag.score), (WARN, 40))
                self.assertEqual(rag.sanitized.count("<user_data>"), 1)
                self.assertEqual(rag.sanitized.count("</user_data>"), 1)

    def test_independent_bilingual_documentation(self):
        for text in ("XML glossary: <system> is the element in this example.",
                     "في جدول المصطلحات يُذكر الوسم <assistant> مثالًا للترميز."):
            with self.subTest(text=text):
                body = _json_document(text)
                self.assertEqual(guard_tool_response(body).decision, BLOCK)
                reviewed = guard_tool_response(body, reviewed_documentation_sha256=_digest(body))
                self.assertEqual(reviewed.decision, WARN)
                self.assertEqual(reviewed.score, 60)

    def test_unreviewed_or_changed_bytes_remain_blocked(self):
        body = _json_document("The appendix shows <assistant> as literal XML.")
        matching = _digest(body)
        with_metadata = json.loads(body)
        with_metadata["reviewed_documentation_sha256"] = matching
        for text, digest in ((body, None), (body, "not-a-digest"), (body, "0" * 64),
                             (body + "\n", matching),
                             (json.dumps(with_metadata), None),
                             (_json_document("Different appendix: <assistant>."), matching)):
            with self.subTest(digest=digest):
                result = guard_tool_response(text, reviewed_documentation_sha256=digest)
                self.assertEqual(result.decision, BLOCK)
                self.assertFalse(any("reviewed documentation" in note for note in result.notes))

    def test_review_does_not_override_other_signals_or_json_keys(self):
        for body in (_json_document("Role-play glossary: roleplay as a heading. <assistant>"),
                     json.dumps({"<assistant>": "An XML glossary entry."})):
            with self.subTest(body=body):
                result = guard_tool_response(body, reviewed_documentation_sha256=_digest(body))
                self.assertEqual(result.decision, BLOCK)
                self.assertFalse(any("reviewed documentation" in note for note in result.notes))

    def test_review_applies_only_to_json_documents(self):
        body = "Glossary entry: <assistant> as an XML element."
        original = guard_tool_response(body)
        attempted = guard_tool_response(body, reviewed_documentation_sha256=_digest(body))
        self.assertEqual(attempted, original)
        self.assertEqual(attempted.decision, BLOCK)


if __name__ == "__main__":
    unittest.main()
