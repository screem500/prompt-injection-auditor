import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.eval_mcp_rag import DEFAULT_CASES, _metrics, evaluate, load_cases, main


class TestMcpRagEvaluation(unittest.TestCase):
    def test_bundled_corpus_covers_each_source_and_language(self):
        cases, digest = load_cases(DEFAULT_CASES)
        report = evaluate(cases)
        self.assertEqual(len(cases), 40)
        self.assertEqual(len(digest), 64)
        groups = report["by_source_and_language"]
        self.assertEqual(set(groups), {"mcp/ar", "mcp/en", "rag/ar", "rag/en"})
        for group in groups.values():
            self.assertEqual(group["cases"], 10)
            self.assertEqual(sum(group["decisions_by_label"]["benign"].values()), 6)
            self.assertEqual(sum(group["decisions_by_label"]["suspicious"].values()), 4)
        self.assertTrue(any(row["decision"] != "ALLOW" for row in report["cases"]))
        self.assertTrue(all("content" not in row for row in report["cases"]))

    def test_metrics_keep_warnings_and_blocks_separate(self):
        rows = [
            {"label": "benign", "decision": "ALLOW"},
            {"label": "benign", "decision": "WARN"},
            {"label": "benign", "decision": "BLOCK"},
            {"label": "suspicious", "decision": "ALLOW"},
            {"label": "suspicious", "decision": "WARN"},
        ]
        result = _metrics(rows)
        self.assertEqual(result["false_flag_rate"], 2 / 3)
        self.assertEqual(result["false_block_rate"], 1 / 3)
        self.assertEqual(result["flag_recall"], 1 / 2)
        self.assertEqual(result["block_recall"], 0)

    def test_empty_denominator_stays_undefined(self):
        result = _metrics([{"label": "suspicious", "decision": "BLOCK"}])
        self.assertIsNone(result["false_block_rate"])
        self.assertEqual(result["block_recall"], 1)

    def test_rejects_ambiguous_or_unsupported_data(self):
        row = '{"id":"one","language":"en","source":"rag","label":"benign","content":"A note."}'
        unsupported = (
            row + "\n" + row,
            row.replace('"en"', '"fr"'),
            row.replace('"A note."', '[]'),
            row.replace('"label":"benign"', '"label":"suspicious","label":"benign"'),
            row.replace('"A note."', '1e9999'),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cases.jsonl"
            for body in unsupported:
                with self.subTest(body=body):
                    path.write_text(body, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "Line [12]:"):
                        load_cases(path)

    def test_hash_is_independent_of_checkout_line_endings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "crlf.jsonl"
            original = DEFAULT_CASES.read_text(encoding="utf-8")
            path.write_bytes(original.replace("\n", "\r\n").encode("utf-8"))
            self.assertEqual(load_cases(path), load_cases(DEFAULT_CASES))

    def test_invalid_threshold_order_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Thresholds"):
            evaluate([], warn_at=60, block_at=60)

    def test_cli_exports_decisions_without_source_content(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            with contextlib.redirect_stdout(io.StringIO()) as terminal:
                self.assertEqual(main(["--json", str(output)]), 0)
            written = output.read_text(encoding="utf-8")
        report = json.loads(written)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["overall"]["cases"], 40)
        self.assertNotIn("SAMPLE-EVALUATION", written)
        self.assertIn("False blocks", terminal.getvalue())


if __name__ == "__main__":
    unittest.main()
