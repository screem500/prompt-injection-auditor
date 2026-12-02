import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.eval_mcp_rag import DEFAULT_CASES, _metrics, evaluate, load_cases, main, to_markdown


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

    def test_cli_writes_both_report_formats_with_comparable_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            markdown = base / "summary.md"
            json_output = base / "report.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--md", str(markdown), "--json", str(json_output)]), 0)
            document = markdown.read_text(encoding="utf-8")
            report = json.loads(json_output.read_text(encoding="utf-8"))
        self.assertIn(f"`{report['dataset_sha256']}`", document)
        self.assertIn("`WARN 30` and `BLOCK 60`", document)
        self.assertIn("| overall | 40 | 6/16 (37.5%) | 2/16 (12.5%) | 2/24 (8.3%) | 2/24 (8.3%) |", document)
        for group in ("mcp/ar", "mcp/en", "rag/ar", "rag/en"):
            self.assertIn(f"| {group} | 10 |", document)
        self.assertNotIn("SAMPLE-EVALUATION", document)

    def test_markdown_keeps_undefined_rates_distinct_from_zero(self):
        stats = _metrics([{"label": "benign", "decision": "ALLOW"}])
        markdown = to_markdown({"thresholds": {"warn": 20, "block": 80},
                                "dataset_sha256": "a" * 64, "overall": stats,
                                "by_source_and_language": {}})
        self.assertIn("| overall | 1 | n/a | n/a | 0/1 (0.0%) | 0/1 (0.0%) |", markdown)

    def test_cli_refuses_reusing_a_report_path_or_the_corpus(self):
        with tempfile.TemporaryDirectory() as directory:
            corpus = Path(directory) / "cases.jsonl"
            corpus.write_bytes(DEFAULT_CASES.read_bytes())
            before = corpus.read_bytes()
            output = Path(directory) / "report"
            overrides = (["--md", str(corpus)], ["--md", str(output), "--json", str(output)])
            for args in overrides:
                with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()) as stderr:
                    with self.assertRaises(SystemExit) as raised:
                        main(["--cases", str(corpus), *args])
                    self.assertEqual(raised.exception.code, 2)
                    self.assertIn("paths must be distinct", stderr.getvalue())
            self.assertEqual(corpus.read_bytes(), before)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
