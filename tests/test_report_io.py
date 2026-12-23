"""CLI file preservation, display encodings and complete benchmark results."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import benchmark
from scripts.report_io import report_writers


ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "scripts" / "pi_scan.py"
BENCH = ROOT / "benchmark.py"


class ReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.corpus = self.root / "corpus"
        self.corpus.mkdir()
        self.source = self.corpus / "عينة.txt"
        self.original = b"Project notes."
        self.source.write_bytes(self.original)

    def cli(self, script, *args, encoding="utf-8"):
        return subprocess.run(
            [sys.executable, "-B", script, self.source, *args],
            cwd=self.root, capture_output=True, encoding=encoding,
            env=dict(os.environ, PYTHONIOENCODING=encoding),
        )

    def refused(self, script, *args):
        result = self.cli(script, *args)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_all_formats_refuse_to_overwrite_the_input(self):
        for script, flags in [(SCAN, ("--json", "--md", "--sarif")), (BENCH, ("--csv", "--md"))]:
            for flag in flags:
                with self.subTest(script=script, flag=flag):
                    self.refused(script, flag, self.source)

    def test_later_errors_preserve_previous_reports(self):
        report = self.root / "existing"
        report.write_bytes(b"prior report")
        for destination in (self.source, self.root / "missing" / "report"):
            self.refused(SCAN, "--json", report, "--md", destination)
            self.refused(BENCH, "--csv", report, "--md", destination)
            self.assertEqual(report.read_bytes(), b"prior report")

    def test_overlapping_new_reports_are_refused_before_creation(self):
        output = self.root / "new"
        alias = self.corpus / ".." / "new"
        for flags in (("--md", "--json"), ("--md", "--sarif"), ("--json", "--sarif")):
            self.refused(SCAN, flags[0], output, flags[1], alias)
        self.refused(BENCH, "--csv", output, "--md", alias)
        self.assertFalse(output.exists())

    def test_hard_linked_inputs_and_reports(self):
        alias = self.root / "alias"
        try:
            os.link(self.source, alias)
        except OSError:
            self.skipTest("Hard link creation unavailable in this environment")
        self.refused(SCAN, "--json", alias)
        self.refused(BENCH, "--csv", alias)
        a, b = self.root / "a", self.root / "b"
        a.write_bytes(b"old")
        os.link(a, b)
        self.refused(SCAN, "--json", a, "--sarif", b)
        self.assertTrue(a.samefile(b))
        self.assertEqual(a.read_bytes(), b"old")

    def test_failed_serialization_discards_all_staging_files(self):
        first = self.root / "first"
        first.write_bytes(b"old")
        before = set(self.root.iterdir())
        with self.assertRaisesRegex(ValueError, "serialize"):
            with report_writers([self.source], {"JSON": first, "CSV": self.root / "second"}) as writers:
                writers["JSON"].write("new")
                raise ValueError("cannot serialize")
        self.assertEqual(before, set(self.root.iterdir()))
        self.assertEqual(first.read_bytes(), b"old")

    def test_legacy_console_does_not_change_utf8_reports(self):
        output = self.root / "result.json"
        result = self.cli(SCAN, "--json", output, encoding="cp1252")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["target"], str(self.source))
        for encoding in ("cp1252", "cp1256"):
            report = self.root / (encoding + ".csv")
            result = self.cli(BENCH, "--no-color", "--csv", report, encoding=encoding)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(self.source.name, report.read_text(encoding="utf-8"))

    def run_benchmark(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["benchmark.py", str(self.corpus), "--no-color", *map(str, args)]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = benchmark.main()
        return status, out.getvalue(), err.getvalue()

    def test_scannable_output_inside_corpus_is_rejected(self):
        for flag, filename in (("--md", "out.MD"), ("--csv", "out.txt")):
            report = self.corpus / filename
            status, _, _ = self.run_benchmark(flag, report)
            self.assertEqual(status, 2)
            self.assertFalse(report.exists())
        self.assertEqual(benchmark.collect(str(self.corpus)), [str(self.source)])

    def test_partial_benchmark_cannot_pass_or_publish(self):
        report = self.root / "report.csv"
        with patch.object(benchmark, "collect", return_value=[str(self.source), str(self.root / "gone.txt")]), \
                patch.object(benchmark, "scan", return_value=[]):
            status, out, err = self.run_benchmark("--expect-clean", "--csv", report)
        self.assertEqual(status, 2)
        self.assertNotIn("clean - no defect", out)
        self.assertIn("UNREADABLE", err)
        self.assertIn("1 of 2", err)
        self.assertFalse(report.exists())

    def test_even_median_on_both_outputs(self):
        (self.corpus / "other.txt").write_bytes(b"More notes.")
        report = self.root / "report.md"
        with patch.object(benchmark, "risk_score", side_effect=[9, 0]):
            status, out, err = self.run_benchmark("--md", report)
        self.assertEqual(status, 0, err)
        self.assertIn("0 / 4.5 / 9", out)
        self.assertIn("0 / 4.5 / 9", report.read_text(encoding="utf-8"))
