import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.sarif_report import build_sarif, write_sarif


REPO_ROOT = Path(__file__).resolve().parents[1]


class SarifReportTests(unittest.TestCase):
    def test_rule_levels_and_line_locations(self):
        findings = [
            {"id": "RULE-B", "severity": "Low", "title": "Declare a scope", "lines": []},
            {"id": "RULE-A", "severity": "Medium", "title": "Review boundaries", "lines": [7, 3, 3, 0, -1, True]},
            {"id": "RULE-A", "severity": "High", "title": "Review boundaries urgently", "lines": [10]},
        ]
        report = build_sarif("instructions.md", findings)
        self.assertEqual(report["version"], "2.1.0")
        run = report["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Prompt Injection Auditor")
        rules = run["tool"]["driver"]["rules"]
        self.assertEqual([rule["id"] for rule in rules], ["RULE-A", "RULE-B"])
        self.assertEqual(rules[0]["shortDescription"], {"text": "Review boundaries"})
        self.assertEqual(rules[0]["defaultConfiguration"], {"level": "error"})
        self.assertEqual([result["ruleIndex"] for result in run["results"]], [1, 0, 0])
        self.assertEqual([result["level"] for result in run["results"]], ["note", "warning", "error"])
        file_wide, medium, high = run["results"]
        self.assertNotIn("region", file_wide["locations"][0]["physicalLocation"])
        self.assertEqual(medium["locations"][0]["physicalLocation"]["region"], {"startLine": 3})
        self.assertEqual(medium["relatedLocations"][0]["physicalLocation"]["region"], {"startLine": 7})
        self.assertEqual(high["locations"][0]["physicalLocation"]["region"], {"startLine": 10})

    def test_uri_preserves_relative_path_and_encodes_non_ascii(self):
        root = Path.cwd()
        target = root / "rules #1" / "أ.md"
        finding = {"id": "RULE-A", "severity": "Critical", "title": "عنوان آمن", "lines": [1]}
        result = build_sarif(target, [finding], source_root=root)["runs"][0]["results"][0]
        expected = {"uri": "rules%20%231/%D8%A3.md", "uriBaseId": "%SRCROOT%"}
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"], expected)
        self.assertEqual(result["message"], {"text": "عنوان آمن"})

    def test_outside_default_root_omits_parent_path(self):
        target = Path.cwd().parent / "private directory" / "instructions.md"
        finding = {"id": "RULE-A", "severity": "High", "title": "Review boundaries", "lines": [2]}
        report = build_sarif(target, [finding])
        result = report["runs"][0]["results"][0]
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["artifactLocation"],
            {"uri": "instructions.md", "uriBaseId": "%SRCROOT%"},
        )
        self.assertNotIn("uri", report["runs"][0]["originalUriBaseIds"]["%SRCROOT%"])
        self.assertNotIn("private directory", json.dumps(report))
        with self.assertRaisesRegex(ValueError, "inside its source root"):
            build_sarif(target, [finding], source_root=Path.cwd())

    def test_report_omits_evidence_and_supports_empty_results(self):
        empty_run = build_sarif("instructions.md", [], tool_name="Skill Linter")["runs"][0]
        self.assertEqual(empty_run["tool"]["driver"], {"name": "Skill Linter", "rules": []})
        self.assertEqual(empty_run["results"], [])
        finding = {
            "id": "RULE-A", "severity": "High", "title": "Review boundaries", "lines": [1],
            "detail": "fixture-detail-value", "fix": "fixture-fix-value", "evidence": "fixture-evidence-value",
        }
        encoded = json.dumps(build_sarif("instructions.md", [finding]))
        self.assertNotIn("fixture-", encoded)

    def test_writer_preserves_target_when_paths_match(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "source.md"
            target.write_text("Project notes.", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "must differ"):
                write_sarif(target, target, [])
            self.assertEqual(target.read_text(encoding="utf-8"), "Project notes.")

    def test_scanner_cli_sarif_coexists_with_existing_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "notes").mkdir()
            target = root / "notes" / "project notes.md"
            target.write_text("Project notes.", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-X", "utf8", str(REPO_ROOT / "scripts" / "pi_scan.py"),
                 "notes/project notes.md", "--sarif", "scan.sarif", "--json", "scan.json",
                 "--md", "scan.md"],
                cwd=root, capture_output=True, encoding="utf-8", check=False,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("SARIF report written", result.stdout)
            sarif = json.loads((root / "scan.sarif").read_text(encoding="utf-8"))
            existing = json.loads((root / "scan.json").read_text(encoding="utf-8"))
            findings = sarif["runs"][0]["results"]
            self.assertEqual([item["ruleId"] for item in findings], [item["id"] for item in existing["findings"]])
            self.assertTrue(findings)
            for finding in findings:
                location = finding["locations"][0]["physicalLocation"]
                self.assertEqual(location["artifactLocation"]["uri"], "notes/project%20notes.md")
            self.assertIn("Prompt Injection Audit", (root / "scan.md").read_text(encoding="utf-8"))

    def test_scanner_cli_invalid_report_path_has_io_exit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "source.md"
            target.write_text("Project notes.", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-X", "utf8", str(REPO_ROOT / "scripts" / "pi_scan.py"),
                 str(target), "--sarif", str(root / "missing" / "scan.sarif")],
                cwd=root, capture_output=True, encoding="utf-8", check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("cannot write SARIF report", result.stderr)


if __name__ == "__main__":
    unittest.main()
