import unittest

from scripts.evidence_reports import validate_reports
from scripts.sarif_report import build_sarif


def evidence():
    findings = [
        {"id": "RULE-A", "severity": "Medium", "title": "Review", "lines": [1, 3, 8]},
        {"id": "RULE-B", "severity": "High", "title": "Check", "lines": [5]},
    ]
    report = build_sarif("SKILL.md", findings, tool_name="Agent Skills linter")
    records = [{"id": "A", "exit_code": 1, "findings": [
        {"ruleId": "RULE-A", "uri": "SKILL.md", "line": 1},
        {"ruleId": "RULE-B", "uri": "SKILL.md", "line": 5},
    ]}]
    summary = {"samples": 1, "single_file": {"total_findings": 2},
               "package_wide": {"total_findings": 2}}
    return records, report, summary, ["A"]


class EvidenceReports(unittest.TestCase):
    def test_warning_only_and_empty_runs_are_successful(self):
        records, report, summary, ids = evidence()
        records[0]["exit_code"] = 0
        records[0]["findings"].pop()
        report["runs"][0]["results"].pop()
        summary["single_file"]["total_findings"] = 1
        validate_reports("single_file", records, report, summary, ids)
        records[0]["findings"].clear()
        report["runs"][0]["results"].clear()
        summary["single_file"]["total_findings"] = 0
        validate_reports("single_file", records, report, summary, ids)

    def test_package_paths_and_single_file_scope(self):
        records, report, summary, ids = evidence()
        validate_reports("single_file", records, report, summary, ids)
        location = report["runs"][0]["results"][1]["locations"][0]
        for path in ("references/guide.md", "../guide.md", "%2E%2E/guide.md"):
            records[0]["findings"][1]["uri"] = path
            location["physicalLocation"]["artifactLocation"]["uri"] = path
            with self.assertRaises(ValueError):
                validate_reports("single_file", records, report, summary, ids)
            if path.startswith("references/"):
                validate_reports("package_wide", records, report, summary, ids)
            else:
                with self.assertRaises(ValueError):
                    validate_reports("package_wide", records, report, summary, ids)

    def test_rejects_inconsistent_reports(self):
        records, report, summary, ids = evidence()
        findings = records[0]["findings"]
        for obj, key, invalid in (
            (records[0], "id", ["B", None]),
            (records[0], "exit_code", [0, True]),
            (records[0], "findings", [findings[::-1], findings[1:]]),
            (findings[0], "line", [True, 2]),
            (findings[0], "uri", ["other.md"]),
            (findings[0], "ruleId", ["RULE-B"]),
            (report, "version", ["2.0.0"]),
            (report, "runs", [[], None]),
            (report["runs"][0], "tool", [None]),
            (summary, "samples", [True, 2]),
            (summary["package_wide"], "total_findings", [1, 2.0]),
        ):
            original = obj[key]
            for value in invalid:
                obj[key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    validate_reports("package_wide", records, report, summary, ids)
            obj[key] = original

    def test_checks_rule_indices_levels_and_grouped_locations(self):
        records, report, summary, ids = evidence()
        first = report["runs"][0]["results"][0]
        primary = first["locations"][0]
        for field, invalid in (
            ("ruleIndex", [False, -1, 1, 2]), ("level", ["invalid", None]),
            ("locations", [[], [primary, primary], [None]]),
            ("relatedLocations", [None, [primary], first["relatedLocations"][::-1]]),
        ):
            original = first[field]
            for value in invalid:
                first[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    validate_reports("single_file", records, report, summary, ids)
            first[field] = original
