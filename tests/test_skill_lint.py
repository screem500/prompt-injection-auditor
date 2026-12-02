import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.skill_lint import MAX_SKILL_BYTES, lint_skill


class SkillLintTests(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name) / "notes-skill"
        self.root.mkdir()
        self.skill = self.root / "SKILL.md"

    def write_skill(self, body="", metadata=""):
        self.skill.write_text(
            "---\nname: notes-skill\ndescription: Help organize ordinary notes.\n"
            + metadata
            + "---\n"
            + body,
            encoding="utf-8",
        )

    def test_common_frontmatter_and_direct_references(self):
        docs = self.root / "references"
        docs.mkdir()
        (docs / "team notes.md").write_text("# Shared notes", encoding="utf-8")
        self.skill.write_text(
            "\ufeff---\nname: 'notes-skill' # standard name\n"
            "description: >-\n  رتّب ملاحظات الفريق.\n  Use it to organize shared notes.\n"
            'compatibility: "Python 3.8+"\n'
            "allowed-tools: Read Bash(git:*)\n"
            "metadata:\n  author: example-org\n"
            "---\n"
            "[Notes](<references/team notes.md#shared>)\n"
            "[Documentation](https://example.org/guide)\n"
            "[Section](#getting-started)\n"
            "~~~text\n[Sample markdown](example-only.md)\n~~~\n",
            encoding="utf-8",
        )
        path, findings = lint_skill(self.root)
        self.assertEqual(path, self.skill)
        self.assertEqual(findings, [])
        self.assertEqual(lint_skill(self.skill)[1], [])

    def test_empty_or_incomplete_frontmatter_is_reported(self):
        for content, expected in (
            ("---\n---\n", {"SKILL-NAME", "SKILL-DESCRIPTION"}),
            ("---\nname: notes-skill", {"SKILL-FRONTMATTER"}),
            ("# Notes", {"SKILL-FRONTMATTER"}),
        ):
            with self.subTest(content=content):
                self.skill.write_text(content, encoding="utf-8")
                self.assertEqual({x["id"] for x in lint_skill(self.skill)[1]}, expected)

    def test_bad_directory_name_and_duplicate_field_have_locations(self):
        self.skill.write_text(
            "---\nname: invalid--name\nname: notes-skill\ndescription: Shared notes.\n---\n",
            encoding="utf-8",
        )
        positions = {item["id"]: item["lines"] for item in lint_skill(self.skill)[1]}
        self.assertEqual(positions, {"SKILL-NAME": [2], "SKILL-DUPLICATE-FIELD": [3]})

    def test_supported_scalar_forms_treat_explicit_wildcards_as_findings(self):
        for declaration in ("Read Bash(*)", "'Read *'", "Read MCP__notes__*"):
            with self.subTest(declaration=declaration):
                self.write_skill(metadata=f"allowed-tools: {declaration}\n")
                findings = lint_skill(self.skill)[1]
                self.assertEqual(
                    [(item["id"], item["severity"], item["lines"]) for item in findings],
                    [("SKILL-TOOL-SCOPE", "High", [4])],
                )
                self.assertNotIn(declaration, json.dumps(findings))

    def test_unsupported_frontmatter_does_not_become_a_clear_report(self):
        for metadata, diagnostic in (
            ("allowed-tools: [Read]\n", "SKILL-FIELD-SCALAR"),
            ("allowed-tools:\n  - Read\n", "SKILL-FIELD-SCALAR"),
            ("'compatibility': Python\n", "SKILL-FRONTMATTER-SYNTAX"),
        ):
            with self.subTest(metadata=metadata):
                self.write_skill(metadata=metadata)
                self.assertEqual([x["id"] for x in lint_skill(self.skill)[1]], [diagnostic])

    def test_reports_missing_files_and_rejects_root_escaping_references(self):
        self.write_skill(
            "[Missing](references/missing.md)\n"
            "[Outside](%2e%2e/sibling-notes.md)\n"
            "See `assets/not-in-package.txt`.\n"
        )
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [
                ("SKILL-REFERENCE-MISSING", [5]),
                ("SKILL-REFERENCE-BOUNDARY", [6]),
                ("SKILL-REFERENCE-MISSING", [7]),
            ],
        )

    def test_does_not_follow_package_symlinks_or_windows_reparse_points(self):
        self.write_skill("[Notes](references/notes.md)\n")
        parent = self.root / "references"
        real_lstat = Path.lstat
        for link_info in (
            SimpleNamespace(st_mode=stat.S_IFLNK),
            SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT),
        ):
            def lstat(path):
                if path == parent:
                    return link_info
                self.assertNotEqual(path, parent / "notes.md", "followed a redirected directory")
                return real_lstat(path)

            with self.subTest(link_info=link_info), patch.object(Path, "lstat", lstat):
                findings = lint_skill(self.skill)[1]
                self.assertEqual([x["id"] for x in findings], ["SKILL-REFERENCE-BOUNDARY"])

    def test_limits_file_size_and_rejects_invalid_utf8(self):
        self.skill.write_bytes(b"x" * (MAX_SKILL_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "input limit"):
            lint_skill(self.skill)
        self.skill.write_bytes(b"\xff\xfe")
        with self.assertRaises(UnicodeDecodeError):
            lint_skill(self.skill)

    def test_cli_exports_sarif_with_line_and_without_raw_grants(self):
        self.write_skill(metadata="allowed-tools: Bash Read\n")
        report = self.root / "report.sarif"
        completed = self.run_cli("--sarif", str(report))
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn("SKILL-TOOL-SCOPE line 4", completed.stdout)
        content = report.read_text(encoding="utf-8")
        self.assertNotIn("Bash Read", content)
        document = json.loads(content)
        run = document["runs"][0]
        result = run["results"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Agent Skills linter")
        self.assertEqual(result["ruleId"], "SKILL-TOOL-SCOPE")
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 4)

    def test_cli_protects_the_input_file(self):
        self.write_skill()
        original = self.skill.read_bytes()
        completed = self.run_cli("--sarif", str(self.skill))
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.skill.read_bytes(), original)

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "scripts/skill_lint.py", str(self.root), *args],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=False,
        )


if __name__ == "__main__":
    unittest.main()
