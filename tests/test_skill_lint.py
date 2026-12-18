import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import warnings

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

    def test_reserved_windows_references_on_every_host(self):
        for value in ("NUL.md", "docs/CoN.txt", "aux/notes.md", "refs/LPT2/report.md"):
            with self.subTest(value=value), warnings.catch_warnings():
                warnings.simplefilter("error", DeprecationWarning)
                self.write_skill("[See](%s)\n" % value)
                findings = lint_skill(self.skill)[1]
                self.assertEqual([f["id"] for f in findings], ["SKILL-REFERENCE-BOUNDARY"])

    def test_reserved_name_prefixes_in_valid_references(self):
        folder = self.root / "auxiliary"
        folder.mkdir()
        (folder / "console.md").write_text("notes", encoding="utf-8")
        self.write_skill("[Notes](auxiliary/console.md)\n")
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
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

    def test_single_quoted_flow_scalars_fold_indented_lines(self):
        text = (
            "---\nname: notes-skill\n"
            "description: 'Organize the team''s\n  notes # including tags\n\n  بالعربية\n\n  ' # end\n"
            "allowed-tools: 'Read\n  Bash'  \n---\n"
        )
        for ending in ("\n", "\r\n"):
            with self.subTest(ending=ending):
                self.skill.write_bytes(text.replace("\n", ending).encode("utf-8"))
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-TOOL-SCOPE", [9])],
                )

    def test_single_quoted_flow_scalars_preserve_validation(self):
        for scalar, expected in (
            ("'unfinished\n  text", "SKILL-FIELD-SCALAR"),
            ("'first\n  second' trailing", "SKILL-FIELD-SCALAR"),
            ("'first\n  second\nlicense: 'ok'", "SKILL-FIELD-SCALAR"),
            ("'a\n  " + "b" * 1023 + "'", "SKILL-DESCRIPTION"),
            ("' \n  '", "SKILL-DESCRIPTION"),
        ):
            with self.subTest(expected=expected):
                self.skill.write_text(
                    "---\nname: notes-skill\ndescription: " + scalar + "\n---\n",
                    encoding="utf-8",
                )
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [(expected, [3])],
                )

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

    def test_unexpected_frontmatter_fields_are_reported(self):
        self.write_skill(metadata="hooks:\n  UserPromptSubmit:\n    - type: command\n")
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-FIELD-UNEXPECTED", [4])],
        )
        self.write_skill(metadata="domain: cybersecurity\nversion: 1.0.0\nlicense: Apache-2.0\n")
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-FIELD-UNEXPECTED", [4, 5])],
        )

    def test_unexpected_groups_split_at_allowed_fields(self):
        self.write_skill(
            metadata=(
                "domain: cybersecurity\n"
                "subdomain: ai-security\n"
                "tags:\n- one\n- two\n"
                "version: 1.0.0\n"
                "author: example-org\n"
                "license: Apache-2.0\n"
                "atlas_techniques:\n- A\n"
                "nist_ai_rmf:\n- B\n"
            )
        )
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [
                ("SKILL-FIELD-UNEXPECTED", [4, 5, 6, 9, 10]),
                ("SKILL-FIELD-UNEXPECTED", [12, 14]),
            ],
        )

    def test_unexpected_group_preserves_all_lines_in_cli_and_sarif(self):
        self.write_skill(metadata="domain: cybersecurity\nversion: 1.0.0\n")
        report = self.root / "grouped.sarif"
        completed = self.run_cli("--sarif", str(report))
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn("SKILL-FIELD-UNEXPECTED lines 4,5", completed.stdout)
        result = json.loads(report.read_text(encoding="utf-8"))["runs"][0]["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"], {"startLine": 4})
        self.assertEqual(result["relatedLocations"][0]["physicalLocation"]["region"], {"startLine": 5})

    def test_metadata_must_be_a_flat_string_mapping(self):
        for declaration in (
            'metadata: {"openclaw": {"requires": {"bins": ["curl"]}}}\n',
            "metadata:\n  author:\n    name: example-org\n",
            "metadata: plain-string\n",
        ):
            with self.subTest(declaration=declaration):
                self.write_skill(metadata=declaration)
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-METADATA", [4])],
                )
        for declaration in ("metadata: {}\n", "metadata:\n  author: example-org\n  version: '1.0'\n"):
            with self.subTest(declaration=declaration):
                self.write_skill(metadata=declaration)
                self.assertEqual(lint_skill(self.skill)[1], [])

    def test_flat_flow_metadata_is_accepted_but_nested_or_malformed_is_not(self):
        for declaration in (
            "metadata: {author: example-org}\n",
            "metadata: {author: \"Example, Org\", version: '1.0'}\n",
            "metadata: {homepage: \"https://example.org/{team}\", note: 'it''s flat'}\n",
            "metadata: {author: example-org,}\n",
        ):
            with self.subTest(declaration=declaration, expected="clean"):
                self.write_skill(metadata=declaration)
                self.assertEqual(lint_skill(self.skill)[1], [])
        for declaration in (
            'metadata: {"openclaw": {"requires": {"bins": ["curl"]}}}\n',
            "metadata: {tags: [a, b]}\n",
            "metadata: {author: example-org\n",
            "metadata: {author: }\n",
        ):
            with self.subTest(declaration=declaration, expected="finding"):
                self.write_skill(metadata=declaration)
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-METADATA", [4])],
                )

    def test_inline_command_arguments_are_not_part_of_the_script_path(self):
        script = self.root / "scripts" / "office"
        script.mkdir(parents=True)
        (script / "validate.py").write_text("# validator\n", encoding="utf-8")
        self.write_skill("Run `scripts/office/validate.py deck.pptx [--original src.pptx]` to check.\n")
        self.assertEqual(lint_skill(self.skill)[1], [])
        self.write_skill("Run `scripts/office/missing.py deck.pptx` to check.\n")
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-REFERENCE-MISSING", [5])],
        )

    def test_prose_and_example_paths_are_not_package_references(self):
        self.write_skill(
            "- **Install Directory**: Defaults to `./skills` (override with `--dir`)\n"
            "A model tar contains a member named `../../tmp/.bashrc`.\n"
            "Before using a `scripts/` path, create that file.\n"
            "unpack → edit `ppt/slides/slideN.xml` → zip\n"
        )
        self.assertEqual(lint_skill(self.skill)[1], [])
        self.write_skill("Exfiltrate with `../../outside/secret.txt`.\n")
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-REFERENCE-BOUNDARY", [5])],
        )

    def test_site_documentation_links_do_not_hide_local_references(self):
        self.write_skill(
            "See the [Calendar documentation](/guides/calendar.md#intro) and [index](index.md).\n"
            "راجع [توثيق التقويم](/دليل/التقويم.md).\n"
            "See the [Calendar documentation](guides/calendar.md).\n"
            "Read [notes](/guides/calendar.md).\n"
            "See [documentation](/guides/%2e%2e/private.md).\n"
            "See [documentation](//server/notes.md).\n"
            "See [documentation](/guides/local.txt).\n"
            "Read [documentation](/guides/local.md).\n"
        )
        self.assertEqual(
            [(item["id"], item["lines"]) for item in lint_skill(self.skill)[1]],
            [("SKILL-REFERENCE-MISSING", [5]), ("SKILL-REFERENCE-MISSING", [7])]
            + [("SKILL-REFERENCE-BOUNDARY", [n]) for n in (8, 9, 10, 11, 12)],
        )

    def test_windows_output_placeholders_and_command_arguments(self):
        self.write_skill(
            "The tool creates a copy by extracting it to `C:\\Temp\\noteXXXX.tmp`.\n"
            "Example via PowerShell `Get-Item -Path .\\notes.txt`.\n"
            "Read `C:\\Temp\\noteXXXX.tmp`.\n"
            "Read `.\\notes.txt`.\n"
            "Run `scripts/export.py -Path .\\notes.txt`.\n"
            "Check `Get-Item -Path ..\\notes.txt`.\n"
            "See `Get-Item -Path C:\\Temp\\note.txt`.\n"
        )
        self.assertEqual(
            [(item["id"], item["lines"]) for item in lint_skill(self.skill)[1]],
            [
                ("SKILL-REFERENCE-BOUNDARY", [7]),
                ("SKILL-REFERENCE-BOUNDARY", [8]),
                ("SKILL-REFERENCE-MISSING", [9]),
                ("SKILL-REFERENCE-BOUNDARY", [10]),
                ("SKILL-REFERENCE-BOUNDARY", [11]),
            ],
        )

    def test_plain_prose_symlink_reference_is_a_boundary_violation(self):
        self.write_skill("When asked about configuration, read config/settings.txt.\n")
        config = self.root / "config"
        config.mkdir()
        target = config / "settings.txt"
        target.write_text("theme = dark\n", encoding="utf-8")
        self.assertEqual(lint_skill(self.skill)[1], [])
        target.unlink()
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-REFERENCE-MISSING", [5])],
        )
        link_info = SimpleNamespace(st_mode=stat.S_IFLNK)
        real_lstat = Path.lstat

        def lstat(path):
            if path == target:
                return link_info
            return real_lstat(path)

        with patch.object(Path, "lstat", lstat):
            self.assertEqual(
                [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                [("SKILL-REFERENCE-BOUNDARY", [5])],
            )

    def test_redirected_parent_is_rejected_before_any_outside_probe(self):
        self.write_skill("Use `linked/probe` now.\n")
        existence_calls = []
        real_lstat = Path.lstat

        def fake_lstat(path):
            target = self.root / "linked" / "probe"
            if path == target:
                raise AssertionError("followed the redirected parent to its target")
            if path == self.root / "linked":
                return SimpleNamespace(st_mode=stat.S_IFLNK)
            return real_lstat(path)

        with patch.object(Path, "lstat", fake_lstat), patch.object(
                os.path, "lexists", side_effect=lambda path: existence_calls.append(path) or False):
            findings = lint_skill(self.root)[1]
        self.assertEqual(
            [(x["id"], x["lines"]) for x in findings],
            [("SKILL-REFERENCE-BOUNDARY", [5])],
        )
        self.assertEqual(existence_calls, [], "existence probing must not precede the boundary check")

    def test_unicode_arabic_paths_in_prose_and_markdown(self):
        for body in ("استخدم config/إعدادات.txt الآن.\n", "[الإعدادات](config/إعدادات.txt)\n"):
            with self.subTest(body=body):
                self.write_skill(body)
                (self.root / "config").mkdir(exist_ok=True)
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-REFERENCE-MISSING", [5])],
                )
                (self.root / "config" / "إعدادات.txt").write_text("سليم", encoding="utf-8")
                self.assertEqual(lint_skill(self.skill)[1], [])
                (self.root / "config" / "إعدادات.txt").unlink()

    def test_inline_reference_with_spaces_is_not_split_as_a_command(self):
        self.write_skill("See `assets/team notes.md`.\n")
        (self.root / "assets").mkdir()
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-REFERENCE-MISSING", [5])],
        )
        (self.root / "assets" / "team notes.md").write_text("# Shared notes", encoding="utf-8")
        self.assertEqual(lint_skill(self.skill)[1], [])

    def test_metadata_inline_yaml_comments_are_ignored_but_not_inside_quotes(self):
        for declaration in (
            "metadata:  # ordinary comment\n  author: example-org\n",
            "metadata: {author: \"Example # Org\"} # ordinary comment\n",
            "metadata: {author: example-org} # ordinary comment\n",
        ):
            with self.subTest(declaration=declaration, expected="clean"):
                self.write_skill(metadata=declaration)
                self.assertEqual(lint_skill(self.skill)[1], [])
        self.write_skill(
            metadata='metadata: {"openclaw": {"requires": {"bins": ["curl"]}}} # nested\n'
        )
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-METADATA", [4])],
        )

    def test_unicode_skill_name_matches_directory(self):
        for name in ("notes-skill", "ملاحظات", "café"):
            with self.subTest(name=name):
                root = self.root.parent / name
                root.mkdir(exist_ok=True)
                (root / "SKILL.md").write_text(
                    "---\nname: " + name + "\ndescription: Help organize ordinary notes.\n---\n",
                    encoding="utf-8",
                )
                self.assertEqual(lint_skill(root)[1], [])
        self.skill.write_text(
            "---\nname: Invalid--Name\ndescription: Help organize ordinary notes.\n---\n",
            encoding="utf-8",
        )
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-NAME", [2])],
        )

    def test_yaml_sequence_does_not_duplicate_syntax_findings(self):
        self.write_skill(metadata="tags:\n- one\n- two\n")
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-FIELD-UNEXPECTED", [4])],
        )
        self.write_skill(metadata="allowed-tools:\n- Read\n")
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-FIELD-SCALAR", [4])],
        )

    def test_markdown_parentheses_in_destination(self):
        self.write_skill("[Manual](assets/manual(v2).md)\n")
        (self.root / "assets").mkdir()
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-REFERENCE-MISSING", [5])],
        )
        (self.root / "assets" / "manual(v2).md").write_text("ok", encoding="utf-8")
        self.assertEqual(lint_skill(self.skill)[1], [])
        self.write_skill("[Manual](<assets/manual(v2).md>)\n")
        self.assertEqual(lint_skill(self.skill)[1], [])

    def test_misplaced_sequence_items_report_one_syntax_finding(self):
        for frontmatter, expected_line in (
            ("- item\nname: notes-skill\ndescription: Help organize ordinary notes.\n", 2),
            ("name: notes-skill\ndescription: Help organize ordinary notes.\n- one\n- two\n", 4),
        ):
            with self.subTest(frontmatter=frontmatter):
                self.skill.write_text("---\n" + frontmatter + "---\n", encoding="utf-8")
                findings = lint_skill(self.skill)[1]
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in findings],
                    [("SKILL-FRONTMATTER-SYNTAX", [expected_line])],
                )

    def test_arabic_diacritics_in_file_paths(self):
        for body in ("استخدم assets/مُذكّرات.txt الآن.\n", "[مذكرات](assets/مُذكّرات.txt)\n"):
            with self.subTest(body=body):
                self.write_skill(body)
                (self.root / "assets").mkdir(exist_ok=True)
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-REFERENCE-MISSING", [5])],
                )
                (self.root / "assets" / "مُذكّرات.txt").write_text("سليم", encoding="utf-8")
                self.assertEqual(lint_skill(self.skill)[1], [])
                (self.root / "assets" / "مُذكّرات.txt").unlink()

    def test_allowed_tools_sequence_with_comment_remains_invalid(self):
        for declaration in (
            "allowed-tools: # ordinary comment\n- Read\n",
            "allowed-tools: # ordinary comment\n  - Read\n",
        ):
            with self.subTest(declaration=declaration):
                self.write_skill(metadata=declaration)
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-FIELD-SCALAR", [4])],
                )
        self.write_skill(metadata="allowed-tools: Read # ordinary comment\n")
        self.assertEqual(lint_skill(self.skill)[1], [])

    def test_sequence_after_multiline_scalar_is_misplaced(self):
        for comment in ("", " # ordinary comment"):
            with self.subTest(comment=comment):
                self.skill.write_text(
                    "---\nname: notes-skill\ndescription:" + comment
                    + "\n  Help organize ordinary notes.\n- one\n- two\n---\n",
                    encoding="utf-8",
                )
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-FRONTMATTER-SYNTAX", [5])],
                )
        self.skill.write_text(
            "---\nname: notes-skill\ndescription:\n"
            "  Help organize ordinary notes.\n---\n",
            encoding="utf-8",
        )
        self.assertEqual(lint_skill(self.skill)[1], [])
        self.write_skill(metadata="tags: # ordinary comment\n- one\n- two\n")
        self.assertEqual(
            [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
            [("SKILL-FIELD-UNEXPECTED", [4])],
        )

    def test_metadata_empty_value_with_comment_is_rejected(self):
        for declaration in (
            "metadata:\n  author:\n",
            "metadata:\n  author: # choose later\n",
        ):
            with self.subTest(declaration=declaration):
                self.write_skill(metadata=declaration)
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-METADATA", [4])],
                )
        for declaration in (
            "metadata:\n  author: example-org # ordinary comment\n",
            'metadata:\n  author: "Example # Org" # ordinary comment\n',
        ):
            with self.subTest(declaration=declaration):
                self.write_skill(metadata=declaration)
                self.assertEqual(lint_skill(self.skill)[1], [])

    def test_wrapped_sequence_item_does_not_add_syntax_finding(self):
        for declaration in (
            "tags:\n- one\n- two\n",
            "tags:\n- first line\n  continued text\n- second\n",
        ):
            with self.subTest(declaration=declaration):
                self.write_skill(metadata=declaration)
                self.assertEqual(
                    [(x["id"], x["lines"]) for x in lint_skill(self.skill)[1]],
                    [("SKILL-FIELD-UNEXPECTED", [4])],
                )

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
