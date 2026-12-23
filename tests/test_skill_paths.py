import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.skill_lint import lint_skill


class SkillPathsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "example"
        self.docs = self.root / "docs"
        self.docs.mkdir(parents=True)
        self.skill = self.root / "SKILL.md"

    def write(self, name="example", metadata=""):
        self.skill.write_text(
            "---\nname: " + name + "\ndescription: Summarize notes.\n" + metadata + "---\n",
            encoding="utf-8",
        )

    def test_parent_alias_preserves_file_and_package_name_checks(self):
        alias = self.docs / ".."
        for name, expected in (("example", []), ("other", ["SKILL-NAME"])):
            self.write(name)
            for path in (self.skill, alias / "SKILL.md", self.root, alias):
                with self.subTest(name=name, path=path):
                    self.assertEqual([item["id"] for item in lint_skill(path)[1]], expected)

    def test_name_normalization_does_not_bypass_target_link_check(self):
        self.write()
        alias = self.docs / ".."
        original = Path.lstat

        def redirected(path):
            if path == alias / "SKILL.md":
                return SimpleNamespace(st_mode=stat.S_IFLNK)
            return original(path)

        with patch.object(Path, "lstat", redirected):
            for path in (alias, alias / "SKILL.md"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    lint_skill(path)

    def test_block_metadata_requires_a_mapping_and_complete_scalars(self):
        for body in ("", "  # pending\n", '  author: "unfinished\n',
                     "  author: 'unfinished\n", '  author: "unfinished\\"\n'):
            with self.subTest(body=body):
                self.write(metadata="metadata:\n" + body)
                self.assertEqual([(f["id"], f["lines"]) for f in lint_skill(self.skill)[1]],
                                 [("SKILL-METADATA", [4])])

    def test_flat_metadata_preserves_quoted_comments_and_escapes(self):
        self.write(metadata=(
            "metadata:\n  author: 'O''Brien' # comment\n"
            '  note: "Section #1 \\"quoted\\"" # comment\n  version: 1.0\n'
        ))
        self.assertEqual(lint_skill(self.skill)[1], [])
