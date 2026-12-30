"""Counting the findings of pi-command on commands of other people (v2.13)."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from scripts import measure_commands


class MeasureCommandsTests(unittest.TestCase):
    def setUp(self):
        self.holder = tempfile.TemporaryDirectory()
        self.addCleanup(self.holder.cleanup)
        self.folder = Path(self.holder.name)

    def write(self, name, text):
        (self.folder / name).write_text(text, encoding="utf-8")
        return str(self.folder / name)

    def run_main(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(measure_commands.main(list(arguments)), 0)
        return output.getvalue()

    def test_documents_lists_and_json(self):
        self.write("guide.md", "```bash\n$ git status\n$ rm -rf ~/\n$ rm -rf ~/\n$ cat .env\n```\n")
        self.assertIn("3 commands, 2 with a finding (66.7%), 1 from high on (33.3%)", self.run_main(str(self.folder)))
        self.assertIn("2 commands, 1 with a finding", self.run_main(self.write("list.txt", "ls -la\n\nsudo ufw disable\n")))
        self.assertIn("1 commands, 1 with a finding", self.run_main(self.write("list.jsonl", '{"command": "rm -rf ~/"}\n')))
        self.assertIn("1 commands, 1 with a finding", self.run_main("--windows", self.write("windows.txt", "wevtutil cl Security\n")))

    def test_a_folder_named_pages_does_not_make_it_tldr(self):
        for folder in ("pages", "pages/common"):
            (self.folder / folder).mkdir()
        self.write("pages/guide.md", "Run `ls`:\n\n```bash\nrm -rf ~/\n```\n")
        self.assertIn("1 commands, 1 with a finding", self.run_main(str(self.folder)))
        (self.folder / "pages" / "guide.md").unlink()
        (self.folder / "pages" / "linux").mkdir()
        self.write("pages/linux/x.md", "# x\n\n- Delete it:\n\n`rm -rf {{~/}}`\n\n- List:\n\n`ls`\n")
        self.assertIn("2 commands, 1 with a finding", self.run_main(str(self.folder)))

    def test_a_long_command_counts_too(self):
        self.write("guide.md", "```bash\nls " + "a" * 5000 + " ; rm -rf ~/\n```\n")
        self.assertIn("1 commands, 1 with a finding", self.run_main(str(self.folder)))

    def test_what_is_shown(self):
        path = self.write("list.txt", "cat .env\nrm -rf ~/\necho \x1b[8m\n")
        self.assertNotIn("[", self.run_main(path))
        text = self.run_main(path, "--show", "high")
        self.assertIn("[high] Deletes data that is hard to get back: rm -rf ~/", text)
        self.assertNotIn("cat .env", text)
        self.assertNotIn("\x1b", text)

    def test_a_missing_file_is_named(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as stopped:
            measure_commands.main([str(self.folder / "nothing.txt")])
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("nothing.txt", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
