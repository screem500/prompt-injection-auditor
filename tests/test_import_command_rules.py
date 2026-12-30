"""How rules of SigmaHQ become scripts/command_rules.json (v2.13). Needs no PyYAML."""

import tempfile
import unittest
from pathlib import Path

import import_command_rules as importer
from scripts.command_check import events, rule_matches
from scripts.command_parts import read_command


def convert(detection, level="high"):
    document = {"id": "x", "title": "T", "level": level, "author": "A", "tags": ["attack.execution", "attack.t1059"], "detection": detection}
    return importer.convert(document, "rules/x.yml", "windows", "0123456789abcdef")


def matches(rule, command):
    programs = read_command(command, "windows", "cmd")
    return any(rule_matches(rule, event) for event in events(command, programs, "windows", "cmd"))


class ConvertTests(unittest.TestCase):
    def test_fields_and_modifiers(self):
        for selection, yes, no in (
                ({"Image|endswith": "\\tool.exe"}, "tool a", "other tool.exe.txt"),
                ({"CommandLine|contains|all": ["-One", "-two"]}, "x -ONE -two", "x -one"),
                ({"CommandLine|contains": ["a?c", "x*z"]}, "tool xyz", "tool ac"),
                ({"CommandLine|contains|windash": " -enc "}, "tool /enc x", "tool enc x"),
                ({"CommandLine|re": "(?i)a{2,}\\d"}, "tool AA1", "tool a1"),
                ({"CommandLine|startswith": "tool "}, "tool x", "a tool x"),
                ({"OriginalFileName": "tool.exe", "CommandLine|endswith": ["x", "y"]}, "tool y", "tool z"),
                ({"CommandLine|wide|base64offset|contains": "IEX"}, "powershell -e SQBFAFgA", "powershell -e aaaa"),
                ([{"Image|endswith": "\\a.exe"}, {"Image|endswith": "\\b.exe"}], "b", "c")):
            with self.subTest(selection=selection):
                rule = convert({"selection": selection, "condition": "selection"})
                self.assertTrue(matches(rule, yes))
                self.assertFalse(matches(rule, no))

    def test_conditions(self):
        parts = {"selection_a": {"CommandLine|contains": "a1"}, "selection_b": {"CommandLine|contains": "b1"}, "filter_main": {"CommandLine|contains": "f1"}}
        for condition, yes, no in (
                ("all of selection_* and not filter_main", "x a1 b1", "x a1 b1 f1"), ("1 of selection_*", "x b1", "x f1"),
                ("selection_a and (selection_b or filter_main)", "x a1 f1", "x b1 f1"), ("selection_a and not 1 of filter_*", "x a1", "x a1 f1"),
                ("selection_a or selection_b and filter_main", "x a1", "x b1")):
            with self.subTest(condition=condition):
                rule = convert({**parts, "condition": condition})
                self.assertTrue(matches(rule, yes))
                self.assertFalse(matches(rule, no))

    def test_rules_that_need_more_than_a_command_are_left_out(self):
        for detection in ({"s": {"User": "SYSTEM"}, "condition": "s"}, {"s": {"ParentImage|endswith": "\\winword.exe", "CommandLine|contains": "x"}, "condition": "s"},
                          {"s": ["loose words"], "condition": "s"}, {"s": {"CommandLine|cidr": "10.0.0.0/8"}, "condition": "s"}, {"s": {"CommandLine": "x"}, "condition": "other"}):
            with self.subTest(detection=detection), self.assertRaises(importer.Unusable):
                convert(detection)
        # What nothing can decide may stay in a filter.
        rule = convert({"s": {"CommandLine|contains": "x1"}, "f": {"User": "SYSTEM"}, "condition": "s and not f"})
        self.assertTrue(matches(rule, "x1"))

    def test_what_is_kept(self):
        rule = convert({"s": {"CommandLine": "x"}, "unused": {"CommandLine": "y"}, "condition": "s"}, level="informational")
        self.assertEqual({name: rule[name] for name in ("author", "level", "goals", "system")}, {"author": "A", "level": "low", "goals": ["execution"], "system": "windows"})
        self.assertEqual(rule["url"], "https://github.com/SigmaHQ/sigma/blob/0123456789ab/rules/x.yml")
        self.assertEqual(list(rule["parts"]), ["s"])


class OrdinaryCommandTests(unittest.TestCase):
    def test_commands_are_read_from_documentation(self):
        with tempfile.TemporaryDirectory() as holder:
            docs, tldr = Path(holder) / "docs", Path(holder) / "tldr"
            (docs / "a").mkdir(parents=True)
            for system in ("common", "linux", "windows"):
                (tldr / "pages" / system).mkdir(parents=True)
            (docs / "a" / "x.md").write_text("Run `this`:\n\n```bash\n# comment\n$ npm ci\nadded 3 packages\n$ curl \\\n  x\n```\n\n  ```powershell\n  Get-Item x\n  ```\n\n"
                                             "```python\nprint(1)\n```\n\n```sh\ncat <<EOF\nrm\nEOF\nls\n```\n", encoding="utf-8")
            (tldr / "pages" / "windows" / "x.md").write_text("# x\n\n- Do it:\n\n`x {{[-a|--all]}} {{path/to/file}}`\n", encoding="utf-8")
            self.assertEqual(sorted(importer.ordinary_commands([docs, tldr])),
                             [("posix", "cat <<EOF\nrm\nEOF"), ("posix", "curl x"), ("posix", "ls"), ("posix", "npm ci"),
                              ("windows", "Get-Item x"), ("windows", "x --all path/to/file")])

    def test_a_rule_that_disturbs_is_found(self):
        rules = [convert({"s": {"CommandLine|contains": "status"}, "condition": "s"}), convert({"s": {"CommandLine|contains": "--evil"}, "condition": "s"})]
        rules[1]["id"] = "y"
        self.assertEqual(dict(importer.disturbances(rules, [("windows", "git status"), ("windows", "git log"), ("posix", "git status")])), {"x": ["git status"]})


if __name__ == "__main__":
    unittest.main()
