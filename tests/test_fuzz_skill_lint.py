"""Deterministic, dependency-free fuzz regressions for the skill linter.

Seeds and generated cases are fixed, so every failure is reproducible. The
runtime package remains dependency-free; no external fuzzer or YAML parser is
required.
"""

import random
from pathlib import Path
import tempfile
import unittest

from scripts.skill_lint import lint_skill


UNEXPECTED_FIELDS = (
    "domain",
    "subdomain",
    "tags",
    "version",
    "author",
    "atlas_techniques",
    "nist_ai_rmf",
    "d3fend_techniques",
    "nist_csf",
    "source",
    "upstream_commit",
    "hooks",
)
ALLOWED_FIELDS = {"license", "compatibility"}
COMBINING_MARKS = "\u064b\u064c\u064d\u064e\u064f\u0650\u0651\u0652\u0653\u0654\u0670"


def _groups(fields):
    groups = []
    current = []
    for name, line in fields:
        if name in ALLOWED_FIELDS:
            if current:
                groups.append(current)
                current = []
            continue
        current.append(line)
    if current:
        groups.append(current)
    return groups


class SkillLintSeededFuzzTests(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name) / "notes-skill"
        self.root.mkdir()
        self.skill = self.root / "SKILL.md"

    def write_frontmatter(self, fields, ending="\n"):
        lines = ["---", "name: notes-skill"]
        for name, value in fields:
            if value == "sequence":
                lines.extend((name + ":", "- one", "- two"))
            else:
                lines.append(f"{name}: {value}")
        lines.append("---")
        self.skill.write_text(ending.join(lines) + ending, encoding="utf-8")

    def test_seeded_grouping_never_loses_an_unexpected_field(self):
        for seed in range(120):
            rng = random.Random(seed)
            names = rng.sample(UNEXPECTED_FIELDS, rng.randint(1, len(UNEXPECTED_FIELDS)))
            fields = []
            for name in names:
                if rng.random() < 0.45:
                    fields.append((name, rng.choice(("sequence", "scalar"))))
                else:
                    fields.append((name, "example"))
                if rng.random() < 0.65:
                    allowed = rng.choice(tuple(ALLOWED_FIELDS))
                    value = "Apache-2.0" if allowed == "license" else "Python 3.8+"
                    fields.append((allowed, value))
            rng.shuffle(fields)
            with self.subTest(seed=seed, fields=fields):
                self.write_frontmatter([(name, value) for name, value in fields])
                numbered_fields = []
                line_number = 3
                for name, value in fields:
                    numbered_fields.append((name, line_number))
                    line_number += 3 if value == "sequence" else 1
                expected = _groups(numbered_fields)
                self.assertEqual(
                    [item["lines"] for item in lint_skill(self.skill)[1]
                     if item["id"] == "SKILL-FIELD-UNEXPECTED"],
                    expected,
                )

    def test_seeded_lf_and_crlf_have_identical_verdicts(self):
        for seed in range(120, 170):
            rng = random.Random(seed)
            names = rng.sample(UNEXPECTED_FIELDS, rng.randint(1, len(UNEXPECTED_FIELDS)))
            fields = [(name, rng.choice(("sequence", "scalar"))) for name in names]
            self.write_frontmatter(fields, ending="\n")
            lf = lint_skill(self.skill)[1]
            self.write_frontmatter(fields, ending="\r\n")
            crlf = lint_skill(self.skill)[1]
            self.assertEqual(lf, crlf)

    def test_seeded_comment_only_allowed_tools_sequences_are_rejected(self):
        for seed in range(200, 260):
            comment = random.Random(seed).choice((
                "ordinary comment", "choose later", "implementation notes",
            ))
            with self.subTest(seed=seed):
                self.skill.write_text(
                    "---\nname: notes-skill\n"
                    "description: Help organize ordinary notes.\n"
                    f"allowed-tools: # {comment}\n- Read\n---\n",
                    encoding="utf-8",
                )
                self.assertEqual(
                    [(item["id"], item["lines"]) for item in lint_skill(self.skill)[1]],
                    [("SKILL-FIELD-SCALAR", [4])],
                )
                self.skill.write_text(
                    "---\nname: notes-skill\n"
                    "description: Help organize ordinary notes.\n"
                    f"allowed-tools: Read # {comment}\n---\n",
                    encoding="utf-8",
                )
                self.assertEqual(lint_skill(self.skill)[1], [])

    def test_seeded_sequence_placement_invariants(self):
        for seed in range(300, 340):
            indent = " " if seed % 2 else "  "
            with self.subTest(seed=seed):
                self.skill.write_text(
                    "---\nname: notes-skill\n"
                    "description:\n  Help organize ordinary notes.\n"
                    "- one\n- two\n---\n",
                    encoding="utf-8",
                )
                self.assertEqual(
                    [(item["id"], item["lines"]) for item in lint_skill(self.skill)[1]],
                    [("SKILL-FRONTMATTER-SYNTAX", [5])],
                )
                self.skill.write_text(
                    "---\nname: notes-skill\n"
                    "description: Help organize ordinary notes.\n"
                    "tags:\n- first line\n  continued text\n- second\n---\n",
                    encoding="utf-8",
                )
                self.assertEqual(
                    [(item["id"], item["lines"]) for item in lint_skill(self.skill)[1]],
                    [("SKILL-FIELD-UNEXPECTED", [4])],
                )
                self.skill.write_text(
                    "---\nname: notes-skill\n"
                    "description: Help organize ordinary notes.\n"
                    f"allowed-tools:\n{indent}- Read\n---\n",
                    encoding="utf-8",
                )
                self.assertEqual(
                    [(item["id"], item["lines"]) for item in lint_skill(self.skill)[1]],
                    [("SKILL-FIELD-SCALAR", [4])],
                )

    def test_seeded_arabic_combining_path_lifecycle(self):
        bases = ["مذكرات", "إعدادات", "ملاحظات", "تعليمات", "نص"]
        for seed in range(400, 430):
            rng = random.Random(seed)
            base = rng.choice(bases)
            position = rng.randrange(len(base) + 1)
            name = base[:position] + rng.choice(COMBINING_MARKS) + base[position:] + ".txt"
            for body in (
                f"استخدم assets/{name} الآن.\n",
                f"[ملف](assets/{name})\n",
            ):
                with self.subTest(seed=seed, body=body):
                    self.write_frontmatter([], ending="")
                    self.skill.write_text(
                        "---\nname: notes-skill\n"
                        "description: Help organize ordinary notes.\n"
                        "---\n" + body,
                        encoding="utf-8",
                    )
                    (self.root / "assets").mkdir(exist_ok=True)
                    self.assertEqual(
                        [(item["id"], item["lines"]) for item in lint_skill(self.skill)[1]],
                        [("SKILL-REFERENCE-MISSING", [5])],
                    )
                    target = self.root / "assets" / name
                    target.write_text("سليم", encoding="utf-8")
                    self.assertEqual(lint_skill(self.skill)[1], [])
                    target.unlink()


if __name__ == "__main__":
    unittest.main()
