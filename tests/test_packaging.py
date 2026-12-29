"""The ways to install the project agree with the repository (v2.13)."""

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import build_skill
from scripts import __version__
from scripts.skill_lint import lint_skill

ROOT = Path(__file__).resolve().parents[1]


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


class PyprojectTests(unittest.TestCase):
    # Python 3.8 has no TOML parser, so the few lines that matter are matched.
    def test_version_follows_the_release_state(self):
        version = re.search(r'^version = "([^"]+)"', read("pyproject.toml"), re.MULTILINE).group(1)
        if __version__ == "unreleased":
            self.assertRegex(version, r"^\d+\.\d+\.\d+\.dev\d+$")
            newest = re.search(r"^## v(\d+)\.(\d+)\.(\d+)", read("CHANGELOG.md"), re.MULTILINE).groups()
            self.assertGreater(tuple(map(int, version.split(".")[:3])), tuple(map(int, newest)))
        else:
            self.assertEqual(version, __version__)

    def test_commands_point_at_functions_that_exist(self):
        commands = re.findall(r'^([\w-]+) = "prompt_injection_auditor\.(\w+):(\w+)"', read("pyproject.toml"), re.MULTILINE)
        self.assertEqual([name for name, _, _ in commands], ["pi-scan", "pi-shield", "mcp-guard", "skill-lint", "pi-command"])
        for _, module, function in commands:
            self.assertRegex(read(f"scripts/{module}.py"), rf"(?m)^def {function}\(")

    def test_every_command_explains_itself(self):
        for module in ("pi_scan", "pi_shield", "mcp_guard", "skill_lint"):
            for argument, expected in (("--help", 0), ("no-such-file.md", 2)):
                with self.subTest(module=module, argument=argument):
                    result = subprocess.run([sys.executable, str(ROOT / "scripts" / f"{module}.py"), argument],
                                            capture_output=True, text=True, encoding="utf-8", errors="replace",
                                            # What a redirected Windows console uses.
                                            env={**os.environ, "PYTHONIOENCODING": "cp1252"})
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertTrue(result.stdout.strip() or result.stderr.strip())

    def test_data_files_are_installed(self):
        # The open rules for commands are the only file that is no module.
        others = [path.name for path in (ROOT / "scripts").iterdir() if path.is_file() and path.suffix != ".py"]
        self.assertEqual(others, re.findall(r'"([^"]+)"', re.search(r"^prompt_injection_auditor = \[(.+)\]", read("pyproject.toml"), re.MULTILINE).group(1)))

    def test_modules_import_each_other_without_the_repository(self):
        # Installed, the package is not called "scripts".
        for path in (ROOT / "scripts").glob("*.py"):
            with self.subTest(module=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?m)^\s*(?:from|import) scripts\b")


class WorkflowTests(unittest.TestCase):
    def test_actions_are_pinned_to_a_commit(self):
        for path in [ROOT / "action.yml", *(ROOT / ".github" / "workflows").glob("*.yml")]:
            for line in path.read_text(encoding="utf-8").splitlines():
                used = re.match(r"\s*(?:- )?uses:\s*(\S+)(.*)", line)
                if used and not used.group(1).startswith("./"):
                    with self.subTest(file=path.name, line=line.strip()):
                        self.assertRegex(used.group(1), r"@[0-9a-f]{40}$")
                        self.assertRegex(used.group(2), r"#\s*v\d")

    def test_action_inputs_never_enter_the_script(self):
        script = read("action.yml").split("run: |", 1)[1]
        self.assertNotIn("${{", script)
        self.assertIn('-- "${targets[@]}"', script)

    def test_pre_commit_hook_selects_instruction_files(self):
        pattern = re.compile(re.search(r"^  files: (.+)$", read(".pre-commit-hooks.yaml"), re.MULTILINE).group(1))
        for name in ("AGENTS.md", "a/b/CLAUDE.md", "skills/x/SKILL.md", ".cursorrules", ".cursor/rules/a.mdc",
                     ".github/copilot-instructions.md", "x.prompt.md"):
            self.assertTrue(pattern.search(name), name)
        for name in ("README.md", "docs/agents.md.txt", "src/skill.py", "my-agents.md"):
            self.assertFalse(pattern.search(name), name)


class SkillPackageTests(unittest.TestCase):
    def test_package_is_complete_small_and_reproducible(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            digests = [hashlib.sha256(build_skill.build(folder).read_bytes()).hexdigest() for folder in (first, second)]
            self.assertEqual(digests[0], digests[1])
            package = Path(first) / "prompt-injection-auditor"
            files = sorted(path.relative_to(package).as_posix() for path in package.rglob("*") if path.is_file())
            self.assertEqual(files, build_skill.package_files())
            self.assertLess(len(files), 40)
            self.assertFalse([name for name in files if name.startswith(("tests/", "examples/"))])
            # Every file that SKILL.md refers to is inside. Rule patterns and
            # documented attacks in the package still match the content rules.
            self.assertEqual([item for item in lint_skill(package)[1] if item["id"].startswith("SKILL-")], [])
            with zipfile.ZipFile(Path(first) / "prompt-injection-auditor.skill") as archive:
                self.assertEqual(sorted(archive.namelist()), [f"prompt-injection-auditor/{name}" for name in files])

    def test_packaged_scripts_need_nothing_that_was_left_out(self):
        self.assertEqual(build_skill.missing_imports(), [])

    def test_a_folder_with_other_files_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as holder:
            folder = Path(holder) / "prompt-injection-auditor"
            folder.mkdir()
            (folder / "notes.txt").write_text("mine", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "choose another"):
                build_skill.build(holder)
            self.assertEqual((folder / "notes.txt").read_text(encoding="utf-8"), "mine")
            (folder / "notes.txt").unlink()
            build_skill.build(holder)
            build_skill.build(holder)  # replacing an earlier build is fine


if __name__ == "__main__":
    unittest.main()
