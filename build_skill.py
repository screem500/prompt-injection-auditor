#!/usr/bin/env python3
"""Build the skill as a small package that holds only what an agent uses.

The repository root is a valid skill, and installing it copies everything:
tests, study data, release tools. This script collects the files that SKILL.md
works with and writes them twice:

    dist/prompt-injection-auditor/          a folder to copy into a skills folder
    dist/prompt-injection-auditor.skill     the same files as a ZIP archive

    python build_skill.py [--output dist]

The archive is reproducible: the same files give the same bytes. A link to a file
that is left out leads to the repository on GitHub instead.
"""

import argparse
import hashlib
import posixpath
import re
import shutil
import sys
import zipfile
from pathlib import Path

from scripts import __version__

ROOT = Path(__file__).resolve().parent
NAME = "prompt-injection-auditor"
# The files of this version. A release has a tag, everything else is on main.
ONLINE = f"https://github.com/screem500/prompt-injection-auditor/blob/{'main' if __version__ == 'unreleased' else 'v' + __version__}/"
SCRIPTS = (
    "__init__", "action_gate", "deobfuscation", "language_rules", "mcp_catalog", "mcp_guard",
    "mcp_results", "mcp_schema", "mcp_session", "multi_turn", "normalization", "pi_scan",
    "pi_shield", "redaction", "report_io", "rule_help", "russian_rules", "sarif_report", "scan_targets", "skill_lint",
)
# These describe the repository, or pi-command, which is not part of the audit.
LEFT_OUT = {"command-rules.md", "repository-map.md", "version-history.md"}


def package_files(root=ROOT):
    """Return the relative paths that belong in the package, sorted."""
    files = ["SKILL.md", "LICENSE"]
    files += [f"scripts/{name}.py" for name in SCRIPTS]
    files += [f"references/{path.name}" for path in (root / "references").glob("*.md")
              if path.name not in LEFT_OUT]
    return sorted(files)


def missing_imports(root=ROOT):
    """Modules that a packaged script imports and the package does not hold."""
    needed = set()
    for name in SCRIPTS:
        source = (root / "scripts" / f"{name}.py").read_text(encoding="utf-8")
        needed.update(re.findall(r"^\s*from \.(\w+) import", source, re.MULTILINE))
    return sorted(needed - set(SCRIPTS))


def packaged_bytes(relative, files, root=ROOT):
    """The content of a file for the package, with links that work there."""
    content = (root / relative).read_bytes()
    if not relative.endswith(".md"):
        return content

    def link(match):
        address, mark, place = match.group(1).partition("#")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(relative), address))
        if not address or re.match(r"[a-z][a-z0-9+.-]*:|//", address, re.IGNORECASE) or target in files:
            return match.group(0)
        return f"]({ONLINE}{target}{mark}{place})"

    return re.sub(r"\]\(([^()\s]+)\)", link, content.decode("utf-8")).encode("utf-8")


def build(output, root=ROOT):
    """Write the folder and the archive. Returns the archive path."""
    missing = missing_imports(root)
    if missing:
        raise ValueError(f"packaged scripts import modules that are left out: {', '.join(missing)}")
    folder = Path(output) / NAME
    files = package_files(root)
    if folder.exists():
        # "--output .." can point at the repository itself.
        others = [path for path in folder.rglob("*") if path.is_file() and "__pycache__" not in path.parts
                  and path.relative_to(folder).as_posix() not in files]
        if others or folder.resolve() == root.resolve():
            raise ValueError(f"{folder} holds files that are not part of the package; choose another --output")
        shutil.rmtree(folder)
    for relative in files:
        target = folder / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(packaged_bytes(relative, files, root))
    archive = Path(output) / f"{NAME}.skill"
    with zipfile.ZipFile(archive, "w") as bundle:
        for relative in files:
            entry = zipfile.ZipInfo(f"{NAME}/{relative}", date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o644 << 16
            bundle.writestr(entry, packaged_bytes(relative, files, root))
    return archive


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build the skill package")
    parser.add_argument("--output", type=Path, default=ROOT / "dist", help="Folder to write to (default: dist)")
    args = parser.parse_args(argv)
    try:
        archive = build(args.output)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    files = [path for path in (args.output / NAME).rglob("*") if path.is_file()]
    print(f"{len(files)} files, {sum(path.stat().st_size for path in files) / 1024:.0f} KB: {args.output / NAME}")
    print(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
