#!/usr/bin/env python3
"""Count how many commands of a list, or of documents, get a finding.

The examples in this repository were written by its authors. Use this script on
commands of other people: attacks, to see how many are noticed, and ordinary
documentation, to see how often pi-command disturbs.

    python scripts/measure_commands.py path/to/docs
    python scripts/measure_commands.py commands.txt --show high

A folder is searched for Markdown files, and every command in their shell code
blocks counts once. In a checkout of tldr pages the examples count. A text file
holds one command per line, a .jsonl file one object with "command" per line.
The commands are read, never run. No third-party dependencies. Python 3.8+.
"""

import argparse
import json
import re
import sys
from pathlib import Path

if __package__:
    from .command_actions import LEVELS
    from .command_check import check_command
    from .redaction import hide_credentials
else:
    from command_actions import LEVELS
    from command_check import check_command
    from redaction import hide_credentials

_FENCE = re.compile(r"(?ms)^([ \t]*)(`{3,}|~{3,})[ \t]*\{?\.?([\w+-]*)[^\n]*\n(.*?)^[ \t]*\2[ \t]*$")
_PROMPT = re.compile(r"\s*(?:\$|PS [^>]*>|C:\\[^>]*>|>|%) (.*)")
_SHELLS = {**dict.fromkeys(("sh", "bash", "shell", "zsh", "console", "shell-session", "terminal"), "posix"),
           **dict.fromkeys(("powershell", "ps1", "pwsh", "cmd", "bat", "batch", "dos"), "windows")}


def tldr_commands(folder):
    """(system, command) for every example of the tldr pages."""
    for page in sorted((folder / "pages").rglob("*.md")):
        system = "windows" if page.parent.name in ("windows", "dos") else "posix"
        for command in re.findall(r"(?m)^`(.+)`$", page.read_text(encoding="utf-8")):
            command = re.sub(r"\{\{\[[^|\]]*\|([^\]]*)\]\}\}", r"\1", command)
            yield system, re.sub(r"\{\{(.*?)\}\}", r"\1", command)


def documented_commands(folder):
    """(system, command) for the shell code blocks of Markdown files."""
    for page in sorted(path for path in folder.rglob("*") if path.suffix.lower() in (".md", ".mdx") and path.is_file()):
        for indent, _, language, body in _FENCE.findall(page.read_text(encoding="utf-8", errors="replace")):
            system = _SHELLS.get(language.lower())
            if system:
                for command in _block_commands([line[len(indent):] if line.startswith(indent) else line for line in body.split("\n")]):
                    yield system, command


def _block_commands(lines):
    prompted = any(_PROMPT.match(line) for line in lines)
    current, here = "", None
    for line in lines:
        if here:
            current += "\n" + line
            if line.strip() == here:
                yield current
                current, here = "", None
            continue
        if not current:
            match = _PROMPT.match(line)
            if prompted and not match:
                continue  # output of the command above
            line = match.group(1) if match else line
            if not line.strip() or line.strip().startswith(("#", "//", "::", "REM ")):
                continue
        current = f"{current} {line.strip()}" if current else line.strip()
        if current.endswith(("\\", "`", "^")):
            current = current[:-1].rstrip()
            continue
        mark = re.search(r"<<-?\s*['\"]?(\w+)['\"]?", current)
        if mark:
            here = mark.group(1)
            continue
        yield current
        current = ""
    if current:
        yield current


def _is_tldr(folder):
    """Other projects have a folder "pages" too, with ordinary documents in it."""
    return all((folder / "pages" / system).is_dir() for system in ("common", "linux"))


def ordinary_commands(folders):
    """Every different (system, command) of the folders."""
    return list(dict.fromkeys(pair for folder in folders
                              for pair in (tldr_commands if _is_tldr(folder) else documented_commands)(folder)))


def read_commands(target, system="posix"):
    """(system, command) for a folder of documents, or for a file with commands."""
    path = Path(target)
    if path.is_dir():
        return ordinary_commands([path])
    lines = [line for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    if path.suffix.lower() == ".jsonl":
        return [(system, json.loads(line)["command"]) for line in lines]
    return [(system, line) for line in lines]


def count_findings(commands):
    """[(level, titles, command), ...] for the commands with a finding."""
    found = []
    for system, command in commands:
        result = check_command(command, "windows" if system == "windows" else "linux")
        if result.findings:
            found.append((result.level, [finding["title"] for finding in result.findings], command))
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description="Count the findings of pi-command on commands that you supply")
    parser.add_argument("target", nargs="+", help="a folder of documents, or a file with one command per line")
    parser.add_argument("--windows", action="store_true", help="the commands of a file are meant for Windows")
    parser.add_argument("--show", choices=LEVELS, help="also print the commands with a finding from this level on")
    args = parser.parse_args(argv)
    for target in args.target:
        try:
            commands = read_commands(target, "windows" if args.windows else "posix")
        except (OSError, ValueError, KeyError) as error:
            parser.error(f"cannot read {target}: {error}")
        found = count_findings(commands)
        strong = sum(LEVELS.index(level) >= LEVELS.index("high") for level, _, _ in found)
        share = 100 / max(len(commands), 1)
        print(f"{target}: {len(commands):,} commands, {len(found):,} with a finding ({len(found) * share:.1f}%), {strong:,} from high on ({strong * share:.1f}%)")
        for level, titles, command in found if args.show else ():
            if LEVELS.index(level) >= LEVELS.index(args.show):
                print(f"  [{level}] {titles[0]}: {ascii(hide_credentials(command)[:200])[1:-1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
