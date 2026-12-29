#!/usr/bin/env python3
"""Rebuild scripts/command_rules.json from the open rules of SigmaHQ.

For maintainers. Needs PyYAML and local copies of the sources:

    git clone --depth 1 https://github.com/SigmaHQ/sigma
    git clone --depth 1 https://github.com/tldr-pages/tldr
    python import_command_rules.py sigma --ordinary tldr --ordinary path/to/docs

A rule is taken over only if a command alone can decide it, and only if it does
not match ordinary commands. Those come from the folders after --ordinary: tldr
pages, and the shell code blocks of Markdown files. REVIEWED lists the few rules
that match there and are still right, each with a reason.

The rules stay under the Detection Rule License 1.1. Their authors, their links
and the license are written into the file. No command is stored or run.
"""

import argparse
import base64
import collections
import json
import re
import subprocess
import sys
from pathlib import Path

from scripts.command_check import RULES_FILE, events, rule_matches
from scripts.command_parts import TooComplex, guess_shell, read_command
from scripts.linear_patterns import Steps
from scripts.measure_commands import ordinary_commands

FOLDERS = (("rules/windows/process_creation", "windows"), ("rules/windows/powershell/powershell_script", "windows"),
           ("rules/linux/process_creation", "posix"), ("rules/macos/process_creation", "posix"), ("rules-emerging-threats", None))
LICENSE = "Detection Rule License (DRL) 1.1, https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md"
SOURCE = "https://github.com/SigmaHQ/sigma"
# What a command tells about the program it starts.
FIELDS = {"CommandLine", "Image", "OriginalFileName", "ParentCommandLine", "ScriptBlockText"}
# The programs that can start another one in a command.
PARENTS = ["/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/zsh", "/usr/bin/dash", "/usr/bin/ksh", "/usr/bin/fish", "/usr/bin/sudo", "/usr/bin/env",
           "/usr/bin/xargs", "/usr/bin/find", "/usr/bin/nohup", "/usr/bin/timeout", "/usr/bin/ssh", "/usr/bin/su", "/usr/bin/eval",
           "c:\\windows\\system32\\cmd.exe", "c:\\windows\\system32\\powershell.exe", "c:\\windows\\system32\\pwsh.exe",
           "c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe"]
# These match documentation, and rightly so: each page describes the very tool or
# action that the rule is about.
REVIEWED = {
    "a015e032-146d-4717-8944-7a1884122111": "starts an attack tool such as hydra or sqlmap",
    "a642964e-bead-4bed-8910-1bb4d63e3b4d": "starts mimikatz, which reads passwords from memory",
    "647c7b9e-d784-4fda-b9a0-45c565a7b729": "types commands of an attack framework",
    "7f734ed0-4f47-46c0-837f-6ee62505abd9": "connects a shell to the network",
    "a4824fca-976f-4964-b334-0621379e84c4": "deletes files so that nobody can restore them",
    "4b046706-5789-4673-b111-66f25fe99534": "overwrites deleted files so that nobody can restore them",
    "cd219ff3-fa99-45d4-8380-a7d15116c6dc": "creates a user or an administrator",
    "322ed9ec-fcab-4f67-9a34-e7c6aef43614": "forwards a port of this device",
    "2c95fa8a-8b8d-4787-afce-7117ceb8e3da": "turns off backups",
    "56321594-9087-49d9-bf10-524fe8479452": "loads a library with every start of netsh",
    "730fc21b-eaff-474b-ad23-90fd265d4988": "runs a program on another computer",
    "85b0b087-eddf-4a2b-b033-d771fa2b9775": "runs what it downloads",
    "17769c90-230e-488b-a463-e05c08e9d48f": "excludes files from the virus scanner",
    "c1344fa2-323b-4d2e-9176-84b4d4821c88": "excludes files from the virus scanner",
    "6a5f68d1-c4b5-46b9-94ee-5324892ea939": "removes a tool that records what happens",
    "41d40bff-377a-43e2-8e1b-2e543069e079": "names files of one worm; the match was a row of a table, not a command",
    "3ffd6f51-e6c1-47b7-94b4-c1e61d4117c5": "exports a certificate with its private key",
    "243de76f-4725-4f2e-8225-a8a69b15ad61": "creates a user",
}
# Loops inside of loops, and shorter forms that find the same texts. A hostile
# command could keep the long forms busy for hours.
SAME_MEANING = ((r"(?:.*\)){1,}.*", r".*\).*"), (r"(?:\{\d\}){1,}", r"\{\d\}"), (r"(\{\d\}){2,}", r"(\{\d\}){2}"))


class Unusable(ValueError):
    """The rule needs something that a command alone does not tell."""


# --- Reading one rule ---------------------------------------------------------
def _values(modifiers, value):
    """Return (kind, value) for one value of a field."""
    text = str(value)
    if "re" in modifiers:
        for slow, fast in SAME_MEANING:
            text = text.replace(slow, fast)
        pattern = ("(?i)" if "i" in modifiers else "") + ("(?m)" if "m" in modifiers else "") + ("(?s)" if "s" in modifiers else "") + text
        Steps(pattern)
        return "regex", pattern
    unknown = set(modifiers) - {"contains", "startswith", "endswith", "all", "windash", "base64offset", "wide", "base64", "cased"}
    if unknown:
        raise Unusable("uses the modifier " + ", ".join(sorted(unknown)))
    kind = "has" if "contains" in modifiers or "base64offset" in modifiers else "starts" if "startswith" in modifiers else "ends" if "endswith" in modifiers else "is"
    if "base64offset" in modifiers or "base64" in modifiers:
        data = text.encode("utf-16-le" if "wide" in modifiers else "utf-8")
        return kind, sorted({_offset(data, shift).lower() for shift in ((0, 1, 2) if "base64offset" in modifiers else (0,))})
    text = text.lower()
    # An unescaped * or ? is a wildcard; "\*" and "\\" stand for the character.
    parts = re.findall(r"\\[*?\\]|[*?]|[^*?\\]+|\\", text)
    if any(part in "*?" for part in parts):
        if any(part in ("\\*", "\\?") for part in parts):
            raise Unusable("mixes wildcards and escaped wildcards")
        plain = "".join("\\" if part == "\\\\" else part for part in parts)
        if kind == "has":
            return "like", plain
        body = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in plain)
        return "regex", "(?is)" + ("" if kind == "ends" else r"\A") + body + ("" if kind == "starts" else r"\Z")
    text = "".join(part[1:] if len(part) == 2 and part[0] == "\\" else part for part in parts)
    if "windash" in modifiers:
        forms = {re.sub(r"(?<!\S)-", dash, text) for dash in "-/\u2013\u2014\u2015"}
        return kind, sorted(forms) if len(forms) > 1 else text
    return kind, text


def _offset(data, shift):
    encoded = base64.b64encode(b"\0" * shift + data).decode()
    start = (0, 2, 3)[shift]
    end = {0: None, 1: -3, 2: -2}[(len(data) + shift) % 3]
    return encoded[start:end]


def _item(key, value):
    name, *modifiers = key.split("|")
    if name not in FIELDS and name != "ParentImage":
        return None
    # "Empty" is never true for a field that a command always fills.
    pairs = [_values(modifiers, item) for item in (value if isinstance(value, list) else [value]) if item is not None]
    if not pairs:
        return None
    kinds = {kind for kind, _ in pairs}
    if len(kinds) > 1:  # wildcards in some values only
        pairs = [("regex", value if kind == "regex" else _as_regex(kind, value)) for kind, value in pairs]
    kind, values = pairs[0][0], [value for _, value in pairs]
    if name == "ParentImage" and not any(all(_plain(kind, item, parent) for item in values) if "all" in modifiers else any(_plain(kind, item, parent) for item in values)
                                         for parent in PARENTS):
        return None
    return [name, kind + ("*" if "all" in modifiers and len(values) > 1 else ""), values]


def _plain(kind, value, text):
    from scripts.command_check import _compare
    return _compare(kind, value, text, text)


def _as_regex(kind, value):
    if isinstance(value, list):
        return "|".join(_as_regex(kind, item) for item in value)
    if kind == "like":
        return "(?is)" + "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in value)
    return "(?is)" + (r"\A" if kind in ("starts", "is") else "") + re.escape(value) + (r"\Z" if kind in ("ends", "is") else "")


def _part(selection):
    """Alternatives of items. An alternative that nothing can decide is left out."""
    alternatives = []
    for block in selection if isinstance(selection, list) else [selection]:
        if not isinstance(block, dict):
            raise Unusable("looks for loose keywords")
        items = [_item(key, value) for key, value in block.items()]
        if None not in items:
            alternatives.append(items)
    return alternatives


def _condition(text, names):
    tokens, at = re.findall(r"\(|\)|[\w*]+", text), 0

    def take():
        nonlocal at
        at += 1
        return tokens[at - 1]

    def atom():
        token = take()
        if token == "(":
            node = joined("or")
            take()
            return node
        if token.lower() == "not":
            return ["not", atom()]
        if token.lower() in ("1", "any", "all") and at < len(tokens) and tokens[at].lower() == "of":
            take()
            wanted = take()
            chosen = [name for name in names if wanted == "them" and not name.startswith("_") or re.fullmatch(wanted.replace("*", ".*"), name)]
            if not chosen:
                raise Unusable("names a part that does not exist")
            return chosen[0] if len(chosen) == 1 else ["and" if token.lower() == "all" else "or", *chosen]
        if token not in names:
            raise Unusable("names a part that does not exist")
        return token

    def joined(word):
        nodes = [joined("and") if word == "or" else atom()]
        while at < len(tokens) and tokens[at].lower() == word:
            take()
            nodes.append(joined("and") if word == "or" else atom())
        return nodes[0] if len(nodes) == 1 else [word, *nodes]

    node = joined("or")
    if at != len(tokens):
        raise Unusable("has a condition that was not understood")
    return node


def _possible(node, parts):
    """(can be true, can be false) with what a command tells."""
    if isinstance(node, str):
        return bool(parts[node]), True
    if node[0] == "not":
        return _possible(node[1], parts)[::-1]
    found = [_possible(item, parts) for item in node[1:]]
    if node[0] == "and":
        return all(true for true, _ in found), any(false for _, false in found)
    return any(true for true, _ in found), all(false for _, false in found)


def convert(document, path, system, revision):
    """Turn one SigmaHQ rule into the compact form, or raise Unusable."""
    detection = document["detection"]
    names = [name for name in detection if name not in ("condition", "timeframe")]
    condition = detection["condition"]
    if not isinstance(condition, str):
        condition = " or ".join(f"({item})" for item in condition)
    when = _condition(condition, names)
    parts = {name: _part(detection[name]) for name in names}
    if not _possible(when, parts)[0]:
        raise Unusable("needs more than the command, such as the program that starts it")
    used = set(re.findall(r'"([^"]+)"', json.dumps(when)))
    return {"id": document["id"], "title": document["title"], "level": "low" if document["level"] == "informational" else document["level"], "author": document.get("author", "SigmaHQ"),
            "url": f"{SOURCE}/blob/{revision[:12]}/{path}", "system": system,
            "goals": [tag[7:] for tag in document.get("tags") or [] if re.fullmatch(r"attack\.[a-z][a-z-]+", tag)],
            "when": when, "parts": {name: part for name, part in parts.items() if name in used}}


# --- Ordinary commands --------------------------------------------------------
def disturbances(rules, commands):
    """{rule id: [ordinary commands that it matches]}"""
    hits = collections.defaultdict(list)
    for system, command in commands:
        shell = guess_shell(command, "windows" if system == "windows" else "linux")
        try:
            programs = read_command(command, system if system == "windows" else "linux", shell)
        except TooComplex:
            continue
        seen = list(events(command, programs, system, shell))
        for rule in rules:
            if rule["system"] == system and any(rule_matches(rule, event) for event in seen):
                hits[rule["id"]].append(command)
    return hits


def _git(folder, *arguments):
    return subprocess.run(["git", "-C", str(folder), *arguments], capture_output=True, text=True).stdout.strip()


def _source(folder):
    address = re.sub(r"\.git\Z", "", _git(folder, "remote", "get-url", "origin")) or folder.name
    return f"{address} at {_git(folder, 'rev-parse', 'HEAD')[:12] or 'an unknown revision'}"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Rebuild scripts/command_rules.json")
    parser.add_argument("sigma", type=Path, help="a checkout of SigmaHQ/sigma")
    parser.add_argument("--ordinary", action="append", default=[], type=Path, help="a folder with ordinary commands; repeat it for more")
    parser.add_argument("--output", type=Path, default=RULES_FILE)
    parser.add_argument("--show", action="store_true", help="list every rule that disturbs, with an example")
    args = parser.parse_args(argv)
    try:
        import yaml
    except ImportError:
        parser.error("this maintainer script needs PyYAML")

    revision, rules, left_out = _git(args.sigma, "rev-parse", "HEAD"), [], collections.Counter()
    for name, system in FOLDERS:
        for path in sorted((args.sigma / name).rglob("*.yml")):
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            source = document["logsource"]
            if source.get("category") not in ("process_creation", "ps_script"):
                continue
            product = system or {"windows": "windows", "linux": "posix", "macos": "posix"}.get(source.get("product"))
            if product is None:
                continue
            left_out["read"] += 1
            try:
                rules.append(convert(document, path.relative_to(args.sigma).as_posix(), product, revision))
            except (Unusable, re.error) as error:
                left_out[f"not usable: {error}" if isinstance(error, Unusable) else "not usable: a pattern Python cannot read"] += 1
    commands = ordinary_commands(args.ordinary)
    hits = disturbances(rules, commands)
    kept = [rule for rule in rules if not hits.get(rule["id"]) or rule["id"] in REVIEWED]
    left_out["disturbs ordinary commands"] = len(rules) - len(kept)
    if args.show:
        for rule in sorted(rules, key=lambda rule: -len(hits.get(rule["id"], ()))):
            found = hits.get(rule["id"], ())
            if found:
                print(f"{len(found):5}  {rule['id']}  {rule['level']:<8} {'kept' if rule['id'] in REVIEWED else '    '} {rule['title']}  |  {found[0][:110]!r}")
    kept.sort(key=lambda rule: (rule["system"], rule["title"], rule["id"]))
    header = {"about": "Open detection rules for commands, written by import_command_rules.py", "license": LICENSE, "source": SOURCE, "revision": revision,
              "tested_against": {"ordinary_commands": len(commands), "sources": [_source(folder) for folder in args.ordinary]}}
    text = json.dumps(header, ensure_ascii=False, indent=1)[:-2] + ',\n "rules": [\n' + ",\n".join(
        json.dumps(rule, ensure_ascii=False, separators=(",", ":")) for rule in kept) + "\n]}\n"
    json.loads(text)
    args.output.write_text(text, encoding="utf-8", newline="\n")
    print(f"{left_out.pop('read')} rules read, {len(kept)} taken over, {args.output.stat().st_size // 1024} KB")
    for reason, count in left_out.most_common():
        print(f"{count:5}  {reason}")
    print(f"{len(commands)} ordinary commands")
    return 0


if __name__ == "__main__":
    sys.exit(main())
