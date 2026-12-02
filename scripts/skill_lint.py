#!/usr/bin/env python3
"""Check skill metadata, tool grants, and direct references without running a skill.

The checker reads common scalar YAML frontmatter forms and simple Markdown
links or inline references. Use the Agent Skills reference validator for full
YAML and specification checks.
"""

import argparse
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys
from urllib.parse import unquote


MAX_SKILL_BYTES = 256 * 1024
_FIELD = re.compile(r"([A-Za-z][\w.-]*):(?:[ \t]+(.*)|[ \t]*)\Z")
_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_BLOCK = re.compile(r"[>|](?:[+-]?[1-9]?|[1-9][+-]?)(?:[ \t]+#.*)?\Z")
_DOUBLE_QUOTED = re.compile(r'("(?:\\.|[^"\\])*")(?:[ \t]+#.*)?\Z')
_SINGLE_QUOTED = re.compile(r"'((?:''|[^'])*)'(?:[ \t]+#.*)?\Z")
_SCALAR_FIELDS = {"name", "description", "compatibility", "allowed-tools"}
_TOOL = re.compile(r"([A-Za-z0-9_.*:-]+)(?:\(([^()]*)\))?")
_SENSITIVE_TOOLS = {
    "bash", "shell", "terminal", "powershell", "execute", "exec", "exec_command",
    "run_terminal_cmd", "run_shell_command", "write", "edit", "delete", "write_file",
    "edit_file", "delete_file", "webfetch", "web_fetch", "http", "network", "mcp",
}
_LINK_PREFIX = r"(?<!\\)\[[^\]\n]*\]\([ \t]*|^ {0,3}\[[^\]\n]+\]:[ \t]*"
_LINK = re.compile(r"(?:" + _LINK_PREFIX + r")(?:<([^>\n]+)>|([^\s()<>]+))")
_INLINE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)")
_INLINE_PATH = re.compile(r"(?:\.\.?[\\/]|(?:scripts|references|assets)[\\/])")


def _finding(findings, rule, severity, title, line):
    findings.append({"id": rule, "severity": severity, "title": title, "lines": [line]})


def _scalar(value, continuation):
    value = value.rstrip()
    if _BLOCK.fullmatch(value):
        return "\n".join(line.strip() for line in continuation).strip()
    if value.startswith('"'):
        match = _DOUBLE_QUOTED.fullmatch(value)
        if match:
            try:
                return json.loads(match[1])
            except ValueError:
                pass
        return None
    if value.startswith("'"):
        match = _SINGLE_QUOTED.fullmatch(value)
        return match[1].replace("''", "'") if match else None
    if value.startswith(("[", "{", "|", ">", "!", "&", "*", "- ")):
        # A bare wildcard is lexically an alias in YAML. Calling this
        # unsupported also avoids treating it as a harmless declaration.
        return None
    pieces = [value, *continuation]
    parts = [
        part for line in pieces
        if (part := re.sub(r"\s+#.*$", "", line.strip())) and not part.startswith("#")
    ]
    if parts and not value and (
        parts[0].startswith(("- ", "[", "{", "!", "&", "*")) or _FIELD.fullmatch(parts[0])
    ):
        return None
    return " ".join(parts)


def _frontmatter(lines, findings):
    if not lines or lines[0].strip() != "---":
        _finding(findings, "SKILL-FRONTMATTER", "High", "YAML frontmatter is required.", 1)
        return None, 0
    end = next((i for i, line in enumerate(lines[1:], 1) if line.rstrip() == "---"), None)
    if end is None:
        _finding(findings, "SKILL-FRONTMATTER", "High", "Frontmatter is missing its closing delimiter.", 1)
        return None, len(lines)

    scopes = []
    for index in range(1, end):
        line = lines[index]
        match = _FIELD.fullmatch(line)
        if match:
            scopes.append((index, match[1], match[2] or ""))
        elif line.strip() and not line.startswith((" ", "\t", "#")):
            _finding(findings, "SKILL-FRONTMATTER-SYNTAX", "High",
                     "Use plain frontmatter field names and supported YAML scalar forms.", index + 1)
    fields = {}
    seen = set()
    for offset, (index, name, raw) in enumerate(scopes):
        if name in seen:
            _finding(findings, "SKILL-DUPLICATE-FIELD", "High", "A frontmatter field is declared more than once.", index + 1)
            continue
        seen.add(name)
        if name not in _SCALAR_FIELDS:
            continue
        next_index = scopes[offset + 1][0] if offset + 1 < len(scopes) else end
        continuation = lines[index + 1 : next_index]
        value = _scalar(raw, continuation)
        if value is None:
            _finding(findings, "SKILL-FIELD-SCALAR", "High", "Provide a string in a supported frontmatter scalar form.", index + 1)
        fields[name] = (value, index + 1)
    return fields, end + 1


def _metadata(fields, directory_name, findings):
    for field, limit in (("name", 64), ("description", 1024), ("compatibility", 500)):
        if field == "compatibility" and field not in fields:
            continue
        value, line = fields.get(field, ("", 1))
        if value is None:
            continue
        if not value.strip() or len(value) > limit:
            _finding(findings, "SKILL-" + field.upper(), "High",
                     f"The {field} field must contain 1 to {limit} characters.", line)
        elif field == "name" and (not _NAME.fullmatch(value) or value != directory_name):
            _finding(findings, "SKILL-NAME", "High",
                     "Use lowercase alphanumerics and single hyphens in a name matching the directory.", line)

    tools, line = fields.get("allowed-tools", ("", 1))
    if not tools:
        return
    position = 0
    for match in _TOOL.finditer(tools):
        if tools[position:match.start()].strip() or (position and position == match.start()):
            break
        name, scope = match.groups()
        if "*" in name or (name.casefold() in _SENSITIVE_TOOLS and
                           (scope is None or scope.strip() in {"", "*", ":*"})):
            _finding(findings, "SKILL-TOOL-SCOPE", "High",
                     "An unrestricted tool grant should be narrowed to the operations the skill needs.", line)
            return
        position = match.end()
    if tools[position:].strip():
        _finding(findings, "SKILL-TOOL-FORMAT", "Medium",
                 "Review the allowed-tools declaration and use space-separated tool names.", line)


def _direct_references(lines, offset):
    fence = None
    for number, line in enumerate(lines, offset + 1):
        marker = _FENCE.match(line)
        if marker:
            marks, remainder = marker.groups()
            if fence is None:
                fence = marks
            elif marks[0] == fence[0] and len(marks) >= len(fence) and not remainder.strip():
                fence = None
            continue
        if fence is not None or line.startswith(("    ", "\t")):
            continue
        # A file reference is evaluated once per line, even if a Markdown link
        # and an inline mention refer to the same file.
        references = [unquote((angle or plain).split("#", 1)[0].split("?", 1)[0])
                      for angle, plain in _LINK.findall(line)]
        references.extend(value for value in _INLINE.findall(line) if _INLINE_PATH.match(value))
        for value in dict.fromkeys(references):
            yield number, value


def _is_redirect(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _check_reference(root, line, value, findings):
    if not value or value == "." or value.lower().startswith(("http://", "https://", "mailto:")):
        return
    parts = value.split("/")
    outside_root = (
        value.startswith(("/", "\\")) or "\\" in value or ":" in value or ".." in parts
        or any(ord(char) < 32 for char in value) or PureWindowsPath(value).is_reserved()
    )
    boundary = ("SKILL-REFERENCE-BOUNDARY", "High",
                "Use an in-package relative reference that does not traverse redirected paths.")
    if outside_root:
        _finding(findings, *boundary, line)
        return
    current = root
    for part in parts:
        if not part or part == ".":
            continue
        if part.endswith((".", " ")) or PureWindowsPath(part).is_reserved():
            _finding(findings, *boundary, line)
            return
        current = current / part
        try:
            info = current.lstat()
        except (OSError, ValueError):
            _finding(findings, "SKILL-REFERENCE-MISSING", "Medium",
                     "A relative reference could not be found in the skill package.", line)
            return
        if _is_redirect(info) or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            _finding(findings, *boundary, line)
            return


def lint_skill(target):
    """Return the checked SKILL.md path and line-based findings."""
    path = Path(target)
    info = path.lstat()
    if _is_redirect(info):
        raise ValueError("Pass the physical skill directory or file.")
    if stat.S_ISDIR(info.st_mode):
        path = path / "SKILL.md"
        info = path.lstat()
    if path.name != "SKILL.md" or _is_redirect(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError("Expected a regular SKILL.md file.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError("Expected a regular SKILL.md file.")
        data = stream.read(MAX_SKILL_BYTES + 1)
    if len(data) > MAX_SKILL_BYTES:
        raise ValueError("SKILL.md exceeds the 256 KiB input limit.")
    lines = [line.rstrip("\r") for line in data.decode("utf-8-sig").split("\n")]
    findings = []
    fields, body_start = _frontmatter(lines, findings)
    if fields is not None:
        _metadata(fields, path.absolute().parent.name, findings)
    for line, value in _direct_references(lines[body_start:], body_start):
        _check_reference(path.parent, line, value, findings)
    return path, findings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect SKILL.md metadata, tool grants, and local references")
    parser.add_argument("target", help="Path to SKILL.md or its parent directory")
    parser.add_argument("--sarif", type=Path, metavar="FILE", help="Write a SARIF 2.1.0 report")
    args = parser.parse_args(argv)

    try:
        path, findings = lint_skill(args.target)
        if args.sarif:
            if args.sarif.exists() and args.sarif.samefile(path):
                raise ValueError("Choose a SARIF output path distinct from SKILL.md.")
            if __package__:
                from .sarif_report import write_sarif
            else:
                from sarif_report import write_sarif
            write_sarif(args.sarif, path, findings, tool_name="Agent Skills linter")
    except UnicodeDecodeError:
        print("error: SKILL.md must be UTF-8.", file=sys.stderr)
        return 2
    except OSError:
        print("error: unable to read SKILL.md or write the requested report.", file=sys.stderr)
        return 2
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    for item in findings:
        print(f"{item['severity']} {item['id']} line {item['lines'][0]} - {item['title']}")
    print(f"{len(findings)} finding(s).")
    return int(any(item["severity"] in {"High", "Critical"} for item in findings))


if __name__ == "__main__":
    sys.exit(main())
