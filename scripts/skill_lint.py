#!/usr/bin/env python3
"""Check skill metadata, tool grants, and direct references without running a skill.

The checker reads common scalar YAML frontmatter forms and simple Markdown
links or inline references. Inline code is interpreted conservatively:
command arguments are not part of the invoked script path, and directory
or extension-less mentions count as package references only when they
exist in the package. Use the Agent Skills reference validator for full
YAML and specification checks.
"""

import argparse
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys
import unicodedata
from urllib.parse import unquote


MAX_SKILL_BYTES = 256 * 1024
_FIELD = re.compile(r"([A-Za-z][\w.-]*):(?:[ \t]+(.*)|[ \t]*)\Z")
# Agent Skills accepts Unicode lowercase alphanumerics and single hyphens.
_NAME = re.compile(r"[^\W_]+(?:-[^\W_]+)*\Z")
_BLOCK = re.compile(r"[>|](?:[+-]?[1-9]?|[1-9][+-]?)(?:[ \t]+#.*)?\Z")
_DOUBLE_QUOTED = re.compile(r'("(?:\\.|[^"\\])*")(?:[ \t]+#.*)?\Z')
_SINGLE_QUOTED = re.compile(r"'((?:''|[^'])*)'(?:[ \t]+#.*)?\Z")
_SCALAR_FIELDS = {"name", "description", "compatibility", "allowed-tools", "license"}
_ALLOWED_FIELDS = _SCALAR_FIELDS | {"metadata"}
_TOOL = re.compile(r"([A-Za-z0-9_.*:-]+)(?:\(([^()]*)\))?")
_SENSITIVE_TOOLS = {
    "bash", "shell", "terminal", "powershell", "execute", "exec", "exec_command",
    "run_terminal_cmd", "run_shell_command", "write", "edit", "delete", "write_file",
    "edit_file", "delete_file", "webfetch", "web_fetch", "http", "network", "mcp",
}
_LINK_PREFIX = r"(?<!\\)\[[^\]\n]*\]\([ \t]*|^ {0,3}\[[^\]\n]+\]:[ \t]*"
_LINK = re.compile(r"(?:" + _LINK_PREFIX + r")(?:<([^>\n]+)>|((?:[^\s()<>]|\([^()\s]*\))+))")
_INLINE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)")
# Unicode-aware by design: Python's \w covers letters, digits, and underscore
# across Arabic and other scripts without widening the class to punctuation.
# Combining marks cover Arabic tashkeel and other combining diacritics in paths.
_PATH_MARKS = r"\u0300-\u036f\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ed"
_PATH_SEGMENT = r"[\w.~@+\-" + _PATH_MARKS + r"]+"
_TOKEN_CHARS = re.compile(r"[\w.~@+/\\" + _PATH_MARKS + r"\-]+\Z")
_DRIVE = re.compile(r"[A-Za-z]:[\\/]")
_FILE_NAME = re.compile(r"[^.]\.[\w]{1,10}\Z")
_EXPLICIT = re.compile(r"(?:\.{1,2}[\\/]|[\\/]|(?:scripts|references|assets)[\\/])")
_MD_LINK = re.compile(r"\[[^\]\n]*\]\([^)\n]*\)|^ {0,3}\[[^\]\n]+\]:[^\n]*")
_URL = re.compile(r"(?:https?://|mailto:)[^\s<>)\]]+")
_BARE_PATH = re.compile(
    r"(?<![\w./\\-])((?:[A-Za-z]:[\\/])?" + _PATH_SEGMENT
    + r"(?:[\\/]" + _PATH_SEGMENT + r")+/?)"
)
_TRAILING_PUNCT = ".,;:!?'\")]}>"


def _path_token(token):
    """A conservative path shape: no quotes, brackets, whitespace, or URI scheme."""
    body = token[2:] if _DRIVE.match(token) else token
    if not body or not _TOKEN_CHARS.fullmatch(body):
        return False
    return "/" in body or "\\" in body


def _looks_like_file(value):
    if value.endswith(("/", "\\")):
        return False
    return bool(_FILE_NAME.search(re.split(r"[\\/]", value)[-1]))


def _lexists(path):
    try:
        return os.path.lexists(path)
    except (OSError, ValueError):
        return False


def _redirect_before(root, value):
    """Find a redirected path component without ever probing through it.

    lstat() on each component is safe: the symlink itself is inspected, never
    followed. This runs before any existence query on the full path, so the
    existence of a file outside the package cannot change the verdict.
    """
    current = root
    for part in value.replace("\\", "/").split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            return False
        current = current / part
        try:
            info = current.lstat()
        except (OSError, ValueError):
            return False
        if _is_redirect(info):
            return True
    return False


def _strip_inline_comment(value):
    """Remove a YAML comment only when # is unquoted and follows whitespace."""
    quote = None
    escaped = False
    index = 0
    while index < len(value):
        char = value[index]
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif quote == "'":
            if char == quote:
                if index + 1 < len(value) and value[index + 1] == quote:
                    index += 2
                    continue
                quote = None
        else:
            if char in ('"', "'"):
                quote = char
            elif char == "#" and (index == 0 or value[index - 1] in " \t"):
                return value[:index].rstrip()
        index += 1
    return value.rstrip()


def _flow_entry(entry):
    """Split one flat flow-mapping entry at its first unquoted colon."""
    quote = None
    escaped = False
    for index, char in enumerate(entry):
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif quote == "'":
            if char == quote:
                quote = None
        elif char in ('"', "'"):
            quote = char
        elif char == ":":
            return entry[:index], entry[index + 1:]
    return None


def _flow_entries(raw):
    """Return (key, value) pairs for a flat YAML flow mapping, else None.

    Nested mappings and sequences are rejected rather than flattened. Quoted
    commas, braces, colons, and YAML's doubled single-quote escape remain
    content, so a valid flat mapping is not rejected for its punctuation.
    """
    if len(raw) < 2 or raw[0] != "{" or raw[-1] != "}":
        return None
    body = raw[1:-1].strip()
    if not body:
        return []
    entries = []
    current = []
    quote = None
    escaped = False
    index = 0
    while index < len(body):
        char = body[index]
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            current.append(char)
            index += 1
            continue
        if quote == "'":
            if char == quote:
                if index + 1 < len(body) and body[index + 1] == quote:
                    current.extend((char, body[index + 1]))
                    index += 2
                    continue
                quote = None
            current.append(char)
            index += 1
            continue
        if char in ('"', "'"):
            quote = char
        elif char in "{[}]":
            return None
        elif char == ",":
            entries.append("".join(current).strip())
            current = []
            index += 1
            continue
        current.append(char)
        index += 1
    if quote or escaped:
        return None
    entries.append("".join(current).strip())
    if entries and not entries[-1] and len(entries) > 1:
        entries.pop()  # YAML permits a trailing comma in a flow mapping.
    if any(not entry for entry in entries):
        return None
    pairs = []
    for entry in entries:
        pair = _flow_entry(entry)
        if pair is None:
            return None
        pairs.append(pair)
    return pairs


def _flow_string(value):
    value = value.strip()
    if not value or value.startswith(("{", "[", "|", ">", "!", "&", "*")):
        return None
    parsed = _scalar(value, [])
    return parsed if isinstance(parsed, str) and parsed.strip() else None


def _valid_flow_metadata(raw):
    pairs = _flow_entries(raw)
    if pairs is None:
        return False
    return all(_flow_string(key) is not None and _flow_string(value) is not None
               for key, value in pairs)


def _valid_metadata(raw, continuation):
    """The specification allows one flat string-to-string mapping."""
    raw = _strip_inline_comment(raw).strip()
    if raw.startswith("{"):
        return _valid_flow_metadata(raw)
    if raw:
        return False
    for line in continuation:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            return False
        match = _FIELD.fullmatch(stripped)
        if not match:
            return False
        # A comment-only nested value is empty, just like `author:` alone.
        value = _strip_inline_comment(match[2] or "").strip()
        if not value or value.startswith(("[", "{", "|", ">", "!", "&", "*", "- ")):
            return False
    return True


def _finding(findings, rule, severity, title, line):
    lines = [line] if type(line) is int else list(line)
    findings.append({"id": rule, "severity": severity, "title": title, "lines": lines})


def _scalar(value, continuation):
    # Use the same comment-free view for type validation and value parsing.
    # Otherwise a comment-only value hides a following sequence from the check.
    value = _strip_inline_comment(value)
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
    continued_scopes = set()
    sequence_scopes = set()
    reported_bad_sequences = set()
    for index in range(1, end):
        line = lines[index]
        match = _FIELD.fullmatch(line)
        if match:
            scopes.append((index, match[1], match[2] or ""))
        elif line.strip() and not line.startswith("#"):
            if line.startswith((" ", "\t")):
                # Once a sequence has started, indented text may continue its
                # current item; it is not a preceding multiline scalar.
                if (scopes and scopes[-1][0] not in sequence_scopes
                        and not line.lstrip().startswith(("#", "- "))):
                    continued_scopes.add(scopes[-1][0])
                continue
            if line.startswith("- "):
                previous = scopes[-1] if scopes else None
                sequence_scope = previous[0] if previous is not None else -1
                sequence_scopes.add(sequence_scope)
                invalid = previous is None or bool(
                    _strip_inline_comment(previous[2]).strip()
                ) or previous[0] in continued_scopes
                if invalid and sequence_scope not in reported_bad_sequences:
                    _finding(findings, "SKILL-FRONTMATTER-SYNTAX", "High",
                             "A sequence item must belong to a field value, not stand beside mapping fields.", index + 1)
                    reported_bad_sequences.add(sequence_scope)
                continue
            _finding(findings, "SKILL-FRONTMATTER-SYNTAX", "High",
                     "Use plain frontmatter field names and supported YAML scalar forms.", index + 1)
    fields = {}
    seen = set()
    unexpected_lines = []

    def flush_unexpected():
        if unexpected_lines:
            _finding(findings, "SKILL-FIELD-UNEXPECTED", "High",
                     "Use only Agent Skills frontmatter fields; unexpected fields change how hosts run the skill.",
                     unexpected_lines.copy())
            unexpected_lines.clear()

    for offset, (index, name, raw) in enumerate(scopes):
        if name in seen:
            if name in _ALLOWED_FIELDS:
                flush_unexpected()
            _finding(findings, "SKILL-DUPLICATE-FIELD", "High", "A frontmatter field is declared more than once.", index + 1)
            continue
        seen.add(name)
        if name not in _ALLOWED_FIELDS:
            unexpected_lines.append(index + 1)
            continue
        flush_unexpected()
        next_index = scopes[offset + 1][0] if offset + 1 < len(scopes) else end
        continuation = lines[index + 1 : next_index]
        if name == "metadata":
            if not _valid_metadata(raw, continuation):
                _finding(findings, "SKILL-METADATA", "High",
                         "Metadata must be one flat mapping of string keys to string values.", index + 1)
            continue
        value = _scalar(raw, continuation)
        if value is None:
            _finding(findings, "SKILL-FIELD-SCALAR", "High", "Provide a string in a supported frontmatter scalar form.", index + 1)
        fields[name] = (value, index + 1)
    flush_unexpected()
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
        elif field == "name":
            normalized = unicodedata.normalize("NFKC", value)
            if (not _NAME.fullmatch(normalized) or value != value.lower()
                    or normalized != unicodedata.normalize("NFKC", directory_name)):
                _finding(findings, "SKILL-NAME", "High",
                         "Use Unicode lowercase alphanumerics and single hyphens in a name matching the directory.", line)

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
        # and an inline mention refer to the same file. A Markdown link is
        # always a deliberate reference and is checked in full.
        references = {}
        for angle, plain in _LINK.findall(line):
            value = unquote((angle or plain).split("#", 1)[0].split("?", 1)[0])
            references[value] = False
        for value in _INLINE.findall(line):
            tokens = value.split()
            if len(tokens) > 1:
                first_path = next((token for token in tokens if _path_token(token)), "")
                if (first_path and not _looks_like_file(first_path)
                        and _looks_like_file(value)
                        and not any(token.startswith("-") for token in tokens[1:])):
                    # A path such as assets/team notes.md is one reference,
                    # not a script followed by an argument. _path_token is
                    # intentionally token-scoped, so preserve this whole value.
                    references.setdefault(value, True)
                    continue
                # Command invocation: check the invoked script token only.
                tokens = [first_path]
            for token in tokens:
                if _path_token(token):
                    references.setdefault(token, True)
        # Plain prose can carry a bare path instruction ("read a/b.txt"), the
        # same indirect-injection vector as an inline-code mention. Links,
        # inline code, and URLs are removed first so they are not double-counted.
        residue = _URL.sub(" ", _INLINE.sub(" ", _MD_LINK.sub(" ", line)))
        for match in _BARE_PATH.finditer(residue):
            token = match[1].rstrip(_TRAILING_PUNCT)
            if _path_token(token):
                references.setdefault(token, True)
        for value, inline in references.items():
            yield number, value, inline


def _is_redirect(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _check_reference(root, line, value, findings, inline=False):
    if not value or value == "." or value.lower().startswith(("http://", "https://", "mailto:")):
        return
    parts = value.split("/")
    outside_root = (
        value.startswith(("/", "\\")) or "\\" in value or ":" in value or ".." in parts
        or any(ord(char) < 32 for char in value) or PureWindowsPath(value).is_reserved()
    )
    boundary = ("SKILL-REFERENCE-BOUNDARY", "High",
                "Use an in-package relative reference that does not traverse redirected paths.")
    if inline:
        explicit = bool(_EXPLICIT.match(value) or _DRIVE.match(value))
        if not _looks_like_file(value):
            # Preserve the intentional silence on extension-less traversal
            # examples, but never probe the outside path to make that choice.
            if outside_root:
                return
            # A symlinked parent must be found before lexists() can follow it
            # into an outside directory. The verdict no longer depends on
            # whether a same-named file exists outside the package.
            if _redirect_before(root, value):
                _finding(findings, *boundary, line)
                return
            if not _lexists(root / value):
                return
        elif not explicit:
            # A bare dir/file path is ambiguous: it can name runtime artifacts
            # or members of another archive (for example ppt/slides inside a
            # deck) rather than this package. Treat it as a package reference
            # only when anchored to an existing top-level package entry.
            if not _lexists(root / re.split(r"[\\/]", value)[0]):
                return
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
    for line, value, inline in _direct_references(lines[body_start:], body_start):
        _check_reference(path.parent, line, value, findings, inline)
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
        lines = item["lines"]
        label = "line" if len(lines) == 1 else "lines"
        print(f"{item['severity']} {item['id']} {label} {','.join(str(line) for line in lines)} - {item['title']}")
    print(f"{len(findings)} finding(s).")
    return int(any(item["severity"] in {"High", "Critical"} for item in findings))


if __name__ == "__main__":
    sys.exit(main())
