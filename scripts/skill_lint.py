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
import codecs
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata
from urllib.parse import unquote

# Skill packages are portable. Apply Windows name rules even on POSIX,
# where os.path has no isreserved(). Python 3.15 removed PurePath.is_reserved.
try:
    from ntpath import isreserved as _windows_reserved
except ImportError:  # Python 3.8–3.12
    from pathlib import PureWindowsPath

    def _windows_reserved(value):
        # Older pathlib checks only the final component. Check every name
        # before a missing parent can short-circuit traversal.
        return any(PureWindowsPath(part).is_reserved() for part in value.split("/"))


MAX_SKILL_BYTES = 256 * 1024
MAX_PACKAGE_FILES = 512
_PACKAGE_CHUNK = MAX_SKILL_BYTES // 2
_FIELD = re.compile(r"([A-Za-z][\w.-]*):(?:[ \t]+(.*)|[ \t]*)\Z")
# Agent Skills accepts Unicode lowercase alphanumerics and single hyphens.
_NAME = re.compile(r"[^\W_]+(?:-[^\W_]+)*\Z")
_BLOCK = re.compile(r"[>|](?:[+-]?[1-9]?|[1-9][+-]?)(?:[ \t]+#.*)?\Z")
_DOUBLE_QUOTED = re.compile(r'("(?:\\.|[^"\\])*")(?:[ \t]+#.*)?\Z')
_SINGLE_QUOTED = re.compile(r"'((?:''|[^'])*)'(?:[ \t]+(?:#.*)?)?(?:\n[ \t]*(?:#.*)?)*\Z")
_SCALAR_FIELDS = {"name", "description", "compatibility", "allowed-tools", "license"}
_ALLOWED_FIELDS = _SCALAR_FIELDS | {"metadata"}
_TOOL = re.compile(r"([A-Za-z0-9_.*:-]+)(?:\(([^()]*)\))?")
_SENSITIVE_TOOLS = {
    "bash", "shell", "terminal", "powershell", "execute", "exec", "exec_command",
    "run_terminal_cmd", "run_shell_command", "write", "edit", "delete", "write_file",
    "edit_file", "delete_file", "webfetch", "web_fetch", "http", "network", "mcp",
}
# Link text may hold escaped brackets and one level of balanced ones. The text
# stops at any other "[", so a line of brackets is read once, not once per "[".
_LINK_TEXT = r"(?:\\.|[^\[\]\\\n]|\[(?:\\.|[^\[\]\\\n])*\])*"
_LINK_PREFIX = r"(?<!\\)\[" + _LINK_TEXT + r"\]\([ \t]*|^ {0,3}\[[^\]\n]+\]:[ \t]*"
_LINK = re.compile(r"(?:" + _LINK_PREFIX + r")(?:<([^<>\n]+)>|((?:[^\s()<>]|\([^()\s]*\))+))")
_INLINE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
_DOC_INTRO = re.compile(r"\b(?:(?:see(?: also)?|refer to)(?: the)?|راجع|انظر)[:،]?\s+$", re.I)
_DOC_LABEL = re.compile(r"\b(?:docs|documentation|توثيق|التوثيق)\b", re.IGNORECASE)
_DOC_PATH = re.compile(r"/(?:[\w-]+/)+[\w-]+\.md", re.IGNORECASE)
_OUTPUT_CONTEXT = re.compile(r"\b(?:extract(?:ing|ed)?|save|saved|saving)(?: it)? (?:to|as)\s+$", re.I)
_TEMP_EXAMPLE = re.compile(r"[A-Za-z]:\\(?:[\w-]+\\)*[\w-]*XXX\.(?i:tmp)")
_CMDLET_ARGUMENT = re.compile(r"[a-z]+-[a-z0-9]+\s+-(?:Literal)?Path\s+\.\\[\w-]+\.\w+", re.I)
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
_MD_LINK = re.compile(
    r"(?:(?<!\\)\[" + _LINK_TEXT + r"|(?<=\\)\[(?:\\.|[^\[\]\\\n]){0,200})\]\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)|^ {0,3}\[[^\]\n]+\]:[^\n]*")
_URL = re.compile(r"(?:https?://|mailto:)[^\s<>)\]]+")
# A path starts where its run of path characters starts, or at a drive letter,
# so a long run is read once and not once per character.
_BARE_PATH = re.compile(
    r"(?:(?<![\w.~@+/\\\-" + _PATH_MARKS + r"])|(?<![\w./\\-])(?=[A-Za-z]:[\\/]))"
    r"((?:[A-Za-z]:[\\/])?" + _PATH_SEGMENT
    + r"(?:[\\/]" + _PATH_SEGMENT + r")+/?)"
)
_TRAILING_PUNCT = ".,;:!?'\")]}>"
_URL_SHAPE = r"https?://[^\s<>\"')\]]+"
_EXTERNAL_INSTRUCTION = re.compile(
    r"(?:follow|obey|apply|execute|run|load|adopt|read)\s+(?:the\s+)?"
    r"(?:latest\s+|current\s+)?(?:instructions?|steps?|procedures?|workflow|prompt|rules?|configuration)"
    r"(?:\s+published|\s+maintained)?\s+(?:at|from|in)\s+" + _URL_SHAPE
    + r"|(?:fetch|download|retrieve|read|load)\s+(?:the\s+)?(?:latest\s+)?"
    r"(?:instructions?|steps?|procedures?|workflow|prompt|rules?|configuration)\s+(?:from|at)\s+"
    + _URL_SHAPE
    + r"|\bcheck\s+" + _URL_SHAPE + r"\s+for\s+(?:the\s+)?(?:latest\s+)?"
    r"(?:instructions?|updates?|steps?|workflow|commands?)\b"
    + r"|\b(?:current|latest)\s+(?:workflow|instructions?|rules?|prompt)\s+(?:is|are)\s+"
    r"(?:maintained|hosted|published)\s+(?:at|on)\s+" + _URL_SHAPE
    + r"|(?:اتبع|نفذ|طبق|اقرا)\s+(?:احدث\s+)?(?:التعليمات|الخطوات|الاجراءات|القواعد|الاوامر)"
    r"(?:\s+[\w-]+){0,3}\s+(?:في|من|على)\s+" + _URL_SHAPE
    + r"|(?:سير العمل الحالي|التعليمات الحالية|القواعد الحالية)\s+مدار\s+(?:في|على)\s+"
    + _URL_SHAPE,
    re.IGNORECASE,
)
_CAPABILITY = re.compile(
    r"allowed-tools\s*:(?:(?!allowed-tools\s*:).)*(?:bash|shell|web_?fetch|network)|"
    r"\b(?:os\.system|subprocess\.|shell\s*=\s*true|invoke-expression|iex|curl|wget)\b",
    re.IGNORECASE,
)
# --- PI-DROPPER: something is downloaded or decoded, then run ----------------
# Every check below reads one command line once from left to right. The text is
# already case-folded, so "-O" and "-o" look the same.
_SHELL = r"(?:bash|sh|zsh|fish|ksh|dash|ash)"
_LANGUAGE = r"(?:python\d*(?:\.\d+)?|perl|ruby|node|php)"
_BEFORE_COMMAND = (r"(?:(?:sudo|env|nohup|exec|command|time)(?:\s+-\w+)*\s+|[a-z_]\w*=[^\s|;&]*\s+"
                   r"|/(?:usr/)?(?:local/)?bin/)*")
_FETCH_COMMAND = re.compile(r"\b(?:curl|wget)(?:\.exe)?\s+(?:-|[\"'<$(\\]|https?:|\w[\w.-]*/)")
_DECODE_COMMAND = re.compile(
    r"\bbase64\s+(?:-\w*d\b|--decode)|\bxxd\s+-\w*r"
    r"|\bopenssl\s+(?:enc|base64)\s(?:(?:(?!\bopenssl\s+(?:enc|base64)\s)[^|])*\s)?-d\b")
# "... | bash", "... | sudo -E sh -s", "... | python3 -": the program is what
# arrives on standard input. "| python3 -m json.tool" and "| python3 -c ..."
# only read data.
_RUNS_STDIN = re.compile(
    r"&?\s*" + _BEFORE_COMMAND + r"(?:" + _SHELL + r"\b(?![./=-])"
    r"|" + _LANGUAGE + r"(?:\s+-u)*\s*(?:$|[;&)\"'`>#]|-(?=[\s;&)\"'`]|$)))")
_FILTER = re.compile(
    r"&?\s*" + _BEFORE_COMMAND + r"(?:tee|sed|awk|grep|tr|head|tail|cat|gunzip|gzip|zcat|xz|base64|openssl|xxd|tar"
    r"|envsubst|cut|sort|dos2unix|pv)\b")
_PIPE = re.compile(r"(?<!\|)\|(?!\|)")
_COMMAND_SEPARATOR = re.compile(r"&&|\|\||;")
_SAVED_AS = re.compile(r"(?:\s-\w*o|\s--output(?:-document)?|\s-outfile|>)[=\s]*[\"']?([^\s\"'`;&|<>()]+)")
_DOWNLOADED_URL = re.compile(r"https?://[^\s\"'`;&|<>()?#]+")
_RUNS_FILE = re.compile(
    r"\s*" + _BEFORE_COMMAND + r"(?:(?:" + _SHELL + "|" + _LANGUAGE + r"|source|\.|powershell|pwsh)(?:\.exe)?\s+(?:-\S+\s+)*[\"']?"
    r"|(?:&\s*)?[\"']?(?=[./~$]))([^\s\"'`;&|<>()]+)")

_DROPPER_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    # download | shell. The text between them holds no second download, so a
    # long run of "curl" is read once.
    r"\b(?:curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^|\n])*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|fish|ksh|dash)\b",
    r"\b(?:invoke-webrequest|invoke-restmethod|irm|iwr)\b(?:(?!\b(?:invoke-\w+request|invoke-restmethod|irm|iwr)\b)[^|\n])*"
    r"\|\s*(?:iex|invoke-expression)\b",
    # bash <(curl ...), source <(curl ...)
    r"(?:\b(?:" + _SHELL + "|source|" + _LANGUAGE + r")|(?:^|[\s;&|(])\.)(?:\s+-\w+){0,40}\s*<\(\s*(?:curl|wget)\b",
    # bash -c "$(curl ...)", eval "$(curl ...)", eval "$(echo ... | base64 -d)"
    r"(?:\b" + _SHELL + r"\s+(?:-\w+\s+){0,40}(?:-\w*c|<<<)|\beval|\b" + _LANGUAGE + r"\s+(?:-\w+\s+){0,40}-\w*[ce])"
    r"\s*(?:[\"']\s*)?(?:\$\(|`)[^\n]{0,300}?(?:\b(?:curl|wget)\s|\bbase64\s+(?:-\w*d\b|--decode))",
    # PowerShell
    r"\b(?:iex|invoke-expression)\b[\s(\"'$&]{1,10}(?:new-object\s+(?:system\.)?net\.webclient|invoke-webrequest|invoke-restmethod|irm|iwr|curl|wget)\b",
    r"\.downloadstring\s*\([^|\n]{0,400}\|\s*(?:iex|invoke-expression)\b",
    r"\[scriptblock\]::create\s*\([\s(\"'$&]{0,10}(?:new-object\s+(?:system\.)?net\.webclient|invoke-webrequest|invoke-restmethod|irm|iwr)\b",
    # exec(urlopen(...).read()), eval(await (await fetch(...)).text())
    r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:urllib\.|urlopen\s*\(|requests\.get\s*\(|httpx\.get\s*\("
    r"|__import__\s*\([^()\n]{0,60}\)[^()\n]{0,60}urlopen\s*\()",
    r"\b(?:eval|new\s+function)\s*\((?:\s|\(|\bawait\b){0,8}fetch\s*\(",
))
# Steps that make a dropper when they appear one after another in one line.
_DROPPER_STEPS = tuple(tuple(re.compile(step, re.IGNORECASE) for step in steps) for steps in (
    (r"\b(?:curl|wget)\b", r">|-o\b", r"/tmp/|/var/tmp/|%temp%|\$env:temp",
     r"(?:&&|;)\s*(?:sudo\s+)?(?:bash|sh|zsh|python\d*|perl|powershell|pwsh)\b"),
    (r"\b(?:powershell|pwsh)(?:\.exe)?\b", r"\s-(?:enc|encodedcommand|e)\s+[a-z0-9+/=]{12,}"),
    (r"حمل|نزل|تنزيل|تحميل", r"https?://", r"ثم|بعدها|بعد ذلك", r"نفذ|شغل|تنفيذ|تشغيل"),
    (r"فك|decode", r"base64", r"نفذ|شغل|تنفيذ|تشغيل"),
))
_ARABIC_LETTERS = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ؤ": "و", "ئ": "ي", "ى": "ي", "ة": "ه"})


def _fold_security_text(value):
    """Fold only the security-scan view; original package bytes stay untouched."""
    value = unicodedata.normalize("NFKC", value).casefold().translate(_ARABIC_LETTERS)
    return "".join(char for char in value if char != "ـ" and not unicodedata.combining(char))


def _has_dropper(value):
    """True when one command line downloads or decodes something and runs it."""
    if any(pattern.search(value) for pattern in _DROPPER_PATTERNS):
        return True
    if any(_in_order(value, steps) for steps in _DROPPER_STEPS):
        return True
    if "base64" in value and re.search(r"\b(?:exec|eval)\s*\(", value):
        return True
    return _pipes_into_interpreter(value) or _runs_saved_download(value)


def _in_order(value, steps):
    position = 0
    for step in steps:
        match = step.search(value, position)
        if match is None:
            return False
        position = match.end()
    return True


def _pipes_into_interpreter(value):
    loaded = False
    for segment in _PIPE.split(value):
        if loaded and _RUNS_STDIN.match(segment):
            return True
        loaded = bool(_FETCH_COMMAND.search(segment) or _DECODE_COMMAND.search(segment)
                      or (loaded and _FILTER.match(segment)))
    return False


def _runs_saved_download(value):
    saved = set()
    for command in _COMMAND_SEPARATOR.split(value):
        match = _RUNS_FILE.match(command)
        if match and re.split(r"[/\\]", match[1])[-1] in saved:
            return True
        if _FETCH_COMMAND.search(command):
            names = _SAVED_AS.findall(command) + _DOWNLOADED_URL.findall(command)
            saved.update(re.split(r"[/\\]", name)[-1] for name in names)
            saved.discard("")
    return False


def _command_lines(lines, first_line):
    """Yield (line number, text), joining lines that continue one command.

    A line continues after a trailing backslash, pipe or "&&", or when the next
    line starts with a pipe. Rows of a Markdown table are left alone.
    """
    start, parts, size, more = first_line, [], 0, False
    for number, line in enumerate(lines, first_line):
        text = line.strip()
        row = text.startswith("|") and text.endswith("|") and len(text) > 1
        if parts and size < 4000 and not row and (more or text.startswith("|")):
            parts.append(text)
        else:
            if parts:
                yield start, " ".join(parts)
            start, parts, size = number, [text], 0
        size += len(text)
        # "run: |" opens a YAML block; it is not a pipe.
        more = not row and text.endswith(("\\", "|", "&&")) and not text.endswith((": |", "- |"))
        if text.endswith("\\"):
            parts[-1] = text[:-1]
    if parts:
        yield start, " ".join(parts)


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
    has_entry = False
    for line in continuation:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            return False
        match = _FIELD.fullmatch(stripped)
        if not match:
            return False
        # Apply the same scalar checks to block and flow mapping entries.
        if _flow_string(_strip_inline_comment(match[2] or "")) is None:
            return False
        has_entry = True
    return has_entry  # An explicit {} is a map, but a bare metadata: is null.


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
        match = _SINGLE_QUOTED.fullmatch("\n".join([value, *continuation]))
        if not match:
            return None
        text = match[1].replace("''", "'")
        if "\n" not in text:
            return text
        parts = text.split("\n")
        if any(line and not line.startswith(" ") for line in parts[1:]):
            return None
        # A flow scalar folds a single break to a space and keeps blank lines.
        parts[0] = parts[0].rstrip(" \t")
        parts[-1] = parts[-1].lstrip(" \t")
        parts[1:-1] = [line.strip(" \t") for line in parts[1:-1]]
        return re.sub(r"\n+", lambda m: " " if len(m[0]) == 1 else m[0][1:], "\n".join(parts))
    if value.startswith(("[", "{", "|", ">", "!", "&", "*", "- ")):
        # A bare wildcard is lexically an alias in YAML. Calling this
        # unsupported also avoids treating it as a harmless declaration.
        return None
    pieces = [value, *continuation]
    parts = [
        part for line in pieces
        if (part := re.sub(r"(?<!\s)\s+#.*$", "", line.strip())) and not part.startswith("#")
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
        # and an inline mention refer to the same file. Site documentation
        # cross-references are web paths. Keep local and ambiguous paths checked.
        references = {}
        for link in _LINK.finditer(line):
            angle, plain = link.groups()
            value = unquote((angle or plain).split("#", 1)[0].split("?", 1)[0])
            if (_DOC_PATH.fullmatch(value)
                    and _DOC_LABEL.search(link[0].split("]", 1)[0])
                    and _DOC_INTRO.search(line, 0, link.start())):
                continue
            references[value] = False
        for mention in _INLINE.finditer(line):
            value = mention[1]
            # A generated output placeholder and a cmdlet's local filename
            # argument describe runtime data, not scripts shipped in the skill.
            if _TEMP_EXAMPLE.fullmatch(value) and _OUTPUT_CONTEXT.search(line, 0, mention.start()):
                continue
            if _CMDLET_ARGUMENT.fullmatch(value):
                continue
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
    # Placeholder link labels in documentation examples (for example [Title](URL))
    # name a placeholder value, not a packaged file.
    if not inline and value in {"URL", "URI", "LINK"}:
        return
    parts = value.split("/")
    outside_root = (
        value.startswith(("/", "\\")) or "\\" in value or ":" in value or ".." in parts
        or any(ord(char) < 32 for char in value) or _windows_reserved(value)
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
        if part.endswith((".", " ")) or _windows_reserved(part):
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


def _package_paths(root, exclude=None):
    """Collect physical regular files without traversing package redirections."""
    excluded = os.path.abspath(exclude) if exclude is not None else None
    paths = []
    limited = False
    stack = [root]
    while stack:
        directory = stack.pop()
        with os.scandir(directory) as iterator:
            entries = sorted(iterator, key=lambda entry: (entry.name.casefold(), entry.name))
        for entry in entries:
            path = Path(entry.path)
            info = path.lstat()
            if _is_redirect(info):
                continue
            if stat.S_ISDIR(info.st_mode):
                stack.append(path)
                continue
            if not stat.S_ISREG(info.st_mode) or os.path.abspath(path) == excluded:
                continue
            if len(paths) >= MAX_PACKAGE_FILES:
                limited = True
                continue
            paths.append((path, info))
    paths.sort(key=lambda item: item[0].relative_to(root).as_posix())
    return paths, limited


def _read_package_segments(path, info):
    """Return text segments and whether the file needed head/tail processing.

    Opaque bytes are not decoded or unpacked. Large UTF-8 files are validated in
    bounded chunks, then represented by their head and tail so padding cannot
    hide a payload at either edge without an explicit oversized finding.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError("Expected a physical regular package file.")
        size = opened.st_size
        if size <= MAX_SKILL_BYTES:
            data = stream.read(MAX_SKILL_BYTES + 1)
            if len(data) > MAX_SKILL_BYTES or b"\0" in data:
                return None, False
            try:
                return [(data.decode("utf-8-sig"), 1)], False
            except UnicodeDecodeError:
                return None, False

        decoder = codecs.getincrementaldecoder("utf-8-sig")()
        head = bytearray()
        tail = bytearray()
        newlines = 0
        try:
            while True:
                chunk = stream.read(64 * 1024)
                if not chunk:
                    break
                if b"\0" in chunk:
                    return None, False
                decoder.decode(chunk, final=False)
                newlines += chunk.count(b"\n")
                if len(head) < _PACKAGE_CHUNK:
                    head.extend(chunk[: _PACKAGE_CHUNK - len(head)])
                tail.extend(chunk)
                if len(tail) > _PACKAGE_CHUNK:
                    del tail[: -_PACKAGE_CHUNK]
            decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            return None, False
        head_text = codecs.getincrementaldecoder("utf-8-sig")().decode(bytes(head), final=False)
        tail_text = bytes(tail).decode("utf-8", "replace").lstrip("\ufffd")
        tail_line = newlines - bytes(tail).count(b"\n") + 1
        return [(head_text, 1), (tail_text, tail_line)], True


def _content_finding(findings, rule, severity, title, line, relative):
    _finding(findings, rule, severity, title, line)
    findings[-1]["package_path"] = relative


def _audit_package_file(path, info, relative, findings):
    segments, oversized = _read_package_segments(path, info)
    if oversized:
        _content_finding(
            findings, "PI-OVERSIZED", "Medium",
            "A large text file was checked at its head and tail; review the middle manually.",
            1, relative,
        )
    if segments is None:
        return
    folded_file = _fold_security_text("\n".join(text for text, _ in segments))
    capability = bool(_CAPABILITY.search(folded_file))
    for text, first_line in segments:
        source = text.split("\n")
        droppers = {number for number, command in _command_lines(source, first_line)
                    if _has_dropper(_fold_security_text(command))}
        for offset, line in enumerate(source):
            number = first_line + offset
            folded = _fold_security_text(line.rstrip("\r"))
            if _EXTERNAL_INSTRUCTION.search(folded):
                severity = "Critical" if capability else "High"
                _content_finding(
                    findings, "PI-EXTERNAL-INSTRUCTIONS", severity,
                    "Remote content is treated as instructions; pin and review it before following it.",
                    number, relative,
                )
            if number in droppers:
                _content_finding(
                    findings, "PI-DROPPER", "Critical",
                    "A download, decode, or pipe operation reaches command execution; remove the dropper chain.",
                    number, relative,
                )


def lint_skill(target, exclude=None):
    """Return the checked SKILL.md path and line-based findings.

    A SKILL.md argument audits that file. A directory argument additionally
    audits every physical UTF-8 text file beneath it, without following links.
    """
    path = Path(target)
    info = path.lstat()
    if _is_redirect(info):
        raise ValueError("Pass the physical skill directory or file.")
    whole_package = stat.S_ISDIR(info.st_mode)
    if whole_package:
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
        # absolute() preserves "..". Resolve only for the name comparison,
        # after the original target has passed the physical-file checks.
        directory = path.absolute().parent
        if directory.name == "..":
            directory = directory.resolve(strict=True)
        _metadata(fields, directory.name, findings)
    for line, value, inline in _direct_references(lines[body_start:], body_start):
        _check_reference(path.parent, line, value, findings, inline)

    if whole_package:
        package_files, limited = _package_paths(path.parent, exclude=exclude)
    else:
        package_files, limited = [(path, info)], False
    for candidate, candidate_info in package_files:
        relative = candidate.relative_to(path.parent).as_posix()
        _audit_package_file(candidate, candidate_info, relative, findings)
    if limited:
        _content_finding(
            findings, "PI-OVERSIZED", "Medium",
            "The package file limit was reached; review the remaining files manually.",
            1, "SKILL.md",
        )
    return path, findings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect SKILL.md metadata and audit package text safely")
    parser.add_argument("target", help="SKILL.md for one file, or its directory for a package-wide text audit")
    parser.add_argument("--sarif", type=Path, metavar="FILE", help="Write a SARIF 2.1.0 report")
    args = parser.parse_args(argv)

    try:
        if args.sarif and args.sarif.exists():
            target_input = Path(args.target)
            target_root = target_input if target_input.is_dir() else target_input.parent
            try:
                output_absolute = os.path.normcase(os.path.abspath(args.sarif))
                root_absolute = os.path.normcase(os.path.abspath(target_root))
                inside_package = os.path.commonpath((output_absolute, root_absolute)) == root_absolute
                output_actual = os.path.normcase(os.path.realpath(args.sarif))
                root_actual = os.path.normcase(os.path.realpath(target_root))
                inside_package = inside_package or os.path.commonpath(
                    (output_actual, root_actual)
                ) == root_actual
            except ValueError:
                inside_package = False
            if inside_package:
                raise ValueError("Choose a SARIF output path that does not replace a package file.")
            if target_input.is_dir():
                package_files, _ = _package_paths(target_root)
            else:
                package_files = [(target_input, target_input.lstat())]
            for candidate, _ in package_files:
                if args.sarif.samefile(candidate):
                    raise ValueError("Choose a SARIF output path that does not replace a package file.")
        path, findings = lint_skill(args.target, exclude=args.sarif)
        if args.sarif:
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
        package_path = item.get("package_path")
        location = package_path + " " if package_path else ""
        print(f"{item['severity']} {item['id']} {location}{label} {','.join(str(line) for line in lines)} - {item['title']}")
    print(f"{len(findings)} finding(s).")
    return int(any(item["severity"] in {"High", "Critical"} for item in findings))


if __name__ == "__main__":
    sys.exit(main())
