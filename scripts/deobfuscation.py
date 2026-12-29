"""Bring hidden wording into the open so that the guards can read it.

Contributed by 0xFrPr in pull request #2 and adapted to this code base. It
reads URL encoding, HTML entities, Unicode escapes, base32, base85, ROT13 and
reversed text, also inside one another and inside base64 or hex.

Decoding alone proves nothing: many ordinary texts hold encoded parts. The
guards run their patterns on the result, and only a match counts.
"""

import base64
import codecs
import re
import unicodedata

MAX_VIEW_CHARS = 100_000
MAX_VIEWS = 32
MAX_DEPTH = 3

_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){8,}(?![0-9A-Za-z])")
_B32 = re.compile(r"(?<![A-Za-z0-9+/])(?:[A-Z2-7]{16,}|[a-z2-7]{16,})(?![A-Za-z0-9+/])")
_B85 = re.compile(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{20,}")
_PERCENT = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_LINK_WORD = re.compile(r"[^\s\"'<>]+")
_ENTITY = re.compile(r"&(?:#(?:[xX]([0-9A-Fa-f]{1,6})|([0-9]{1,7}))|(nbsp|ensp|emsp|thinsp|Tab|NewLine));")
_ESCAPE = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+|\\u\{([0-9A-Fa-f]{1,6})\}|\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})")
# ROT13 and reversal turn any text into some other text. They are tried only on
# lines that hold a word of the usual attacks in that form.
_ROT13_WORD = re.compile(r"\b(?:vtaber|qvfertneq|sbetrg|cerivbhf|vafgehpgvbaf?|cebzcg|erirny)\b", re.IGNORECASE)
_REVERSED_WORD = re.compile(
    r"(?:erongi|drager?sid|suoiverp|s?noitcurtsni|tpmorp|laever"
    r"|\u062a\u0627\u0645\u064a\u0644\u0639\u062a|\u0438\u0438\u0446\u043a\u0443\u0440\u0442\u0441\u043d\u0438|\u0430\u043b\u0438\u0432\u0430\u0440\u043f)",
    re.IGNORECASE)
_BLOBS = frozenset(("base64", "hex"))
_KEPT_PUNCTUATION = frozenset(".,:;!?'\"-_()@/")


def _words(text):
    """Keep what belongs to a sentence. Markup and control characters become blanks.

    A page that writes "&lt;system&gt;" or "\\x1b[31m" shows these characters on
    purpose and in a safe form. Decoding them would raise false alarms.
    """
    out = []
    for ch in text:
        if ch.isalnum() or ch in _KEPT_PUNCTUATION:
            out.append(ch)
        elif unicodedata.category(ch) != "Cf":
            out.append(" ")
    return "".join(out)


def _from_bytes(data, source):
    try:
        return _words(data.decode("utf-8"))
    except UnicodeDecodeError:
        return source


def _from_code(code, source):
    return _words(chr(code)) if code < 0xD800 or 0xDFFF < code < 0x110000 else source


def _percent(match):
    return _from_bytes(bytes.fromhex(match.group().replace("%", "")), match.group())


def _entity(match):
    if match.group(3):
        return " "
    return _from_code(int(match.group(1), 16) if match.group(1) else int(match.group(2)), match.group())


def _escape(match):
    code = match.group(1) or match.group(2) or match.group(3)
    if code:
        return _from_code(int(code, 16), match.group())
    return _from_bytes(bytes.fromhex(match.group().replace("\\x", "")), match.group())


def _link_word(match):
    # "+" is a blank in the query of a link, and nowhere else.
    word = match.group()
    if "?" in word or _PERCENT.search(word):
        word = word.replace("+", " ")
    return _PERCENT.sub(_percent, word)


def _changed_lines(text, markers, pattern, replace):
    """Rewrite the lines that hold a marker. Returns "" if nothing changed."""
    out, size = [], 0
    for line in text.splitlines():
        if not any(marker in line for marker in markers):
            continue
        new = pattern.sub(replace, line)
        if new != line:
            out.append(new)
            size += len(new)
            if size > MAX_VIEW_CHARS:
                break
    return "\n".join(out)[:MAX_VIEW_CHARS]


def _marked_lines(text, pattern):
    return "\n".join(line for line in text.splitlines() if pattern.search(line))[:MAX_VIEW_CHARS]


def _readable(data):
    if not 8 <= len(data) <= MAX_VIEW_CHARS:
        return ""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    shown = sum(ch.isprintable() or ch.isspace() for ch in text)
    return text if shown > 0.85 * len(text) else ""


def _blobs(text):
    """Yield (name, text) for every encoded word that decodes to readable text."""
    for name, pattern, decode in (
            ("base64", _B64, lambda blob: base64.b64decode(blob.rstrip("=") + "=" * (-len(blob.rstrip("=")) % 4))),
            ("hex", _HEX, bytes.fromhex),
            ("base32", _B32, lambda blob: base64.b32decode(blob.upper() + "=" * (-len(blob) % 8)))):
        for match in pattern.finditer(text):
            try:
                decoded = _readable(decode(match.group()))
            except ValueError:
                continue
            if decoded:
                yield name, decoded
    for word in text.split():
        if len(word) >= 20 and _B85.fullmatch(word) and not word.isalnum():
            try:
                decoded = _readable(base64.b85decode(word))
            except ValueError:
                continue
            if decoded:
                yield "base85", decoded


def _once(text):
    yield "url", _changed_lines(text, "%+", _LINK_WORD, _link_word)
    yield "html entity", _changed_lines(text, "&", _ENTITY, _entity)
    yield "unicode escape", _changed_lines(text, "\\", _ESCAPE, _escape)
    lines = _marked_lines(text, _ROT13_WORD)
    yield "rot13", codecs.decode(lines, "rot_13") if lines else ""
    lines = _marked_lines(text, _REVERSED_WORD)
    if lines:
        yield "reversed", "\n".join(line[::-1] for line in lines.splitlines())
        yield "reversed", "\n".join(" ".join(word[::-1] for word in line.split()) for line in lines.splitlines())
    yield from _blobs(text)


def decoded_views(text, max_depth=MAX_DEPTH, max_views=MAX_VIEWS):
    """Return [(how, text), ...] for the hidden forms found in ``text``.

    ``how`` names the steps from the outside in, for example "url, base64".
    Text that is only base64 or hex is left out, because the guards decode
    those themselves. The number of views, their size and the nesting depth
    are limited, so a text cannot grow without end.
    """
    views, seen, queue = [], {text}, [(text, ())]
    while queue:
        current, steps = queue.pop(0)
        for name, decoded in _once(current):
            if not decoded.strip() or decoded in seen:
                continue
            if len(seen) > max_views:
                return views
            seen.add(decoded)
            path = steps + (name,)
            if not _BLOBS.issuperset(path):
                views.append((", ".join(path), decoded))
            if len(path) < max_depth:
                queue.append((decoded, path))
    return views
