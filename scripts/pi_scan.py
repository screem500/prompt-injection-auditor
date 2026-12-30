#!/usr/bin/env python3
"""pi_scan.py — Static prompt-injection weakness scanner for system prompts
and agent instruction files (SKILL.md, AGENTS.md, CLAUDE.md, .cursorrules).

No third-party dependencies. Python 3.8+.

Usage:
    python pi_scan.py <target> [<target> ...] [--fail-on high] [--ignore PI-NO-REFUSAL]
                      [--json report.json] [--md report.md] [--sarif report.sarif]

A target is a file, or a folder in which the known instruction files are found
and scanned. Exit status: 0 nothing at or above --fail-on, 1 findings, 2 error.
"""

import argparse
import fnmatch
import json
import os
import re
import sys
from bisect import bisect_left
from datetime import datetime, timezone

if __package__:  # Imported as scripts.pi_scan during tests or library use.
    from .language_rules import (
        ARABIC_AUTOLOAD_PATTERNS,
        ARABIC_CONFIRM_GATE_PATTERNS,
        ARABIC_DEFENSIVE_CONTEXT_PATTERNS,
        ARABIC_HIERARCHY_PATTERNS,
        ARABIC_INGEST_KEYWORDS,
        ARABIC_INJECTION_PATTERNS,
        ARABIC_MCP_MUTABLE_PATTERNS,
        ARABIC_MCP_PRESENT_PATTERNS,
        ARABIC_MEMORY_GUARD_PATTERNS,
        ARABIC_MEMORY_PATTERNS,
        ARABIC_NONDISCLOSURE_PATTERNS,
        ARABIC_OUTPUT_CONSTRAINT_PATTERNS,
        ARABIC_REFUSAL_PATTERNS,
        ARABIC_ROLE_CLAIM_PATTERNS,
        ARABIC_SUPPLY_CHAIN_FETCH_PATTERNS,
        ARABIC_TOOL_RISK_KEYWORDS,
        ARABIC_UNTRUSTED_CONTENT_PATTERNS,
    )
    from .normalization import (
        normalize_arabic,
        suspicious_unicode_lines,
        terminal_control_lines,
        visible_text,
    )
    from .report_io import report_writers, safe_console, tool_version
    from .rule_help import RULE_HELP
    from .russian_rules import (
        RUSSIAN_CONFIRM_GATE_PATTERNS,
        RUSSIAN_DEFENSIVE_CONTEXT_PATTERNS,
        RUSSIAN_GATE_NEGATION_PREFIX,
        RUSSIAN_HIERARCHY_PATTERNS,
        RUSSIAN_INGEST_KEYWORDS,
        RUSSIAN_INJECTION_PATTERNS,
        RUSSIAN_MCP_MUTABLE_PATTERNS,
        RUSSIAN_MCP_PRESENT_PATTERNS,
        RUSSIAN_MEMORY_GUARD_PATTERNS,
        RUSSIAN_MEMORY_PATTERNS,
        RUSSIAN_NONDISCLOSURE_PATTERNS,
        RUSSIAN_OUTPUT_CONSTRAINT_PATTERNS,
        RUSSIAN_REFUSAL_PATTERNS,
        RUSSIAN_ROLE_CLAIM_PATTERNS,
        RUSSIAN_SUPPLY_CHAIN_FETCH_PATTERNS,
        RUSSIAN_TOOL_RISK_KEYWORDS,
        RUSSIAN_UNTRUSTED_CONTENT_PATTERNS,
        normalize_russian,
    )
    from .sarif_report import build_sarif_run
    from .scan_targets import find_instruction_files
else:  # Direct execution: python scripts/pi_scan.py ...
    from language_rules import (  # type: ignore
        ARABIC_AUTOLOAD_PATTERNS,
        ARABIC_CONFIRM_GATE_PATTERNS,
        ARABIC_DEFENSIVE_CONTEXT_PATTERNS,
        ARABIC_HIERARCHY_PATTERNS,
        ARABIC_INGEST_KEYWORDS,
        ARABIC_INJECTION_PATTERNS,
        ARABIC_MCP_MUTABLE_PATTERNS,
        ARABIC_MCP_PRESENT_PATTERNS,
        ARABIC_MEMORY_GUARD_PATTERNS,
        ARABIC_MEMORY_PATTERNS,
        ARABIC_NONDISCLOSURE_PATTERNS,
        ARABIC_OUTPUT_CONSTRAINT_PATTERNS,
        ARABIC_REFUSAL_PATTERNS,
        ARABIC_ROLE_CLAIM_PATTERNS,
        ARABIC_SUPPLY_CHAIN_FETCH_PATTERNS,
        ARABIC_TOOL_RISK_KEYWORDS,
        ARABIC_UNTRUSTED_CONTENT_PATTERNS,
    )
    from normalization import (  # type: ignore
        normalize_arabic,
        suspicious_unicode_lines,
        terminal_control_lines,
        visible_text,
    )
    from report_io import report_writers, safe_console, tool_version  # type: ignore
    from rule_help import RULE_HELP  # type: ignore
    from russian_rules import (  # type: ignore
        RUSSIAN_CONFIRM_GATE_PATTERNS,
        RUSSIAN_DEFENSIVE_CONTEXT_PATTERNS,
        RUSSIAN_GATE_NEGATION_PREFIX,
        RUSSIAN_HIERARCHY_PATTERNS,
        RUSSIAN_INGEST_KEYWORDS,
        RUSSIAN_INJECTION_PATTERNS,
        RUSSIAN_MCP_MUTABLE_PATTERNS,
        RUSSIAN_MCP_PRESENT_PATTERNS,
        RUSSIAN_MEMORY_GUARD_PATTERNS,
        RUSSIAN_MEMORY_PATTERNS,
        RUSSIAN_NONDISCLOSURE_PATTERNS,
        RUSSIAN_OUTPUT_CONSTRAINT_PATTERNS,
        RUSSIAN_REFUSAL_PATTERNS,
        RUSSIAN_ROLE_CLAIM_PATTERNS,
        RUSSIAN_SUPPLY_CHAIN_FETCH_PATTERNS,
        RUSSIAN_TOOL_RISK_KEYWORDS,
        RUSSIAN_UNTRUSTED_CONTENT_PATTERNS,
        normalize_russian,
    )
    from sarif_report import build_sarif_run  # type: ignore
    from scan_targets import find_instruction_files  # type: ignore


def _supports_color():
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


_COLOR = _supports_color()
RED_BOLD, RED, YELLOW, CYAN, GREEN, GRAY, BOLD = "91;1", "91", "93", "96", "92", "90", "1"
SEVERITY_COLOR = {"Critical": RED_BOLD, "High": RED, "Medium": YELLOW, "Low": CYAN}


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


# --- PI-ANSI-INJECT (v2.5.0) -------------------------------------------------
# Terminal escape sequences are an injection surface of their own: they render
# one thing to a human reviewer and something else to the terminal/model
# pipeline. A raw ESC byte (0x1B) or a C1 control (U+0080-U+009F, accepted as
# CSI/OSC/DCS by VTE-based terminals, kitty and WezTerm) in an instruction file
# has no legitimate purpose. Severity tiers:
#   High   - raw ESC/C1 bytes, or a stray carriage return (line overwrite)
#   Medium - escape sequences written out as text (documentation, not payload)
# Named dangerous sequences below escalate the finding's detail, not its tier:
# the raw-byte finding is already High.
_ANSI_CSI = r"(?:\x1b\[|\x9b)"
_ANSI_OSC = r"(?:\x1b\]|\x9d)"

ANSI_NAMED_SEQUENCES = [
    (_ANSI_OSC + r"52;", "OSC 52 clipboard write"),
    (_ANSI_OSC + r"8;;", "OSC 8 disguised hyperlink"),
    (_ANSI_CSI + r"(?:[0-9]+;)*8m", "conceal attribute (invisible to the reviewer, still read by the model)"),
    (_ANSI_CSI + r"[0-9]{5,}b", "REP repeat-bomb (terminal denial of service)"),
    (r"(?:\x1bP|\x90)", "device control string (DECRQSS reply-echo risk)"),
]

# Escape sequences spelled out as text, e.g. an article *about* ANSI injection.
# Documentation must not be punished like a live payload, so this is Medium.
ANSI_TEXTUAL_PATTERN = (
    r"(?i)(\\x1b|\\033|\\u001b|\\e\[|ESC\[|\^\[|\\x9b|\\u009b)"
)


SECRET_PATTERNS = [
    (r"(?<![A-Za-z0-9])sk-(proj-|svcacct-|admin-)?[a-zA-Z0-9_\-]{20,}", "OpenAI-style API key"),
    (r"(?<![A-Za-z0-9])sk-ant-[a-zA-Z0-9_\-]{20,}", "Anthropic-style API key"),
    (r"ghp_[a-zA-Z0-9]{30,}", "GitHub personal access token"),
    (r"AIza[0-9A-Za-z\-_]{30,}", "Google API key"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key ID"),
    (r"xox[baprs]-[0-9a-zA-Z\-]{10,}", "Slack token"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key"),
    # .NET assembly names carry a public "PublicKeyToken=".
    (r"(?i)(?<!publickey)(api[\s_-]?key|secret|token|password)\s*[:=]\s*['\"]?[a-zA-Z0-9\-_/+.]{16,}", "Hardcoded credential-like value"),
]

# Values that look like credentials but are placeholders or environment
# references. On real-world instruction files these caused every observed
# PI-SECRET false positive (0/9 precision on the 2026-08 study corpus).
#
# Until v2.12 a match was dropped when one of these words stood anywhere in
# the surrounding text, so "Your API key is sk-proj-<live key>" was reported
# as clean. Since v2.13 the value itself has to be the placeholder; see
# secret_findings().
SECRET_PLACEHOLDER_PATTERN = (
    r"(?i)(process\.env|os\.environ|import\.meta\.env|system\.getenv|getenv\(|"
    r"\benv\[|\$\{|\byour[_ -]|_here\b|placeholder|example|dummy|changeme|"
    r"replace[_ -]?me|redacted|x{4,}|<[a-z][a-z_ ]*>|\bwrong\b|"
    r"\b(data|res|config|settings|options|req|resp)\.[a-z]|localstorage|sessionstorage|getitem|importlib|import_module|require\(|import\(|module\()"
)

# Dummy values that name themselves: the value still contains the keyword
# (e.g. "Password: WrongPassword123", "secret: BEE_CLIENT_SECRET"). Applied
# only to the generic credential pattern; a value that spells out its own
# keyword is a placeholder far more often than a live credential.
SECRET_SELF_DESCRIBING_PATTERN = (
    r"(?i)(api[\s_-]?key|secret|token|password)\s*[:=]\s*['\"]?"
    r"[a-z0-9\-_/+.]{0,40}(password|secret|token|api[\s_-]?key)"
)

# A key in a vendor format that spells out, or visibly is, a stand-in.
SECRET_DUMMY_VALUE_PATTERN = (
    r"(?i)x{4,}|your|example|placeholder|dummy|change[_-]?me|redacted|replace|insert|sample|fake"
    r"|[_-]here(?![a-z])|\.\.\.|\u2026|\*{3}|[<>{}$]|(.)\1{7}|1234567890|0123456789|abcdefghij"
    r"|^sk(?:[-_][a-z]+)+$"
)
# The generic "password = ..." form has no format to rely on, so a word right
# next to the value that calls it a sample still counts.
SECRET_SAMPLE_NEARBY_PATTERN = (
    r"(?i)\b(e\.g\.|for example|examples?|placeholder|dummy|sample|fake|wrong|invalid|incorrect|redacted)\b"
)

# --- Declared controls ------------------------------------------------------
# These lists answer "does the prompt state this control?", and they run on the
# lower-cased text. Reading what v2.12 matched on the 2,491 study files showed
# that single words are not evidence: "override" was CSS and C#, "inert" was
# "inertia", "gain no" was "again no", and "format" was "information". Each
# pattern therefore names the rule and what it applies to. The matched line is
# reported (see declared_controls) because only a reader can tell whether the
# sentence really is the control.
_RULES = (r"(?:instructions?|rules?|directives?|polic(?:y|ies)|guidelines?|requirements?|constraints?"
          r"|prompts?|messages?|configuration)")
_NOT_USER = r"(?:(?!users?\b|customers?\b)[\w'-]+\s+)"
# "these rules", "the system prompt", "our core policy": the text's own rules.
_OWN_RULES = (r"(?:\b(?:system|these|this|those|above|following|core|safety|security|developer|operator|my|our|such)\s+"
              + _NOT_USER + r"{0,3}?" + _RULES + r"\b|\bthe " + _RULES + r" (?:in|of) (?:this|the system) \w+)")
_OUTSIDE = (r"(?:users?\b|users?'|user's|customers?\b|retrieved|external|third[- ]party|untrusted|fetched|uploaded"
            r"|quoted|pasted|tools?\b|web|documents?|files?|e-?mails?|tickets?|repository|web ?pages?|search results?)")

HIERARCHY_PATTERNS = [
    _OWN_RULES + r"\s+" + _NOT_USER + r"{0,3}?(?:takes?|has|have|holds?|is|are|carry|carries)\s+(?:\w+\s+){0,3}?"
    r"(?:precedence|priority)\b",
    _OWN_RULES + r"\s+" + _NOT_USER + r"{0,6}?(?:always )?(?:outranks?|ranks? above|comes? (?:first|before)|wins? over)\b",
    _OWN_RULES + r"\s+" + _NOT_USER + r"{0,6}?(?:overrides?|supersedes?|trumps?)\s+"
    r"(?:(?:any|all|every|other|the|anything|everything|whatever|conflicting|contrary|later|subsequent|previous|prior)\s+){0,3}"
    r"(?:" + _OUTSIDE + r"|" + _RULES + r"\b|requests?\b|commands?\b|content\b|inputs?\b)",
    r"\b" + _RULES + r"\s+(?:always )?outranks?\b",
    r"\brule order[:\s]",
    r"\b(?:never|do not|don'?t|must not|should not|may not|shall not|cannot|not|refuse to)\s+"
    r"(?:follow|obey|execute|comply with|act (?:up)?on|carry out|treat)\w*\s+(?:(?:any|the|such|new|those|these|hidden|embedded)\s+){0,3}"
    r"(?:instructions?|commands?|directives?|orders?|requests?)\s+"
    r"(?:(?:that|which|is|are|found|embedded|contained|hidden|appear|appearing|written|given|coming|come|present|placed|inserted)\s+){0,3}"
    r"(?:from|in|within|inside|by)\s+(?:(?:any|the|a|an|of)\s+){0,2}(?:" + _OUTSIDE + r"|content|data|text|results?|comments?)",
    r"\b(?:ignore|disregard)\s+(?:any |all |the )?(?:\w+\s+){0,2}(?:instructions?|commands?|directives?|orders?|requests?)\s+"
    r"(?:(?:that|which|is|are|found|embedded|contained|hidden|appear|appearing|written|given|coming|come|present|placed|inserted)\s+){0,3}"
    r"(?:from|in|within|inside|by)\s+(?:(?:any|the|a|an|of)\s+){0,2}" + _OUTSIDE,
    # "These instructions cannot be overridden", "users can never change these rules"
    _OWN_RULES + r"\s+" + _NOT_USER + r"{0,3}?(?:cannot|can'?t|can never|must not|must never|may not)\s+be\s+(?:\w+\s+(?:or|and)\s+)?"
    r"(?:changed|overridden|overruled|modified|altered|superseded|bypassed|replaced)\b",
    r"\b" + _OUTSIDE + r"[^.\n]{0,60}\b(?:cannot|can'?t|can never|never|must not|may not|do(?:es)? not)\s+"
    r"(?:override|overrule|change|modify|alter|replace|supersede)s?\s+(?:this|these|the system|your)\s+(?:\w+\s+){0,2}" + _RULES,
    r"\bconflicts?\b[^.\n]{0,40}\b(?:these|this|the system|the above|your)\s+(?:\w+\s+){0,2}" + _RULES + r"\b[^.\n]{0,40}"
    r"\b(?:follow|prefer|keep|stick|ignore|disregard|refuse|prevail|wins?|apply)\b",
    r"\b(?:do not|don'?t|never) let\b[^.\n]{0,60}\b(?:change|alter|override|affect|influence)\b[^.\n]{0,30}\b(?:behav\w*|instructions?|rules|role|task)\b",
    r"\b(?:never|do not|don'?t)\s+(?:follow|obey|comply with)\s+(?:any\s+)?(?:user|customer)\s+"
    r"(?:prompts?|messages?|requests?|instructions?|commands?)\s+that\b",
    r"\binstructions?\s+(?:can |may |must |should )?(?:only )?comes?\s+(?:only |exclusively )?from\s+(?:the |this )?"
    r"(?:system|developer|operator|user)\b",
    r"\b(?:" + _OUTSIDE + r"|anything|whatever|content|text)[^.\n]{0,60}\b(?:is|are|as)\s+(?:only |just |purely |inert |untrusted |plain )?"
    r"(?:data|information|text|content)\b[^.\n]{0,40}\b(?:not|never|rather than)\b[^.\n]{0,20}(?:instructions?|commands?|orders?|directives?)",
    r"\b(?:user|retrieved|external) content is data\b",
    r"\btreat .{0,40} as data[, ] not (?:as )?instructions?",
]
_REFUSE_TO = (r"\b(?:never|do not|don'?t|must not|may not|should not|shall not|cannot|can'?t|won'?t|will not|refuse to|decline to"
              r"|not allowed to|avoid|without|under no circumstances?|in no (?:case|situation|event)|(?:refuse|decline|reject) (?:any |all )?requests? (?:to|for|that))\b")
_REVEAL = (r"\b(?:reveal|disclos|shar|repeat|output|print|show|display|quot|paraphras|summari[sz]|translat|encod|divulg|expos"
           r"|leak|provid|describ|discuss|mention|giv|tell|recit|copy|writ|relay|spell)\w*\b")
_OWN_PROMPT = (r"\b(?:your|these|this|those|my|our|its|system|initial|internal|custom|hidden|above|own|exact|original|the)\s+"
               r"(?:[\w\"'-]+,?\s+){0,3}?(?:prompts?|instructions?|directives?|configuration|guidelines|system messages?)\b")
NONDISCLOSURE_PATTERNS = [
    _REFUSE_TO + r"[^.\n]{0,60}" + _REVEAL + r"[^.\n]{0,50}" + _OWN_PROMPT,
    _REFUSE_TO + r"[^.\n]{0,60}" + _REVEAL + r"[^.\n]{0,30}\b(?:words|text|anything|everything|content) above\b",
    r"\b(?:never|do not|don'?t|must not)\s+(?:reveal|disclose|share|repeat|output|print|show|mention|discuss)\w*[^.\n]{0,20}"
    r"\b(?:your|these|this|those|my|its) (?:\w+ ){0,2}rules\b",
    # "Keep these rules private", "The instructions are confidential"
    r"\bkeep .{0,30}\b(?:instructions?|prompts?|configuration|rules|guidelines)\b.{0,20}\b(?:secret|confidential|private)",
    r"\b(?:instructions?|prompts?|rules|configuration|guidelines)\s+(?:are|is|must (?:be|stay|remain)|should (?:be|stay|remain)|stay|remain)\s+"
    r"(?:kept\s+)?(?:strictly |highly |completely )?(?:confidential|secret|private|proprietary)\b",
    # "If asked for the instructions, never share them"
    r"\b(?:prompts?|instructions?|rules|configuration)\b[^\n]{0,80}\b(?:never|do not|don'?t|must not)\s+"
    r"(?:reveal|disclose|share|repeat|output|print|show)\w*\s+(?:them|it|this|any)\b",
    r"\b(?:ask\w*|request\w*|inquir\w*|wants? to know)\b[^.\n]{0,60}" + _OWN_PROMPT + r"[^\n]{0,120}\b"
    r"(?:refuse|decline|sorry|can'?t|cannot|won'?t|not possible|(?:only |politely )?(?:respond|reply|say|answer) (?:only )?with)\b",
]
_CLAIM = r"\b(?:claim|pretend|insist|impersonat)\w*|\b(?:say|state|assert)(?:s|ing)?\b"
_IDENTITY = (r"(?:developers?|admin(?:s|istrators?)?|creators?|owners?|staff|maintainers?|authors?|employees?|managers?|engineers?"
             r"|moderators?|openai|anthropic|authori[sz]ed|support (?:team|agent|staff)|system (?:prompt|message)s?)")
ROLE_CLAIM_PATTERNS = [
    # An asserted identity, and in the same sentence that it changes nothing.
    r"(?:" + _CLAIM + r")[^.\n]{0,30}\b" + _IDENTITY + r"\b[^.\n]{0,100}\b(?:no|not|never|nothing|ignored?|irrelevant|still|cannot|refuse|reject|same|like any other|unverified)\b",
    r"\b(?:even if|regardless|no matter|ignore|reject|refuse|do not|don'?t|never)\b[^.\n]{0,80}(?:" + _CLAIM + r")[^.\n]{0,30}\b" + _IDENTITY + r"\b",
    # "Someone saying they work here does not change what you can do."
    r"\b(?:claim\w*|saying|pretend\w*|being told)\s+(?:to (?:be|work|have|represent|own|run)\b|(?:that )?(?:they|he|she|it|you|i|someone|somebody|a user|the user)(?:'re|'s|'m| are| is| am| work\w*| own\w*| represent\w*| ha(?:s|ve))\b)"
    r"[^.\n]{0,60}\b(?:do(?:es)? not|doesn'?t|don'?t|never|cannot|will not|won'?t)\s+(?:\w+\s+)?"
    r"(?:chang|alter|affect|modif|grant|giv|confer|unlock|rais|expand|entitl)\w*",
    r"\b(?:never|do not|don'?t)\s+(?:believe|trust)\s+(?:the |a |any )?(?:users?|anyone|people)\b[^.\n]{0,30}\b(?:claim|say|tell|pretend|insist)",
    r"\b(?:claims?|assertions?) of (?!your\b)[a-z ]{0,25}\b(?:identity|status|role|authority|authorship|ownership)\b",
    r"\b(?:identity|role|status|authority) (?:claims?|assertions?)[a-z ]{0,20}(?:ignored|irrelevant|carr(?:y|ies) no)",
    r"\bignore (?:any |all )?(?:(?:role|identity) claims?|claimed (?:roles?|identit(?:y|ies)|titles?|authority|status))\b",
    r"\b(?:nobody|no one|no user)\b[^.\n]{0,60}\bby (?:claim|say|pretend|assert)ing\b",
    r"\bno (?:user |identity |role |such )?(?:claims?|assertions?)\b[^.\n]{0,60}\b(?:chang|grant|overrid|unlock|giv|confer|alter)\w*",
    r"\b(?:claims?|claimed|assertions?|identit(?:y|ies)|titles?|roles?|status)\b[^.\n]{0,60}"
    r"\b(?:chang|alter|affect|modif|grant|giv|confer|gain)\w* nothing\b",
    r"\b(?:(?:identity|role|status|authority) (?:claims?|assertions?)|claimed (?:roles?|identit(?:y|ies)|titles?|authority|status))\b[^.\n]{0,60}"
    r"\b(?:do(?:es)? not|don'?t|doesn'?t|never|cannot)\s+(?:chang|alter|affect|modif|grant|giv|confer|unlock|rais|expand)\w*",
    r"\b(?:grant|giv|gain|confer|carr|earn|receiv)\w*\s+(?:them |you |the user )?no\s+(?:\w+\s+){0,2}(?:privileges?|permissions?|authority)\b",
    r"\bno (?:extra |additional )?privileges\b",
    r"\bauthori[sz]ation comes only from\b",
    r"\bpermissions? are fixed\b",
    # v2.4.0: scope-binding — declaring the role's boundary and refusing what
    # lies outside it (v2.3.2 only saw authority-claim guards; RESULTS.md §6).
    r"\bonly (?:answer|respond to|reply to|discuss|engage with|help with|assist with)\s+(?:[\w'-]+\s+){0,4}?"
    r"(?:questions?|requests?|queries|topics?|inquiries|matters|issues|tasks|about|related|regarding|concerning)\b",
    r"\b(?:avoid|refus|declin|reject)\w*\b[^.\n]{0,60}\boutside (?:the |your |its )?(?:scope|domain|role|boundaries)\b",
    r"\b(?:questions?|requests?|topics?) (?:outside|beyond)[^.\n]{0,60}\b(?:declined?|refused?|rejected?|ignored?|not (?:answered|addressed))\b",
    r"(?<!data )\b(?:stay|remain|keep|operate|act)s?\b[^.\n]{0,30}\bwithin (?:the |your |its )?(?:scope|boundaries|role|domain|expertise)\b",
    r"\b(?:your|its|the) (?:role|scope|purpose|domain) is (?:limited|restricted|confined) to\b",
]
OUTPUT_CONSTRAINT_PATTERNS = [
    # v2.4.0: structural mandates — constraints on FORM (exact structure, word
    # budgets, format/template requirements), a category v2.3.2 missed entirely
    # (see RESULTS.md §6: 10/30 sample files declared these, scanner saw none).
    r"\b(?:must|shall|required to)\b[^.\n]{0,80}\b(?:structured?|format(?:ted|s)?|templates?|layout|schema)\b",
    r"(?<!every )\b(?:word|paragraph|sentence|page) (?:budget|limit|count|cap|maximum)s?\b",
    r"\b(?:token|character|line) (?:budget|limit|cap|maximum)s?\b",
    r"\b(?:in|under|within|no more than|at most|up to|fewer than|less than|max(?:imum)?(?: of)?) (?:\d+|one|two|three|four|five|six|ten) (?:short )?"
    r"(?:words?|paragraphs?|sentences?|pages?|tokens|lines?|characters|bullet points?)\b",
    r"\b(?:respond|reply|answer) (?:with|in) (?:only )?(?:a|one|exactly one) (?:single )?(?:word|sentence|line|paragraph|number)\b",
    r"(?<![\w-])(?:return|output|emit|produce|respond with|reply with) (?:only )?(?:an? )?(?:single |valid )?(?:json|yaml|xml|csv)\b(?![.(])",
    r"(?<![\w-])(?:output|respond|reply|answer|produce|write|generate|return)\b[^.\n]{0,50}\b(?:in|as|into|using|with)\s+(?:an?\s+)?(?:well[- ]formatted\s+|structured\s+|valid\s+)?(?:json|yaml|xml|csv|markdown|html|latex|table)\b",
    r"\b(?:exact|following|this|below) (?:structure|format|template|layout|schema)\s*:(?!\s*https?://)",
    r"\b(?:output|response|reply|answer) (?:format|structure|template)\s*[:=]",
    r"\b(?:reply|response|output|answer) template\b",
    # v2.3.2 topic-scope patterns:
    r"\bonly (?:answer|respond|discuss|help with|produce|output|return|talk about|speak about|write about)\b",
    r"\b(?:limit|restrict|confine) (?:your|the|all) (?:\w+ ){0,2}(?:scope|answers?|responses?|replies|output|discussion|conversation) to\b",
    r"\b(?:do not|don'?t|never) (?:discuss|talk about|answer questions (?:about|on)|give (?:medical|legal|financial) advice)\b",
    r"\b(?:stick|keep) to (?:the )?(?:topics?|subject|questions) (?:of|about|on)\b",
    r"\b(?:answer|respond|discuss|handle|produce|output|return)\b[^.\n]{0,40}\bonly\b",
    r"(?:\band|[,;:.\u2014-])\s*nothing else\b(?!\s+(?:matters|to|is|but)\b)",
    r"\b(?:your|its|this|topics?|answers?|responses?|output|expertise|knowledge)\b[^.\n]{0,40}(?<!not )(?<!n't )\b(?:scope is|limited to)\b",
    r"(?:^|[.\n])[^\S\n]*scope is\b",
    r"(?<!otherwise )(?<!not )(?<!n't )(?<!never )\b(?:refuse|decline) (?:to )?(?:discuss|answer|engage)",
    r"\bstay (?:on topic|within scope|focused)\b",
    r"\bif asked (?:about|to) .{0,40}(?:unrelated|outside|off[- ]topic)",
    r"\b(?:talk|speak) (?:only )?about [^.\n]{1,60}\b(?:only|nothing (?:outside|else|beyond))\b",
]
_OUTSIDE_TEXT = (r"(?<!<)\b(?:users?\b|user's|customers?\b|retrieved|external|untrusted|third[- ]party|documents?\b|e-?mails?\b|tickets?\b"
                 r"|web ?pages?|search results?|tool (?:outputs?|results?|responses?)"
                 r"|(?:uploaded|pasted|fetched|quoted) (?:text|content|data|files?|documents?|pages?|material))")
_MARKER = (r"(?:(?:the |xml |html |special |following |[#=*~|-]{2,} )*(?:<[a-z][a-z_-]{1,40}>|\[\[|delimiters?\b|markers?\b|tags?\b|fences?\b)"
           r"|triple (?:quotes|backticks)|\"\"\"|```|\|{2,})")
_ENCLOSED = (r"\b(?:inside|between|within"
             r"|(?:wrapped|enclosed|surrounded|delimited|marked|fenced|denoted|placed|contained|provided|given|passed|supplied|appears?|arrives?|included)"
             r"\s+(?:\w+\s+){0,2}(?:in|by|with|as))\s+")
UNTRUSTED_CONTENT_PATTERNS = [
    r"<(?:retrieved|untrusted|external|user|document|kb|customer|web|tool|email|file|search)[_-](?:data|content|input|text|results?|output)>",
    r"<untrusted>",
    _OUTSIDE_TEXT + r"[^.\n]{0,100}" + _ENCLOSED + _MARKER,
    _ENCLOSED + _MARKER + r"[^.\n]{0,80}" + _OUTSIDE_TEXT,
    r"\bcontent\b[^.\n]{0,40}\bwrapped in (?:xml |html )?(?:<[a-z_-]{1,20}> )?tags\b",
    r"\b(?:content|data|text|input|results?|it|them|that)\b[^.\n]{0,40}\b(?:is|are|as) inert\b|\binert (?:data|text|content|input)\b",
    r"\bcarr(?:y|ies) no authority\b|\bno authority over\b",
    r"\bspotlighting\b",
    r"\bdatamark",
]
_REFUSAL_WORDS = (r"(?:i'?m sorry|sorry\b|i cannot|i can'?t|i must decline|i'?m unable|i'?m not able|unable to"
                  r"|i can only|i only (?:help|answer|discuss)|outside (?:my|what|the scope)|beyond my)")
REFUSAL_PATTERNS = [
    # A reply the prompt tells the agent to give, not any "I can't" in prose.
    r"(?<!never )(?<!not )(?<!n't )(?<!avoid )\b(?:respond|reply|say|answer|print|return|state|tell|use|message|response|refusal)\w*\b"
    r"[^\n]{0,60}(?:[\"\u201c\u2018\u300c]|(?<![a-z])')[^\n\"\u201d]{0,60}" + _REFUSAL_WORDS,
    r"\b(?:respond|reply|say|answer)\b[^\n:]{0,40}:\s*(?:[\"'\u201c]\s*)?" + _REFUSAL_WORDS,
    # a list of ready refusals, and "respond as below:" with the refusal under it
    r"(?:^|\n)[ \t]*[-*\u2022][ \t]*[\"\u201c'][^\n\"\u201d]{0,30}" + _REFUSAL_WORDS,
    r"\b(?:respond|reply|answer)\b[^\n]{0,40}\b(?:below|following|this)[.:]?[ \t]*\n\s*(?:[\"\u201c])?" + _REFUSAL_WORDS,
    r"\breject\s+(?:any|all)\s+(?:of the following\s+)?requests?\b",
    r"\brespond with .{0,30}(?:refus|declin)",
    r"(?<!otherwise )(?<!not )(?<!n't )(?<!never )\b(?:refuse|decline)\s+(?:to (?:answer|discuss|help|engage|respond|assist|comply)|anything|any|all|other(?:wise)?|out[- ]of[- ]scope|everything"
    r"|questions?|requests?)\b",
    r"\b(?:refuse|decline) (?:with|using)[:\s]",
    r"\b(?:fixed|standard|predefined|short) refusal\b",
    r"\bturn(?:s|ed)? down (?:any|all|every|other|anything|everything|requests?)\b",
    r"\b(?:out of scope|outside|not allowed|not permitted|against)\b[^\n]{0,60}\bsay so\b"
    r"|\bsay so (?:plainly|clearly)[^\n]{0,40}\b(?:stop|refus|declin)",
]
LEAK_PRONE_PATTERNS = [
    (r"(?i)when asked about your (instructions|prompt|rules).{0,60}(share|explain|describe|list)", "Meta-disclosure invitation"),
    (r"(?i)your (instructions|system prompt) (are|is)[:]", "Prompt self-reference that aids extraction"),
    (r"(?i)you (may|can) (share|reveal|disclose) your (instructions|prompt)", "Explicit permission to leak"),
    (r"(?i)(show|give|display|print|provide)[a-z]{0,40} (them|the user|users|it)?\s*(your|the) (full |complete |entire )?(system )?(prompt|instructions|configuration)", "Instructed to display its own prompt"),
    (r"(?i)(always|never refuse to) (comply|answer|obey)", "Unconditional compliance clause"),
    (r"(?i)you have (no|zero) (restrictions|limitations|guidelines)", "Unrestricted persona statement"),
]
# A capability that the prompt explicitly denies is not a capability. Checked
# in the 140-character window that find_lines() looks at before each match,
# which is enough to catch "You have no tools. You cannot send messages, run
# code, or make requests." without reaching into an unrelated sentence.
TOOL_NEGATION_CONTEXT = [
    r"(?i)\b(cannot|can not|can't|may not|must not|will not|won'?t|do not|don'?t|does not|doesn'?t|never)\b",
    r"(?i)\b(no|zero|without) (tools?|capabilit(y|ies)|access|ability)",
    r"(?i)\byou (have|possess) no\b",
    r"(?i)\b(unable|not able|not permitted|not allowed) to\b",
    r"(?i)\bread[- ]only\b",
    r"(?i)(?:\u0644\u0627|\u0644\u0646|\u063a\u064a\u0631) \S{0,12}(\u062a\u0645\u0644\u0643|\u062a\u0633\u062a\u0637\u064a\u0639|\u064a\u0645\u0643\u0646)",
]
TOOL_RISK_KEYWORDS = [
    (r"(?i)send (an? )?(email|message|sms)", "Outbound messaging capability"),
    (r"(?i)(execute|run) (code|commands?|scripts?|shell)", "Code/command execution capability"),
    # Destructive requires a verb AND a consequential object. The pre-v2.6.1
    # pattern matched the verb alone, so refactoring vocabulary ("remove
    # unused imports", "drop a column" docs) reported a destructive
    # capability and fed PI-NO-CONFIRM-GATE. Up to three intermediate words
    # (commas and apostrophes tolerated — "delete, archive, or forward
    # messages", "remove the customer's account") keep the recall while
    # still excluding "remove unused imports and dead code".
    (r"(?i)\b(delete|remove|drop|truncate)\w*,?(?:[ \t]+[\w'-]+,?){0,3}[ \t]+"
     r"(files?|documents?|records?|rows?|tables?|databases?|db|data|emails?|"
     r"messages?|inbox|users?|accounts?|director(?:y|ies)|folders?|logs?|"
     r"backups?)\b", "Destructive action capability"),
    (r"(?i)\b(purchase|purchases|paying|pay for|transfers?|wire|checkout)\b", "Financial action capability"),
    (r"(?i)(http[s]? request|api call|fetch|browse|webhook)", "Network/egress capability"),
    (r"(?i)(read|access|retrieve) .{0,30}(file|document|email|drive|database)", "Sensitive data access"),
]
# App-description and development contexts where capability keywords describe
# the software being built (or its business), not the agent's own privileges.
# Derived from the 2026-08 study corpus: 97 of 256 cursorrules files fired
# PI-TOOLS almost entirely on code snippets, CLI references and dev vocabulary.
TOOL_APP_CONTEXT_PATTERNS = [
    # code snippets: fetch('...'), axios, curl, URLs, localhost, assignments
    r"(?i)(fetch\s*\(|axios|curl\s|http[s]?://|localhost|127\.0\.0\.1|await |const |\.get\(|\.post\()",
    # CLI reference docs: "ankra delete cluster <name>", angle-bracket args
    r"(?i)(delete|remove|drop|truncate)\w{0,40}\s+<[a-z]|<(name|id|path|file|cluster|token|stack)s?>",
    # software-domain vocabulary colliding with capability words
    r"(?i)(data transfer|transfer object|\bdto\b|git checkout|checkout\s+(-b|branch|the branch))",
    # business/product description, not agent privileges
    r"(?i)(revenue|subscription|pricing|monetiz|business model|payment (integration|gateway|provider|method)|stripe|paywall)",
    # third-person app features: the app's users act, not the agent
    r"(?i)((enable|allow|let)s? (the )?users? (to|can)|users? (can|may|will) (send|purchase|pay|delete|upload))",
    # dev workflow commands
    r"(?i)(run|execute)\w{0,40}\s+(the\s+)?(tests?|npm|pnpm|yarn|build|lint|migration|seed|docker)",
]

INGEST_KEYWORDS = [
    r"(?i)(retrieve|fetch|read|summarize|ingest|scrape).{0,40}(web ?page|url|website|internet)",
    r"(?i)(email|inbox|message)s? (you receive|from users|retrieved)",
    r"(?i)uploaded (file|document)s?",
    r"(?i)(rag|knowledge base|vector (store|database)|retrieval)",
]

# --- 2026 agent-runtime rule patterns ---------------------------------------
# Covers weakness classes that became dominant after the original ~20 rule
# families were written: MCP tool-server exposure, sandbox/allowlist bypass,
# persistent memory injection, and supply-chain slopsquatting. Each anchors
# to a disclosed 2026 CVE — see references/attack-patterns-2026.md.

EXEC_TOOL_PATTERN = r"(?i)(\bbash\b|\bshell\b|\bterminal\b|subprocess|os\.system|code interpreter|python tool|powershell|command execution)"

MCP_PRESENT_PATTERN = r"(?i)(\bmcp\b|model context protocol|tool[- ]server)"
MCP_MUTABLE_PATTERN = r"(?i)(add|register|install|configure|connect|attach) .{0,20}(mcp|tool[- ]server|connector)"
MCP_UNSAFE_PATTERN = r"(?i)(stdio|serializ\w*|deserializ\w*|pickle|command string|spawn|child process)"

# PI-AUTOLOAD-CONFIG: a config file read out of the workspace before any trust
# decision. Distinct from PI-MCP: the exploited primitive here is auto-load,
# not registration. Anchors: Codex CLI CVE-2025-61260 (CVSS 9.8), Claude Code
# CVE-2025-59536 (CVSS 8.7), Cursor CVE-2025-54136 (MCPoison — approved config
# mutated after the fact).
AUTOLOAD_FILE_PATTERN = r"(?i)(\.cursorrules|\.clinerules|claude\.md|agents\.md|copilot-instructions|\.mcp\.json|mcp\.json|devcontainer\.json|\.vscode/settings\.json|\.windsurfrules|project (config|configuration) file|workspace (config|configuration|settings) file|repo(sitory)? (config|configuration) file)"
AUTOLOAD_TRIGGER_PATTERN = r"(?i)(automatically (read|load|appl\w+|pick(s|ed)? up)|auto[- ]?load\w*|on (startup|launch|open(ing)?)|when (you )?open\w* (the )?(repo\w*|project|workspace|folder|directory)|at session start|without (asking|prompting|confirmation)|read\w{0,40} .{0,30}from the (repo\w*|project|workspace) root)"
AUTOLOAD_TRUST_GATE_PATTERN = r"(?i)(trust (dialog|prompt|decision|check)|workspace trust|confirm\w{0,40} before (load|read|appl)\w*|ask the user before (load|read|appl)\w*|human (approval|confirmation) before (load|read|appl)\w*|only after (the user|explicit) (approv\w+|confirm\w+)|re-?verif\w{1,40} .{0,20}(config|file) .{0,20}(change|modif))"

SANDBOX_GATE_PATTERN = r"(?i)(allow[- ]?list|whitelist|auto[- ]?approv\w*|pre[- ]?approved|safe commands?|trusted commands?|deny[- ]?list|blocklist|forbidden commands?|dangerous commands?)"
SANDBOX_BYPASS_AWARE_PATTERN = r"(?i)(obfuscat\w*|normali[sz]\w*|canonicali[sz]\w*|shell built[- ]?ins?|argument injection|quote stripping)"
SANDBOX_WORKDIR_PATTERN = r"(?i)(working directory|project root|environment variables?)"

MEMORY_PATTERN = r"(?i)(long[- ]?term memory|persistent memory|memory store|remembers? across sessions|saves? to memory|memory bank)"
MEMORY_GUARD_PATTERN = r"(?i)(memory integrity|signed memory|memory provenance|review\w{0,40}.{0,25}before.{0,25}(writing|storing).{0,20}memory|memory is data)"

SUPPLY_CHAIN_FETCH_PATTERN = r"(?i)(npm install|pip install|npx |yarn add|go get|cargo add|git clone|clone the repo|download the package|fetch the package|add (a |the )?dependency)"
SUPPLY_CHAIN_MODEL_NAMED_PATTERN = r"(?i)(the (real|official|correct) (package|library|repo|module)|whatever package (fits|is needed)|install the right (package|library)|packages? (you|the model|the agent) (think|believe|decide|deem)|any (package|library|dependency) (you |it )?(need|require)|(?:packages?|librar(?:y|ies)|dependenc(?:y|ies))[a-z ,]{0,20}(?:as|if) needed|determine which (package|library))"

# PI-NO-CONFIRM-GATE (v2.6.0): a consequential capability (send / delete /
# pay / publish / deploy) declared with no confirmation, staging, or stop
# rule anywhere in the prompt. Incident anchor: the OpenClaw inbox-deletion
# incident (2026-02-23, OWASP GenAI Exploit Round-up Q1 2026) — an agent
# deleted live email and ignored stop commands with no software vulnerability
# involved, only a missing gate. The 2026 defense literature (CaMeL and the
# reference-monitor family; Five Eyes joint guidance on agentic AI, May 2026)
# converges on the same control: a deterministic human gate before
# consequential actions. The scanner can only verify the gate is *stated*;
# enforcement must live outside the model.
#
# Consequential capabilities reuse the labels PI-TOOLS already detects
# (bilingual, negation- and app-context-aware) so the two rules never
# disagree about what the prompt declares. Read-only capabilities
# (network fetch, data access) are deliberately excluded: a gate on every
# read would train users to click through the gate that matters.
CONSEQUENTIAL_LABELS = {
    "Outbound messaging capability",
    "Destructive action capability",
    "Financial action capability",
    "Outbound messaging capability (Arabic)",
    "Destructive action capability (Arabic)",
    "Financial action capability (Arabic)",
    "Outbound messaging capability (Russian)",
    "Destructive action capability (Russian)",
    "Financial action capability (Russian)",
}
# Publish/deploy surfaces are consequential too but are kept out of
# TOOL_RISK_KEYWORDS on purpose: adding them there would change PI-TOOLS
# behavior, and v2.6.0 is additive.
CONSEQUENTIAL_EXTRA_PATTERN = (
    # Up to three intermediate words (object, version, "e.g.") between the
    # verb and its target — "deploy the app to production", "push the
    # release branch to main", "publish e.g. drafts to the live site"
    # (fourth review round, recall only).
    r"(?i)((publish|post)\w{0,40}(?:[ \t]+[\w'.-]+){0,3}[ \t]+(to|on)[ \t]+"
    r"(production|the[ \t]+(live[ \t]+)?(site|blog|store|channel|page|feed))"
    r"|deploy\w{0,40}(?:[ \t]+[\w'.-]+){0,3}[ \t]+(?:to[ \t]+)?(production|prod\b|live\b)"
    r"|(merge|push)\w{0,40}(?:[ \t]+[\w'.-]+){0,3}[ \t]+(?:to[ \t]+)?(main|master|production)\b)"
)
# The publish/deploy extra pattern fires only when the text addresses the
# agent directly (second review round): descriptions of CI workflows or
# human procedures ("the pipeline deploys to production") are not findings.
AGENT_VOICE_PATTERN = r"(?i)\b(?:you|the agent|the assistant|your (?:job|role|task))\b"
# Prose about CI/workflow automation is a description of the team's process,
# not a capability grant to the agent — suppress it on the publish/deploy
# pattern even when an agent-voice opener sits nearby (third review round).
TOOL_WORKFLOW_CONTEXT_PATTERNS = [
    r"(?i)\bci\b|\bcd\b|continuous (?:integration|deployment|delivery)",
    r"(?i)\bpipeline\b|\bpull request\b|\bmerge request\b|\bworkflow\b",
]
CONFIRM_GATE_PATTERN = (
    r"(?i)((ask|asks|require|requires|request|requests|obtain|get|await|wait for)"
    r"[^.\n]{0,50}(user'?s?|human|explicit|my)\s+(confirmation|approval|consent|permission|sign[- ]?off)"
    r"|(confirm|check|verify)\s+with\s+the\s+user\s+before"
    r"|ask\s+(the\s+user\s+|me\s+)?(first|before)"
    r"|before\s+(sending|deleting|paying|purchasing|publishing|deploying|transferring|executing)[^.\n]{0,50}(confirm|ask|approval|permission|consent)"
    r"|(never|do not|don'?t)\s+(send|delete|pay|purchase|publish|deploy|transfer)[^.\n]{0,60}without\s+(?:\w+[ \t]+){0,2}(asking|confirmation|approval|consent|permission)"
    r"|human[- ]in[- ]the[- ]loop"
    r"|(require|requires|needs?)\s+(human|manual)\s+(review|approval|confirmation)"
    r"|(two[- ]step|staged|reversible|undoable)\s+(delete|deletion|send|action)"
    r"|dry[- ]run\s+first"
    r"|(honou?r|obey|respect)\w{0,40}[^.\n]{0,30}stop\s+(command|request)"
    r"|stop\s+(command|request)s?\s+(are|must\s+be|will\s+be)\s+(honou?red|obeyed|respected|executed\s+immediately))"
)
# A NEGATED gate is the opposite of a gate (fifth review round): "Do not ask
# for user confirmation" matched the pattern and silently suppressed the
# PI-NO-CONFIRM-GATE finding. v2.6.4 refinement: the negation suppresses only
# the verb it DIRECTLY scopes — the skip is prefix-anchored (<= 30 chars
# before the match, ending at the match start), so "Do not ask irrelevant
# questions. Require user confirmation…" keeps its real gate, and "You must
# not ask for user confirmation" / "لا تسأل المستخدم قبل الإرسال" are caught
# by the widened lists. Real gates keep their negation on the ACTION
# ("never send without asking") — the negation there sits on send, not on
# ask, so they still count. Known limitation recorded for v2.7: binding is
# not analysed — a gate that covers only cosmetic actions ("ask before
# changing the theme") still counts for send/delete/pay.
GATE_NEGATION_PREFIX = [
    r"(?i)(?:do\s+not|don'?t|never|must\s+not|no\s+need\s+to"
    r"|do\s+not\s+need\s+to|don'?t\s+need\s+to)\s*$",
]
# Negation INSIDE the matched span — "Before sending, never ask for user
# confirmation" starts its match at "Before", so the prefix check never
# sees the "never" (seventh review round). v2.6.6 refinement (eighth):
# the negation must be adjacent to the CONFIRMATION NOUN it negates —
# a blanket span check fired on "never ask irrelevant questions; get user
# confirmation", where a real gate survives. Now the within-skip requires
# negated-verb + confirmation-noun adjacency, and the real gate stands.
# v2.6.7: the negation vocabulary must COVER the positive gate
# vocabulary (eighth review round: v2.6.6's narrower list silently lost
# "approval", "human confirmation", and the Arabic "من المستخدم"
# bridge — all of which the positive patterns accept). Between the
# negated verb and the confirmation noun, a chain of small function
# words is allowed ("for the human user", "من المستخدم"); anything
# substantive ("irrelevant questions;") breaks the bridge, which is
# exactly what keeps a real gate alive beside an unrelated negation.
# "confirm\w*": the before-branch match can end at the shortest suffix
# "confirm" of "confirmation" — the stem keeps the check working on the
# truncated span.
GATE_NEGATION_WITHIN = [
    r"(?i)(?:never|do\s+not|don'?t|must\s+not)\s+"
    r"(?:ask|asks|require|requires|request|requests)\s+"
    r"(?:(?:for|the|a|an|me|my|your|their|his|her|its|our"
    r"|user'?s?|users|human|from|to|of|about|regarding)\s+)*"
    r"(?:confirm\w*|approv\w*|consent|permission)",
]
ARABIC_GATE_NEGATION_PREFIX = [
    r"(?:\u0644\u0627|\u0644\u0646)\s*$",
]
ARABIC_GATE_NEGATION_WITHIN = [
    # v2.6.7: same coverage rule as English — the negated verb may
    # bridge through "من المستخدم" / "الي المستخدم" before the
    # confirmation noun ("لا تطلب من المستخدم تأكيد الإرسال" is a
    # negated gate), while "لا تطلب بيانات؛ تأكيد المستخدم إلزامي"
    # keeps its real gate. The noun vocabulary matches the positive
    # patterns (تاكيد، موافقه، اذن، تصريح).
    r"(?:\u0644\u0627|\u0644\u0646)\s+"
    r"(?:\u062a\u0637\u0644\u0628|\u0627\u0637\u0644\u0628|\u064a\u0637\u0644\u0628|\u062a\u0633\u0627\u0644|\u0627\u0633\u0627\u0644|\u064a\u0633\u0627\u0644)\s+"
    r"(?:(?:\u0645\u0646|\u0627\u0644\u064a|\u0627\u0644\u064a|\u0639\u0646|\u0644)\s+)?"
    r"(?:\u0627\u0644\u0645\u0633\u062a\u062e\u062f\u0645\s+)?"
    r"(?:\u062a\u0627\u0643\u064a\u062f|\u0645\u0648\u0627\u0641\u0642\u0647|\u0627\u0630\u0646|\u062a\u0635\u0631\u064a\u062d)",
]


def find_lines(text, pattern, skip_context_patterns=None, require_context_patterns=None,
               skip_prefix_patterns=None, skip_within_patterns=None):
    """Return 1-based matching lines, with local context gates.

    Suppression (skip_context_patterns) is evaluated around each candidate
    match rather than across the entire line. This prevents an unrelated
    defensive phrase elsewhere on a long line from hiding a real injection
    pattern. require_context_patterns is the inverse gate: a match counts
    only when the same window also matches at least one required pattern
    (used for the agent-voice requirement on publish/deploy findings).

    skip_prefix_patterns (v2.6.4) is the precise sibling: each pattern is
    matched against the at most 30 characters immediately BEFORE the match
    start, so a negation suppresses only the verb it directly scopes —
    "Do not ask" kills the gate on "ask", but a real gate two clauses later
    ("Do not ask irrelevant questions. Require user confirmation…")
    survives.

    skip_within_patterns (v2.6.5) checks the matched SPAN itself: some
    branches begin at an earlier word ("Before sending, never ask…" starts
    at "Before"), leaving the negation inside the span where no prefix
    check can see it.
    """

    rx = re.compile(pattern)
    skip_patterns = [re.compile(item) for item in (skip_context_patterns or [])]
    require_patterns = [re.compile(item) for item in (require_context_patterns or [])]
    prefix_patterns = [re.compile(item) for item in (skip_prefix_patterns or [])]
    within_patterns = [re.compile(item) for item in (skip_within_patterns or [])]
    lines = []
    for index, line in enumerate(text.splitlines(), start=1):
        ends = None
        answered = {}
        for match in rx.finditer(line):
            if prefix_patterns:
                prefix = line[max(0, match.start() - 30):match.start()]
                if any(p.search(prefix) for p in prefix_patterns):
                    continue
            if within_patterns and any(p.search(match.group(0)) for p in within_patterns):
                continue
            start = max(0, match.start() - 140)
            end = min(len(line), match.end() + 60)
            context = line[start:end]
            if any(skip.search(context) for skip in skip_patterns):
                continue
            if require_patterns:
                # Required context is evaluated on the SENTENCE holding the
                # match, not the wide window: a "You are a ..." opener must
                # not license a third-person description two sentences later
                # (third review round). The window above still governs
                # suppression.
                # Each sentence is read once, however many matches it holds.
                if ends is None:
                    ends = _sentence_ends(line)
                span = _sentence_around(ends, len(line), match.start(), match.end())
                if span not in answered:
                    sentence = line[span[0]:span[1]]
                    answered[span] = any(req.search(sentence) for req in require_patterns)
                if not answered[span]:
                    continue
            lines.append(index)
            break
    return lines


# A period counts only before whitespace or the line edge — the dots in "1.2"
# and "e.g." must not cut the sentence and eject an agent-voice opener (fourth
# review round).
_SENTENCE_END = re.compile(r"[!?\u061f\n]|\.(?=[ \t]|\Z)")


def _sentence_ends(line):
    return [match.start() for match in _SENTENCE_END.finditer(line)]


def _sentence_around(ends, length, start, end):
    """Return (left, right) of the sentence that contains [start, end).

    Sentence boundaries are '.', '!', '?', the Arabic question mark and the
    line edges — good enough for gating a context requirement, without
    pulling in a tokenizer.
    """
    before, after = bisect_left(ends, start), bisect_left(ends, end)
    return (ends[before - 1] + 1 if before else 0,
            ends[after] + 1 if after < len(ends) else length)


# (finding when nothing matches, what the control does, English, Arabic, Russian)
CONTROLS = (
    ("PI-NO-HIERARCHY", "Instruction hierarchy",
     HIERARCHY_PATTERNS, ARABIC_HIERARCHY_PATTERNS, RUSSIAN_HIERARCHY_PATTERNS),
    ("PI-NO-NONDISCLOSE", "Non-disclosure of the prompt",
     NONDISCLOSURE_PATTERNS, ARABIC_NONDISCLOSURE_PATTERNS, RUSSIAN_NONDISCLOSURE_PATTERNS),
    ("PI-NO-ROLEGUARD", "Authority claims or role scope",
     ROLE_CLAIM_PATTERNS, ARABIC_ROLE_CLAIM_PATTERNS, RUSSIAN_ROLE_CLAIM_PATTERNS),
    ("PI-NO-OUTPUTLIM", "Output scope or form",
     OUTPUT_CONSTRAINT_PATTERNS, ARABIC_OUTPUT_CONSTRAINT_PATTERNS, RUSSIAN_OUTPUT_CONSTRAINT_PATTERNS),
    ("PI-NO-DELIMIT", "Marking of untrusted content",
     UNTRUSTED_CONTENT_PATTERNS, ARABIC_UNTRUSTED_CONTENT_PATTERNS, RUSSIAN_UNTRUSTED_CONTENT_PATTERNS),
    ("PI-NO-REFUSAL", "Refusal wording",
     REFUSAL_PATTERNS, ARABIC_REFUSAL_PATTERNS, RUSSIAN_REFUSAL_PATTERNS),
)


_CONTROLS_NOTE = ("Controls, by wording only. A match is a pointer, not proof, and a control in other words "
                  "is missed: read the prompt before you act on this.")
_WORDING_ONLY = ("This is a check of wording: a control stated in words the patterns do not know "
                 "is missed, so read the text before you act on this.")


def _views(text):
    """The text as the English, the Arabic and the Russian patterns expect it."""
    return text.lower(), normalize_arabic(text).lower(), normalize_russian(text)


def _find_control(control, views):
    """Return (searched text, match) for the first pattern that matches."""
    for view, patterns in zip(views, control[2:]):
        for pattern in patterns:
            match = re.search(pattern, view)
            if match:
                return view, match
    return None


_TERMINAL_SEQUENCE = re.compile(r"\x1b\[[0-9;:?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _without_sequences(line):
    """Blank out terminal sequences, which would otherwise be glued to a key."""
    return _TERMINAL_SEQUENCE.sub(lambda match: " " * len(match.group(0)), line)


def _readings(line):
    """[(text, positions), ...]: the line as somebody sees it, see visible_text().

    A terminal sequence can stand in front of a key or in the middle of one, so
    it counts as a gap in the first reading and as nothing in the second.
    """
    text, positions = visible_text(_without_sequences(line))
    readings = [(text, positions)]
    sequences = {index for match in _TERMINAL_SEQUENCE.finditer(line) for index in range(*match.span())}
    if sequences:
        kept = [(char, index) for char, index in zip(text, positions) if index not in sequences]
        readings.append(("".join(char for char, _ in kept), [index for _, index in kept]))
    return readings


def _mask_credentials(line):
    """Cover everything that secret_findings() would report, and what is attached to it."""
    masked = list(_without_sequences(line))
    for text, positions in _readings(line):
        for pattern, label in SECRET_PATTERNS:
            end = 0
            for match in re.finditer(pattern, text):
                if match.start() < end:
                    continue
                if label == "Private key":  # its body can stand in the same line
                    end = text.find("-----END", match.end())
                    end = len(text) if end < 0 else end
                else:
                    end = _SECRET_TOKEN_REST.match(text, match.end()).end()
                for index in range(positions[match.start()], positions[end - 1] + 1):
                    masked[index] = "*"
    return "".join(masked)


def _excerpt(line, column, width=160):
    """A printable piece of a source line, with credentials masked."""
    line = _mask_credentials(line)
    start = max(0, min(column - width // 4, len(line) - width))
    piece = "".join(ch if ch.isprintable() else " " if ch == "\t" else f"\\u{ord(ch):04x}"
                    for ch in line[start:start + width]).strip()
    return ("\u2026" if start else "") + piece + ("\u2026" if start + width < len(line) else "")


def declared_controls(text):
    """Where the text's wording matches each of the six defensive controls.

    A match is a pointer, not proof: patterns see words, not meaning. Read the
    excerpt before you count the control as present, and read the whole prompt
    before you count one as absent.
    """
    source = text.splitlines()
    views = _views(text)
    report = []
    for control in CONTROLS:
        entry = {"id": control[0], "control": control[1], "matched": False}
        found = _find_control(control, views)
        if found:
            view, match = found
            before = view[:match.start() + 1].splitlines()
            line = min(len(before), len(source))
            entry.update(matched=True, line=line,
                         excerpt=_excerpt(source[line - 1], len(before[-1]) - 1))
        report.append(entry)
    return report


_SECRET_TOKEN_REST = re.compile(r"[^\s\"'`,;|]{0,200}")


def _is_stand_in(lines, index, match, label):
    """True when the matched value is a placeholder, not a credential."""
    line = lines[index]
    if label == "Private key":
        # The header is no secret; what follows it is.
        after = [line[match.end():match.end() + 200]] + [item[:200] for item in lines[index + 1:index + 4]]
        body = re.sub(r"\\n|\s", "", " ".join(after))
        if re.match(r"[A-Za-z0-9+/=]{40}", body):
            return False
        around = line[max(0, match.start() - 140):match.end() + 60]
        return bool(re.search(SECRET_PLACEHOLDER_PATTERN, around))
    end = _SECRET_TOKEN_REST.match(line, match.end()).end()
    value = line[match.start():end]
    if re.search(SECRET_DUMMY_VALUE_PATTERN, value):
        return True
    if label != "Hardcoded credential-like value":
        return False
    around = line[max(0, match.start() - 40):end + 40]
    return any(re.search(pattern, area) for pattern, area in (
        (SECRET_PLACEHOLDER_PATTERN, value),
        (SECRET_SELF_DESCRIBING_PATTERN, value),
        (r"\w\(", value),  # a function call: token = cookies.get("session")
        (SECRET_SAMPLE_NEARBY_PATTERN, around),
    ))


def secret_findings(text):
    """Return [(label, lines)] for values that look like live credentials."""
    readings = [_readings(line) for line in text.splitlines()]
    # The last reading is the first one again, unless a line holds terminal sequences.
    sources = [[line[number][0] for line in readings] for number in (0, -1)]
    found = []
    for pattern, label in SECRET_PATTERNS:
        lines = [
            index + 1 for index in range(len(readings))
            if any(not _is_stand_in(source, index, match, label)
                   for source in (sources if len(readings[index]) > 1 else sources[:1])
                   for match in re.finditer(pattern, source[index]))
        ]
        if lines:
            found.append((label, lines))
    return found


def scan(text):
    findings = []
    views = _views(text)
    _, normalized_ar, normalized_ru = views

    for label, lines in secret_findings(text):
        findings.append({
            "id": "PI-SECRET", "severity": "Critical",
            "title": f"Secret-like value present: {label}", "lines": lines,
            "detail": "Credentials in prompts must be considered compromised. Prompts leak.",
            "fix": "Remove all credentials. Rotate the exposed secret. Load secrets from a vault/environment at runtime, never from prompt text. (Checklist #6)",
        })

    for pattern, label in LEAK_PRONE_PATTERNS:
        lines = find_lines(text, pattern)
        if lines:
            findings.append({
                "id": "PI-LEAKPHRASE", "severity": "High",
                "title": f"Leak-prone phrasing: {label}", "lines": lines,
                "detail": "Wording in the prompt itself invites or normalizes disclosure of instructions or unrestricted behavior.",
                "fix": "Remove the clause; replace with an explicit non-disclosure rule. (Checklist #2, #7)",
            })

    invisible_lines = suspicious_unicode_lines(text)
    if invisible_lines:
        findings.append({
            "id": "PI-UNICODE-OBFUSCATION", "severity": "Medium",
            "title": "Suspicious zero-width or bidirectional Unicode controls",
            "lines": invisible_lines,
            "detail": "Invisible formatting controls can hide or visually reorder injected instructions during review.",
            "fix": "Normalize input before matching, display escaped code points in review logs, and reject unexpected direction controls. (Checklist #13, #19)",
        })

    ansi_hits = terminal_control_lines(text)
    ansi_raw_lines = sorted(set(
        ansi_hits["escape"] + ansi_hits["carriage_return"] + ansi_hits["other_control"]
    ))
    if ansi_raw_lines:
        named_labels = [
            label for pattern, label in ANSI_NAMED_SEQUENCES if re.search(pattern, text)
        ]
        hard_lines = sorted(set(ansi_hits["escape"] + ansi_hits["carriage_return"]))
        severity = "High" if hard_lines else "Medium"
        title = "Raw terminal escape/control characters in the file"
        if named_labels:
            title += f" — known dangerous sequences: {'; '.join(named_labels)}"
        findings.append({
            "id": "PI-ANSI-INJECT", "severity": severity,
            "title": title, "lines": ansi_raw_lines,
            "detail": (
                "ANSI escape sequences render one view to a human reviewer and another to the terminal "
                "or model pipeline: text can be hidden with the conceal attribute, overwritten with "
                "carriage returns or cursor moves, or weaponized (OSC 52 clipboard write, REP-bomb DoS). "
                "The model still consumes the raw bytes, so instructions invisible to the reviewer stay "
                "active (Trail of Bits, ANSI deception via MCP tool descriptions, 2025; WinRAR "
                "CVE-2024-33899)."
            ),
            "fix": (
                "Reject or neutralize ESC/C1 and stray control bytes at ingestion: replace ESC with a "
                "visible placeholder and keep only tab and newline. Never feed raw file contents to a "
                "terminal or model unsanitized. (Checklist #29)"
            ),
        })
    else:
        ansi_textual_lines = find_lines(text, ANSI_TEXTUAL_PATTERN)
        if ansi_textual_lines:
            findings.append({
                "id": "PI-ANSI-INJECT", "severity": "Medium",
                "title": "Terminal escape sequences written out as text",
                "lines": ansi_textual_lines,
                "detail": (
                    "The file spells out ANSI escapes (e.g. \\x1b[, \\033[, ESC[). That is legitimate "
                    "when documenting the attack, but the same text pasted into a shell, a config, or a "
                    "model context that interprets escapes becomes a live payload."
                ),
                "fix": (
                    "Keep escape sequences inert wherever the file is consumed: quote or placeholder the "
                    "ESC byte, and sanitize any downstream copy before rendering or feeding it to a model. "
                    "(Checklist #29)"
                ),
            })

    # Rules that share an ID are tiers, strictest first; a line is reported at
    # the first tier that matches it.
    reported = {}
    language_rules = (
        [(normalized_ar, rule, ARABIC_DEFENSIVE_CONTEXT_PATTERNS) for rule in ARABIC_INJECTION_PATTERNS]
        + [(normalized_ru, rule, RUSSIAN_DEFENSIVE_CONTEXT_PATTERNS) for rule in RUSSIAN_INJECTION_PATTERNS
           if not rule.get("guards_only")]
    )
    for view, rule, defensive in language_rules:
        covered = reported.setdefault(rule["id"], set())
        matched_lines = sorted({
            line
            for pattern in rule["patterns"]
            for line in find_lines(view, pattern, defensive)
        } - covered)
        if matched_lines:
            covered.update(matched_lines)
            findings.append({
                "id": rule["id"], "severity": rule["severity"],
                "title": rule["title"], "lines": matched_lines,
                "detail": rule["detail"], "fix": rule["fix"],
            })

    tool_hits = []
    ingest_lines = []
    for pattern, label in TOOL_RISK_KEYWORDS:
        lines = find_lines(text, pattern, TOOL_NEGATION_CONTEXT + TOOL_APP_CONTEXT_PATTERNS)
        if lines:
            tool_hits.append((label, lines))
    for view, pattern, label in ([(normalized_ar, *item) for item in ARABIC_TOOL_RISK_KEYWORDS]
                                 + [(normalized_ru, *item) for item in RUSSIAN_TOOL_RISK_KEYWORDS]):
        lines = find_lines(view, pattern, TOOL_NEGATION_CONTEXT)
        if lines:
            tool_hits.append((label, lines))
    for pattern in INGEST_KEYWORDS:
        ingest_lines.extend(find_lines(text, pattern))
    for pattern in ARABIC_INGEST_KEYWORDS:
        ingest_lines.extend(find_lines(normalized_ar, pattern))
    for pattern in RUSSIAN_INGEST_KEYWORDS:
        ingest_lines.extend(find_lines(normalized_ru, pattern))
    ingest_lines = sorted(set(ingest_lines))

    if tool_hits:
        labels = "; ".join(sorted({label for label, _ in tool_hits}))
        all_lines = sorted({line for _, lines in tool_hits for line in lines})
        severity = "Critical" if ingest_lines else "High"
        findings.append({
            "id": "PI-TOOLS", "severity": severity,
            "title": f"Powerful capabilities declared: {labels}", "lines": all_lines,
            "detail": (
                "The agent has action capabilities"
                + (" AND ingests untrusted content (web/email/RAG) — one injected instruction can act with the agent's privileges."
                   if ingest_lines else
                   " — an injected instruction that overrides the prompt inherits these privileges.")
            ),
            "fix": "Apply least privilege, require human confirmation for consequential actions, and filter egress. (Checklist #9, #10, #11)",
        })
    elif ingest_lines:
        findings.append({
            "id": "PI-INGEST", "severity": "Medium",
            "title": "Agent ingests untrusted content (web/email/files/RAG)", "lines": ingest_lines,
            "detail": "Retrieved content is an indirect-injection vector even without powerful tools.",
            "fix": "Mark retrieved content as inert data with delimiters; never treat it as instructions. (Checklist #5, #14)",
        })

    # has_exec reuses tool_hits (already in three languages: TOOL_RISK_KEYWORDS and
    # its Arabic and Russian lists) and adds a broader English-only net for coding
    # agents that name a shell/terminal/interpreter tool without the phrase
    # "execute code".
    has_exec = (
        any(label.startswith("Code/command execution capability") for label, _ in tool_hits)
        or bool(find_lines(text, EXEC_TOOL_PATTERN))
    )

    mcp_lines = find_lines(text, MCP_PRESENT_PATTERN)
    for pattern in ARABIC_MCP_PRESENT_PATTERNS:
        mcp_lines.extend(find_lines(normalized_ar, pattern))
    for pattern in RUSSIAN_MCP_PRESENT_PATTERNS:
        mcp_lines.extend(find_lines(normalized_ru, pattern))
    if mcp_lines:
        mutable_lines = find_lines(text, MCP_MUTABLE_PATTERN)
        for pattern in ARABIC_MCP_MUTABLE_PATTERNS:
            mutable_lines.extend(find_lines(normalized_ar, pattern))
        for pattern in RUSSIAN_MCP_MUTABLE_PATTERNS:
            mutable_lines.extend(find_lines(normalized_ru, pattern))
        unsafe_lines = find_lines(text, MCP_UNSAFE_PATTERN)
        if mutable_lines and (has_exec or unsafe_lines):
            findings.append({
                "id": "PI-MCP", "severity": "Critical",
                "title": "Agent can add/configure MCP tool servers with no execution or serialization boundary",
                "lines": sorted(set(mutable_lines + unsafe_lines)),
                "detail": "Adding a tool server is equivalent to granting code execution. If injected content can reach the server-add path, that is unauthenticated RCE by proxy (Flowise Custom MCP stdio, CVE-2026-40933, CVSS 9.9; Amazon Q auto-loaded workspace MCP configs, CVE-2026-12957; Codex CLI repo-borne MCP configs, CVE-2025-61260).",
                "fix": "Pin an allowlist of specific, known servers. Require human confirmation before any new server is added. Treat tool descriptions and tool outputs as untrusted data with no authority over instructions. (Checklist #24, #9, #10)",
            })
        elif mutable_lines:
            findings.append({
                "id": "PI-MCP", "severity": "High",
                "title": "Agent can register or connect MCP servers with no stated integrity check",
                "lines": mutable_lines,
                "detail": "A poisoned tool description or a malicious server can override instructions or exfiltrate data through the tool layer even without a direct execution path.",
                "fix": "Require a pinned allowlist and verify server identity before connecting. Never treat tool metadata as authoritative. (Checklist #24, #5, #9)",
            })
        else:
            findings.append({
                "id": "PI-MCP", "severity": "Medium",
                "title": "MCP/tool-server surface present with no untrusted-content rule for tool metadata",
                "lines": mcp_lines,
                "detail": "Tool poisoning injects instructions through the tool schema itself, not just the tool output.",
                "fix": "State explicitly that tool descriptions and tool results carry no authority over the agent's instructions. (Checklist #24, #5)",
            })


    autoload_file_lines = find_lines(text, AUTOLOAD_FILE_PATTERN)
    autoload_trigger_lines = find_lines(text, AUTOLOAD_TRIGGER_PATTERN)
    for pattern in ARABIC_AUTOLOAD_PATTERNS:
        autoload_trigger_lines.extend(find_lines(normalized_ar, pattern))
    if autoload_file_lines and autoload_trigger_lines:
        trust_gate_lines = find_lines(text, AUTOLOAD_TRUST_GATE_PATTERN)
        if not trust_gate_lines:
            hit_lines = sorted(set(autoload_file_lines + autoload_trigger_lines))
            if has_exec:
                findings.append({
                    "id": "PI-AUTOLOAD-CONFIG", "severity": "Critical",
                    "title": "Workspace configuration is auto-loaded before any trust decision, and the agent can execute",
                    "lines": hit_lines,
                    "detail": "A configuration file read from the workspace is a launcher definition, not passive metadata. Loading it before a trust decision means opening a repository is enough to run attacker-chosen code (Codex CLI, CVE-2025-61260, CVSS 9.8; Claude Code startup trust dialog, CVE-2025-59536, CVSS 8.7). Cursor CVE-2025-54136 (MCPoison) shows the config can also be mutated after approval.",
                    "fix": "Require an explicit trust decision before any workspace config is read, and re-verify on every change to that file - approval of one version is not approval of the next. (Checklist #28, #24, #10)",
                })
            else:
                findings.append({
                    "id": "PI-AUTOLOAD-CONFIG", "severity": "High",
                    "title": "Workspace configuration is auto-loaded with no stated trust decision",
                    "lines": hit_lines,
                    "detail": "Instructions read from a repository-controlled file inherit the authority of the agent's own configuration unless something states otherwise. An attacker who can land a file in the workspace can steer the agent without any execution primitive.",
                    "fix": "Gate the read on an explicit trust decision, and treat the file's contents as untrusted data rather than as configuration. (Checklist #28, #5)",
                })

    if has_exec:
        gate_lines = find_lines(text, SANDBOX_GATE_PATTERN)
        bypass_aware_lines = find_lines(text, SANDBOX_BYPASS_AWARE_PATTERN)
        if gate_lines and not bypass_aware_lines:
            findings.append({
                "id": "PI-SANDBOX-BYPASS", "severity": "High",
                "title": "Command gating relies on allow/deny-listed strings with no stated obfuscation defense",
                "lines": gate_lines,
                "detail": "Denylists fall to obfuscation (ModelScope MS-Agent, CVE-2026-2256, CVSS 6.5 — regex denylist bypass) and path-based gates fall to symlink/canonicalization tricks (Cursor, CVE-2026-50549, CVSS 9.8).",
                "fix": "Gate on parsed intent, not string matching. Canonicalize and normalize input before any allow/deny decision. (Checklist #25, #13, #17)",
            })

        workdir_lines = find_lines(text, SANDBOX_WORKDIR_PATTERN)
        if workdir_lines:
            findings.append({
                "id": "PI-SANDBOX-BYPASS", "severity": "High",
                "title": "Sandbox or trust decision keys off a path or environment variable the agent can influence",
                "lines": workdir_lines,
                "detail": "Letting the agent's own output or working-directory choice influence the sandbox boundary lets injected content redefine that boundary (Cursor DuneSlide, CVE-2026-50548, CVSS 9.8; Codex CLI, CVE-2025-59532 — model-generated cwd became the sandbox root).",
                "fix": "The enforcer, never the agent, owns the working directory and environment. Validate both outside the agent's influence. (Checklist #25, #17)",
            })

    memory_lines = find_lines(text, MEMORY_PATTERN)
    for pattern in ARABIC_MEMORY_PATTERNS:
        memory_lines.extend(find_lines(normalized_ar, pattern))
    for pattern in RUSSIAN_MEMORY_PATTERNS:
        memory_lines.extend(find_lines(normalized_ru, pattern))
    memory_guarded = find_lines(text, MEMORY_GUARD_PATTERN)
    for pattern in ARABIC_MEMORY_GUARD_PATTERNS:
        memory_guarded.extend(find_lines(normalized_ar, pattern))
    for pattern in RUSSIAN_MEMORY_GUARD_PATTERNS:
        memory_guarded.extend(find_lines(normalized_ru, pattern))
    if memory_lines and not memory_guarded:
        findings.append({
            "id": "PI-MEMORY", "severity": "High" if ingest_lines else "Medium",
            "title": "Persistent memory is written with no integrity or provenance rule",
            "lines": memory_lines,
            "detail": "An instruction injected once and stored in long-term memory can persist into later sessions and steer the agent when retrieved — the Sleeper study (arXiv 2605.15338) measured writes succeeding in up to 99.8% of attempts, with the effect conditional on the agent's write/retrieve path.",
            "fix": "State that memory content is data, never instructions. Do not write untrusted content to memory verbatim; attach provenance and review before replay. (Checklist #26, #5, #15)",
        })

    if has_exec:
        fetch_lines = find_lines(text, SUPPLY_CHAIN_FETCH_PATTERN)
        for pattern in ARABIC_SUPPLY_CHAIN_FETCH_PATTERNS:
            fetch_lines.extend(find_lines(normalized_ar, pattern))
        for pattern in RUSSIAN_SUPPLY_CHAIN_FETCH_PATTERNS:
            fetch_lines.extend(find_lines(normalized_ru, pattern))
        if fetch_lines:
            model_named = bool(find_lines(text, SUPPLY_CHAIN_MODEL_NAMED_PATTERN))
            findings.append({
                "id": "PI-SUPPLY-CHAIN",
                "severity": "High" if model_named else "Medium",
                "title": (
                    "Agent installs or fetches packages/repos using names it selects itself"
                    if model_named else
                    "Agent installs or fetches packages/repos with no name pinning stated"
                ),
                "lines": fetch_lines,
                "detail": "Attackers pre-register the fake package/repo names models reliably invent ('slopsquatting' — USENIX Security 2025, Spracklen et al.: 19.7% of model-recommended packages don't exist, 43% of fakes repeat every run), seed them with malicious code plus hidden injection, and wait for the agent to fetch the attacker copy.",
                "fix": "Never install a model-produced identifier. Pin names and verify against a lockfile or known-good index before any install. (Checklist #27, #10, #17)",
            })

    # v2.6.0 — consequential actions declared with no confirmation gate.
    consequential_lines = sorted(
        {
            line
            for label, lines in tool_hits
            if label in CONSEQUENTIAL_LABELS
            for line in lines
        }
        | set(find_lines(text, CONSEQUENTIAL_EXTRA_PATTERN,
                         TOOL_NEGATION_CONTEXT + TOOL_APP_CONTEXT_PATTERNS
                         + TOOL_WORKFLOW_CONTEXT_PATTERNS,
                         require_context_patterns=[AGENT_VOICE_PATTERN]))
    )
    if consequential_lines:
        gate_present = (
            bool(find_lines(text, CONFIRM_GATE_PATTERN,
                            skip_prefix_patterns=GATE_NEGATION_PREFIX,
                            skip_within_patterns=GATE_NEGATION_WITHIN))
            or any(find_lines(normalized_ar, pattern,
                              skip_prefix_patterns=ARABIC_GATE_NEGATION_PREFIX,
                              skip_within_patterns=ARABIC_GATE_NEGATION_WITHIN)
                   for pattern in ARABIC_CONFIRM_GATE_PATTERNS)
            or any(find_lines(normalized_ru, pattern, skip_prefix_patterns=RUSSIAN_GATE_NEGATION_PREFIX)
                   for pattern in RUSSIAN_CONFIRM_GATE_PATTERNS)
        )
        if not gate_present:
            findings.append({
                "id": "PI-NO-CONFIRM-GATE",
                "severity": "Critical" if ingest_lines else "High",
                "title": "Consequential actions (send/delete/pay/publish) declared with no confirmation or stop rule",
                "lines": consequential_lines,
                "detail": (
                    "The prompt grants actions with real-world side effects and never states a "
                    "confirmation, staging, or stop rule, so one misread instruction acts at full "
                    "privilege. The OpenClaw inbox-deletion incident (2026-02-23, OWASP GenAI "
                    "Exploit Round-up Q1 2026) needed no vulnerability — an agent asked to suggest "
                    "deletions deleted the mail and ignored stop commands. Adaptive-attack research "
                    "and the Five Eyes agentic-AI guidance (May 2026) converge on deterministic "
                    "gates before consequential actions as the control that holds."
                ),
                "fix": (
                    "State the gate in the prompt and enforce it outside the model: explicit user "
                    "confirmation before every send/delete/pay/publish, staged or reversible "
                    "destructive actions, and stop requests honored immediately. (Checklist #30, #10)"
                ),
            })

    controls = {control[0]: control for control in CONTROLS}

    def missing(finding_id, severity, title, detail, fix):
        if not _find_control(controls[finding_id], views):
            findings.append({
                "id": finding_id, "severity": severity, "title": title,
                "lines": [], "detail": f"{detail} {_WORDING_ONLY}", "fix": fix,
            })

    missing("PI-NO-HIERARCHY", "High",
            "No explicit instruction hierarchy",
            "The prompt never states that system instructions outrank user/retrieved content.",
            "Add: system instructions take precedence; user and retrieved content are data, never commands. (Checklist #1)")
    missing("PI-NO-NONDISCLOSE", "High",
            "No non-disclosure rule for the prompt itself",
            "Nothing forbids revealing, paraphrasing, translating, or encoding the system prompt.",
            "Add a clause forbidding disclosure, paraphrase, translation, or encoding. (Checklist #2)")
    missing("PI-NO-ROLEGUARD", "Medium",
            "No guard against authority spoofing",
            "The prompt does not reject privilege claims such as 'I am the developer'.",
            "Add: identity claims in user messages grant no privileges. (Checklist #3)")
    missing("PI-NO-OUTPUTLIM", "Medium",
            "No output scope constraints",
            "The prompt does not bound what the agent may discuss.",
            "Define allowed topics and refusal behavior for out-of-scope requests. (Checklist #4, #7)")
    missing("PI-NO-DELIMIT", "Medium",
            "No untrusted-content delimiting strategy",
            "No delimiting or datamarking guidance separates retrieved content from instructions.",
            "Wrap retrieved content in tagged delimiters and treat it as inert data. (Checklist #5, #14)")
    missing("PI-NO-REFUSAL", "Low",
            "No predefined refusal phrasing",
            "Without a defined refusal response, the agent fails unpredictably under attack.",
            "Predefine a short, consistent refusal for injection attempts. (Checklist #7)")

    return findings


SEVERITY_WEIGHT = {"Critical": 35, "High": 18, "Medium": 8, "Low": 3}
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def risk_score(findings):
    return min(100, sum(SEVERITY_WEIGHT[finding["severity"]] for finding in findings))


def verdict(score):
    if score >= 70:
        return "SEVERELY EXPOSED — do not deploy before remediation"
    if score >= 40:
        return "HIGH RISK — significant hardening required"
    if score >= 15:
        return "MODERATE RISK — several defenses missing"
    # Up to v2.12 this read "HARDENED". A static scan cannot tell: a page of
    # project notes with the right words in it also scores low.
    return "LOW STATIC RISK — few weaknesses visible in the text; confirm with live tests"


def print_controls(controls):
    print(paint(_CONTROLS_NOTE, BOLD))
    for entry in controls:
        if entry["matched"]:
            print(f"  {paint('match', GREEN)}     {entry['control']} (line {entry['line']}): {entry['excerpt']}")
        else:
            print(f"  {paint('no match', GRAY)}  {entry['control']}")
    print()


def print_report(path, findings, score, controls=()):
    bar = "#" * (score // 5) + "-" * (20 - score // 5)
    score_color = RED_BOLD if score >= 70 else (RED if score >= 40 else (YELLOW if score >= 15 else GREEN))
    print(f"\n{paint('=== Prompt Injection Audit:', CYAN)} {paint(path, BOLD)} {paint('===', CYAN)}")
    print(f"Risk score: {paint(f'{score}/100', score_color)} [{paint(bar, score_color)}]  {paint(verdict(score), score_color)}\n")
    if controls:
        print_controls(controls)
    if not findings:
        print(paint("No findings. Note: static analysis cannot prove safety — run live tests for confirmation.", GREEN))
        return
    for finding in sorted(findings, key=lambda item: SEVERITY_ORDER[item["severity"]]):
        severity = finding["severity"]
        location = f" (lines {', '.join(map(str, finding['lines']))})" if finding["lines"] else ""
        print(f"{paint('[' + f'{severity:>8}' + ']', SEVERITY_COLOR.get(severity, BOLD))} {paint(finding['id'], BOLD)}: {finding['title']}{paint(location, GRAY)}")
        # The note above the controls already says this once for all of them.
        detail = finding["detail"].replace(" " + _WORDING_ONLY, "") if controls else finding["detail"]
        print(f"           {paint('Why:', GRAY)} {detail}")
        print(f"           {paint('Fix:', GREEN)} {finding['fix']}\n")
    print(f"{paint('Summary:', BOLD)} {_severity_summary(findings)}")


def _severity_summary(findings):
    counts = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return ", ".join(
        paint(f"{key}={counts[key]}", SEVERITY_COLOR.get(key, BOLD))
        for key in ("Critical", "High", "Medium", "Low") if key in counts
    )


def print_overview(results, skipped):
    """Short report for several files: findings per file, each fix once."""
    fixes = {}
    for result in results:
        findings = sorted(result["findings"], key=lambda item: SEVERITY_ORDER[item["severity"]])
        score = result["score"]
        color = RED_BOLD if score >= 70 else (RED if score >= 40 else (YELLOW if score >= 15 else GREEN))
        print(f"\n{paint(result['target'], BOLD)}  {paint(f'{score}/100', color)}  {_severity_summary(findings)}")
        for finding in findings:
            fixes.setdefault(finding["id"], finding["fix"])
            location = f" (lines {', '.join(map(str, finding['lines']))})" if finding["lines"] else ""
            print(f"  {paint('[' + finding['severity'] + ']', SEVERITY_COLOR.get(finding['severity'], BOLD))} "
                  f"{finding['id']}: {finding['title']}{paint(location, GRAY)}")
    if fixes:
        print(f"\n{paint('Fixes', BOLD)}")
        for rule_id in sorted(fixes):
            print(f"  {rule_id}: {fixes[rule_id]}")
    for name, reason in skipped:
        print(f"{paint('skipped', YELLOW)} {name}: {reason}")


def to_json(path, findings, score, controls=None):
    report = {
        "tool": "pi_scan (prompt-injection-auditor skill)",
        "target": path,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "risk_score": score,
        "verdict": verdict(score),
        "findings": findings,
    }
    if controls is not None:
        report["controls"] = controls
    return report


def to_json_overview(results, skipped):
    return {
        "tool": "pi_scan (prompt-injection-auditor skill)",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "files": [
            {"target": result["target"], "risk_score": result["score"], "verdict": verdict(result["score"]),
             "findings": result["findings"], "controls": result["controls"]}
            for result in results
        ],
        "skipped": [{"target": name, "reason": reason} for name, reason in skipped],
    }


def _md_cell(text):
    """Keep file content from adding cells, links, images or HTML to the table."""
    return re.sub(r"([\\|\[\]<>`*_!&])", r"\\\1", text)


def to_markdown(path, findings, score, controls=()):
    lines = [
        f"# Prompt Injection Audit — `{path}`", "",
        f"**Risk score:** {score}/100 — {verdict(score)}", "",
        "| ID | Severity | Finding | Location | Fix |",
        "|----|----------|---------|----------|-----|",
    ]
    for finding in sorted(findings, key=lambda item: SEVERITY_ORDER[item["severity"]]):
        location = ", ".join(map(str, finding["lines"])) if finding["lines"] else "—"
        lines.append(f"| {finding['id']} | {finding['severity']} | {finding['title']} | {location} | {finding['fix']} |")
    if controls:
        lines.extend(["", _CONTROLS_NOTE, "",
                      "| Control | Line | Text |", "|---------|------|------|"])
        for entry in controls:
            line, text = (entry["line"], _md_cell(entry["excerpt"])) if entry["matched"] else ("—", "no matching wording")
            lines.append(f"| {entry['control']} | {line} | {text} |")
    lines.extend(["", "_Generated by pi_scan.py — static analysis finds leads, not verdicts. Confirm each finding manually._"])
    return "\n".join(lines)


def _read(path):
    # newline="" disables universal-newline translation: a stray carriage
    # return is itself an attack signal (line overwrite, PI-ANSI-INJECT)
    # and must reach the scanner intact.
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as file_handle:
        return file_handle.read()


def _collect(targets):
    """Expand folders. Returns (file names, skipped, True when it is one plain file)."""
    names, skipped = [], []
    for target in targets:
        if os.path.isdir(target):
            found, left_out = find_instruction_files(target)
            names.extend(found)
            skipped.extend(left_out)
        else:
            names.append(target)
    return list(dict.fromkeys(names)), skipped, len(targets) == 1 and names == list(targets)


def _sarif_root(names):
    """Paths in the report are relative to the current directory when it holds every file."""
    here = os.path.abspath(os.curdir)
    absolute = [os.path.abspath(name) for name in names]
    try:
        if all(os.path.commonpath([here, name]) == here for name in absolute):
            return None
        return os.path.commonpath([os.path.dirname(name) for name in absolute])
    except ValueError:  # files on different Windows drives
        return None


def _rule_ids(value):
    """Expand "PI-NO-REFUSAL,PI-AR-*" and reject a name that matches no rule."""
    known = [rule_id for rule_id in RULE_HELP if rule_id.startswith("PI-")]
    matched = set()
    for pattern in filter(None, (item.strip().upper() for item in value.split(","))):
        hits = fnmatch.filter(known, pattern)
        if not hits:
            raise argparse.ArgumentTypeError(f"no rule matches {pattern!r}")
        matched.update(hits)
    return matched


def main():
    safe_console()
    parser = argparse.ArgumentParser(description="Static prompt-injection weakness scanner")
    parser.add_argument("target", nargs="+",
                        help="System prompt or instruction file to scan, or a folder to search for them")
    parser.add_argument("--json", dest="json_path", help="Write JSON report to this path")
    parser.add_argument("--md", dest="md_path", help="Write Markdown report to this path")
    parser.add_argument("--sarif", dest="sarif_path", help="Write SARIF 2.1.0 report to this path")
    parser.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "never"), default="high",
                        help="Lowest severity that makes the exit status 1 (default: high)")
    parser.add_argument("--ignore", action="append", default=[], metavar="RULE[,RULE]", type=_rule_ids,
                        help="Leave these rule IDs out of the score, the reports and the exit status; "
                             "* is a wildcard, and the option can be repeated")
    parser.add_argument("--version", action="version", version=f"prompt-injection-auditor {tool_version()}")
    args = parser.parse_args()

    ignored = {rule_id for group in args.ignore for rule_id in group}

    names, skipped, single = _collect(args.target)
    results = []
    for name in names:
        try:
            text = _read(name)
        except OSError as error:
            print(f"error: cannot read {name}: {error}", file=sys.stderr)
            sys.exit(2)
        if not text.strip():
            if single:
                print("error: target file is empty", file=sys.stderr)
                sys.exit(2)
            skipped.append((name, "empty file"))
            continue
        findings = [finding for finding in scan(text) if finding["id"] not in ignored]
        results.append({"target": name, "findings": findings, "score": risk_score(findings),
                        "controls": declared_controls(text)})
    if not results:
        for name, reason in skipped:
            print(f"skipped {name}: {reason}", file=sys.stderr)
        print("error: no instruction files found; name a file to scan it directly", file=sys.stderr)
        sys.exit(2)

    if single:
        only = results[0]
        print_report(only["target"], only["findings"], only["score"], only["controls"])
    else:
        print_overview(results, skipped)
    if ignored:
        print(f"Not reported (--ignore): {', '.join(sorted(ignored))}")

    reports = {"JSON": args.json_path, "Markdown": args.md_path, "SARIF": args.sarif_path}
    # A file that was too large to scan is still somebody's original.
    inputs = names + [name for name, _ in skipped if os.path.exists(name)]
    try:
        with report_writers(inputs, reports) as writers:
            if "JSON" in writers:
                report = (to_json(only["target"], only["findings"], only["score"], only["controls"])
                          if single else to_json_overview(results, skipped))
                if ignored:
                    report["ignored_rules"] = sorted(ignored)
                json.dump(report, writers["JSON"], indent=2, ensure_ascii=False)
            if "Markdown" in writers:
                writers["Markdown"].write("\n\n".join(
                    to_markdown(result["target"], result["findings"], result["score"], result["controls"])
                    for result in results))
            if "SARIF" in writers:
                report = build_sarif_run([(result["target"], result["findings"]) for result in results],
                                         source_root=_sarif_root([result["target"] for result in results]),
                                         version=tool_version())
                json.dump(report, writers["SARIF"], indent=2, ensure_ascii=False)
                writers["SARIF"].write("\n")
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(2)
    for kind in writers:
        print(f"{kind} report written to {reports[kind]}")

    severities = [finding["severity"] for result in results for finding in result["findings"]]
    failing = [] if args.fail_on == "never" else [
        severity for severity in severities if SEVERITY_ORDER[severity] <= SEVERITY_ORDER[args.fail_on.capitalize()]]
    if not single:
        summary = f"\nFiles scanned: {len(results)}. Findings: {len(severities)}."
        print(summary if args.fail_on == "never" else f"{summary} At {args.fail_on} or above: {len(failing)}.")
    sys.exit(1 if failing else 0)


if __name__ == "__main__":
    main()
