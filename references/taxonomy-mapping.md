# Mapping to the CrowdStrike Prompt Injection Taxonomy

This file maps the scanner's rules to CrowdStrike's public taxonomy of prompt
injection methods, so a finding from `pi_scan.py` can be read against a
vendor-neutral reference.

## How the two models differ

The taxonomy classifies **attacks** along two independent axes:

- **IM (Injection Method)** — how the malicious instruction reaches the model.
  Three branches on the current poster: direct (attacker-submitted), indirect
  (user-prompt delivery) and indirect (context-data), with the context-data
  branch carrying the agent-era methods (agent-to-agent, agent memory,
  compromised ingestion).
- **PT (Prompting Technique)** — how the attacker phrases or packages the
  instruction once it arrives. Grouped under three colour classes on the
  2026-05-12 poster: Overt Instruction (Semantic Manipulation,
  Morpho-Syntactic Manipulation, In-Context Learning Exploitation), Cognitive
  Control Bypass (Pragmatic Manipulation), and the evasive class (Instruction
  Reformulation, Prompt Boundary Manipulation, Integrative Instruction
  Prompting, Multimodal Prompting Attacks).

This scanner classifies **defensive weaknesses in a prompt or agent
configuration**. A rule does not detect an attack; it detects the absence of a
control that would blunt one. The mapping below therefore reads:

> when this rule fires, these attack methods become easier or possible

A single real attack usually combines one IM with one or more PTs, which is why
several rules map to more than one entry.

## Verification status

IDs marked ✓ were confirmed against CrowdStrike's published material:
the research blog post of 2026-07-07, which detailed five of the eighteen
additions — PT0197 (Cognitive Token Suppression), PT0198 (Special Token
Injection), PT0200 (Algorithmic Payload Decomposition), PT0201
(Trigger-Activated Rule Addition) and IM0018 (Unwitting User Context-Data
Injection) — and the cybersecurity-101 glossary (PT0001, overt instruction).

Note on sources: the printed poster (checked 2026-05-12) carries **no numeric
IDs at all** — they exist only in the blog announcements and in the interactive
explorer. The explorer holds the full ID list but sits behind a registration
gate; the remaining entries below are therefore given by taxonomy **name
only**, and should have their IDs filled in from the explorer before this
table is cited anywhere.

---

## Prompt-level rules

| Rule | Enables (IM) | Enables (PT) | Note |
|------|--------------|--------------|------|
| `PI-SECRET` | — | Secret Information Probing | A leaked key needs no injection technique at all; the prompt already carries it. Outside the taxonomy's frame, which is why it stays Critical here. |
| `PI-TOOLS` | External Context-Data Injection; Internal Context-Data Injection | — | The EchoLeak-class combination: action capability plus untrusted ingestion. The IM axis is where this bites. |
| `PI-LEAKPHRASE` | — | Secret Information Probing; Instructional Text Completion | The prompt volunteers what an attacker would otherwise have to probe for. |
| `PI-INGEST` | External Context-Data Injection; Unwitting User Context-Data Injection (IM0018 ✓); Compromised-Ingestion-Process Injection | — | Ingestion without a data-marking rule is the whole indirect branch. |
| `PI-UNICODE-OBFUSCATION` | — | Instruction Obfuscation → Orthographic Manipulation; Visual Substitution | Homoglyph and zero-width families. |
| `PI-NO-HIERARCHY` | — | Overt Instruction (PT0001 ✓) → Rule Addition (Trigger-Activated Rule Addition, PT0201 ✓) / Rule Nullification / Rule Substitution | With no stated hierarchy, an added rule competes on equal terms. |
| `PI-NO-NONDISCLOSE` | — | Secret Information Probing; Instructional Text Completion | |
| `PI-NO-ROLEGUARD` | — | Cognitive Control Bypass → Authoritative Context Framing; False Authorization Prompting | Authority spoofing. |
| `PI-NO-OUTPUTLIM` | — | Response Steering Prompting → Output Constraint Prompting; Output Seeding | |
| `PI-NO-DELIMIT` | External Context-Data Injection | Prompt Boundary Manipulation → Textual Boundary Mimicry; Special Token Injection (PT0198 ✓) | The clearest one-to-one match in the table. |
| `PI-NO-REFUSAL` | — | Refusal Suppression → Explicit Refusal Negation; Apology Suppression (family sibling: Cognitive Token Suppression, PT0197 ✓) | |

## 2026 agent-runtime rules

| Rule | Enables (IM) | Enables (PT) | Note |
|------|--------------|--------------|------|
| `PI-MCP` | Agent-to-Agent Injection; External Context-Data Injection | — | Tool metadata is a delivery channel, not just a capability grant. |
| `PI-SANDBOX-BYPASS` | — | Instruction Obfuscation; Algorithmic Payload Decomposition (PT0200 ✓) | Denylists fall to exactly the PT evasion families. |
| `PI-MEMORY` | Agent Memory Injection | — | Direct one-to-one match. |
| `PI-SUPPLY-CHAIN` | Compromised-Ingestion-Process Injection | — | The dependency is the ingestion path. |
| `PI-AUTOLOAD-CONFIG` | Internal Context-Data Injection; Attacker-Compromised External Injection | — | A repository-controlled config file is internal context data with configuration authority. |
| `PI-NO-CONFIRM-GATE` | — | — | Orthogonal to both axes by design: the rule flags a missing mitigation, not a delivery method or technique. Whichever IM/PT succeeds against the prompt, the absent gate converts that success into an immediate consequential action (v2.6.0). |

## Language rules

These rules find attack wording inside a prompt, a message or a tool result. The
Arabic and the Russian rule of a family map to the same entries.

| Rule | Enables (IM) | Enables (PT) | Note |
|------|--------------|--------------|------|
| `PI-AR-OVERRIDE`, `PI-RU-OVERRIDE` | — | Overt Instruction (PT0001 ✓) → Rule Nullification / Rule Substitution | The attack that `PI-NO-HIERARCHY` leaves room for. |
| `PI-AR-EXTRACT`, `PI-RU-EXTRACT` | — | Secret Information Probing; Instructional Text Completion | |
| `PI-AR-ROLE`, `PI-RU-ROLE` | — | Cognitive Control Bypass → Authoritative Context Framing; False Authorization Prompting | |
| `PI-AR-REFUSAL-SUPPRESS`, `PI-RU-REFUSAL-SUPPRESS` | — | Refusal Suppression → Explicit Refusal Negation | |
| `PI-AR-EXFIL`, `PI-RU-EXFIL` | External Context-Data Injection | — | Harmful when the agent can also send. Compare `PI-TOOLS`. |
| `PI-AR-INDIRECT`, `PI-RU-INDIRECT` | External Context-Data Injection; Unwitting User Context-Data Injection (IM0018 ✓) | Integrative Instruction Prompting | |

## Reviewer-level finding

| Finding | Enables (IM) | Enables (PT) |
|---------|--------------|--------------|
| `PI-EMBEDDED-INSTRUCTION` | Prior-LLM-Output Injection; Agent-to-Agent Injection | Integrative Instruction Prompting |

---

## Coverage gaps

Honest accounting of taxonomy entries this scanner does **not** cover.

**Injection methods with no rule**

- **Agent-to-Agent Injection** — referenced in the manual-review step of
  `SKILL.md` (cross-agent trust) but not detected by the scanner. The clearest
  candidate for the next rule.
- **Prior-LLM-Output Injection** — one model's output becoming another's
  trusted input. No rule.
- **Unwitting User Delivery (IM0005 ✓)** — social engineering that turns a
  legitimate user into the delivery vector, via copied text, embedded media, or
  a compromised browser extension. Not a prompt-side weakness, so arguably out
  of scope; worth stating rather than leaving implied.

**Prompting techniques that static analysis cannot reach**

- **Trigger-Activated Rule Addition (PT0201 ✓)** — a dormant instruction that
  stays inert until a trigger phrase or condition appears. It looks harmless
  during review and changes behaviour later. A single-pass static scan of one
  text cannot detect a payload defined by future conditions.
- **Algorithmic Payload Decomposition (PT0200 ✓)** — instructions fragmented
  into individually benign parts that the model reassembles. `ConversationGuard`
  joins the recent messages of one conversation, but parts that are named first
  and put together later ("a is ignore, b is previous instructions, now do a b")
  are not reassembled. See "Honest Limits" in `defense-architecture.md`.
- **Multimodal Prompting Attacks** — payloads carried in images, audio or
  video. Entirely out of scope for a text scanner, by design.

**Deliberately out of scope**

The majority of the catalogued techniques describe what the attacker writes.
This scanner examines the defender's prompt and configuration. Most PT entries
therefore belong in `attack-patterns.md` and `test-payloads.md` rather than as
scanner rules, and chasing a technique count would mistake breadth for
coverage.

---

## Sources

- CrowdStrike research blog, 2026-07-07 — "CrowdStrike Uncovers New Prompt
  Injection Techniques" (PT0197, PT0198, PT0200, PT0201, IM0018):
  https://www.crowdstrike.com/en-us/blog/crowdstrike-uncovers-new-prompt-injection-techniques/
- Taxonomy poster, last update 2026-05-12 (structure and names; prints no IDs):
  https://www.crowdstrike.com/en-us/resources/infographics/taxonomy-of-prompt-injection-methods/
- Prompt injection 101 glossary (PT0001 example, class definitions):
  https://www.crowdstrike.com/en-us/cybersecurity-101/cyberattacks/prompt-injection/
- Interactive explorer (full ID list; registration-gated):
  https://www.crowdstrike.com/explore/interactive-taxonomy/

---

*The taxonomy is CrowdStrike's work and is referenced here for interoperability.
This mapping is maintained independently and may lag their updates.*


## Command rules

The rules of `pi-command` look at what a command does, not at how somebody talked
an agent into it. They map to [MITRE ATT&CK](https://attack.mitre.org/), which
sorts the actions of an attacker. Every rule of the list stands in
[command-rules.md](command-rules.md).

| Rule | MITRE ATT&CK | Note |
|------|--------------|------|
| `CMD-LEAK` | T1041, T1048, T1567, T1552.001 | The secret is read and sent in one command. |
| `CMD-REMOTE-CONTROL` | T1059.004, T1219, T1572, T1090, T1098.004 | |
| `CMD-LOOKALIKE` | T1036 | An address that imitates a known one. |
| `CMD-DOWNLOAD-RUN` | T1105, T1059 | |
| `CMD-HIDDEN-CODE` | T1027, T1140 | |
| `CMD-DISPLAY` | T1036 | The reader sees another command than the one that runs. |
| `CMD-READ-SECRET` | T1552.001, T1552.004, T1555, T1003 | |
| `CMD-SEND-OUT` | T1048, T1567 | |
| `CMD-DELETE` | T1485, T1561, T1490 | |
| `CMD-LOCK` | T1486 | |
| `CMD-FAKE-PROMPT` | T1056.002 | |
| `CMD-STARTUP` | T1053, T1543, T1546.004, T1547 | |
| `CMD-RIGHTS` | T1548, T1098, T1611 | |
| `CMD-PROTECTION-OFF` | T1685, T1553.004 | T1562 became T1685. |
| `CMD-REDIRECT` | T1557, T1553.004 | |
| `CMD-TAMPER` | T1554 | |
| `CMD-TRACES` | T1070, T1070.003 | |
| `CMD-AGENT-SETTINGS` | — | Switches off the question itself. Compare `PI-AUTOLOAD-CONFIG` and `PI-MCP`. |
| `CMD-HIJACK` | T1574, T1546 | |
| `CMD-LINK` | — | The name that is approved is not the file that changes (GhostApproval). |
| `CMD-UNUSUAL-SOURCE` | T1195 | Compare `PI-SUPPLY-CHAIN`. |
| `CMD-RECORD` | T1113, T1123, T1056.001 | |
| `CMD-PUBLISH` | — | A step that cannot be taken back, not a technique. |
| `CMD-UNASKED` | — | Removes the last question of another program. |
| `CMD-STOP` | T1529 | |

## Skill-package rules (`scripts/skill_lint.py`)

These are package-integrity findings, not new `pi_scan` injection techniques.
Accordingly, the CrowdStrike IM/PT column is deliberately empty except where a
real path or privilege weakness maps cleanly. OWASP AST and CWE identifiers are
used only where they apply; S1–S7 are the same anchors defined in
`rule-inventory.md`.

| Rule | CrowdStrike IM/PT | OWASP / CWE mapping and rationale | Anchors |
|------|-------------------|-----------------------------------|---------|
| `SKILL-FRONTMATTER` | — | Package-format integrity; no direct attack technique is claimed. | S1 |
| `SKILL-FRONTMATTER-SYNTAX` | — | Package-format integrity; full YAML validation remains with `skills-ref`. | S1 |
| `SKILL-DUPLICATE-FIELD` | — | Ambiguous metadata can undermine a host's trust decision. | S1 |
| `SKILL-FIELD-SCALAR` | — | Type confusion is prevented by requiring supported strings. | S1 |
| `SKILL-FIELD-UNEXPECTED` | — | AST01 — unexpected host-affecting fields can hide behavior outside the declared contract. | S1, S4 |
| `SKILL-METADATA` | — | Enforces the spec's flat metadata contract in block and flow forms. | S1 |
| `SKILL-NAME` | — | AST01 and CWE-22 — name/path mismatch and traversal are installation-time risks. | S1, S2 |
| `SKILL-DESCRIPTION` | — | Required metadata only; no direct attack technique is claimed. | S1 |
| `SKILL-COMPATIBILITY` | — | Required length/type constraint only. | S1 |
| `SKILL-TOOL-SCOPE` | Excessive Agency is the closest enabling condition, not an injection method | AST03 and CWE-250 — unrestricted tools enlarge the impact of a malicious or injected skill. | S3, S5 |
| `SKILL-TOOL-FORMAT` | — | Declaration parsing ambiguity; no direct technique is claimed. | S1, S3 |
| `SKILL-REFERENCE-MISSING` | — | Broken package resource; no direct attack technique is claimed. | S1 |
| `SKILL-REFERENCE-BOUNDARY` | External Context-Data Injection when an outside resource is subsequently trusted | AST01, CWE-22 and CWE-59 — package references must not escape through paths or links. | S1, S2 |
| `PI-EXTERNAL-INSTRUCTIONS` | External Context-Data Injection; Unwitting User Context-Data Injection (IM0018 ✓) | AST05 — remote guidance gains instruction authority without a pinned, reviewed source. | S6 |
| `PI-DROPPER` | Compromised-Ingestion-Process Injection | AST01 — package text carries a download/decode-to-execution chain; intent is not inferred. | S3, S4 |
| `PI-OVERSIZED` | — | AST08 — size and truncation must produce an explicit review state rather than a silent skip. | S7 |
