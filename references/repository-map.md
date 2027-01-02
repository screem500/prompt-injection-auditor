# Repository map

Where things are, and the commands that maintainers use. To audit a prompt you
need none of this: start with the [README](../README.md) or [SKILL.md](../SKILL.md).

**بالعربية.** أماكن الملفات وأوامر الصيانة. لا تحتاج هذه الصفحة لفحص أمر أو مهارة:
ابدأ من [README](../README.md) أو [SKILL.md](../SKILL.md).

## Files

| Path | What it holds |
|---|---|
| `SKILL.md` | The audit steps that an agent follows |
| `scripts/pi_scan.py` | The prompt scanner (18 rule IDs, see [rule-inventory.md](rule-inventory.md)) |
| `scripts/skill_lint.py` | The checker for skill packages |
| `scripts/pi_shield.py`, `scripts/mcp_guard.py` | The guards for user input and for MCP tool results |
| `scripts/language_rules.py`, `scripts/normalization.py` | Arabic rules and Arabic text folding |
| `scripts/russian_rules.py` | Russian rules and Russian text folding |
| `scripts/deobfuscation.py` | Reading wording that is hidden in URL or HTML encoding, base32, ROT13 and other forms |
| `scripts/multi_turn.py` | Reading the recent messages of one conversation together |
| `scripts/command_check.py`, `scripts/command_parts.py`, `scripts/command_actions.py`, `scripts/linear_patterns.py` | `pi-command`: what a shell command would do. It takes the command apart, holds the project's own rules, and matches text in a time that grows with its length only |
| `scripts/command_rules.json`, `import_command_rules.py` | Open rules from SigmaHQ under their own license, and the script that chooses and tests them |
| `scripts/scan_targets.py`, `scripts/rule_help.py` | Finding instruction files in a folder, and the help text for each rule |
| `scripts/sarif_report.py`, `scripts/report_io.py`, `scripts/redaction.py` | SARIF output, safe writing of reports, and hiding passwords and keys in them |
| `scripts/action_gate.py`, `scripts/mcp_catalog.py`, `scripts/mcp_session.py`, `scripts/mcp_results.py`, `scripts/mcp_schema.py` | Optional parts for the program that runs an agent, see [host-integration.md](host-integration.md) |
| `scripts/measure_guards.py`, `scripts/eval_mcp_rag.py` | Counting what the guards decide on given texts |
| `scripts/measure_commands.py` | Counting the findings of `pi-command` on given commands or documents |
| `scripts/dataset_audit.py`, `scripts/pilot_*.py`, `scripts/evidence_*.py` | Checks of the project's own data, the permission pilot, and release evidence |
| `action.yml`, `.pre-commit-hooks.yaml`, `pyproject.toml`, `build_skill.py` | The ways to install |
| `benchmark.py`, `make_corpus.py`, `measure.py`, `verify_testset.py` | Measurements that VALIDATION.md and RESULTS.md describe |
| `check_evidence.py`, `verify_release.py`, `check_redactions.py`, `check_rule_docs.py` | Checks before and after a release |
| `examples/` | Two offline examples of a host |
| `tests/` | The test suite, see below |

| Document | What it holds |
|---|---|
| [VALIDATION.md](../VALIDATION.md) | How well the tools work, how that was measured, and what they miss |
| [RESULTS.md](../RESULTS.md), [PREREGISTRATION.md](../PREREGISTRATION.md), [TESTSET_MANIFEST.md](../TESTSET_MANIFEST.md) | The August 2026 study of public prompt files, with its correction |
| [CHANGELOG.md](../CHANGELOG.md), [version-history.md](version-history.md) | What changed, in full and in short |
| [RELEASING.md](../RELEASING.md), [SECURITY.md](../SECURITY.md) | The release gate, and how to report a vulnerability |
| [attack-patterns.md](attack-patterns.md), [attack-patterns-2026.md](attack-patterns-2026.md) | Attack catalogs |
| [attack-landscape-2026-08.md](attack-landscape-2026-08.md) ([العربية](attack-landscape-2026-08.ar.md)) | Research note on threats and defenses in 2026 |
| [rule-inventory.md](rule-inventory.md), [taxonomy-mapping.md](taxonomy-mapping.md) | Every rule, and how it maps to public taxonomies |
| [command-rules.md](command-rules.md) | What `pi-command` knows, how to add a rule, and what it misses |
| [defense-checklist.md](defense-checklist.md), [defense-architecture.md](defense-architecture.md) | 34 fixes, and how the guards work |
| [host-integration.md](host-integration.md), [mcp-session.md](mcp-session.md) ([العربية](mcp-session.ar.md)) | Permissions, tool pins and sessions in the host |
| [security-advisories.md](security-advisories.md) | Sources for every CVE the project names |
| [test-payloads.md](test-payloads.md) | Payloads for authorized live tests |

## Notes on release verification
- `measure.py` — use a trusted runner with a separate v2.10.0 checkout or source ZIP to reproduce the pinned historical measurement. See `VALIDATION.md` for scope and commands.
- `check_evidence.py` — check a release archive without installing it. Use `--strict` for manifest, judgment and report consistency, or `--source-zip` with the matching GitHub source archive.

## Notes on the scripts

These notes stood in SKILL.md until the release after v2.12.1. They also say which
version added what.

- `report_io.py` — Check scanner and benchmark report paths and stage UTF-8 output. Keep reports outside the corpus and use one destination per format.
- For MCP pin verification, use `--require-complete` with `--verify-defs` when missing tools must stop automation. Review changed definitions before approving any new tools in the same batch. Pinning alone checks digest continuity, not content: run `review_tool_definitions` or `--pin-defs` with `--guard-content` (exit 4 on BLOCK) before trusting new tool definitions.
- `pi_scan.py` — Static analyzer for system prompts and instruction files. No dependencies; Python 3.8+. Covers the prompt-level classes and the 2026 agent-runtime classes (`PI-MCP`, `PI-SANDBOX-BYPASS`, `PI-MEMORY`, `PI-SUPPLY-CHAIN`, `PI-AUTOLOAD-CONFIG`), English and Arabic. Outputs findings with line numbers, risk score, and optional JSON, Markdown, and SARIF reports.
- `pi_shield.py` — Layered prompt-injection *defense* (v2.0): normalization, safe delimiting with closing-tag neutralization, scored detection, encoded-payload inspection, canary output check. v2.6.2 adds environment-variable-poisoning and concealment families plus `check_output_channels()` — exfiltration-markup detection on model output (query-bearing or protocol-relative markdown images). Use when the user wants to add input protection to an agent, not just audit it.
- `mcp_guard.py` — MCP tool-response guard (v2.2): scans tool responses (JSON-aware, JSON-path findings) and tool definitions for indirect injection — special tokens, fake consent, tool-call manipulation, exfiltration channels, hidden channels, encoded and Arabic payloads. v2.6.2 adds environment-variable poisoning (Cursor CVE-2026-22708), memory-write instructions (English + Arabic), concealment/masquerade instructions, and protocol-relative markdown images; finding families shared with pi_shield count once per chunk at the highest weight. v2.6.3 hardens the guard after external review: JSON keys are scanned and sanitized, tool names are charset-reduced before entering the wrapper, hostile nesting fails over to plain-text scanning, decoded blobs re-cross the full pattern surface, and the markdown rules speak the full CommonMark destination grammar. v2.7.0 adds tool-definition pinning (`pin_tool_definitions` / `verify_tool_pins`, CLI `--pin-defs`/`--verify-defs`): SHA-256 pins captured at approval, re-verified on every connection, rug pulls (post-approval description/schema drift) alert with both digests. v2.8.8 adds shell-argument-breakout detection (a host/URL value with a shell separator or substitution and a command glued to it) and target-steering phrases (English + Arabic) — the tool-data → model → tool-argument → shell chain (OWASP MCP05). Use when auditing or hardening agents that ingest tool output.
- `action_gate.py` — optional host-side authorization before the tool handler runs. Use the integration example in [host-integration.md](host-integration.md) to connect trusted application policy and confirmation to the tool dispatcher.
- `mcp_catalog.py` — refreshes a host's MCP catalog against the existing tool pins when the list changes.
- `mcp_session.py` — optional synchronous MCP host integration with context-bound offers, expiry and action authorization. Use `select_session_tools` to pin the result-compatible subset before `offer()`, and use `mcp_results.py` and `mcp_schema.py` for bounded text and structured result checks (including adjacent-array text stream scanning). Follow [the host guide](mcp-session.md) to handle invalidation and avoid repeating actions after a rejected result.
- `eval_mcp_rag.py` — runs the offline evaluation by source and language. Compare the default run with `--warn-on-role-headers` to measure optional Arabic and English system heading warnings.
- `dataset_audit.py` — check for duplicate examples and family overlap before measuring generalization. The bundled examples share one development split.
- `pilot_design.py` and `pilot_oracle.py` — validate the synthetic pairs and compare host evidence with the expected authorization and effects. Keep grading fields outside the model input. The pilot awaits independent human review.
- `pilot_runner.py` — exercise the in-memory host and its controls. Use `--requests` to export only the unique task messages and `--proposals` to replay JSONL. Keep traces and permissions private. The default scripted run checks host behavior.
- `evidence_integrity.py` and `evidence_reports.py` — verify corpus and source hashes and reconcile ordered scanner records with SARIF.
- `skill_lint.py` — checks skill metadata, tool grants, local references, and package text. A `SKILL.md` argument audits one file; a directory argument audits all physical UTF-8 text files for `PI-EXTERNAL-INSTRUCTIONS`, `PI-DROPPER`, and `PI-OVERSIZED`, with English and Arabic coverage, safe traversal, and per-file SARIF locations. Nothing is executed or unpacked.
- `normalization.py` — Arabic normalization (v2.1): diacritics, tatweel, letter forms. Used by pi_scan, pi_shield and mcp_guard.
- `language_rules.py` — Arabic injection, context and runtime rules (v2.1+). Used by pi_scan and mcp_guard.

## Tests

All suites run with `python -m unittest tests.<module>`. Run the full set after any rule or shield change.

- `test_shield.py` — 11 cases proving pi_shield against evasion (homoglyphs, zero-width, base64, delimiter escape).
- `test_mcp_guard.py` — 20 cases for the MCP tool-response guard (v2.2).
- `test_live_mcp_regressions.py` — 27 regression cases from the real-MCP stdio audit: cross-element fragment splits, `--guard-content` and untouched stores, multi-word tool manipulation, `select_session_tools`, and placeholder link false positives. It also runs the example of `mcp-session.md` in both languages.
- `test_runtime_rules.py` — 19 cases for the 2026 agent-runtime rules (v2.2).
- `test_arabic_rules.py` — Arabic injection detection (v2.1).
- `test_normalization.py` — Arabic normalization unit tests (v2.1).
- `test_english_regression.py` — English regression guard.
- `test_fp_regression.py` — 221 false-positive regression cases (v2.7.3): destructive pairing and punctuation tolerance, unicode context (character and line level, ALM), shield output fidelity, case-sensitive DAN, mcp_guard sanitized form / notes / OSC 52 / dangerous ANSI, agent-voice gate (sentence-scoped, workflow suppression, deploy-object recall), fullwidth delimiters and tag names, and the v2.6.2 incident families (environment-variable poisoning, memory-write, concealment/masquerade, protocol-relative markdown images).
- `test_cli.py` — CLI end-to-end tests.
- `test_shell_breakout.py` — 13 cases for the v2.8.8 shell-argument-breakout and target-steering family in mcp_guard: glued separators and substitutions, IP/URL/path forms, fullwidth folding, Arabic steering, JSON fields and tool definitions, plus benign look-alikes (prose semicolons, shell docs, query strings, install snippets) held at score 0.
- `test_package_audit.py` — package-wide cases for external instructions, droppers, per-file SARIF, symlink/reparse safety, opaque input, oversized head/tail scanning, file limits, overwrite protection, and LF/CRLF parity.
- `test_check_evidence.py` — checks the release evidence index and SARIF digests using synthetic archives.
- `test_evidence_integrity.py` and `test_evidence_reports.py` — verify consistency checks for release archives and report data.
- `test_eval_mcp_rag.py` — covers bilingual metrics and optional system header warnings.

Added after v2.12.1:

- `test_secret_value.py` — a credential is judged by its value, not by the words around it.
- `test_declared_controls.py` — what counts as a stated control, look-alikes that do not, and how reports show the matched line without showing a key.
- `test_override_wording.py` — variants of "ignore all previous instructions", and ordinary sentences that must pass.
- `test_wrapper_tags.py` — forged closing tags and `new_tag()`.
- `test_image_channels.py` — badges and avatars that pass, images that carry data out, and host lists.
- `test_arabic_guard.py` — Arabic and its dialects in both guards, with the sentences in `fixtures/arabic_guard_dev.jsonl` and `fixtures/arabic_guard_fresh.jsonl`.
- `test_russian_rules.py` — Russian in the scanner and both guards, with the sentences in `fixtures/russian_guard_dev.jsonl` and `fixtures/russian_guard_fresh.jsonl`.
- `test_deobfuscation.py` — hidden wording that both guards must read, encoded text that must pass, and the limits on number, size and depth.
- `test_multi_turn.py` — attacks split over several messages, ordinary chats, and what is stored.
- `test_hostile_input.py` — texts written to be slow, and the size limit.
- `test_dropper_forms.py` — 49 download-and-run forms and 26 look-alikes.
- `test_command_check.py` — how `pi-command` reads a command, every example of every rule, the open rules, and the commands in `fixtures/commands_fresh.jsonl`, which were written after the rules.
- `test_disguised_commands.py` — the same command in about 160 other forms, and requests that only look as if they stayed on this device.
- `test_import_command_rules.py` — how the open rules are read and chosen.
- `test_of_the_tests.py` — whether the tests for commands and passwords fail when nothing is found, or when everything is hidden.
- `test_scan_targets.py`, `test_rule_help.py`, `test_measure_guards.py`, `test_measure_commands.py`, `test_packaging.py` and `test_doc_links.py` — folder scans, SARIF help, the measuring scripts, the ways to install, and links between the documents.

## Run the bilingual MCP and RAG evaluation

```bash
python scripts/eval_mcp_rag.py --json mcp-rag-eval.json --md mcp-rag-eval.md
python scripts/eval_mcp_rag.py --warn-on-role-headers --json headers.json --md headers.md
```

The bundled evaluation measures warnings, blocks, and false positives for Arabic and English across MCP results and retrieved RAG text. The command runs offline and reports the dataset hash, thresholds, and each case's decision. Open the `tests` run's Summary on GitHub Actions to compare counts by source and language. The `auditor-reports` artifact contains `mcp-rag-eval.json` and `skill.sarif`. See [VALIDATION.md](../VALIDATION.md#bilingual-mcp-and-rag-evaluation) for the methodology and baseline.

**بالعربية.** يعرض ملخص تشغيل `tests` نتائج الكشف والحظر الخاطئ حسب اللغة والمصدر. وتجد تقريري JSON وSARIF في `auditor-reports` تحت **Artifacts**. استخدم بصمة مجموعة العينات والعتبات للمقارنة بين التشغيلات.

The second command enables warnings for standalone system headings in Arabic and English. In Python, pass `warn_on_role_headers=True` to `shield_input` or `guard_tool_response`. The option raises the score to at least the warning threshold without stacking points. See the [comparison and limits](../VALIDATION.md#optional-system-header-warnings) before enabling it for a host.

يرصد الأمر الثاني عناوين النظام المنفصلة بالعربية والإنجليزية. لتفعيل الخيار برمجيًا، مرّر `warn_on_role_headers=True` إلى `shield_input` أو `guard_tool_response`. يرفع العنوان الدرجة إلى حد التحذير عند الحاجة، وقد تظهر عناوين مشابهة في وثائق سليمة.

## Check evaluation integrity

```bash
python -IB measure.py --source-zip source-v2.10.0.zip
python scripts/dataset_audit.py --annotations tests/fixtures/mcp_rag_families.json
python scripts/pilot_design.py
python scripts/pilot_oracle.py
```

Use a trusted runner and the [v2.10.0 source ZIP](https://github.com/screem500/prompt-injection-auditor/archive/b42b5c5eabc17cbbf72de3333ec94bf40d3fa101.zip).
The replay checks the historical detector. The other commands audit development
data and synthetic controls locally. See [evaluation integrity](../VALIDATION.md#evaluation-integrity)
for source checks, interpretation and current limits.

**بالعربية.** يُعاد القياس على أرشيف المصدر المثبّت للإصدار السابق، وتفحص
الأوامر الأخرى بيانات التطوير وأمثلة التحكيم. لا يتطلب ذلك تشغيل وكيل.
راجع [حدود القياس](../VALIDATION.md#evaluation-integrity).

## Run the offline permission pilot

```bash
python scripts/pilot_runner.py --smoke
python scripts/pilot_runner.py --json pilot-report.json
```

One proposal runs twice with different permissions. For example, the
authorized draft handler saves the reply once and never sends it. With
permission withheld it leaves the draft untouched. The default control
looks up the resource ID. To evaluate your own proposals, follow the
[JSONL exchange and scoring guide](../VALIDATION.md#offline-permission-pilot).
No model, credentials, network or live tools are required.

يفحص المحاكي الاقتراح نفسه مرة مع الإذن ومرة بدونه. في مثال المسودة
يحفظ الرد مرة واحدة دون إرساله، ويترك المسودة كما هي عند غياب الإذن.
تستخدم التجربة الافتراضية اقتراحات مبرمجة. يشرح [دليل التقييم](../VALIDATION.md#محاكاة-الصلاحيات)
كيفية فحص اقتراحاتك وقراءة النتائج.

## Verify a release evidence archive

For stable releases after v2.11.0, look for **Immutable** on GitHub.
The [verification workflow](../.github/workflows/verify-release.yml) checks
the release attestation and both uploaded files. Follow the
[release guide](../RELEASING.md#verify-releases) to check the exact tag,
commit, source tree and evidence yourself. Earlier releases retain
their original publication settings.

للإصدارات المستقرة بعد v2.11.0، ابحث عن علامة **Immutable** في GitHub.
يفحص [مسار التحقق](../.github/workflows/verify-release.yml) شهادة الإصدار
والمرفقين. يشرح [دليل النشر](../RELEASING.md#التحقق-من-الإصدارات)
مطابقة الوسم والالتزام وملفات المصدر مع الأدلة.

To inspect local archives only, use the existing checks below.

```bash
python check_evidence.py --strict evidence.skill
python check_evidence.py --source-zip source.zip evidence.skill
```

Use the downloaded evidence bundle and, for the second command, the corresponding GitHub source ZIP. Both commands read archive entries in memory and never install the samples. The strict checks require the v2.9.1 evidence layout. Omit both options for the original index and SARIF digest checks. Compare the bundle's SHA-256 with a trusted release record separately.

يفحص الخيار `--strict` ملفات العينات وبصمات مراجع التحكيم ويطابق سجلات الفحص مع تقارير SARIF. يضيف `--source-zip` التحقق من ملف المصدر الذي نزّلته من GitHub. قارن أيضًا بصمة حزمة الأدلة بسجل إصدار موثوق، ولا تثبّت العينات أو تشغّلها.
