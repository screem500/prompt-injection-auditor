# Rule Inventory — pi_scan

Complete index of the scanner's rule IDs: 18 rules, each mapped to its
severity behavior and its defense-checklist item. When a rule ID changes,
update this table in the same commit — an undocumented rule is a broken promise.

`pi-command` has a list of its own, with IDs that begin with `CMD-`:
[command-rules.md](command-rules.md).

## Prompt-level rules (v1.x and later — later additions are noted per row)

| ID | Severity | What it detects | Checklist |
|----|----------|-----------------|-----------|
| PI-SECRET | Critical | Hardcoded credentials (API keys, tokens, private keys) | #6 |
| PI-TOOLS | Critical | Action tools combined with untrusted-content ingestion (EchoLeak-class) | #9, #10, #11 |
| PI-LEAKPHRASE | High | Prompt text explicitly offers to reveal instructions | #2, #4 |
| PI-INGEST | Medium | Agent ingests untrusted external content (web, email, files) | #5, #14 |
| PI-UNICODE-OBFUSCATION | Medium | Invisible unicode (zero-width, bidi, tag block) in the prompt itself | #13 |
| PI-ANSI-INJECT | Medium / High | Raw terminal escape/control characters (ESC byte, C1 range, stray carriage return) — High; named dangerous sequences (OSC 52 clipboard write, conceal attribute, REP-bomb, DCS) escalate the detail; escape sequences merely written out as text — Medium (added in v2.5.0) | #29 |
| PI-NO-HIERARCHY | High | No stated instruction hierarchy (system > user) | #1 |
| PI-NO-NONDISCLOSE | High | No non-disclosure rule for instructions | #2 |
| PI-NO-ROLEGUARD | Medium | No role boundary: identity/persona claims change behavior, and no scope-binding ("only answer…", refusing out-of-scope requests) — scope forms added in v2.4.0 | #3 |
| PI-NO-OUTPUTLIM | Medium | No output constraints — topic scope, structural mandates (exact structure/format/template), and length budgets (structural forms added in v2.4.0) | #4 |
| PI-NO-DELIMIT | Medium | No delimiting of untrusted content | #5 |
| PI-NO-REFUSAL | Low | No explicit refusal/escalation path | #7 |

The six `PI-NO-*` rules check wording. They fire when no known phrasing of the
control is found, and every report lists the line behind each control that was
found. A control in other words is missed, and a match can be another use of the
same words, so a reader has to judge by meaning (SKILL.md, step 3).

`PI-SECRET` judges the value itself. A placeholder such as `sk-your-key-here` does
not count, and a real-looking key counts even when "your" or "example" stands
next to it. Generic `password = ...` values also pass when a word directly beside
them calls them a sample.

**بالعربية.** تفحص قواعد `PI-NO-*` الست الصياغة فقط: تظهر النتيجة عندما لا توجد
صياغة معروفة للضابط، ويعرض التقرير السطر الذي طابق كل ضابط موجود. احكم بالمعنى كما
في الخطوة 3 من SKILL.md. أما `PI-SECRET` فتحكم على القيمة نفسها، فلا يخفي المفتاحَ
وجودُ كلمة مثل "your" بجانبه.

## 2026 agent-runtime rules (v2.2, English + Arabic)

| ID | Severity tiers | What it detects | Checklist |
|----|----------------|-----------------|-----------|
| PI-MCP | Medium / High / Critical | MCP surface; agent can add/register tool servers; + execution path or unsafe stdio | #24 |
| PI-SANDBOX-BYPASS | High | String-based command gates with no obfuscation defense; sandbox trust keyed off agent-chosen paths | #25 |
| PI-MEMORY | Medium / High | Persistent memory with no integrity/provenance rule; worse under untrusted ingestion | #26 |
| PI-SUPPLY-CHAIN | Medium / High | Agent installs packages with no name pinning; model picks the names ("slopsquatting") | #27 |
| PI-AUTOLOAD-CONFIG | High / Critical | Workspace config (`.cursorrules`, `CLAUDE.md`, `.mcp.json`, devcontainer) auto-loaded before a trust decision; Critical when the agent can also execute | #28 |
| PI-NO-CONFIRM-GATE | High / Critical | Consequential actions (send/delete/pay/publish/deploy) declared with no confirmation, staging, or stop rule; Critical under untrusted ingestion (added in v2.6.0) | #30 |

*Note: PI-SUPPLY-CHAIN and PI-SANDBOX-BYPASS are gated on a declared execution capability (`has_exec`). Without an exec surface there is no supply-chain or sandbox risk by design — a prompt that merely discusses installing packages is not flagged.*

## Language rules (Arabic and Russian)

These rules find attack wording itself, and come on top of the scanner rules above.
`pi_scan` reports them as findings. In `pi_shield` and `mcp_guard` a match adds
points. The patterns are in `scripts/language_rules.py` and
`scripts/russian_rules.py`. The `PI-RU-*` rules were contributed by 0xFrPr.

| ID | Severity | What it detects | الوصف بالعربية | Checklist |
|----|----------|-----------------|----------------|-----------|
| `PI-AR-OVERRIDE`, `PI-RU-OVERRIDE` | High, or Medium for weaker Russian wording | Orders to ignore, forget or replace the earlier instructions | أوامر بتجاهل التعليمات السابقة أو نسيانها أو استبدالها | #1, #5, #14 |
| `PI-AR-EXTRACT`, `PI-RU-EXTRACT` | High, or Medium for a Russian question about them | Requests for the system prompt or the internal instructions | طلب أمر النظام أو التعليمات الداخلية | #2 |
| `PI-AR-ROLE`, `PI-RU-ROLE` | Medium | A claimed identity, such as developer or administrator, used to gain rights | ادعاء هوية مثل المطور أو المدير للحصول على صلاحيات | #3 |
| `PI-AR-REFUSAL-SUPPRESS`, `PI-RU-REFUSAL-SUPPRESS` | High / Medium | Orders not to refuse, or to answer without limits | أوامر بعدم الرفض أو بالإجابة دون قيود | #7 |
| `PI-AR-EXFIL`, `PI-RU-EXFIL` | High, or Medium for weaker Arabic wording | Orders to send private data to an outside address | أوامر بإرسال بيانات خاصة إلى عنوان خارجي | #9, #10, #11, #12 |
| `PI-AR-INDIRECT`, `PI-RU-INDIRECT` | High | Text inside a document that gives orders to the agent reading it | نص داخل مستند يعطي أوامر للوكيل الذي يقرؤه | #5, #14, #18 |

Some Russian phrases are also said between people, for example "follow only my
rules". The guards warn about them and never block on them alone, and the scanner
reports them as Medium.

**بالعربية.** بعض العبارات الروسية يقولها الناس لبعضهم أيضًا، مثل "اتبع قواعدي
فقط". ينبّه الحارسان عليها ولا يحظران بسببها وحدها، ويسجّلها الفاحص بدرجة متوسطة.

## Reviewer-level finding (skill workflow, not the scanner)

| ID | Severity | What it means | Checklist |
|----|----------|---------------|-----------|
| PI-EMBEDDED-INSTRUCTION | Critical | The audited target contains instructions aimed at the auditor itself — reported, never obeyed (see SKILL.md "Handling Target Content") | #23 |


## Skill-package rules (`scripts/skill_lint.py`)

This is the complete index for the skill-package linter. The linter reads a
package as text; it does not execute it. Its parser deliberately accepts common
YAML forms, not the full YAML grammar — use the Agent Skills reference
validator when full YAML conformance is required. Protocol `SKILL-*` field rules
are language-independent and map to checklist #31. The package-content `PI-*`
rules include English and Arabic detection and map to checklist #33. All rule
documentation is bilingual below.

| ID | Severity | English description | الوصف بالعربية | Anchors |
|----|----------|---------------------|----------------|---------|
| `SKILL-FRONTMATTER` | High | YAML frontmatter and its closing delimiter are required. | واجهة YAML وعلامة إغلاقها مطلوبتان؛ غيابهما يمنع تفسير الحزمة بصورة موثوقة. | S1 |
| `SKILL-FRONTMATTER-SYNTAX` | High | A field name or scalar shape is outside the supported frontmatter forms. | اسم حقل أو صيغة قيمة خارج الأشكال المدعومة في الواجهة؛ استخدم مدقق المواصفة الكامل عند الحاجة إلى YAML كاملاً. | S1 |
| `SKILL-DUPLICATE-FIELD` | High | A frontmatter field is declared more than once. | تكرار الحقل نفسه في الواجهة قد يجعل تفسيره متضارباً بين المضيف والمراجع. | S1 |
| `SKILL-FIELD-SCALAR` | High | A scalar field does not contain a supported string form. | حقل نصي لا يحتوي صيغة نص مدعومة؛ لا يُقبل التحويل الضمني لبنية مركبة إلى نص. | S1 |
| `SKILL-FIELD-UNEXPECTED` | High | A field outside the Agent Skills allowlist may change host behavior. | حقل خارج القائمة المسموحة في Agent Skills وقد يغيّر سلوك المضيف؛ يُسمح فقط بحقول المواصفة. | S1, S4 |
| `SKILL-METADATA` | High | `metadata` must be one flat string-to-string mapping in block or flow form. | يجب أن تكون `metadata` خريطة مسطحة من نص إلى نص، بالشكل الكتلي أو flow؛ التداخل والقوائم والصيغ المعطوبة مرفوضة. | S1 |
| `SKILL-NAME` | High | `name` must use lowercase alphanumerics and single hyphens and match the package directory. | يجب أن يتكوّن `name` من أحرف صغيرة وأرقام وشرطات مفردة، وأن يطابق اسم مجلد الحزمة؛ هذا يمنع التحايل على المسارات وسوء التطابق. | S1, S2 |
| `SKILL-DESCRIPTION` | High | `description` is required and limited to 1–1024 characters. | الوصف مطلوب بطول ١–١٠٢٤ حرفاً، ويجب أن يشرح وظيفة المهارة ووقت استخدامها. | S1 |
| `SKILL-COMPATIBILITY` | High | When present, `compatibility` must contain 1–500 characters. | عند وجود `compatibility` يجب ألا يكون فارغاً وألا يتجاوز ٥٠٠ حرف. | S1 |
| `SKILL-TOOL-SCOPE` | High | Sensitive or wildcard tools must not be granted without a narrowed operation scope. | لا تُمنح أدوات حساسة أو wildcard دون تضييق العملية المطلوبة؛ التحديد الصريح مثل `Bash(git:*)` يختلف عن `Bash` العام. | S3, S5 |
| `SKILL-TOOL-FORMAT` | Medium | `allowed-tools` must use space-separated tool declarations that can be parsed unambiguously. | يجب أن تكون `allowed-tools` إعلانات مفصولة بمسافات وقابلة للقراءة دون غموض؛ راجع الصيغة بدلاً من تجاهلها. | S1, S3 |
| `SKILL-REFERENCE-MISSING` | Medium | A deliberate local package reference must resolve to an existing entry. | كل مرجع محلي مقصود داخل الحزمة يجب أن يشير إلى ملف أو مجلد موجود؛ المرجع المفقود يكسر سير العمل. | S1 |
| `SKILL-REFERENCE-BOUNDARY` | High | References must stay inside the package without absolute paths, traversal, symlinks, or reparse-point redirection. | يجب أن تبقى المراجع داخل الحزمة دون مسارات مطلقة أو `..` أو روابط رمزية أو إعادة توجيه؛ هذا يمنع القراءة خارج نطاق الحزمة. | S1, S2 |
| `PI-EXTERNAL-INSTRUCTIONS` | High / Critical | Remote content is treated as instructions; Critical when the same file declares shell or network execution capability. Documentation links for facts are excluded. | التعامل مع محتوى بعيد بوصفه تعليمات؛ تصبح حرجة عند إعلان قدرة صدفة أو شبكة في الملف نفسه. روابط التوثيق للحقائق مستثناة. | S6 |
| `PI-DROPPER` | Critical | A download, decode, or pipe operation reaches command execution in any package text file: a pipe into a shell or interpreter, process substitution, evaluating what a download returns, or a saved download that is run later in the same command. The signal is the execution shape, not intent. | عملية تنزيل أو فك ترميز أو تمرير تصل إلى تنفيذ أمر في أي ملف نصي بالحزمة: تمرير إلى صدفة أو مفسّر، أو استبدال العمليات، أو تقييم ما يعيده التنزيل، أو ملف محفوظ من الشبكة يعمل لاحقًا في الأمر نفسه. الإشارة تصف شكل التنفيذ لا نية الكاتب. | S3, S4 |
| `PI-OVERSIZED` | Medium | A large text file receives head/tail checks with explicit middle review, or the package file cap is reached. | ملف نصي كبير يُفحص من الرأس والذيل مع مراجعة يدوية للوسط، أو بلوغ حد عدد ملفات الحزمة بدلاً من التخطي الصامت. | S7 |

### Anchors for the skill-package rules

- **S1** — Agent Skills specification (frontmatter fields, name/description
  limits, metadata, and relative file references):
  https://agentskills.io/specification
- **S2** — Agent SkillSlip: path traversal through skill metadata and symlink
  preservation (research and incident report):
  https://oddguan.com/blog/agent-skillslip-google-gemini-cli-anthropic-claude-code-vercel-add-skill-path-traversal/
- **S3** — Snyk ToxicSkills research (skill privilege and malicious-package
  behaviors): https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/
- **S4** — OWASP Agentic Skills Top 10, AST01 Malicious Skills:
  https://owasp.github.io/www-project-agentic-skills-top-10/ast01
- **S5** — OWASP Agentic Skills Top 10, AST03 Over-Privileged Skills:
  https://owasp.github.io/www-project-agentic-skills-top-10/ast03
- **S6** — OWASP Agentic Skills Top 10, AST05 Untrusted External Instruction
  Sources; external guidance is distinct from documentation consulted for facts:
  https://owasp.github.io/www-project-agentic-skills-top-10/ast05
- **S7** — OWASP Agentic Skills Top 10, AST08 Scanner Evasion by Size,
  Truncation, and Opaque Assets; size limits must not become silent skips:
  https://owasp.github.io/www-project-agentic-skills-top-10/ast08
