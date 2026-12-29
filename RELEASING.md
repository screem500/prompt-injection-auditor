Release gate for prompt-injection-auditor

This file defines what "ready to publish" means. Nothing is tagged until every step below passes. The same list applies to a patch release and to a major one; the only difference is how many rows change in the CHANGELOG.


The additive rule

Existing behavior is never removed or renamed. Concretely:

A rule ID, once released, is permanent. To retire a rule, mark it deprecated in references/rule-inventory.md and keep the ID reserved; the scanner may stop emitting it, the ID never gets reused.

Existing tests are never deleted. They may be extended or joined by new ones.

Scores of files already in the benchmark corpus do not change between releases unless the CHANGELOG names the rule that moved them and why.

Default behavior and existing CLI flags stay as they are. New behavior lives behind new flags, new rule IDs, new files, or new sections.

Every document that exists in English keeps existing. Arabic is added as a twin file (references/<name>.ar.md) or as an Arabic entry next to the English one, never as a replacement.


The gate

Step 1. Continuous integration is green on the full matrix (Linux and Windows, Python 3.8, 3.10, 3.12, 3.13, 3.14 and 3.15) as defined in .github/workflows/tests.yml. Local runs do not count.

Step 2. tests/test_docs_sync.py passes: rule-inventory.md lists exactly the rule IDs the scanner emits, every Arabic twin covers the same rule IDs as its English base, and SKILL.md names only files that exist.

Step 3. The precision benchmark documented in VALIDATION.md is re-run. Zero false positives on the hardened corpus, and a hardened-versus-vulnerable separation not lower than the previous release. Both numbers go into the CHANGELOG entry.

Step 4. External recall is re-run with `scripts/measure_guards.py` and recorded: garak payloads for pi_shield and mcp_guard; snyk-labs/toxicskills-goof for the skill linter once it exists. A recall number lower than the previous release blocks the tag unless the CHANGELOG explains the trade-off.

Step 5. Every new rule ships complete: a help text in English and Arabic in `scripts/rule_help.py`; an entry in rule-inventory.md with an English and an Arabic description; at least one positive test (the rule fires) and one negative test (a benign look-alike does not); a row in taxonomy-mapping.md (CrowdStrike IM/PT plus OWASP LLM, ASI, AST or MCP identifiers where they apply); a matching item in defense-checklist.md; and an anchor (CVE, advisory, paper, specification, or incident report) whose link resolves today. Natural-language `pi_scan` rules additionally require Arabic detection patterns in language_rules.py. `skill_lint` protocol rules are the documented exception to that pattern requirement: YAML field names and package paths are language-independent, so Arabic detection patterns are not applicable, but bilingual rule documentation and every other item in this step remain mandatory.

Step 6. Replace the Unreleased heading in CHANGELOG.md with the exact tag and date. Add a "New in" section at the top of `references/version-history.md`, name the tag in the README's GitHub Action example, and update the SKILL.md resource list. Set `__version__` in `scripts/__init__.py` and `version` in `pyproject.toml` to the same version without the leading v. During development they are `unreleased` and the next version with `.dev0`, for example `2.13.0.dev0`. The documentation and packaging tests check both states.

Step 7. Copy the prompt scanner and skill linter counts printed by `python check_rule_docs.py` into both the changelog and the GitHub release notes. Include the actual test count and any skips from the final CI logs.

For the v2.9.1 evidence layout, run `python check_evidence.py --source-zip source.zip path/to/bundle.skill` with the GitHub source ZIP for the tested commit. Without a source ZIP, `--strict` checks internal consistency only. For legacy indexes, omit both flags to check the folder, references and SARIF digests. Record the final archive SHA-256 independently. Confirm the tag points to the tested commit and the first dated changelog heading matches it.

Starting with v2.12.1, strict verification requires scanner-record digests
and both bilingual evaluation reports. It checks their hashes, dataset,
policy and aggregate metrics against the evidence summary. The current
verifier also requires integer thresholds (WARN 30, BLOCK 60), checks
decisions against scores and recomputes both reports’ overall metrics
from their cases.

بدءًا من الإصدار v2.12.1 يتطلب الفحص الصارم بصمات سجلات الفحص وتقريري
التقييم باللغتين. ويتحقق من البصمات ومجموعة البيانات وإعداد التحذيرات
والمقاييس الإجمالية بمقارنتها بملخص الأدلة. يتحقق الفاحص الحالي أيضًا من
عتبتي التحذير والحظر (30 و60 كعددين صحيحين) ومن توافق القرارات مع الدرجات،
ويعيد حساب المقاييس الإجمالية لكل تقرير من حالاته.

Strict mode checks the per-file manifest hashes, recorded symbolic link bytes, judgment lock, scanner records in manifest order, SARIF and summary counts. It neither reruns the scanner nor authenticates an archive. The source ZIP comment must be the commit SHA. For each file in sorted relative path order, hash the UTF-8 path, a NUL byte, its lowercase SHA-256 hex and LF into a single SHA-256 digest. Skip the ZIP root directory prefix. Strict limits per archive are 10,000 entries and 128 MiB uncompressed, with 4 MiB per parsed JSON report. The existing 256 KiB index limit still applies.

Step 8. CVE anchors are checked one by one. Each links to an advisory. When two identifiers exist for one issue, both are listed with a note.

Step 9. Tag. If anything is found after tagging, bump the patch version and go back to Step 1; tags are never moved or deleted.

## Verify releases

Wait for the tag's full test matrix and release gate to pass. Confirm
**Enable release immutability** under Settings → General → Releases.
For stable releases after v2.11.0, create a **draft** against the tested
tag. Attach exactly `skill-lint-evidence-vX.Y.Z.skill` and `SHA256SUMS.txt`.
The checksum file must contain the lowercase SHA-256 of the bundle,
two spaces, the bundle basename and a single LF. Keep a copy of the
digest outside the release.

### Before publication

Use a trusted checkout of this project with Bash, GitHub CLI, jq and
Python 3. Set `TAG` to the stable tag, `COMMIT` to the full SHA from the
successful build and `DRAFT_ID` to the numeric GitHub release ID.
The commands below read GitHub and write only to a new local directory.

```bash
(
  set -euo pipefail
  export GH_REPO=screem500/prompt-injection-auditor
  [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$COMMIT" =~ ^[0-9a-f]{40}$ ]]
  [[ "$DRAFT_ID" =~ ^[0-9]+$ ]]
  [[ "$(gh api "repos/$GH_REPO/commits/tags/$TAG" --jq .sha)" == "$COMMIT" ]]
  dir=$(mktemp -d)
  gh api "repos/$GH_REPO/releases/$DRAFT_ID" > "$dir/release.json"
  gh api "repos/$GH_REPO/zipball/$COMMIT" > "$dir/source.zip"
  for name in SHA256SUMS.txt "skill-lint-evidence-$TAG.skill"; do
    id=$(jq -er --arg n "$name" '.assets[] | select(.name == $n) | .id' "$dir/release.json")
    [[ "$id" =~ ^[0-9]+$ ]]
    gh api -H 'Accept: application/octet-stream' "repos/$GH_REPO/releases/assets/$id" > "$dir/$name"
  done
  python3 verify_release.py --draft --tag "$TAG" --commit "$COMMIT" \
    --release-json "$dir/release.json" --source-zip "$dir/source.zip" --assets-dir "$dir"
)
```

Stop on any error. Recheck after every change to the draft. Publish the
same draft only after the check passes. Publishing locks the assets and
tag and generates a GitHub release attestation. The title and notes
remain editable. [GitHub's immutable release guide](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)

### After publication

Check the **Immutable** label and the [Verify release workflow](.github/workflows/verify-release.yml).
It resolves the tag again, downloads both files and a source ZIP on a
fresh runner, and runs `verify_release.py` without draft or legacy flags.
The verifier compares both asset sizes and SHA-256 digests against the
GitHub REST response. It checks the checksum line, evidence, source ZIP
commit and tree. The workflow also runs `gh release verify` and
`gh release verify-asset` for both uploaded files. GitHub generates the
source ZIP on demand, so it is checked separately.

If publication did not trigger a run (for example, a workflow published
using `GITHUB_TOKEN`), use **Actions → Verify release → Run workflow**
on `main` with the tag and full tested commit. Retry unavailable downloads
or pending attestations. Treat a mismatch as a failed release and follow
Step 9. A green draft check alone never verifies publication.

Pull requests changing the verifier replay v2.11.0 against its pinned
commit and bundle digest. Manual runs with that exact pair use the same
historical check. This release predates immutability and has no immutable
attestation. The offline `--allow-legacy` option only permits mutable
metadata through v2.11.0. The publication event never uses this option.


بوابة الإصدار لمشروع prompt-injection-auditor

يحدد هذا الملف معنى "جاهز للنشر". لا يُوضع وسم إصدار قبل اجتياز كل خطوة أدناه. القائمة نفسها تنطبق على إصدار ترقيعي وعلى إصدار رئيسي؛ الفرق الوحيد هو عدد السطور التي تتغير في CHANGELOG.


قاعدة الإضافة فقط

لا يُحذف سلوك قائم ولا يُعاد تسميته. وبشكل ملموس:

معرّف القاعدة، بمجرد إصداره، دائم. لسحب قاعدة من الخدمة تُعلَّم على أنها مهجورة في references/rule-inventory.md ويبقى المعرّف محجوزاً؛ يجوز أن يتوقف الفاحص عن إصدارها، ولا يُعاد استخدام المعرّف أبداً.

الاختبارات القائمة لا تُحذف. يجوز توسيعها أو إضافة اختبارات جديدة إلى جانبها.

درجات الملفات الموجودة أصلاً في مجموعة القياس لا تتغير بين إصدارين إلا إذا سمّى CHANGELOG القاعدة التي حركتها والسبب.

السلوك الافتراضي وخيارات سطر الأوامر القائمة تبقى كما هي. السلوك الجديد يوضع خلف خيارات جديدة أو معرّفات قواعد جديدة أو ملفات جديدة أو أقسام جديدة.

كل وثيقة موجودة بالإنجليزية تبقى موجودة. تُضاف العربية كملف توأم (references/<name>.ar.md) أو كمدخل عربي بجانب المدخل الإنجليزي، ولا تحل محله أبداً.


البوابة

الخطوة 1. التكامل المستمر أخضر على المصفوفة الكاملة (لينكس وويندوز، بايثون 3.8 و3.10 و3.12 و3.13 و3.14 و3.15) كما هي معرّفة في .github/workflows/tests.yml. التشغيل المحلي لا يُحتسب.

الخطوة 2. اجتياز tests/test_docs_sync.py: يذكر rule-inventory.md بالضبط معرّفات القواعد التي يصدرها الفاحص، وكل توأم عربي يغطي نفس معرّفات القواعد التي يغطيها أصله الإنجليزي، ولا يذكر SKILL.md إلا ملفات موجودة.

الخطوة 3. إعادة تشغيل قياس الدقة الموثق في VALIDATION.md. صفر إيجابيات كاذبة على مجموعة الأوامر المحصّنة، وفصل بين المحصّن والمعرّض لا يقل عن الإصدار السابق. الرقمان يُسجلان في مدخل CHANGELOG.

الخطوة 4. إعادة تشغيل قياس الاستدعاء الخارجي عبر `scripts/measure_guards.py` وتسجيله: حمولات garak لكل من pi_shield و mcp_guard؛ وعينات snyk-labs/toxicskills-goof لفاحص المهارات عند وجوده. رقم استدعاء أقل من الإصدار السابق يمنع الوسم ما لم يشرح CHANGELOG المقايضة.

الخطوة 5. كل قاعدة جديدة تُشحن مكتملة: نص مساعدة بالإنجليزية والعربية في `scripts/rule_help.py`؛ مدخل في rule-inventory.md بوصف إنجليزي وآخر عربي؛ اختبار إيجابي واحد على الأقل (القاعدة تُطلق) واختبار سلبي واحد (شبيه حميد لا يُطلقها)؛ سطر في taxonomy-mapping.md (تصنيف CrowdStrike IM/PT مع معرّفات OWASP من LLM و ASI و AST و MCP حيث تنطبق)؛ بند مقابل في defense-checklist.md؛ ومرسى (CVE أو تنبيه أمني أو ورقة أو مواصفة أو تقرير حادثة) يعمل رابطه اليوم. تتطلب قواعد اللغة الطبيعية في pi_scan أيضاً أنماط كشف عربية في language_rules.py. أما قواعد skill_lint الخاصة بالبروتوكول فهي استثناء موثق من شرط الأنماط العربية: أسماء حقول YAML ومسارات الحزم مستقلة عن اللغة، لذلك لا تنطبق أنماط الكشف العربية، لكن يبقى التوثيق الثنائي وكل بند آخر في هذه الخطوة إلزامياً.

الخطوة 6. استبدل عنوان Unreleased في CHANGELOG.md بالوسم والتاريخ. أضف قسم "New in" في أعلى `references/version-history.md`، واذكر الوسم في مثال GitHub Action داخل README، وحدّث قائمة الموارد في SKILL.md. اضبط `__version__` في `scripts/__init__.py` و`version` في `pyproject.toml` على رقم الإصدار دون حرف v. أثناء التطوير تكون القيمتان `unreleased` ورقم الإصدار التالي مع `.dev0` مثل `2.13.0.dev0`. تتحقق اختبارات التوثيق والتركيب من الحالتين.

الخطوة 7. انسخ عددي قواعد فاحص الأوامر وفاحص المهارات من مخرجات `python check_rule_docs.py` إلى سجل التغييرات وملاحظات الإصدار على GitHub. أضف العدد الفعلي للاختبارات وأي حالات تخطٍّ من سجلات التشغيل النهائي.

مع بنية أدلة v2.9.1 شغّل `python check_evidence.py --source-zip source.zip path/to/bundle.skill` باستخدام أرشيف GitHub للنسخة المختبرة. يطابق الفحص بصمات العينات وأهداف الروابط المسجّلة ومراجع التحكيم وسجلات الفحص وتقارير SARIF والملخص. يفحص `--strict` الاتساق الداخلي دون أرشيف المصدر. للفهرس القديم استخدم الأمر دون الخيارين. تحقّق من الوسم والعنوان المؤرخ وسجّل بصمة الحزمة النهائية في مرجع مستقل. لا يُعيد الفحص تشغيل العينات ولا يثبت مصدر الحزمة.

يجب أن يطابق تعليق أرشيف المصدر معرّف الالتزام. لحساب بصمة الشجرة، رتّب الملفات بحسب مساراتها النسبية دون المجلد الجذر. لكل ملف أضف مساره بترميز UTF-8 وبايتًا صفريًا وبصمته الست عشرية بحروف صغيرة ثم LF إلى حساب SHA-256 واحد. حد الفحص الصارم لكل أرشيف 10 آلاف عنصر و128 MiB بعد فك الضغط، وحد تقرير JSON المقروء 4 MiB. يبقى حد الفهرس 256 KiB.

الخطوة 8. مراسي CVE تُفحص واحداً واحداً. كل منها يرتبط بتنبيه أمني. وعند وجود معرّفين لمشكلة واحدة يُذكر الاثنان مع ملاحظة.

الخطوة 9. الوسم. إذا ظهر أي شيء بعد الوسم، يُرفع رقم الإصدار الترقيعي ويُعاد من الخطوة 1؛ الوسوم لا تُنقل ولا تُحذف أبداً.

## التحقق من الإصدارات

بعد نجاح فحوص الوسم، تأكد من تفعيل **Enable release immutability** في إعدادات
المستودع. أنشئ مسودة للإصدار المستقر على الوسم المختبر. أرفق حزمة
`skill-lint-evidence-vX.Y.Z.skill` وملف `SHA256SUMS.txt` فقط. اكتب بصمة
الحزمة بحروف صغيرة ثم مسافتين واسم الملف ونهاية سطر LF واحدة. احتفظ
بنسخة مستقلة من البصمة.

شغّل [أوامر فحص المسودة](#before-publication) من نسخة موثوقة بعد ضبط
`TAG` للوسم و`COMMIT` لمعرّف الالتزام الكامل من البناء الناجح و`DRAFT_ID`
لرقم المسودة. تفحص الأوامر المرفقين بعد تنزيلهما، وتقارن حجميهما وبصمتيهما
ببيانات GitHub وتطابق الأدلة مع شجرة المصدر. أعد الفحص بعد أي تعديل.
انشر المسودة نفسها بعد نجاح الفحص. يقفل GitHub الوسم والمرفقات عند النشر
ويُصدر شهادة للإصدار، ويبقى العنوان ونص الملاحظات قابلين للتعديل.

تحقق بعد النشر من علامة **Immutable** ونجاح مسار **Verify release**.
ينزّل المسار المرفقات مجددًا ويتحقق من الشهادة والملفين ويطابق أرشيف
المصدر بصورة منفصلة. إذا لم يبدأ المسار تلقائيًا، شغّله من **Actions**
على الفرع `main` بالوسم ومعرّف الالتزام المختبر. أعد المحاولة عند تعذّر
التنزيل أو تأخر الشهادة. عند اختلاف البصمات اتبع الخطوة 9.

يستخدم فحص طلبات السحب الإصدار التاريخي v2.11.0 مع تثبيت معرّف الالتزام
وبصمة الحزمة. هذا الفحص لا يشهد بأن الإصدار القديم محمي. لا يستخدم مسار
النشر الاستثناء `--allow-legacy`، ويقتصر قبوله محليًا على الإصدارات حتى v2.11.0.
