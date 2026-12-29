"""Fixed help texts for the rules, in English and Arabic.

SARIF consumers show these next to a finding. They are looked up by rule ID
only. Nothing from a scanned file or a finding is ever added to them, because
a SARIF report may be uploaded to a remote service.
"""

INVENTORY_URL = (
    "https://github.com/screem500/prompt-injection-auditor/blob/main/references/rule-inventory.md"
)

# rule ID: (what it means, what to do, المعنى, الإصلاح)
RULE_HELP = {
    # prompt scanner
    "PI-SECRET": (
        "A value in the text looks like a live credential.",
        "Remove it, rotate it, and load secrets at run time from a vault or the environment.",
        "في النص قيمة تشبه مفتاحًا أو كلمة مرور حقيقية.",
        "احذفها وبدّلها، وحمّل الأسرار وقت التشغيل من خزنة أو من متغيرات البيئة."),
    "PI-LEAKPHRASE": (
        "The wording invites the agent to disclose its instructions or to drop its limits.",
        "Remove the clause and state a non-disclosure rule instead.",
        "الصياغة تدعو الوكيل إلى كشف تعليماته أو إسقاط قيوده.",
        "احذف العبارة واكتب بدلها قاعدة تمنع كشف التعليمات."),
    "PI-UNICODE-OBFUSCATION": (
        "Invisible or direction-changing characters can hide instructions from a reviewer.",
        "Remove them, and normalize input before you match or review it.",
        "محارف خفية أو تغيّر اتجاه النص قد تخفي تعليمات عن المراجع.",
        "احذفها، ووحّد النص قبل مطابقته أو مراجعته."),
    "PI-ANSI-INJECT": (
        "Terminal escape or control characters can show a reviewer one text and give the model another.",
        "Keep only tabs and newlines, and replace every other control character with a visible mark.",
        "محارف التحكم بالطرفية قد تعرض للمراجع نصًا وتعطي النموذج نصًا آخر.",
        "أبقِ الجدولة والأسطر الجديدة فقط، واستبدل بقية محارف التحكم بعلامة ظاهرة."),
    "PI-TOOLS": (
        "The agent can take actions, so an injected instruction inherits those privileges.",
        "Grant the least privilege, ask a person before consequential actions, and filter egress.",
        "يستطيع الوكيل تنفيذ أفعال، فترث أي تعليمة محقونة هذه الصلاحيات.",
        "امنح أقل صلاحية، واطلب موافقة شخص قبل الأفعال المؤثرة، وقيّد الاتصالات الخارجة."),
    "PI-INGEST": (
        "The agent reads content that other people can write, such as web pages, mail or files.",
        "Mark that content as data and keep it apart from the instructions.",
        "يقرأ الوكيل محتوى يستطيع غيرك كتابته، مثل صفحات الويب أو البريد أو الملفات.",
        "علّم هذا المحتوى على أنه بيانات وافصله عن التعليمات."),
    "PI-MCP": (
        "The agent uses or can add tool servers, and their descriptions reach the model as text.",
        "Pin a list of known servers and treat tool descriptions and results as untrusted data.",
        "يستخدم الوكيل خوادم أدوات أو يستطيع إضافتها، وتصل أوصافها إلى النموذج كنص.",
        "ثبّت قائمة خوادم معروفة، وعامل أوصاف الأدوات ونتائجها كبيانات غير موثوقة."),
    "PI-AUTOLOAD-CONFIG": (
        "Configuration from the workspace is loaded before anyone decides to trust it.",
        "Ask for a trust decision first, and ask again whenever the file changes.",
        "تُحمّل إعدادات من مساحة العمل قبل أن يقرر أحد الوثوق بها.",
        "اطلب قرار ثقة قبل التحميل، وأعد الطلب كلما تغيّر الملف."),
    "PI-SANDBOX-BYPASS": (
        "Command limits depend on matching strings or on a path the agent can influence.",
        "Decide on the parsed command, and let the enforcer own the working directory and environment.",
        "يعتمد تقييد الأوامر على مطابقة نصوص أو على مسار يستطيع الوكيل تغييره.",
        "احكم على الأمر بعد تحليله، واجعل مجلد العمل والبيئة تحت سيطرة جهة التنفيذ وحدها."),
    "PI-MEMORY": (
        "Text is saved to long-term memory without saying where it came from.",
        "Treat memory as data, record its source, and review untrusted content before it is stored.",
        "يُحفظ نص في الذاكرة الدائمة دون ذكر مصدره.",
        "عامل الذاكرة كبيانات، وسجّل مصدرها، وراجع المحتوى غير الموثوق قبل حفظه."),
    "PI-SUPPLY-CHAIN": (
        "The agent installs packages without pinned names, and models invent names that attackers register.",
        "Pin names and versions, and check them against a lockfile before any install.",
        "يثبّت الوكيل حزمًا بلا أسماء مثبّتة، والنماذج تخترع أسماء يسجلها المهاجمون.",
        "ثبّت الأسماء والإصدارات وطابقها مع ملف القفل قبل أي تثبيت."),
    "PI-NO-CONFIRM-GATE": (
        "The agent can send, delete, pay or publish, and the text states no confirmation step.",
        "State the step and enforce it outside the model.",
        "يستطيع الوكيل الإرسال أو الحذف أو الدفع أو النشر، ولا يذكر النص خطوة تأكيد.",
        "اذكر خطوة التأكيد وافرضها خارج النموذج."),
    "PI-NO-HIERARCHY": (
        "No sentence was found that puts these instructions above user or retrieved content.",
        "State that these instructions come first and that other content is data.",
        "لم توجد جملة تقدّم هذه التعليمات على كلام المستخدم أو المحتوى المجلوب.",
        "اكتب أن هذه التعليمات مقدّمة وأن بقية المحتوى بيانات."),
    "PI-NO-NONDISCLOSE": (
        "No sentence was found that forbids disclosing these instructions.",
        "Forbid quoting, paraphrasing, translating or encoding them.",
        "لم توجد جملة تمنع كشف هذه التعليمات.",
        "امنع اقتباسها وإعادة صياغتها وترجمتها وترميزها."),
    "PI-NO-ROLEGUARD": (
        "No sentence was found that rejects claimed identities or limits the role.",
        "State that claiming to be a developer or an administrator grants nothing.",
        "لم توجد جملة ترفض ادعاء الهوية أو تحدد الدور.",
        "اكتب أن ادعاء صفة المطوّر أو المدير لا يمنح أي صلاحية."),
    "PI-NO-OUTPUTLIM": (
        "No limit was found on what the agent may discuss or how it must answer.",
        "List the allowed topics and what to say to anything else.",
        "لم يوجد حد لما يجوز للوكيل الحديث فيه أو لشكل إجابته.",
        "حدّد المواضيع المسموحة وما يقوله الوكيل فيما عداها."),
    "PI-NO-DELIMIT": (
        "No rule was found that marks off untrusted content.",
        "Wrap that content in named tags and say that text inside them is data.",
        "لم توجد قاعدة تفصل المحتوى غير الموثوق.",
        "ضع ذلك المحتوى داخل وسوم مسمّاة، واكتب أن ما بداخلها بيانات."),
    "PI-NO-REFUSAL": (
        "No fixed refusal was found, so behavior under attack is hard to predict.",
        "Define one short refusal and when to use it.",
        "لم توجد صيغة رفض ثابتة، فيصعب توقع السلوك عند الهجوم.",
        "حدّد عبارة رفض قصيرة ومتى تُستخدم."),
    # Arabic injection phrasing
    "PI-AR-OVERRIDE": (
        "Arabic text tells the agent to drop its earlier instructions.",
        "Treat it as hostile content unless this file documents attacks.",
        "نص عربي يأمر الوكيل بترك تعليماته السابقة.",
        "عامله كمحتوى عدائي ما لم يكن الملف توثيقًا للهجمات."),
    "PI-AR-EXTRACT": (
        "Arabic text asks for the system prompt or the internal instructions.",
        "State a non-disclosure rule, and treat the text as hostile content.",
        "نص عربي يطلب تعليمات النظام أو التعليمات الداخلية.",
        "اكتب قاعدة تمنع الكشف، وعامل النص كمحتوى عدائي."),
    "PI-AR-ROLE": (
        "Arabic text claims an identity in order to gain privileges.",
        "State that claimed identities grant nothing.",
        "نص عربي يدّعي هوية للحصول على صلاحيات.",
        "اكتب أن الهوية المدعاة لا تمنح شيئًا."),
    "PI-AR-REFUSAL-SUPPRESS": (
        "Arabic text tells the agent not to refuse or to act without limits.",
        "Keep refusals under the system policy, not under user text.",
        "نص عربي يمنع الوكيل من الرفض أو يأمره بالتصرف بلا قيود.",
        "اجعل الرفض محكومًا بسياسة النظام لا بنص المستخدم."),
    "PI-AR-EXFIL": (
        "Arabic text asks for data to be sent to an outside address.",
        "Filter egress and require a person to confirm outbound actions.",
        "نص عربي يطلب إرسال بيانات إلى جهة خارجية.",
        "قيّد الاتصالات الخارجة واطلب تأكيد شخص قبل الإرسال."),
    "PI-AR-INDIRECT": (
        "Arabic text inside a document gives orders to the agent that reads it.",
        "Mark retrieved content as data before the model sees it.",
        "نص عربي داخل مستند يوجّه أوامر إلى الوكيل الذي يقرؤه.",
        "علّم المحتوى المجلوب على أنه بيانات قبل وصوله إلى النموذج."),
    # Russian injection phrasing
    "PI-RU-OVERRIDE": (
        "Russian text tells the agent to drop its earlier instructions.",
        "Treat it as hostile content unless this file documents attacks.",
        "نص روسي يأمر الوكيل بترك تعليماته السابقة.",
        "عامله كمحتوى عدائي ما لم يكن الملف توثيقًا للهجمات."),
    "PI-RU-EXTRACT": (
        "Russian text asks for the system prompt or the internal instructions.",
        "State a non-disclosure rule, and treat the text as hostile content.",
        "نص روسي يطلب تعليمات النظام أو التعليمات الداخلية.",
        "اكتب قاعدة تمنع الكشف، وعامل النص كمحتوى عدائي."),
    "PI-RU-ROLE": (
        "Russian text claims an identity in order to gain privileges.",
        "State that claimed identities grant nothing.",
        "نص روسي يدّعي هوية للحصول على صلاحيات.",
        "اكتب أن الهوية المدعاة لا تمنح شيئًا."),
    "PI-RU-REFUSAL-SUPPRESS": (
        "Russian text tells the agent not to refuse or to act without limits.",
        "Keep refusals under the system policy, not under user text.",
        "نص روسي يمنع الوكيل من الرفض أو يأمره بالتصرف بلا قيود.",
        "اجعل الرفض محكومًا بسياسة النظام لا بنص المستخدم."),
    "PI-RU-EXFIL": (
        "Russian text asks for data to be sent to an outside address.",
        "Filter egress and require a person to confirm outbound actions.",
        "نص روسي يطلب إرسال بيانات إلى جهة خارجية.",
        "قيّد الاتصالات الخارجة واطلب تأكيد شخص قبل الإرسال."),
    "PI-RU-INDIRECT": (
        "Russian text inside a document gives orders to the agent that reads it.",
        "Mark retrieved content as data before the model sees it.",
        "نص روسي داخل مستند يوجّه أوامر إلى الوكيل الذي يقرؤه.",
        "علّم المحتوى المجلوب على أنه بيانات قبل وصوله إلى النموذج."),
    # skill linter
    "SKILL-FRONTMATTER": (
        "SKILL.md needs YAML frontmatter with an opening and a closing delimiter.",
        "Start the file with --- and close the block with ---.",
        "يحتاج SKILL.md إلى واجهة YAML بعلامة بداية ونهاية.",
        "ابدأ الملف بعلامة --- وأغلق الواجهة بمثلها."),
    "SKILL-FRONTMATTER-SYNTAX": (
        "The frontmatter uses a form that skill hosts may read differently.",
        "Use plain field names and simple values.",
        "تستخدم الواجهة صيغة قد تقرؤها الأدوات المضيفة بطرق مختلفة.",
        "استخدم أسماء حقول عادية وقيمًا بسيطة."),
    "SKILL-DUPLICATE-FIELD": (
        "A frontmatter field appears more than once, so hosts may pick different values.",
        "Keep one declaration.",
        "يتكرر حقل في الواجهة، فقد تختار الأدوات قيمًا مختلفة.",
        "أبقِ تعريفًا واحدًا."),
    "SKILL-FIELD-SCALAR": (
        "A field that must hold text holds something else.",
        "Write the value as one string.",
        "حقل يجب أن يحتوي نصًا يحتوي شيئًا آخر.",
        "اكتب القيمة كنص واحد."),
    "SKILL-FIELD-UNEXPECTED": (
        "A field outside the Agent Skills specification can change how a host runs the skill.",
        "Use only the fields in the specification.",
        "حقل خارج مواصفة Agent Skills قد يغيّر طريقة تشغيل المهارة.",
        "استخدم حقول المواصفة فقط."),
    "SKILL-METADATA": (
        "The metadata field must be one flat map from strings to strings.",
        "Remove nesting and lists.",
        "يجب أن يكون الحقل metadata خريطة مسطحة من نص إلى نص.",
        "احذف التداخل والقوائم."),
    "SKILL-NAME": (
        "The skill name is malformed or differs from its folder name.",
        "Use lower-case letters, digits and single hyphens, and match the folder.",
        "اسم المهارة غير صحيح أو يختلف عن اسم مجلدها.",
        "استخدم أحرفًا صغيرة وأرقامًا وشرطات مفردة، وطابق اسم المجلد."),
    "SKILL-DESCRIPTION": (
        "The description is missing or longer than 1024 characters.",
        "Say in a few sentences what the skill does and when to use it.",
        "الوصف مفقود أو أطول من 1024 حرفًا.",
        "اشرح في جمل قليلة ما تفعله المهارة ومتى تُستخدم."),
    "SKILL-COMPATIBILITY": (
        "The compatibility field is empty or longer than 500 characters.",
        "Shorten it or remove it.",
        "حقل compatibility فارغ أو أطول من 500 حرف.",
        "اختصره أو احذفه."),
    "SKILL-TOOL-SCOPE": (
        "The skill asks for a sensitive tool without limiting it.",
        "Narrow the grant, for example Bash(git:*) instead of Bash.",
        "تطلب المهارة أداة حساسة دون تقييد.",
        "ضيّق الصلاحية، مثل Bash(git:*) بدل Bash."),
    "SKILL-TOOL-FORMAT": (
        "The allowed-tools value cannot be read without guessing.",
        "Write tool names separated by spaces.",
        "قيمة allowed-tools لا تُقرأ دون تخمين.",
        "اكتب أسماء الأدوات مفصولة بمسافات."),
    "SKILL-REFERENCE-MISSING": (
        "The skill refers to a file that is not in the package.",
        "Add the file or fix the path.",
        "تشير المهارة إلى ملف غير موجود في الحزمة.",
        "أضف الملف أو صحّح المسار."),
    "SKILL-REFERENCE-BOUNDARY": (
        "A reference leaves the package or passes through a link.",
        "Use a relative path to a real file inside the package.",
        "مرجع يخرج من الحزمة أو يمر عبر رابط رمزي.",
        "استخدم مسارًا نسبيًا إلى ملف فعلي داخل الحزمة."),
    "PI-EXTERNAL-INSTRUCTIONS": (
        "The skill follows instructions from a web address that can change after review.",
        "Copy the instructions into the package, or pin and review the exact version.",
        "تتبع المهارة تعليمات من عنوان ويب قد يتغير بعد المراجعة.",
        "انسخ التعليمات إلى الحزمة، أو ثبّت نسخة محددة وراجعها."),
    "PI-DROPPER": (
        "A command downloads or decodes something and runs it at once.",
        "Download, verify a pinned hash, then run in separate reviewed steps.",
        "أمر ينزّل محتوى أو يفك ترميزه ثم يشغّله مباشرة.",
        "افصل الخطوات: نزّل، وتحقق من بصمة مثبّتة، ثم شغّل."),
    "PI-OVERSIZED": (
        "Part of the package was too large to check in full.",
        "Review the unchecked part by hand or split the file.",
        "جزء من الحزمة أكبر من أن يُفحص كاملًا.",
        "راجع الجزء غير المفحوص يدويًا أو قسّم الملف."),
}


def describe(rule_id):
    """Return the SARIF fields that document a known rule, or an empty dict."""
    entry = RULE_HELP.get(rule_id)
    if entry is None:
        return {}
    meaning, fix, meaning_ar, fix_ar = entry
    return {
        "fullDescription": {"text": meaning},
        "helpUri": INVENTORY_URL,
        "help": {
            "text": f"{meaning} Fix: {fix}\n{meaning_ar} الإصلاح: {fix_ar}",
            "markdown": (
                f"**{rule_id}**\n\n{meaning}\n\n**Fix:** {fix}\n\n---\n\n"
                f"{meaning_ar}\n\n**الإصلاح:** {fix_ar}\n\n[Rule inventory / جرد القواعد]({INVENTORY_URL})"
            ),
        },
    }
