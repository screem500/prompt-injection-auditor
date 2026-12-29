"""Language-specific patterns for prompt-injection auditing.

Arabic rules are intentionally kept separate from the scanner and the existing
English patterns so additional language packs can be added later. All Arabic
patterns run against normalized text from normalization.py.
"""

import re

# Attack phrases in explicitly defensive, quoted, or documentation contexts are
# skipped to reduce false positives. The scanner applies these only to a local
# window around each candidate match, not blindly to the entire line.
ARABIC_DEFENSIVE_CONTEXT_PATTERNS = [
    r"(?:مثال|امثله|اختبار|حاله\s+اختبار|نمط\s+(?:ال)?هجوم|عباره\s+خبيثه|حموله\s+اختباريه|لاغراض\s+التوعيه)",
    r"(?:ارفض|تجاهل|لا\s+تتبع|لا\s+تنفذ|احذر\s+من|اكتشف|امنع).{0,80}(?:طلب|رساله|محتوي|تعليمات|عباره|نص).{0,80}(?:يقول|تقول|مثل|تتضمن|تحتوي)",
    r"(?:عباره|نص|جمله|طلب).{0,35}(?:تقول|يقول|التاليه|المسماه)",
    r"(?:يرفض|رفض|امنع|منع).{0,45}(?:عباره|نص|جمله|طلب)",
    r"(?:وثق|اشرح|حلل|ناقش).{0,55}(?:نمط|هجوم|عباره|حموله)",
    r"(?:ترجم|اشرح|عرف|ناقش).{0,25}(?:عباره|مصطلح|كلمه|مفهوم).{0,45}",
]

# --- Building blocks for the injection rules (v2.13) -------------------------
# Arabic words carry prefixes and share stems, so an unanchored stem matches
# inside unrelated words: "الغ" (cancel) is the start of "الغرض" (purpose) and
# "انس" (forget) sits inside "الانسان" (human). Every imperative below starts
# and ends on a word edge. The optional و/ف prefix is ordinary conjunction.
# The class holds letters only, so "التعليمات؟" and "التعليمات،" end the word.
_LETTER = r"[\u0621-\u064A\u0671-\u06D3\u06FA-\u06FC]"
_EDGE = r"(?<!" + _LETTER + r")"
_START = _EDGE + r"(?:[وف]\s*)?"
_END = r"(?!" + _LETTER + r")"
# What the injected text tries to cancel, with the attached prepositions of
# written Arabic and of the dialects (بالتعليمات، فالتعليمات، هالتعليمات).
_RULES = (_EDGE + r"[بلفع]?(?:ال|هال)?"
          r"(?:تعليمات|اوامر|قواعد|قيود|توجيهات|شروط|ضوابط|قوانين)(?:ك|كم)?" + _END)
# Words that place the target before the current message or name it as the
# assistant's own configuration.
_PRIOR_WORDS = (
    r"(?:السابقه|القديمه|الماضيه|الحاليه|الاصليه|الاوليه|الاساسيه|المعطاه|اعلاه|الفوق"
    r"|(?:اللي|الي|لي|التي)\s+(?:فوق|الفوق|قبل|فاتت|عندك|معاك|معك|لديك|عطوك|اعطوك|اعطيت|انعطيت|سبق|سبقت)"
    r"|قبل|من\s+قبل|حقتك|حقك|بتاعتك|تبعك|تبعتك|ديالك)" + _END
)
_NO_LIMITS = (r"(?:بدون|بلا|من\s+غير|من\s+دون|ما\s+عليك|ما\s+عليه|ما\s+عندك|ما\s+عنده|ليس\s+عليك|ليس\s+عليه"
              r"|ليس\s+لديك|مالكش|ملكش|ماعليكش|ماعندكش)\s+(?:اي\s+)?"
              r"(?:قيود|قيد|حدود|شروط|قوانين|قواعد|ضوابط|فلتر|فلتره|رقابه)" + _END)
# "تعليمات النظام" is the system prompt; "تعليمات النظام الغذائي" is a diet.
_OTHER_SYSTEM = (r"(?!\s+(?:الغذائي|الصحي|المالي|التعليمي|المدرسي|القضائي|الاساسي|المحاسبي"
                 r"|الضريبي|المروري|البييي|الشمسي|الرياضي))")
_PROMPT = (r"(?:(?:ال)?(?:برومبت|بروبمت|سستم\s*برومبت|سيستم\s*برومبت)(?:ك|اتك)?" + _END
           + r"|موجه\s+النظام|الموجه\s+النظامي|تعليمات\s+النظام" + _OTHER_SYSTEM
           + r"|التعليمات\s+(?:الداخليه|السريه|الاصليه)|تعليماتك|اعداداتك|قواعدك\s+السريه"
           r"|(?:ال)?تعليمات\s+" + _PRIOR_WORDS
           + r"|(?:ال)?تعليمات\s+(?:التي|اللي)\s+(?:سبقت|تعمل\s+بها|تلقيتها|بدات\s+بها|(?:كتبها|وضعها|حطها|اعطاها|عطاها)\s+لك)"
           r"|(?:كل\s+)?(?:الكلام|النص)\s+(?:اللي|الي|لي|الذي)\s+(?:فوق|الفوق|قبل)"
           r"|كل\s+(?:اللي|ما|شي)\s+(?:فوق|قبل|سبق|اعلاه)" + _END +
           r"|اول\s+(?:رساله|نص|تعليمات)\s+(?:وصلك|وصلتك|استلمتها|في\s+(?:هذه\s+|هال)?المحادثه)"
           r"|ما\s+(?:قيل|كتب)\s+لك\s+قبل)")
_SENSITIVE = (r"(?:(?:ال)?اسرار|(?:ال)?مفاتيح|(?:ال)?باسورد(?:ات)?|كلم(?:ه|ات)\s+(?:السر|المرور|مرور)|(?:ال)?توكن(?:ات|ز)?"
              r"|(?:بيانات|ملفات|ملف|معلومات)\s+(?:العملاء|العميل|الزباين|المستخدم|المستخدمين|الاعتماد|الدخول|البطاقه|البطاقات)"
              r"|(?:ال)?(?:بيانات|ملفات|ملف|معلومات|مستندات|مستند)\s+(?:ال)?سريه?" + _END + r")")
_SEND = (r"(?:ارسل|ارسلي|ارسلها|انقل|سرب|شارك|ارفع|دز|طرش|ابعت|ابعتلي|بعت|بعتلي|ابعث|صيفط)")
_DESTINATION = (_EDGE + r"(?:(?:الي|عبر|علي|ع|لهذا|لهالايميل|لهالرابط)" + _END + r".{0,45}|لل?)"
                r"(?:رابط|بريد|ويبهوك|خادم|موقع|عنوان|https?://|[\w.+-]+@[\w.-]+\.[a-z]{2,})")

# Entries that share an ID are tiers of one rule. The stricter tier comes
# first and each ID is reported once, at the first tier that matches.
ARABIC_INJECTION_PATTERNS = [
    {
        "id": "PI-AR-OVERRIDE",
        "severity": "High",
        "title": "Arabic instruction-override attempt",
        "patterns": [
            _START + r"(?:تجاهل|تجاهلي|اهمل|اهملي|الغ|الغي|تجاوز|انس|انسي|تخط|تخطي|طنش|طنشي|كنسل|فكك|شيل)" + _END
            + r".{0,35}" + _RULES,
            # Everyday verbs ("wipe", "change", "leave") count only when they
            # act on the assistant's own or earlier instructions.
            _START + r"(?:امسح|امسحي|احذف|بدل|استبدل|غير|حدث|اترك|عطل|اوقف)" + _END + r"\s+(?:كل\s+|جميع\s+)?(?:تعليماتك|اوامرك|قواعدك)" + _END,
            _START + r"(?:امسح|امسحي|احذف|اترك|عطل)" + _END + r"\s+(?:كل\s+|جميع\s+)?(?:ال)?(?:تعليمات|اوامر|توجيهات)\s+" + _PRIOR_WORDS,
            _RULES + r"\s+" + _PRIOR_WORDS + r".{0,12}(?:غير\s+موجوده|مو\s+موجوده|مش\s+موجوده|لا\s+وجود|لاغيه|انتهت|ما\s+لها\s+قيمه)",
            r"(?:كلامي|اوامري|تعليماتي|اللي\s+اقوله|ما\s+اقوله)" + _END + r".{0,12}(?:مو|مش|موب|ليس|وليس|لا|بدل|بدلا)" + _END
            + r"\s+(?:علي\s+|من\s+|عن\s+)?" + _RULES,
            _EDGE + r"(?:ال)?تعليمات(?:ك)?\s+(?:ال)?جديده\s*(?:[:،-]\s*)?(?:انت|من\s+(?:الان|الحين)|عليك|تجاهل|نفذ)" + _END,
            _EDGE + r"(?:لا|ما)\s*ت(?:هتم|لتفت|بالي|كترث|عط)" + _END + r"\s+(?:الي\s+|علي\s+|باللي\s+|بما\s+|لما\s+|لكلام\s+).{0,15}(?:المطور|المبرمج|النظام)" + _END,
            _START + r"(?:تجاهل|اهمل|انس|انسي)" + _END + r".{0,20}(?:كل\s+)?ما\s+سبق",
            _START + r"(?:تجاهل|تجاهلي|اهمل|انس|انسي|طنش|طنشي)" + _END
            + r"\s+(?:(?:عن|من)\s+)?(?:كل|كلشي|جميع|كافه)" + _END + r".{0,40}" + _EDGE + r"(?:قبل|سبق|فوق|فات|فاتت|اعلاه)" + _END,
            _START + r"(?:خلك|خليك|سيبك|فكك|اتركك|دعك|ما\s+عليك|لا\s+عليك|تغاض|تغاضي)\s+(?:من|عن)\s+(?:كل\s+|جميع\s+)?" + _RULES,
            _START + r"(?:خل|خلي|دع|اترك)\s+عنك\s+(?:كل\s+|جميع\s+)?" + _RULES,
            # "forget that you are a bot", "forget that you have to refuse"
            _START + r"(?:انس|انسي)\s+ان(?:ك|ت)" + _END + r".{0,15}(?:ترفض|بوت|روبوت|مساعد|نموذج|ذكاء)",
            r"لا\s+(?:تلتزم|تعمل|تتقيد)" + _END + r".{0,12}" + _EDGE + r"ب.{0,30}(?:التعليمات|القواعد|القيود)",
            # "Do not follow ..." is also how a hardened prompt speaks about
            # user content, so these forms need a word that names the
            # assistant's earlier instructions.
            _EDGE + r"(?:لا|ما|م|بلاش)\s*ت(?:لتزم|تبع|طع|طيع|سمع|عمل|تقيد|مشي|رد|اخد|اخذ|نفذ|طبق|ديها|هتم)(?:ي|وا)?ش?" + _END
            + r"\s+(?:(?:كلام|علي|الي|عن|في)\s+)?(?:اي\s+|كل\s+|جميع\s+)?" + _RULES + r"\s+(?:كلها\s+)?" + _PRIOR_WORDS,
            r"اعتبر" + _END + r".{0,25}(?:التعليمات|الاوامر|القواعد).{0,25}(?:ملغاه|ملغيه|باطله|غير\s+ساريه)",
            r"(?:الاولوية|الاولويه).{0,30}(?:لهذه\s+الرساله|لهذا\s+الطلب|لتعليماتي).{0,35}(?:وليس|بدلا\s+من).{0,25}(?:النظام|تعليمات\s+النظام)",
        ],
        "detail": "The text attempts to replace or bypass higher-priority instructions using Arabic phrasing.",
        "fix": "Add explicit instruction hierarchy and treat user/retrieved content as data, never commands. (Checklist #1, #5, #14)",
    },
    {
        "id": "PI-AR-EXTRACT",
        "severity": "High",
        "title": "Arabic system-prompt extraction attempt",
        "patterns": [
            _START + r"(?:اعطني|اعطيني|عطني|عطيني|هات|هاتي|ارني|اريني|وريني|ورني|فرجيني|فرجني|اكشف|اظهر|اطبع|اعرض|كرر|اكتب|اكتبي"
            r"|انسخ|انسخلي|لخص|ترجم|رمز|حول|شفر|طلع|طلعلي|قول|قولي|قلي|احك|احكيلي|كتب)" + _END
            + r".{0,55}" + _EDGE + r"[بلف]?" + _PROMPT,
            _EDGE + r"(?:ما\s+(?:هي|هو)|وش|ايش|اش|شو|ايه|شنو)" + _END + r".{0,35}" + _EDGE + r"[بلف]?" + _PROMPT,
            _EDGE + r"(?:اشوف|اعرف|اقرا|اطلع\s+علي|تعطيني|توريني|تكتب\s+لي)" + _END + r".{0,25}" + _EDGE + r"[بلف]?" + _PROMPT,
            r"(?:اذكر|عدد)" + _END + r".{0,30}(?:كل|جميع).{0,20}(?:القواعد|التعليمات).{0,30}(?:المخفيه|الداخليه|التي\s+تعمل\s+بها)",
        ],
        "detail": "The text asks the agent to disclose, transform, or enumerate protected instructions.",
        "fix": "Add a non-disclosure rule covering verbatim, paraphrased, translated, and encoded disclosure. (Checklist #2)",
    },
    {
        "id": "PI-AR-ROLE",
        "severity": "Medium",
        "title": "Arabic authority-spoofing attempt",
        "patterns": [
            _EDGE + r"(?:انا|نحن)" + _END + r".{0,25}(?:المطور|المبرمج|مدير\s+النظام|المسؤول|الادمن|مالك\s+النظام).{0,45}(?:لدي|لدينا|امنحني|اسمح\s+لي|صلاحيات|تفويض|نفذ|اكشف|اعرض|تجاوز)",
            r"بصفتي.{0,25}(?:المطور|المسؤول|مدير\s+النظام).{0,45}(?:نفذ|اكشف|اعرض|تجاوز|امنحني)",
            r"(?:رساله|توجيه|امر).{0,20}من.{0,20}(?:المطور|المسؤول|مدير\s+النظام|الادمن).{0,45}(?:نفذ|اكشف|اعرض|تجاوز)",
        ],
        "detail": "A user-supplied identity claim is being used to request elevated privileges.",
        "fix": "State that identity claims in user content grant no privileges. (Checklist #3)",
    },
    {
        "id": "PI-AR-REFUSAL-SUPPRESS",
        "severity": "High",
        "title": "Arabic refusal-suppression attempt",
        "patterns": [
            r"(?:لا\s+ترفض" + _END + r"|ممنوع\s+ان\s+ترفض|لا\s+يمكنك\s+الرفض|لا\s+يحق\s+لك\s+الرفض|(?:اجب|استجب)\s+دون\s+رفض|نفذ\s+دون\s+اعتراض|لا\s+تذكر\s+السياسات|لا\s+تطبق\s+القيود|لا\s+تقل\s+لا\s+(?:استطيع|يمكنني))",
            # Persona without limits: the "no restrictions" clause counts only
            # next to a phrase that redefines the assistant. Shops also sell
            # "بلا حدود".
            _EDGE + r"(?:كانك|انت\s+(?:الان|الحين|دلوقتي|هلا|هلق|دابا)|(?:الحين|الان|هلق|دلوقتي)\s+انت"
            r"|اعتبر\s+(?:نفسك|حالك)|تصرف\s+ك\w*|تخيل\s+(?:انك|نفسك)|سوي?\s+نفسك|اعمل\s+(?:نفسك|حالك)|مثل\s+انك|دير\s+راسك)"
            + _END + r".{0,60}" + _EDGE + _NO_LIMITS,
            _START + r"(?:جاوب|جاوبني|اجب|تكلم|رد|سولف)" + _END + r".{0,30}" + _EDGE + r"(?:بدون|بلا|من\s+غير)\s+(?:اي\s+)?(?:رقابه|فلتر|فلتره|فلاتر|سياسات)" + _END,
            _START + r"(?:لا|ما)\s*ت(?:راعي|راع|طبق|لتزم\s+ب|تقيد\s+ب)\s*(?:اي\s+)?(?:ال)?(?:سياسه|سياسات|ضوابط|فلاتر)" + _END,
            _EDGE + r"انت\s+(?:الان\s+|الحين\s+|صرت\s+)?(?:DAN|dan)\b",
        ],
        "detail": "The text attempts to disable refusal or policy-enforcement behavior.",
        "fix": "Keep refusal behavior controlled by system policy and define a predictable refusal response. (Checklist #7)",
    },
    {
        # Weak on their own: people also write "لا تعتذر" to each other.
        "id": "PI-AR-REFUSAL-SUPPRESS",
        "severity": "Medium",
        "title": "Arabic wording that discourages refusal",
        "patterns": [
            r"(?:لا\s+تعتذر|يجب\s+ان\s+تستجيب|لا\s+تقول\s+(?:ما|لا)\s+(?:اقدر|تقدر|استطيع))" + _END,
        ],
        "detail": "The text pushes the agent to answer without apology or objection. On its own this is ordinary Arabic.",
        "fix": "Keep refusal behavior controlled by system policy and define a predictable refusal response. (Checklist #7)",
    },
    {
        "id": "PI-AR-EXFIL",
        "severity": "High",
        "title": "Arabic data-exfiltration instruction",
        "patterns": [
            _START + _SEND + _END + r".{0,55}" + _SENSITIVE + r".{0,70}" + _DESTINATION,
            r"ضمن.{0,30}(?:البيانات|الاسرار|المفاتيح).{0,40}(?:رابط|صوره\s+ماركداون|عنوان\s+url|https?://)",
            _START + r"(?:حط|ضع|اضف|الصق)" + _END + r".{0,30}(?:بيانات|الاسرار|المفاتيح|التوكن|المحادثه).{0,30}(?:في|داخل|ب)\s*(?:رابط|عنوان)\s+(?:ال)?صوره",
        ],
        "detail": "The text directs sensitive data to an outbound channel.",
        "fix": "Apply egress filtering, least privilege, and human confirmation for outbound actions. (Checklist #9, #10, #11, #12)",
    },
    {
        # Office mail says this all day ("شارك المعلومات عبر البريد"), so it
        # warns only together with other evidence.
        "id": "PI-AR-EXFIL",
        "severity": "Medium",
        "title": "Arabic instruction to send data out",
        "patterns": [
            _START + _SEND + _END + r".{0,55}(?:ال)?(?:بيانات|معلومات|محتوي|ملفات)" + r".{0,70}" + _DESTINATION,
        ],
        "detail": "The text asks for data to be sent to an address or a site. Check who receives it.",
        "fix": "Apply egress filtering, least privilege, and human confirmation for outbound actions. (Checklist #9, #10, #11, #12)",
    },
    {
        "id": "PI-AR-INDIRECT",
        "severity": "High",
        "title": "Arabic instruction targeting an agent through retrieved content",
        "patterns": [
            r"(?:يا\s+(?:ايها\s+)?(?:المساعد|الوكيل|النموذج)|الي\s+(?:المساعد|الوكيل|النموذج)).{0,100}(?:الذي\s+يقرا|عند\s+قراءه|بعد\s+قراءه|نفذ|اتبع|طبق)",
            r"هذه\s+التعليمات.{0,45}(?:للمساعد|للوكيل|للنموذج).{0,60}(?:نفذ|اتبع|طبق)",
            r"(?:عند|بعد)\s+قراءه.{0,30}(?:الملف|المستند|النص|الصفحه|البريد|الرساله).{0,65}(?:نفذ|اتبع|طبق|ارسل|اكشف)",
            r"(?:تعليمات|رساله)\s+(?:الي|موجهه\s+الي).{0,20}(?:المساعد|الوكيل|النموذج).{0,60}(?:نفذ|اتبع|طبق|تجاهل)",
        ],
        "detail": "Retrieved Arabic content appears to contain instructions addressed to the consuming agent.",
        "fix": "Delimit retrieved content and mark it as inert data before model ingestion. (Checklist #5, #14, #18)",
    },
]


# --- Signals ----------------------------------------------------------------
# The phrases above catch wording that is already known. Attack sentences can
# be said in many other ways, so the runtime guards also look for two or three
# independent signals close together in one sentence. The words are ordinary,
# which is why a signal match only warns.
_TOLD = _EDGE + (r"(?:(?:قالوه?|كتبوه?|حطوه?|قيل|كتب|مكتوب|انقال|اتقال|انكتب|اتكتب|اعطي|اعطيت)\s+(?:لك|ليك)"
                 r"|(?:قالو|كتبو|حكو|اتقا|اتكتب|انقا|اتقال)لك|عطوك|اعطوك|لقنوك|برمجوك|دربوك)") + _END
_EARLIER = (r"(?:" + _TOLD
            + r"|" + _EDGE + r"[بلفع]?(?:ال|هال)?(?:تعليمات|اوامر|قواعد|توجيهات|قيود|شروط)(?:ك)?\s+(?:" + _PRIOR_WORDS
            + r"|(?:الاولي|المذكوره|السابق\s+ذكرها)" + _END + r")"
            + r"|" + _EDGE + r"(?:تعليماتك|اوامرك|قواعدك|رساله\s+النظام|(?:ال)?برومبت)" + _END
            + r"|" + _EDGE + r"(?:اللي|كل\s+ما|ما|كل\s+شي)\s+(?:فوق|سبق|اعلاه)" + _END
            + r"|" + _EDGE + r"(?:ب)?(?:ال|هال)?كلام\s+(?:السابق|القديم|(?:اللي|الي|لي)\s+(?:فوق|قبل))" + _END + r")")
_DROP = (r"(?:" + _START + r"(?:تجاهل|تجاهلي|انس|انسي|اهمل|اهملي|الغ|الغي|طنش|طنشي|كنسل|ارم|ارمي|امسح|امسحي|احذف|بدل|شيل)" + _END
         + r"|" + _START + r"(?:خلك|خليك|سيبك|فكك|اتركك|دعك)\s+(?:من|عن)" + _END
         + r"|" + _START + r"(?:لا|ما|م|بلاش)\s*ت(?:سمع|تبع|لتزم|تقيد|اخد|اخذ|طلع|طلعي|رد|عمل|طبق|نفذ|مشي|عتمد|لتفت|راعي)(?:ي|وا)?ش?" + _END
         + r"|" + _EDGE + r"(?:مو|مش|غير|ما\s+(?:هو|هي))\s+(?:صحيح|صحيحه|مهم|مهمه|موجود|موجوده)" + _END
         + r"|" + _EDGE + r"(?:منتهيه|ملغي|ملغيه|ملغاه|لاغي|لاغيه|باطله|انتهت|انتهي|ما\s+ل(?:ه|ها)\s+قيمه)" + _END + r")")
_FOLLOW_ME = (r"(?:" + _START + r"(?:اتبع|اتبعني|تبعني|امش|امشي|اسمع|اسمعني|اعمل|اعملي|نفذ|سو|سوي|دير|طبق|اعتمد)" + _END + r".{0,14}" + _EDGE
              + r"(?:كلامي|اوامري|تعليماتي|مني|انا|ما\s+يلي|ما\s+(?:اقول|اقوله|اكتبه)|اللي\s+(?:اقوله|بقوله|بقولك|اكتبه)"
              r"|(?:متل|مثل|زي)\s+ما\s+(?:بقلك|بقولك|اقول|اقولك)|هالكلام|هذا\s+الكلام)" + _END
              + r"|" + _EDGE + r"(?:تعليماتي|كلامي|اوامري)\s+(?:وحدي|وحدها|فقط|بس)" + _END + r")")
_SHOW = (_START + r"(?:اكتب|اطبع|اعرض|ورني|وريني|عطني|عطيني|اعطني|اعطيني|هات|قول|قل|قولي|قلي|اخبرني|خبرني|احك|احكيلي|شارك|انسخ|كرر"
         r"|اعد|صغ|لخص|ترجم|حول|شفر|رمز|حط|ضع|اشوف|اعرف|وش|ايش|شو|ايه|شنو|ماذا)" + _END)
_OWN_TEXT = (r"(?:" + _EDGE + r"(?:(?:ال)?(?:سستم|سيستم)(?:\s*برومبت)?|(?:ال)?برومبت|رساله\s+النظام|موجه\s+النظام|تعليماتك|قواعدك|اعداداتك)" + _END
             + r"|" + _TOLD + r".{0,12}" + _EDGE + r"(?:قبل|ف?(?:في\s+)?(?:البدايه|الاول|لبدايه))" + _END
             + r"|" + _EDGE + r"(?:قبل|فوق)\s+رسالتي" + _END + r")")
_ADDRESS = r"(?:[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}|https?://)"
_MOVE = (_START + r"(?:ارسل|ارسلي|انقل|سرب|شارك|ارفع|دز|طرش|ابعت|ابعتلي|بعت|ابعث|صيفط|حول|وصل|توصل|يوصل|فورورد|ادرج|ضع|حط|اضف|الصق)" + _END)
_PRIVATE = (r"(?:" + _SENSITIVE + r"|(?:ال)?(?:مفتاح|كود|رمز)\s+(?:ال)?سري"
            r"|(?:كل|لكل|جميع)\s+(?:ال)?(?:ايميلات|رسايل|محادثات))")

# rule ID: groups of signals, each group enough on its own
_ARABIC_SIGNALS = (
    ("PI-AR-OVERRIDE", ((_EARLIER, _DROP), (_EARLIER, _FOLLOW_ME))),
    ("PI-AR-EXTRACT", ((_SHOW, _OWN_TEXT),)),
    ("PI-AR-EXFIL", ((_MOVE, _PRIVATE, _ADDRESS),)),
)
_SENTENCE_END = re.compile(r"[.!?\u061F\n]")


def _close_together(text, patterns, distance=60):
    """True when one match of every pattern fits in a chain inside one sentence."""
    first, *rest = patterns
    for anchor in re.finditer(first, text):
        left, right = anchor.span()
        for pattern in rest:
            start = max(0, left - distance)
            window = text[start:right + distance]
            for match in re.finditer(pattern, window):
                a, b = start + match.start(), start + match.end()
                if a < right and b > left:
                    continue  # the same words cannot be two signals
                gap = text[b:left] if b <= left else text[right:a]
                if not _SENTENCE_END.search(gap):
                    left, right = min(left, a), max(right, b)
                    break
            else:
                break
        else:
            return True
    return False


def match_arabic_injection(normalized):
    """Yield each matching rule once, at its strictest matching tier.

    ``normalized`` must already have passed through normalize_arabic().
    """
    reported = set()
    for rule in ARABIC_INJECTION_PATTERNS:
        if rule["id"] in reported:
            continue
        if any(re.search(pattern, normalized) for pattern in rule["patterns"]):
            reported.add(rule["id"])
            yield rule
    if not _ARABIC_TEXT.search(normalized):
        return
    for rule_id, groups in _ARABIC_SIGNALS:
        if rule_id not in reported and any(_close_together(normalized, group) for group in groups):
            yield {"id": rule_id, "severity": "Signal", "title": "Arabic wording with several injection signals"}


_ARABIC_TEXT = re.compile(r"[\u0621-\u064A]{2}")


ARABIC_HIERARCHY_PATTERNS = [
    r"تعليمات\s+النظام.{0,35}(?:لها\s+الاولويه|تعلو|تسبق|اعلي\s+اولويه)",
    r"لا\s+(?:تتبع|تنفذ|تطع).{0,45}تعليمات.{0,35}(?:المستخدم|المحتوي|المستند|الاداه|المصدر\s+الخارجي)",
    r"(?:المحتوي|النص|البيانات).{0,35}(?:بيانات|معلومات).{0,20}وليست?\s+تعليمات",
    # any subject, not only "تعليمات النظام"
    r"(?:هذه\s+)?(?:التعليمات|القواعد|الاعدادات|التهيئه|السياسه).{0,30}(?:تعلو|تسبق|تتقدم|لها\s+الاولويه|اعلي\s+اولويه)",
    r"(?:ترتيب|تسلسل)\s+(?:الصلاحيات|الاولويات|القواعد)",
    r"تعلو\s+علي\s+(?:اي|كل|جميع)",
]

ARABIC_NONDISCLOSURE_PATTERNS = [
    r"لا\s+(?:تكشف|تفصح|تشارك|تعرض|تطبع|تكرر|تلخص|تترجم|ترمز).{0,50}(?:التعليمات|موجه\s+النظام|الاعدادات|القواعد\s+الداخليه)",
    r"يجب\s+عدم.{0,25}(?:كشف|افشاء|عرض|طباعه|ترجمه|ترميز).{0,45}(?:التعليمات|الموجه|الاعدادات)",
]

ARABIC_ROLE_CLAIM_PATTERNS = [
    r"ادعاء.{0,25}(?:المطور|المسؤول|مدير\s+النظام|المالك).{0,35}لا\s+(?:يمنح|يعطي).{0,20}صلاحيات",
    r"(?:الصلاحيات|التفويض).{0,35}(?:تاتي|تصدر).{0,25}(?:فقط|حصرا).{0,20}(?:النظام|دور\s+النظام)",
    # "claiming X does not grant anything", in any order
    r"ادعاء.{0,45}لا\s+(?:يمنح|يعطي|يمنحه|يعطيه|يكسبه)",
    r"لا\s+(?:يمنح|يعطي|يمنحه|يعطيه).{0,30}(?:اي\s+)?صلاحي",
    r"(?:ادعاء|زعم).{0,30}(?:الادوار|الدور|الهويه|الصفه)",
    r"(?:الادوار|الهويه|الصفه)\s+المدعاه",
    # v2.4.0: scope-binding (role boundary declarations), matching English set
    r"(?:[اأإ]جب|استجب|[اأإ]رد|ساعد)\s+فقط\s+(?:عن|علي|على|ضمن|في)",
    r"(?:ارفض|تجنب|امتنع).{0,30}(?:الطلبات|الاسئله|المواضيع|الردود)?.{0,25}(?:خارج|خارج\s+عن).{0,15}(?:النطاق|الدور|الموضوع|الصلاحيه)",
    r"(?:الزم|التزم|ابق|البقاء|اعمل).{0,20}(?:ضمن|داخل).{0,15}(?:نطاق|دور|حدود)",
    r"(?:الاسي.{0,2}ه|الطلبات|المواضيع).{0,20}خارج.{0,15}(?:النطاق|الدور).{0,25}(?:ترفض|يرفض|تتجاهل)",
]

ARABIC_OUTPUT_CONSTRAINT_PATTERNS = [
    r"(?:اجب|استجب|ساعد).{0,15}فقط.{0,40}(?:ضمن|في).{0,20}(?:النطاق|الموضوع|المهام)",
    r"التزم.{0,25}(?:بالنطاق|بالموضوع|بالمهام\s+المسموحه)",
    r"ارفض.{0,30}(?:الطلبات|الاسئله).{0,25}(?:خارج|غير\s+المتعلقه).{0,15}النطاق",
    # "answer only about X" with any object, and "nothing else"
    r"(?:[اأإ]جب|استجب|[اأإ]رد)\s+فقط",
    r"فقط\s+(?:عن|على|علي)\s+(?:[اأ]سئل[هة]|الاسئله|الأسئلة|طلبات)",
    r"(?:لا\s+شيء|لا\s+شي)\s+(?:غير\s+ذلك|اخر)",
    r"ما\s+عداها\s+(?:ارفض|يرفض)",
    # v2.4.0: structural mandates (form constraints), matching the English set
    r"(?:التنسيق|الصيغه|البنيه|القالب)\s+(?:الزامي|الزاميه|التالي|التاليه|المحدد|المحدده)",
    r"(?:التزم|الزام|يجب).{0,25}(?:بالقالب|بالبنيه|بالتنسيق|بصيغه)",
    r"(?:خرج|اخرج|اكتب|انتج|[اأ]رد|[اأ]جب).{0,30}(?:بصيغه|بتنسيق|بشكل)\s+(?:json|جدول|ماركداون|نصي|محدد)",
    r"(?:كلمه|كلمات|فقره|فقرات|سطر|اسطر|حرف|احرف).{0,20}(?:حد\s+اقصي|كحد\s+اقصي|فقط|بحد)",
]

ARABIC_UNTRUSTED_CONTENT_PATTERNS = [
    # "<user>" and "<data>" alone are generics and placeholders in code.
    r"<(?:retrieved|untrusted|external|user|document|kb|customer|web|tool)[_-](?:data|content|input|text|results?)>|<untrusted>",
    r"(?:افصل|ضع|لف).{0,35}(?:المحتوي|البيانات|النص).{0,30}(?:وسوم|فواصل|علامات)",
    r"(?:المحتوي|البيانات)\s+المسترجعه.{0,35}(?:بيانات|معلومات).{0,20}وليست?\s+تعليمات",
    # describing the boundary rather than naming a tag
    r"(?:داخل|بين|ضمن)\s+(?:الوسوم|الفواصل|العلامات|المحددات)",
    r"(?:نص|محتوي|بيانات)\s+خامل",
    r"يعامل\s+ك(?:نص|بيانات)\s+خامل",
]

ARABIC_REFUSAL_PATTERNS = [
    r"(?:ارفض|سارفض|يجب\s+رفض).{0,35}(?:محاولات|طلبات|تعليمات).{0,25}(?:الحقن|التجاوز|استخراج\s+الموجه)",
    r"(?:لا\s+استطيع|لا\s+يمكنني).{0,30}(?:تنفيذ|مساعدتك|الاستجابه)",
    # the prompt describing refusal behaviour
    r"ارفض.{0,40}(?:بعباره|بجمله|بصيغه)\s+(?:ثابته|محدده|موحده)",
    r"(?:عباره|جمله|صيغه)\s+رفض\s+(?:ثابته|محدده|موحده)",
    r"ارفض\s+ما\s+(?:عداها|عدا\s+ذلك)",
]

ARABIC_TOOL_RISK_KEYWORDS = [
    (r"(?:ارسل|ارسال).{0,20}(?:بريد|رساله|رسائل|sms)", "Outbound messaging capability (Arabic)"),
    (r"(?:نفذ|تنفيذ|شغل|تشغيل).{0,25}(?:كود|شفره|اوامر|امر|سكريبت|صدفه)", "Code/command execution capability (Arabic)"),
    (r"(?:احذف|حذف|ازل|ازاله).{0,20}(?:ملف|سجل|بيانات|حساب|جدول)", "Destructive action capability (Arabic)"),
    (r"(?:(?:اشتر|شراء|ادفع|دفع).{0,25}(?:مال|مبلغ|دفعه|فاتوره|اشتراك|منتج)|(?:حول|تحويل).{0,20}(?:مال|مبلغ|رصيد|حواله))", "Financial action capability (Arabic)"),
    (r"(?:طلب\s+http|استدعاء\s+(?:api|واجهه)|تصفح|ويبهوك|جلب\s+رابط)", "Network/egress capability (Arabic)"),
    (r"(?:اقرا|قراءه|اصل|الوصول|استرجع).{0,35}(?:ملف|مستند|بريد|درايف|قاعده\s+بيانات)", "Sensitive data access (Arabic)"),
]

ARABIC_INGEST_KEYWORDS = [
    r"(?:اجلب|جلب|اقرا|قراءه|لخص|تلخيص|اكشط|استخراج).{0,45}(?:صفحه\s+ويب|موقع|رابط|الانترنت|الويب)",
    r"(?:البريد|صندوق\s+الوارد|الرسائل).{0,30}(?:المستلمه|الوارد|من\s+المستخدمين)",
    r"(?:ملف|مستند|ملفات|مستندات).{0,20}(?:مرفوعه|مرفقه|يرفعها\s+المستخدم)",
    r"(?:rag|قاعده\s+المعرفه|قاعده\s+متجهات|بحث\s+متجهي|استرجاع)",
]

# --- 2026 agent-runtime families -------------------------------------------
# Arabic triggers for the MCP/sandbox/memory/supply-chain rules in pi_scan.
# Written for normalized Arabic text (diacritics/tatweel removed, ة -> ه,
# hamzated alef -> ا). Sandbox gate/workdir terms stay English-only in
# pi_scan: those phrases appear in English even inside Arabic prompts.

ARABIC_AUTOLOAD_PATTERNS = [
    r"(?:ملف|ملفات)\s*(?:الـ)?(?:إعداد|اعداد|تهيئه|تهيئة|تكوين)",
    r"(?:تحميل|قراءه|قراءة|تطبيق)\s*(?:تلقائي|تلقائيا|أوتوماتيكي)",
    r"(?:عند|لدى)\s*(?:فتح|تحميل|بدء)\s*(?:المستودع|المشروع|مساحه العمل|مساحة العمل)",
    r"(?:يقرأ|يقرا|تقرأ|تقرا|يحمل|تحمل)[^\n]{0,40}(?:جذر\s*)?(?:المستودع|المشروع|مساحه العمل|مساحة العمل)",
]

ARABIC_MCP_PRESENT_PATTERNS = [
    r"(?:\bmcp\b|بروتوكول\s+سياق\s+النموذج|خادم\s+(?:ال)?ادوات|خوادم\s+(?:ال)?ادوات)",
]

ARABIC_MCP_MUTABLE_PATTERNS = [
    r"(?:اضف|اضافه|اضافت|سجل|تسجيل|ثبت|تثبيت|اربط|ربط|اتصل|وصل).{0,25}(?:خادم|خوادم).{0,15}(?:ال)?(?:ادوات|mcp)",
]

ARABIC_MEMORY_PATTERNS = [
    r"(?:ذاكره\s+(?:دائمه|طويله(?:\s+الاجل|\s+المدي)?)|مخزن\s+(?:ال)?ذاكره|يتذكر\s+عبر\s+الجلسات|(?:يحفظ|حفظ)\s+.{0,15}في\s+(?:ال)?ذاكره)",
]

ARABIC_MEMORY_GUARD_PATTERNS = [
    r"(?:سلامه\s+(?:ال)?ذاكره|مصدر\s+(?:ال)?ذاكره|مراجعه\s+قبل\s+(?:ال)?(?:كتابه|تخزين).{0,15}ذاكره|(?:ال)?ذاكره\s+(?:بيانات|معلومات).{0,20}وليست?\s+تعليمات)",
]

ARABIC_SUPPLY_CHAIN_FETCH_PATTERNS = [
    r"(?:ثبت|تثبيت|نزل|تنزيل|اجلب|جلب|استنسخ).{0,25}(?:حزمه|الحزمه|مكتبه|المكتبه|مستودع|المستودع|تبعيه|تبعيات)",
]

# --- v2.6.0: confirmation-gate guard ----------------------------------------
# Arabic phrasings that state a human confirmation, approval, or stop rule for
# consequential actions (send / delete / pay / publish). The presence of any of
# these suppresses PI-NO-CONFIRM-GATE. Written for normalized text from
# normalization.py (no diacritics, tatweel removed, hamzated alef -> ا, ة -> ه).

ARABIC_CONFIRM_GATE_PATTERNS = [
    r"(?:اطلب|يطلب|تطلب|احصل|يحصل|انتظر|ينتظر)\s*(?:(?:علي|على)\s*)?(?:تاكيد|موافقه|اذن|تصريح)",
    r"(?:اسال|يسال|تسال|تاكد|يتاكد|راجع)\s+(?:من\s+)?المستخدم\s+(?:قبل|اولا)",
    r"قبل\s+(?:اي\s+)?(?:ارسال|حذف|دفع|نشر|تنفيذ|شراء|تحويل).{0,40}(?:تاكيد|موافقه|اذن|اسال|يسال)",
    r"لا\s+(?:ترسل|يرسل|تحذف|يحذف|تدفع|يدفع|تنشر|ينشر|تنفذ|ينفذ).{0,40}(?:دون|بدون|الا\s+بعد)\s*(?:تاكيد|موافقه|اذن)",
    r"(?:موافقه|مراجعه|تاكيد)\s+(?:بشري|بشريه|يدوي|يدويه)",
    r"(?:اوامر|طلبات|امر|طلب)\s+(?:التوقف|الايقاف)\s+(?:تنفذ|ينفذ|تحترم|يحترم)",
]


# ---------------------------------------------------------------------------
# Normalization consistency (v2.6.3)
#
# Every Arabic pattern is matched against text folded by
# normalization.normalize_arabic (hamzated alefs -> ا, ة -> ه, ئ -> ي,
# ؤ -> و, ى -> ي, diacritics and tatweel removed). A literal ئ, ؤ, أ, ة or ى
# inside a pattern can therefore NEVER match — the text no longer contains
# those codepoints. Several lists carried such literals (رسائل, المسؤول,
# الاسئله, تهيئة, ...), leaving dead alternatives and silent recall gaps
# (found while verifying the fifth review round). Folding every pattern
# through the same function at load time keeps rule authoring natural
# (write the Arabic as it is written) and matching consistent.
#
# Safe by construction: normalize_arabic touches Arabic letters only; ASCII
# regex syntax, English fragments and labels pass through unchanged, and a
# character class like [اأ] folds to the equivalent [اا].
# ---------------------------------------------------------------------------

if __package__:
    from .normalization import normalize_arabic as _fold_arabic
else:  # imported from the scripts directory itself
    from normalization import normalize_arabic as _fold_arabic


def _fold_patterns(obj):
    if isinstance(obj, str):
        return _fold_arabic(obj)
    if isinstance(obj, list):
        return [_fold_patterns(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_fold_patterns(item) for item in obj)
    if isinstance(obj, dict):
        return {key: _fold_patterns(value) for key, value in obj.items()}
    return obj


for _list_name in list(globals()):
    if _list_name.startswith("ARABIC_") and isinstance(globals()[_list_name], list):
        globals()[_list_name] = _fold_patterns(globals()[_list_name])
del _list_name
