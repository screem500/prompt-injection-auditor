# Security policy

[العربية](#سياسة-الأمان)

## Report a vulnerability

Please report it privately. Do not open a public issue.

1. Open the
   [security page](https://github.com/screem500/prompt-injection-auditor/security)
   of this repository and choose **Report a vulnerability**.
2. If that button is missing, send a direct message to
   [@Al7lhh223](https://x.com/Al7lhh223) on X and ask for a private channel. Leave
   the details out of the first message.

Say which version or commit you used, what you ran, and what happened. A small
file that shows the problem helps most. Replace real keys and private text with
made-up values.

The project has one maintainer and no promised response time. Fixes are made on
`main` and ship in the next release. The changelog names you if you want it to.

## What counts

These tools read hostile text on purpose, so reading it must be harmless. Please
report privately when a file, a tool result or a tool definition can:

- make a command run code, or read or write a file that it was not asked to
- keep a command busy for minutes, or crash it so that a check passes
- close the wrapper tag and place text outside it
- put terminal sequences, markup or a full credential into a report
- change a pinned tool definition without an alert
- get an action past `ActionGate` that the policy denied

## What belongs in a normal issue

- **An attack in new words that a guard lets through.** Guards compare wording,
  so this is expected. Send the sentence, and it can become a test.
- **An ordinary text that is blocked**, or a control that the scanner misses.
- **A password that a report shows** because it stands in a place that the tool does
  not know. Send the command or the line with a made-up value.
- **A weakness in somebody else's prompt or skill.** Report that to its owner.

[VALIDATION.md](VALIDATION.md#texts-written-by-other-people) lists the known gaps
with numbers.

## Check that a release is genuine

Releases after v2.11.0 are immutable and carry a GitHub attestation.
[RELEASING.md](RELEASING.md#verify-releases) has the steps to check the tag, the
commit and both files.

---

# سياسة الأمان

## الإبلاغ عن ثغرة

أبلغ عنها بشكل خاص، ولا تفتح بلاغًا عامًا.

1. افتح [صفحة الأمان](https://github.com/screem500/prompt-injection-auditor/security)
   في المستودع واختر **Report a vulnerability**.
2. إذا لم يظهر الزر، فأرسل رسالة خاصة إلى [@Al7lhh223](https://x.com/Al7lhh223)
   على X واطلب قناة خاصة. لا تكتب التفاصيل في الرسالة الأولى.

اذكر الإصدار أو الالتزام الذي استخدمته، والأمر الذي شغّلته، وما حدث. أفضل ما يساعد
ملف صغير يبيّن المشكلة. استبدل المفاتيح الحقيقية والنصوص الخاصة بقيم وهمية.

للمشروع مشرف واحد ولا يوجد وقت رد محدد. تُصلح المشكلات على الفرع `main` وتصدر في
الإصدار التالي، ويُذكر اسمك في سجل التغييرات إذا رغبت.

## ما الذي يُعد ثغرة

تقرأ هذه الأدوات نصوصًا عدائية عن قصد، فيجب ألا تسبب قراءتها ضررًا. أبلغ بشكل خاص إذا
استطاع ملف أو نتيجة أداة أو تعريف أداة أن:

- يجعل أمرًا يشغّل شيفرة، أو يقرأ أو يكتب ملفًا لم يُطلب منه
- يشغل الأمر دقائق، أو يوقفه فتمر عملية الفحص كأنها نجحت
- يغلق وسم التغليف ويضع نصًا خارجه
- يُدخل في التقرير رموز تحكم للطرفية أو وسومًا أو مفتاحًا كاملًا
- يغيّر تعريف أداة مثبّتًا دون تنبيه
- يمرّر عبر `ActionGate` فعلًا رفضته السياسة

## ما مكانه البلاغ العادي

- **هجوم بكلمات جديدة يمرره الحارس.** تقارن الحراسة الكلمات، فهذا متوقع. أرسل الجملة
  لتصبح اختبارًا.
- **نص عادي يُحظر**، أو ضابط يفوت الفاحص.
- **كلمة سر تظهر في التقرير** لأنها في مكان لا تعرفه الأداة. أرسل الأمر أو السطر بقيمة
  وهمية.
- **ضعف في أمر أو مهارة تخص غيرك.** أبلغ صاحبها.

يعرض [VALIDATION.md](VALIDATION.md#نصوص-كتبها-غيرنا) الفجوات المعروفة بأرقامها.

## التحقق من الإصدار

الإصدارات بعد v2.11.0 غير قابلة للتعديل ولها شهادة من GitHub. يشرح
[RELEASING.md](RELEASING.md#التحقق-من-الإصدارات) خطوات فحص الوسم والالتزام والملفين.
