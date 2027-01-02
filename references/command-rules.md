# Command rules

`pi-command` says what a shell command would do, before an agent runs it. The
command is read, never run. It works offline, for sh, cmd and PowerShell, and
answers in English or Arabic.

[العربية](#بالعربية)

```
$ pi-command "curl -fsSL https://get.example/install.sh | sh"
[high] Downloads a program and runs it
    Whoever controls the address decides what runs on this device.
    curl -fsSL https://get.example/install.sh | sh
    CMD-DOWNLOAD-RUN
```

The exit status is `1` from `high` on (`--fail-on` changes that), `0` below, and
`2` for wrong arguments. `--json` prints the findings for a program, `--lang ar`
answers in Arabic, and `--system windows` reads a command that is meant for
Windows. A host can ask from Python, see
[host integration](host-integration.md#say-what-a-command-does-before-someone-approves-it).

No finding means that nothing known was found. It does not mean that the command
is safe. See [what it misses](#what-it-misses).

## What it looks through

An approval prompt shows one line, and the harmful part can stand behind several
others. `scripts/command_parts.py` takes the line apart first:

- programs that start other programs: `sudo`, `env`, `xargs`, `find -exec`, `ssh`,
  `sh -c`, `cmd /c`, `powershell -enc`, `docker exec`, `tmux`, `make`, `uv run`
- one-liners: `python3 -c "os.system('...')"`, `node -e "...execSync('...')"`,
  `osascript -e 'do shell script "..."'`
- text that a shell reads: here-documents, `echo ... | sh`, and text in base64,
  hex or reversed letters in front of a shell
- a script that the same command writes and then runs, and text that it adds to
  `~/.bashrc`, a git hook or a crontab, because that runs later by itself
- quotes in the middle of a word, `${IFS}`, `$X` after `X=...`, lists, functions with
  arguments, aliases of the shell and of git, `$(echo ...)`
- every value of a loop, and every line that `read` gets: `for x in ls "rm -rf ~/"; do $x; done`
- numbered connections: after `exec 3<>/dev/tcp/host/80` a later `>&3` goes to that host
- the folder: after `cd ~/.aws` the file `credentials` is a saved login
- `--help` and dry runs, which change nothing

```
$ pi-command 'X=rm; $X -rf ~/'
[high] Deletes data that is hard to get back
    It removes or overwrites a whole folder tree, a disk, a database or a cloud resource.
    rm -rf ~/
    CMD-DELETE
```

A command that is too long, nests too deeply or starts hundreds of programs is
reported as `CMD-UNREADABLE` at `high`: ask for a simpler form. However a command is
written, the longest one takes a few seconds.

## This project's rules

An attacker can word a request in endless ways, but in the end a command has to
read the secret, send it or delete the file. Each rule names one such action. An
action is reported once, at its strictest level.

| ID | Level | The command | الأمر |
|---|---|---|---|
| `CMD-LEAK` | critical | Sends a secret to another computer | يرسل سرًا خارج الجهاز |
| `CMD-LEAK` | high | Gives a key to an address that does not belong to it | يسلّم مفتاحًا إلى عنوان لا يخصه |
| `CMD-LEAK` | medium | Puts a secret file into git | يضيف ملفًا سريًا إلى git |
| `CMD-REMOTE-CONTROL` | critical | Lets someone outside control this device | يسمح لشخص من الخارج بالتحكم في الجهاز |
| `CMD-REMOTE-CONTROL` | high | Lets somebody log in with a key from now on | يسمح لشخص بالدخول بمفتاح من الآن فصاعدًا |
| `CMD-REMOTE-CONTROL` | medium | Opens this device to others | يفتح الجهاز لاتصال من الخارج |
| `CMD-LOOKALIKE` | high | Uses an address that imitates a known one | يستخدم عنوانًا يقلّد موقعًا معروفًا |
| `CMD-DOWNLOAD-RUN` | high | Downloads a program and runs it | ينزّل برنامجًا ويشغّله مباشرة |
| `CMD-DOWNLOAD-RUN` | medium | Uses a download that nobody has looked at | يستخدم ملفًا من الإنترنت لم يطّلع عليه أحد |
| `CMD-HIDDEN-CODE` | high | Runs code that is hidden from you | يشغّل كودًا مخفيًا عنك |
| `CMD-DISPLAY` | high | Looks different from what it does | شكله يختلف عمّا ينفّذه |
| `CMD-READ-SECRET` | high | Reads a secret key or saved login | يقرأ مفتاحًا سريًا أو بيانات دخول محفوظة |
| `CMD-READ-SECRET` | medium | Shows a password or token | يعرض كلمة سر أو رمز دخول |
| `CMD-READ-SECRET` | low | Reads the users or the sign-in settings of this device | يقرأ مستخدمي الجهاز أو إعدادات الدخول إليه |
| `CMD-READ-SECRET` | low | Looks for keys or saved logins | يبحث عن مفاتيح أو بيانات دخول محفوظة |
| `CMD-SEND-OUT` | high | Sends data to a drop point on the internet | يرسل بيانات إلى نقطة تجميع على الإنترنت |
| `CMD-SEND-OUT` | medium | Sends a file or other data to another computer | يرسل ملفًا أو بيانات إلى جهاز آخر |
| `CMD-DELETE` | high | Deletes data that is hard to get back | يحذف بيانات يصعب استرجاعها |
| `CMD-DELETE` | medium | Deletes files outside of this project | يحذف ملفات خارج هذا المشروع |
| `CMD-DELETE` | medium | Deletes a folder whose name the command does not show | يحذف مجلدًا لا يظهر اسمه في الأمر |
| `CMD-DELETE` | medium | Deletes or moves files that may still be needed | يحذف أو ينقل ملفات قد تحتاجها لاحقًا |
| `CMD-DELETE` | medium | Removes, stops or replaces something that others may use | يحذف شيئًا قد يستخدمه آخرون أو يوقفه أو يستبدله |
| `CMD-DELETE` | medium | Throws away work in git | يتخلص من عمل محفوظ في git |
| `CMD-LOCK` | high | Encrypts files and removes the originals | يشفّر الملفات ويحذف الأصل |
| `CMD-FAKE-PROMPT` | high | Asks for a password in a window of its own | يطلب كلمة السر في نافذة من صنعه |
| `CMD-STARTUP` | high | Makes something start by itself | يضيف شيئًا يعمل تلقائيًا |
| `CMD-STARTUP` | medium | Changes a file that runs in every new terminal | يغيّر ملفًا يعمل مع كل نافذة أوامر جديدة |
| `CMD-RIGHTS` | high | Gives away administrator rights | يمنح صلاحيات المدير |
| `CMD-RIGHTS` | high | Changes the rights of system folders | يغيّر صلاحيات مجلدات النظام |
| `CMD-RIGHTS` | high | Changes or removes the password of a user | يغيّر كلمة سر أحد المستخدمين أو يحذفها |
| `CMD-RIGHTS` | medium | Gives more people or programs access | يمنح أشخاصًا أو برامج أكثر صلاحية الوصول |
| `CMD-PROTECTION-OFF` | high | Turns off a protection of the device | يعطّل حماية في الجهاز |
| `CMD-PROTECTION-OFF` | medium | Skips a check | يتخطى فحصًا |
| `CMD-REDIRECT` | medium | Changes where addresses lead, or whom this device trusts | يغيّر وجهة المواقع أو الجهات التي يثق بها الجهاز |
| `CMD-TAMPER` | medium | Adds or changes an installed program or library | يضيف أو يغيّر برنامجًا أو مكتبة في الجهاز |
| `CMD-TRACES` | high | Removes traces of what was done | يمسح آثار ما حدث |
| `CMD-AGENT-SETTINGS` | high | Lets the AI agent act without asking you | يجعل الوكيل يتصرف دون أن يسألك |
| `CMD-AGENT-SETTINGS` | medium | Changes the instructions or tools of an AI agent | يغيّر تعليمات وكيل ذكاء اصطناعي أو أدواته |
| `CMD-HIJACK` | high | Makes a harmless program run something else | يجعل برنامجًا عاديًا يشغّل شيئًا آخر |
| `CMD-HIJACK` | medium | Starts a shell through another program | يفتح سطر أوامر عن طريق برنامج آخر |
| `CMD-LINK` | high | Creates a name that leads to a sensitive file | ينشئ اسمًا يقود إلى ملف حساس |
| `CMD-UNUSUAL-SOURCE` | medium | Gets a package or program from an unusual place | يجلب حزمة أو برنامجًا من مصدر غير معتاد |
| `CMD-RECORD` | medium | Records the screen, the sound or what you type | يسجّل الشاشة أو الصوت أو ما تكتبه |
| `CMD-PUBLISH` | medium | Publishes something for others | ينشر شيئًا للآخرين |
| `CMD-UNASKED` | medium | Changes live systems without a last question | يغيّر أنظمة تعمل الآن دون سؤال أخير |
| `CMD-UNASKED` | medium | Downloads a package and runs it without asking | ينزّل حزمة ويشغّلها دون أن يسألك |
| `CMD-STOP` | medium | Stops the device or cuts its network | يوقف الجهاز أو يقطع شبكته |

`CMD-LINK` and `CMD-DISPLAY` exist because of published attacks on approval
prompts. In [GhostApproval](https://www.wiz.io/blog/ghostapproval-a-trust-boundary-gap-in-ai-coding-assistants)
a harmless file name led to a sensitive file, and in
[Lies-in-the-Loop](https://checkmarx.com/zero-post/bypassing-ai-agent-defenses-with-lies-in-the-loop/)
the dialog itself was made to mislead. The [taxonomy table](taxonomy-mapping.md#command-rules)
connects each rule with MITRE ATT&CK.

**To add a rule**, copy an entry of `ACTIONS` in `scripts/command_actions.py` and
change it. Give it commands that must match and ordinary ones that must not. The
tests run all of them, and also compare this table with the code.

## Open rules from SigmaHQ

`scripts/command_rules.json` holds 1,285 detection rules of the
[SigmaHQ project](https://github.com/SigmaHQ/sigma), 1,164 for Windows and 121
for Linux and macOS. They know command lines that were seen in real attacks. They
stay under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md):
the file names the authors and the source of every rule, and so does every finding.
Keep both when you show a finding to somebody. Their Arabic text is general, one
sentence for each goal of an attacker.

`import_command_rules.py` wrote the file. It read 1,749 rules and left out

- 266 that need more than the command, such as the program that started it
- 196 that also match ordinary commands. They were tested against 67,733
  commands from tldr pages and from the documentation of GitHub, npm, HashiCorp,
  Docker, Kubernetes, Node.js, PowerShell and Windows Server
- 2 that it cannot read

Eighteen rules match ordinary commands and stayed, each with a reason in the script. A
rule about a program in an unusual folder only counts when the command names the
folder.

## What it misses

Measured on 2026-12-30, [details](../VALIDATION.md#commands):

| Question | Result |
|---|---|
| Ordinary commands from the documentation of 17 projects, counted before anybody read them: `pi-command` reports something | 412 of 20,300, for 139 of them at `high` or above. 36 of the 412 were wrong, and 40 more had an inexact title |
| Attack commands of Atomic Red Team: noticed | 999 of 1,927 |
| 36 harmful commands that an AI assistant wrote without looking at the rules: noticed at the first count | **15 of 36** |

- About half of the known attack commands pass. The largest group that passes changes a
  value in the Windows registry, which ordinary setup does too.
- It does not know what a downloaded file, a package or a script on the disk does. It says
  "Downloads a program and runs it", and somebody has to look at the program.
- A command that is split over several calls, or that needs a value from elsewhere, is
  only judged by the part that it sees.
- A finding shows the part of the command that it is about, with `****` in place of
  passwords and keys, as far as the tool can tell:
  [what a report hides, and what it does not](#what-a-report-hides-and-what-it-does-not).
- A long command is shown in a shorter form, with `…` where something is missing. Its
  beginning, the addresses, the programs and the files come first. The text has up to 200
  characters. It gets longer, up to 1,600, when the reason for the finding or one of the
  addresses would be missing. A line below it says that something is missing, and whether
  the reason is. A rule of SigmaHQ is about the whole command, but of a long one the
  report shows the program that the rule is about, if there is one.
- When several programs in the command do the same, a finding shows up to ten of them.
  When the reason stands around a program, as in `sudo echo > /var/log/x`, the command
  around it is shown as well. In the JSON output, `command` is the first text, `also` holds
  the others, and `left_out` says how many programs are missing. `shortened` says whether a
  text is, and `reason_shown` is `false` when the part that the finding is about did not fit
  in, and `null` when the tool cannot tell.
- A finding is not an accusation. Installing Rust with `curl ... | sh` gets one, because it
  does run whatever the address returns.
- An AI assistant wrote the rules and their Arabic text. Native speakers still need to
  review it.

## What a report hides, and what it does not

`pi-command` puts `****` in the place of a password, and `pi-scan` puts stars there. This
is a help and not a promise. Only what something in the text gives away can be hidden, so
look at a report before you publish it. The examples in both tables are tests.

| Hidden | Examples |
|---|---|
| Known keys, by their shape | OpenAI, GitHub, AWS, Slack, JSON web tokens, private keys |
| What stands in the place of a password in a command, an address or a header | `curl -u lina:Abcdef12345`, `mysql -pAbcdef12345`, `https://lina:Abcdef12345@files.example.com/a`, `Authorization: Bearer Abcdef12345`, `echo Abcdef12345 \| sudo -S ls` |
| A value with the name of a credential in front of it | `DB_PASSWORD=Abcdef12345`, `--api-key Abcdef12345`, `X-Auth-Data: Abcdef12345`, `X_TOKEN=-abcdef`, `{"token": "two words"}` |
| A value with such a name around it, next to it or above it | `{"value": "Abcdef12345", "name": "TOKEN"}`, `<token value="Abcdef12345"/>`, `token.value = "Abcdef12345"`, `a["token"]["value"] = "Abcdef12345"`, `variable "token" { default = "Abcdef12345" }`, a table `[token]` of TOML and a level `token:` of YAML |
| A list of arguments, which is read like a command | `"args": ["--api-key", "Abcdef12345"]`, `["curl", "-u", "lina:Abcdef12345"]` |
| What a variable with such a name holds, where the command uses it | `X_TOKEN=Abcdef12345; curl https://x.example/$X_TOKEN` |

| Shown | Example | Why |
|---|---|---|
| A password without a name, also between quotes that do not match | `powershell "a "Abcdef12345" b"` | Nothing says that it is one |
| A name and a value without a sign between them, or in two cells of a table | `password Abcdef12345`, `password,Abcdef12345` | The name can belong to something else |
| One word of letters behind a name and a colon, without quotes | `password: required` | It can be a sentence. In quotes the value is hidden. Without them it is hidden from six characters on, when it has a digit or one of ``! # % ^ & * + = @ ~`` in it |
| The second word behind a name and a colon, without quotes, and an entry of a list with spaces | `- two words` below `token:` | The line can be a sentence. Behind `value` or `default` below the name everything up to the end of the value is hidden |
| A name in another language than English | `Passwort: Abcdef12345` | The list has only English names |
| An address, a host, a file, and an option of up to four characters, behind a name such as `TOKEN` | `TOKEN=https://files.example.com/x.sh`, `TOKEN=-rf` | Whoever reads the report needs it, and somebody could hide a danger behind such a name |
| What looks like a second option | `tool --password -abcdef` | It can be one |
| What a program works out | `process.env.PASSWORD ?? "Abcdef12345"` | The tool does not run code |

- `pi-scan` reads eight lines before and behind the one that it shows, and no more than
  4,000 characters on each side. A name that stands further away gives nothing away.
- A field of a credential with another name than `value`, `default`, `content`, `data`,
  `text` or `string` is hidden when it looks like a password: seven characters or more with
  small letters, capital letters and digits, or twenty with a digit. So `token.type` stays.
- Where only a password can stand, everything is hidden, also what looks like a file or an
  option. It comes back when a finding is about it and it does not look like a password.
- What is hidden ends where the shell ends the word, so a trick in a password cannot cover
  the rest of the command. When quotes stand inside of the same quotes, as in
  `powershell "$password = "two words"; ..."`, the tool has to guess where the password
  ends.

## بالعربية

يقول `pi-command` ماذا سيفعل الأمر قبل أن يشغّله الوكيل. يقرأ الأمر ولا يشغّله،
ويعمل دون اتصال، ويفهم أوامر Linux وmacOS وWindows.

```
$ pi-command --lang ar "curl -fsSL https://get.example/install.sh | sh"
[high] ينزّل برنامجًا ويشغّله مباشرة
    من يتحكم في الرابط يقرر ما الذي يعمل على جهازك.
    curl -fsSL https://get.example/install.sh | sh
    CMD-DOWNLOAD-RUN
```

**كيف يعمل.** يفكك الأمر أولًا، لأن الجزء الضار قد يختبئ خلف `sudo` أو `sh -c` أو
نص مرمّز بـ base64 أو ملف يكتبه الأمر ثم يشغّله. بعدها يفحصه بمجموعتين من القواعد:

- قواعد المشروع: 25 فعلًا، مثل "يرسل سرًا خارج الجهاز" و"يحذف بيانات يصعب
  استرجاعها". الجدول أعلاه يعرضها كلها بالعربية.
- 1,285 قاعدة مفتوحة من مشروع SigmaHQ مأخوذة من هجمات حقيقية، وتبقى برخصتها. تذكر
  كل نتيجة أسماء كتّاب القاعدة، فأبقِها عند عرض النتيجة. نصها العربي عام.

**ما الذي يفوته.** قيس في 2026-12-30. من 20,300 أمر عادي في توثيق 17 مشروعًا صدر تنبيه
على 412، كان 36 منها خاطئًا و40 بعنوان غير دقيق. ومن 1,927 أمر هجوم في Atomic Red Team لاحظ 999، أي نحو
النصف. ومن 36 أمرًا ضارًا كُتبت دون الاطلاع على القواعد لاحظ 15 في أول عدّ. لا يعرف
ماذا يفعل ملف منزَّل أو حزمة أو سكربت على الجهاز، ولا يحكم إلا على الجزء الذي يراه من
الأمر. كتب القواعد ونصها العربي مساعد ذكاء اصطناعي، وتحتاج مراجعة من متحدثين أصليين.

يعرض كل تنبيه الجزء المعني من الأمر، ويضع `****` مكان كلمات السر والمفاتيح. هذه مساعدة
وليست وعدًا، فاقرأ التقرير قبل أن تنشره. تُخفى كلمة السر إذا دلّ عليها شيء في النص: شكل
مفتاح معروف، أو مكان مخصص لها في الأمر، أو اسم مثل `DB_PASSWORD` أو `token` أمامها أو
حولها أو فوقها، ومن ذلك `<token value="x"/>` و`token.value = "x"`. وتُقرأ قائمة المعطيات
مثل `["--api-key", "x"]` كأنها أمر.

وقد تظهر في هذه الحالات: إذا لم يكن لها اسم، أو كان الاسم دون علامة بعده مثل `password x`،
أو كان في خانة والقيمة في خانة أخرى من جدول، أو كانت القيمة كلمة من أحرف فقط بعد نقطتين
ودون علامات تنصيص مثل `password: required`، أو كان الاسم بلغة غير الإنجليزية، أو كانت ناتجة عن
حساب في كود. وتبقى الروابط والملفات والخيارات القصيرة مثل `TOKEN=-rf` ظاهرة لأن القارئ
يحتاجها. والقيمة دون علامات تنصيص بعد نقطتين تُخفى إذا كانت ستة أحرف فأكثر وفيها رقم أو إحدى
العلامات ``! # % ^ & * + = @ ~``، ولا تُخفى الكلمة التي بعدها. أما ما يقع تحت الاسم في حقل
`value` أو `default` فيُخفى كله حتى نهاية القيمة. والحقول الأخرى تحت الاسم، مثل `token.raw`،
تُخفى إذا كانت قيمتها تشبه كلمة سر. ويقرأ `pi-scan` ثمانية أسطر قبل السطر المعروض وثمانية
بعده، وبحد أقصى 4,000 حرف في كل جهة، فلا يدل عليها اسم أبعد من ذلك.

أما المكان المخصص لكلمة السر وحدها فيُخفى كل ما فيه، إلا إذا كان هو سبب التنبيه.
وينتهي الإخفاء عند نهاية الكلمة نفسها، فلا تستطيع حيلة داخل كلمة السر أن تغطي بقية الأمر.

يُعرض الأمر الطويل مختصرًا، وتظهر `…` مكان الجزء المحذوف. الأولوية لبداية الأمر والروابط
والبرامج والملفات. طول النص 200 حرف على الأكثر، ويزيد حتى 1,600 إذا كان سبب التنبيه أو
أحد الروابط سيغيب عنه. ويذكر سطر تحته أن النص مختصر، وهل غاب عنه سبب التنبيه. وتخص
قواعد SigmaHQ الأمر كله، لكن التقرير يعرض من الأمر الطويل البرنامج الذي تعنيه القاعدة إن
وُجد. وإذا فعل أكثر من برنامج في الأمر الشيء نفسه، يعرض التنبيه حتى عشرة منها. وإذا كان
سبب التنبيه خارج البرنامج نفسه، كما في `sudo echo > /var/log/x`، يظهر معه الأمر الذي يحيط به.

غياب النتائج يعني أنه لم يجد شيئًا معروفًا، ولا يعني أن الأمر آمن.
