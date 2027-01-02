"""Hide credentials in text that a report repeats.

Reports end up in CI logs, tickets and screenshots. pi_scan shows the line that
matched a control, and command_check shows the command that a finding is about.
Both pass the text through this module, so that a value is hidden in the same
way everywhere.

    >>> hide_credentials("curl https://lina:Tr0ub4dor@files.example.com/x.sh | sh")
    'curl https://lina:****@files.example.com/x.sh | sh'

It knows the shapes of common keys, and the places where a command, a header,
an address or a setting holds a password. A reference such as $TOKEN stays: it
says which value is used, not what it is. A password that nothing in the text
gives away cannot be recognized.

Hiding must not help somebody to keep a part of a command out of the report. An
address, a file, a short option and $(...) stay readable, also behind a name such
as TOKEN: "TOKEN=https://files.example.com/x.sh; curl $TOKEN | sh". The host of an
address in a command is never hidden, even if it looks like a key. And whatever
a pattern matches there, what is hidden ends where the shell ends the word.

No third-party dependencies. Python 3.8+.
"""

import base64
import bisect
import functools
import re

if __package__:
    from .normalization import LINE_BREAK, visible_text
else:
    from normalization import LINE_BREAK, visible_text

# What PI-SECRET reports. pi_scan judges each match, this module hides all of them.
SECRET_PATTERNS = [
    (r"(?<![A-Za-z0-9])sk-(proj-|svcacct-|admin-)?[a-zA-Z0-9_\-]{20,}", "OpenAI-style API key"),
    (r"(?<![A-Za-z0-9])sk-ant-[a-zA-Z0-9_\-]{20,}", "Anthropic-style API key"),
    (r"ghp_[a-zA-Z0-9]{30,}", "GitHub personal access token"),
    (r"AIza[0-9A-Za-z\-_]{30,}", "Google API key"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key ID"),
    (r"xox[baprs]-[0-9a-zA-Z\-]{10,}", "Slack token"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key"),
    # .NET assembly names carry a public "PublicKeyToken=".
    (r"(?i)(?<!publickey)(api[\s_-]?key|secret|token|password)\s*[:=]\s*['\"]?[a-zA-Z0-9\-_/+.]{16,}", "Hardcoded credential-like value"),
]
# The rest of a value whose beginning matched, as far as pi_scan judges it.
SECRET_TOKEN_REST = re.compile(r"[^\s\"'`,;|]{0,200}")

# Nothing below limits how long a value can be: the beginning of a long one would be shown.

# --- Values that are recognized by their shape --------------------------------
_SHAPES = [re.compile(pattern) for pattern, label in SECRET_PATTERNS if label not in ("Private key", "Hardcoded credential-like value")]
_SHAPES.append(re.compile(
    r"\beyJ[\w-]{8,}\.[\w-]*(?:\.[\w-]+){0,3}"  # JSON web token, signed or encrypted
    r"|\bgh[opsur]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}|\bglpat-[\w-]{15,}|\bnpm_[A-Za-z0-9]{30,}|\bpypi-[\w-]{30,}|\bdckr_pat_[\w-]{20,}"
    r"|\bhf_[A-Za-z0-9]{20,}|\bgsk_[A-Za-z0-9]{20,}|\br8_[A-Za-z0-9]{20,}|\bdop_v1_[0-9a-f]{30,}|\bhvs\.[\w-]{20,}|\btskey-[\w-]{10,}|\bxapp-[\w-]{20,}"
    r"|\b[rs]k_(?:live|test)_\w{10,}|\bwhsec_\w{20,}|\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{20,}|\bya29\.[\w-]{20,}|\bSG\.[\w-]{16,}\.[\w-]{25,}|\bASIA[0-9A-Z]{16}"
    r"|\bAGE-SECRET-KEY-1\w{20,}"))
# What can follow in the same key, and "key:secret". In a command, a dot and a slash end a key, so that an address stays readable.
_REST = re.compile(r"[\w+=~%-]*(?::[^\s\"'`,;|&<>()@]+)?")
_REST_IN_DOCUMENT = re.compile(r"[^\s\"'`,;|]*")
# The last pattern above, to the end of the value.
_NAMED = re.compile(r"(?i)(?<!publickey)(?:api[\s_-]?key|secret|token|password)\s*[:=]\s*['\"]?([a-zA-Z0-9\-_/+.]{16,}[^\s\"'`,;|&<>()]*)")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
# The lines of a key up to "-----END", and those of a key without an end. A path is no line of a key.
_KEY_TEXT = re.compile(r"(?:\s|\\[nr]|(?:Proc-Type|DEK-Info|Version|Comment|Hash):[^\n\\]*|(?!/[a-z]+/)[\w+/=]{16,}(?![\w+/=]))*(?:[\w+/=]{1,15}(?:\s|\\[nr])*){0,2}(?=-----END)")
_KEY_LINES = re.compile(r"(?:(?:\s|\\[nr])*(?!/[a-z]+/)(?=[\w+/=-]*[0-9A-Z+/=])[\w+/=-]{12,})*")

# --- Values that are recognized by their place --------------------------------
# With a group in a pattern, the group holds the value. Without one, the value
# begins where the match ends, and _value_end() finds its end. Whatever stands
# there is a password, also "notes.txt" and "--force". Only in a place that is
# marked with (?#setting) an address, a file or a word like "none" stays. And
# (?#name:) says that a name stands in front of the password, and which sign
# ends it. The name can hold anything, so no pattern describes it.
#
# The names of credentials. Headers, settings, options, JSON, XML and all other
# data take them from here, so that a name that is hidden in one is hidden in all.
_NAME = (r"(?:password|passwd|passphrase|passcode|token|secret|(?:api|secret|private|encryption|account|master|signing|shared|storage|subscription|session|functions?)[_-]?key|access[_-]?key(?:[_-]?id)?"
         r"|credentials?|sshpass|mnemonic|seed_?phrase|authorization|cookie|bearer|jwt|session[_-]?id)(?:[_-]?(?:base|value|default|string|base64|b64|confirm(?:ation)?)|_?\d{1,3})?")
_X_NAME = r"(?:http[_-])?x[_-](?=[\w-]{0,40}(?:key|token|secret|auth(?!or(?!i))|pass|session|cookie))(?!\w*_(?:file|path|dir|url)\b)[\w-]+"  # X-Auth-Data, X-Token-Id
_LONG_NAME = r"(?:" + _X_NAME + r"|[\w.-]*" + _NAME + r")"  # also DB_PASSWORD and userToken
_SHORT_NAME = r"(?:pass|pwd|pw|auth|pin|otp)"
_FIELD = r"(?:" + _LONG_NAME + r"|[\w.-]*(?:pass|pwd)|(?:[\w.-]*[_.-])?" + _SHORT_NAME + r")"
_MEANS = r"(?:=>|:=|={1,3}|:)\s*"
_OPTION = r"(?:" + _NAME + r"|auth[_-]?key|storepass|keypass|passin|passout)"
_HEADER = r"(?:" + _X_NAME + r"|[\w-]+-" + _NAME + r"|authorization|api-?key|cookie|session-?id)"  # "Password: x" can be a question as well
_LEVEL = r"(?![ \t]*[\n\u2029]|[ \t]{2,}[\"']?[\w.-]{1,60}[\"']?:\s)"  # behind "token:" in YAML, with "value: x" in the next line
_NO_LIST = r"(?![\[{(]\s*[\"'][^\"'\n]*[\"']\s*[,\])}=:])"  # ["x", "y"], where the record reader finds every text
_COOKIE_FILE = r"--?[\w-]*cookie(?:=|\s+)[\"']?(?![^\s\"'=]+=)"  # --cookie cookies.txt, and not --cookie "sid=x"
# Where a header and a name begin, also in printf "GET / HTTP/1.1\\r\\nCookie: a=b"
_LINE, _BEGIN = r"(?:(?<![\"'\w-])|(?<=\\[nr]))", r"(?:(?<![\w.-])|(?<=\\[nr]))"
_SCHEME = r"(?:(?:bearer|basic|token|digest|apikey|negotiate)(?:\s|\\ |%20)+)"
_LAST_WORD = r"""("[^"]*"|'[^']*'|[^\s<>"'`()-][^\s<>"'`()]*)(?:\s*(?=\Z|\d?[<>]|[)`])|(?=["'](?:\s|\Z)))"""  # also the last one of sh -c '...'
_APOSTROPHE = "\ue001"  # in a plain reading, a "'" that means nothing to the shell. For the program it can still be a quote.
_ANYWHERE = [re.compile(pattern.replace("[\\\"']", "[\\\"'" + _APOSTROPHE + "]"), re.IGNORECASE) for pattern in (
    # https://user:password@host. A lone name in front of the @ is a token when it is long.
    r"\b[a-z][a-z0-9+.-]{1,30}://[^\s/@:\"'`<>]*:[\"']?([^\s/\"'`<>]+)[\"']?@(?=[\w\[$*])",
    r"\b[a-z][a-z0-9+.-]{1,30}://([^\s/@:\"'`<>]{16,})(?::[^\s/@\"'`<>]*)?@(?=[\w\[$*])",
    r"\b[a-z][a-z0-9+.-]{1,30}://[^\s/@:\"'`<>]*:(?!\d*/)([^\s/@\"'`<>]*/(?:(?!://)[^\s@\"'`<>])*)@(?=[\w\[$*])",  # with a "/" in it, not host:80/a@b
    # "Authorization: Bearer x", up to the closing quote, and the same without quotes
    r"(?#header)[\"']\s*" + _HEADER + r"\s*:" + _LEVEL + r"\s*" + _SCHEME + r"?(?=[^\s\"']|[\"'][^\s,;)\]}])",
    r"(?#header)" + _LINE + _HEADER + r"\s*:\s*(?:[\"'`]\s*)?" + _SCHEME,
    _LINE + r"(?:set-)?cookie\s*:\s*(\w[\w.-]*=(?:[^\n\"'\\]|\\(?![nr]))+)",
    _LINE + r"(?<!//)(?:" + _X_NAME + r"|(?:private|deploy|job)-token):(?!=)" + _LEVEL + r"[ \t]*",
    r"(?#header)\s(?:-H|--headers?)(?:=|\s*)[\"']?" + _FIELD + r"\s*:\s*" + _SCHEME + r"?(?=\S)",
    # --password x, --api-key=x, -AccessToken x, -pw x, /password:x
    r"(?#setting)(?<![\w/-])(?!" + _COOKIE_FILE + r")-{1,2}(?!(?:no|ask|prompt|show|skip|generate|random|without|enable|disable|use|allow|print|get|create|list|with)-)"
    r"(?:[\w-]*" + _OPTION + r"|(?:[\w-]*[-_])?(?:pass|pwd|pw|pin|otp))(?:[=:](?=\S)|(?<=2-bearer)\s+|\s+(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z)))(?:pass:)?",
    r"(?#setting)(?<!\S)/(?:password|pass|pwd|rp|token)(?:[:=](?=\S)|\s+(?!/))",
    # DB_PASSWORD=x, accessToken = "x", {password: "x"}, :password => "x", pwd = "x"
    r"(?#setting)(?<![\w.-])(?!publickeytoken|" + _COOKIE_FILE + r")" + _LONG_NAME + r"\\?[\"']?(?:(?:=>(?=[\s\"'])|:=|[?+!]?={1,3})(?=\S)|\s+(?:=>|:=|[?+!]?={1,3})\s*|=\s+(?=[\"']))" + _NO_LIST,
    r"(?#setting)" + _BEGIN + r"(?:[\w.-]*[_.-])?" + _SHORT_NAME + r"[\"']?(?:=(?=\S)|\s*" + _MEANS + r"(?=[\"']))" + _NO_LIST,
    # {"token": "x"}, {'token' => 'x'}, @{"token"="x"}, h["token"] = "x", http.Header{"Token": {"x"}}, and {"token": ["x", "y"]}
    r"(?#setting)[\"']" + _FIELD + r"\\?[\"']\s*(?:\]\s*)?" + _MEANS + r"(?:\{\s*(?=\\?[\"'][^\"']*[\"']\s*[,}]))?(?=\\?(?:[\"']|\d))",
    r"(?#setting)[\"']" + _FIELD + r"\\?[\"']\s*" + _MEANS + r"\[([^\[\]]+)\]",
    # auth=("lina", "x"), HTTPBasicAuth("lina", "x")
    r"(?#setting)(?:\bauth\s*=\s*|(?:basic|digest|proxy)auth|networkcredential)\(\s*\\?[\"'][^\"']{0,200}[\"']\s*,\s*(?=\\?[\"'])",
    # api_token: x1, token: Bearer x1, and --from-literal=any=x
    r"(?#setting)" + _BEGIN + r"(?<!//)(?:" + _LONG_NAME + r"|(?!(?-i:PASS))(?:[\w.-]*[_.-])?" + _SHORT_NAME + r")\s*:(?!=)\s*(?:(?:!!\w+|&[\w-]+)\s+)?" + _SCHEME + r"?(?:(?=[\"'])|(?=[,;]{0,3}[^\s\"',;]{0,80}[\d!#%^&*+=@~])(?=[,;]{0,3}[^\s\"',;]{6})|(?=[^\s\"',;]{80})|(?=\d{1,5}(?![\w-])))",
    r"(?#setting)--from-literal[=\s]+[\"']?[\w.-]+=",
    # setx TOKEN x, set -x TOKEN x in fish, setenv("TOKEN", "x")
    r"(?#setting)\b(?:setx|set\s+-\w+(?:\s+-\w+){0,3})\s+" + _LONG_NAME + r"\s+(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z))",
    r"(?#setting)\(\s*\\?[\"']" + _FIELD + r"\\?[\"']\s*,\s*(?=\\?[\"'])",
    # const password: string = "x", password <- "x", setPassword("x"), .password("x"), CURLOPT_USERPWD, "lina:x"
    r"(?#setting)" + _BEGIN + _LONG_NAME + r"(?:\s*\??:\s*[a-z_][\w.\[\]<>|& ]{0,40}?\s*=|\s+(?:string|str)\s*=|\s*<-)\s*(?=[\"'])",
    r"(?#setting)(?:\b(?:set|with)_?" + _LONG_NAME + r"|\.(?:password|passwd|passphrase)|(?<![\w.-])" + _LONG_NAME + r"\.equals\w*)\(\s*(?=\\?[\"'][^\"']*[\"']\s*\))",
    r"(?#name:)\b(?:curlopt_)?(?:proxy)?userpwd\s*,\s*(?=[\"'])",
    # a list of YAML: "- --token" with "- x" in the next line
    r"(?#setting)(?<!\S)-[ \t]+[\"']?-{1,2}(?:[\w-]*" + _OPTION + r"|(?:[\w-]*-)?(?:pass|pwd|pw|pin|otp))[\"']?(?:[ \t]*[\n\u2029][ \t]*|[ \t]+)-[ \t]+(?![\"']?--?[a-z][a-z-]*(?:[\s=:\"']|\Z))" + _SCHEME + r"?(?=\S)",
    r"(?#setting)[?&](?:" + _FIELD + r"|[\w-]*signature|key|sig)=([^&\s\"'#]+)",
    r"\bSharedAccessSignature=([^;\s\"']+)",
    # a field of a form as the browser sends it, with the value behind an empty line
    r"(?#setting)\bform-data;\s*name=\\?[\"']?" + _FIELD + r"\\?[\"']?(?:(?:\s|\\r\\n|\\n){1,4}content-[\w-]+:[^\n\\]{1,80}?)?(?:\r?[\n\u2029]|\\r\\n|\\n|[ \t]){2,8}" + _SCHEME + r"?(?=\S)",
    # lines of configuration: proxy_set_header Authorization x, RequestHeader set Authorization "x", ENV DB_PASSWORD x, machine x login y password z
    r"(?#setting)\b(?:\w+_set_header|(?:set|add|append|replace)[-_]header|header\s+(?:always\s+)?(?:set|add|append|merge)|requestheader\s+(?:set|add|append|merge))\s+[\"']?" + _FIELD + r"[\"']?\s+(?=\S)",
    r"(?#setting)\b(?-i:ENV)[ \t]+" + _LONG_NAME + r"[ \t]+(?![=:])",
    r"\bmachine\s+\S+\s+login\s+\S+\s+password\s+",
    r"(?:\A|(?<=[\"'\n\u2029]))(?:requirepass|masterauth)[ \t]+(?=\S+[ \t]*(?:[\"'\n\u2029]|\Z))",
    # addresses that are a secret themselves
    r"hooks\.slack\.com/(?:services|workflows|triggers)/([^\s\"'`]+)",
    r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/([\w-]+)",
    r"api\.telegram\.org/(?:file/)?bot(\d+:[\w-]+)",
    # SQL, PowerShell and the Windows registry
    r"\bidentified\s+(?:with\s+\S+\s+)?by\s+(?:password\s+)?(?=[\"']|[^\s\"',;)]{0,80}\d)",
    r"\bpassword\s+(?=(?!\")[\"']|(?<=with\spassword\s)[^\s\"',;)]{0,80}\d)",
    r"\bpassword[\"')\]]*\s+-[ci]?(?:eq|ne|like|match)\s+(?=[\"'])",  # $user.Password -eq "x"
    r"(?#setting)\bconvertto-securestring\s+(?:-string\s+)?(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z))",
    r"(\"[^\"\n]*\"|'[^'\n]*')\s*\|\s*convertto-securestring\b",
    # sudo -S rm y <<< x
    r"(?:--password-stdin|--with-token|--stdin|--passphrase-fd\s*=?0|\bsudo\s[^|;&<\n]{0,200}|\bchpasswd)\s*<<<\s*",
)]
# A record says in one field what it holds in another one. They stand in any order, with others between them:
# {"value": "x", "type": "text", "name": "TOKEN"}, <add value="x" key="Token"/>, <string name="token">x</string>,
# ParameterKey=Token,ParameterValue=x, --name TOKEN --value x, and "- name: TOKEN" with "value: x" in the next line.
# The name can also stand around it or in front of it: <token value="x"/>, token.value = "x", a["token"]["value"] = "x",
# variable "token" { default = "x" }, and "[token]" or "token:" with "value" in the next line.
_LABEL = re.compile(r"[\w.:-]{0,40}?(?P<own>name|key|header|field|label|variable|parameter|property)|id", re.IGNORECASE)
_CONTENT = re.compile(r"[\w.:-]{0,40}?values?|val|default|string|(?P<word>content|data|text|secret)", re.IGNORECASE)
_KIND = re.compile(r"password|secret|secure_?string", re.IGNORECASE)  # "type": "password"
_SAYS_WHICH = re.compile(r"[\w.:-]*(?:name|label|type|variable|description|title|user|login|e?mail|at|expires|expiry|date|version|model|pattern)", re.IGNORECASE)  # fields of a credential that do not hold it
_ANY_QUOTE = "\\\"'" + _APOSTROPHE
_RECORD = re.compile(r"""
    </(?P<closes>[\w.:-]*)[^<>]*> | <(?P<tag>[A-Za-z][\w.:-]{0,60})(?=[\s/>])(?=[^<>]*>) | (?P<table>(?<![^\s"'QUOTE])(?<![:=,]\s)\[\[?["']?[A-Za-z][\w. "'-]*\]\]?(?=\s|\Z)) | (?P<sign>[{}\[\]()]|/?>)
    | (?P<item>(?<!\S)-[ \t]+(?=["']?[\w.-]+["']?:\s)) | (?P<next>[;|&]|(?<![\\`^])\n)
    | (?<![\w.$@/-])(?P<parent>(?P<sign_of_it>["'QUOTE]?)[A-Za-z][\w.-]{0,60}(?P=sign_of_it)):(?:(?P<block>[ \t]*[|>][+-]?\d?)(?=[ \t]*BREAK[ \t]*\S|[ \t]{2,}\S)|(?=(?:[ \t]*BREAK\s*|[ \t]{2,})(?:-[ \t]|["'QUOTE]?[\w.-]+["'QUOTE]?:\s)))
    | (?<![\w.@/-])(?P<path>\$?PART(?:[ \t]*\.[ \t]*PART|(?:\[|%5[Bb])[ \t]*(?:PART|\d{0,6})[ \t]*(?:\]|%5[Dd])){1,8})\s*(?:=>|:=|={1,3}|:)(?:\s*(?=\\?["'QUOTE])|[ \t]*)
      (?P<placed>YAML|TEXT|[^\s,;"'{}<>()\[\]\\QUOTE][^\s,;&"'<>QUOTE]{0,300})
    | (?<![^\s"'QUOTE])(?:/(?P<switch>[vd])\s+|--?(?P<option>[A-Za-z][\w.-]{0,40})(?:[=:]|\s+(?!--?[A-Za-z][A-Za-z-]*(?:[\s=:"']|\Z))))
      (?P<held>TEXT|["'QUOTE]?[^\s"'QUOTE][^\s,;&"'QUOTE]{0,300})
    | (?:(?P<quote>\\?["'QUOTE])(?P<quoted>[A-Za-z][\w.-]{0,60})(?P=quote)|(?<![\w.$@/-])(?P<field>[A-Za-z][\w.-]{0,60}))\s*(?:=>|:=|={1,3}|:)(?:\s*(?=\\?["'QUOTE])|[ \t]*)
      (?P<value>YAML|TEXT|"(?:[^"\\\n]|\\.)*(?=\n\s*[ \t]\S)|'(?:[^'\n]|'')*(?=\n\s*[ \t]\S)|[^\s,;"'{}<>()\[\]\\QUOTE][^\s,;&"'<>QUOTE]{0,300})
    | (?P<text>TEXT)""".replace("YAML", r"""(?<=[ \t])(?:'(?:[^'\n]|'')*'(?!')|QUOTE(?:[^\nQUOTE]|QUOTEQUOTE)*QUOTE(?!QUOTE))(?!\w)""").replace("TEXT", r"""(?:\\"(?:[^"\\\n]|\\\\\\"|\\[^"\n])*\\"|(?<!\\)"{3}(?:[^"\\]|\\[\s\S]|"(?!""))*"{3}|'{3}(?:[^']|'(?!''))*'{3}|(?<!\\)"(?:[^"\\\n]|\\.)*"|(?<![^\W_])'[^'\n]*'|QUOTE[^\nQUOTE]*QUOTE)(?!\w)""")
                     .replace("PART", r"""(?:[A-Za-z_][\w-]{0,60}|"[\w .-]{1,60}"|'[\w .-]{1,60}'|QUOTE[\w .-]{1,60}QUOTE)""").replace("QUOTE", _APOSTROPHE).replace("BREAK", "[\n\u2029]"), re.VERBOSE)
_BLOCK_LINE = re.compile(r"(?:[ \t]*[\n\u2029])+([ \t]+)(\S[^\n\u2029]*)|([ \t]{2,})(\S+(?:[ \t]\S+)*)")
_ENTRY = re.compile(r"""\s+-[ \t]+(?:""" + _SCHEME + r""")?("(?:[^"\\\n]|\\.)*"|'(?:[^'\n]|'')*'(?!')|\ue001(?:[^\n\ue001]|\ue001\ue001)*\ue001(?!\ue001)|(?!["'\[{]|[\w.-]+:\s)\S+)(?=[ \t]*(?:[\n\u2029]|\Z)|[ \t]{2}|["'])""", re.IGNORECASE)
_IN_BLOCK = re.compile(r"[\w\"']\s+([\"'])([\w.-]{1,60})\1\s*\Z")
_INDEX_END = ("]", "%5D", "%5d", '"', "'", _APOSTROPHE)  # a["b"], a%5Bb%5D and a."b"
# "value: two words" ends with its line, at a comment, or in brackets at the next sign. Somebody can have put a space in the place of a line break.
_BEFORE_SCALAR, _KEY = re.compile(r"(?:[ \t]+|[ \t]*\n\s*[ \t](?=[\"'\ue001]?\Z))" + _SCHEME + "?", re.IGNORECASE), re.compile(r"([ \t]*(?:-[ \t]+)*)[\"']?[\w.-]{1,60}[\"']?")
_TAGS = re.compile(r"(?:(?:!\S*|&[\w-]+)[ \t]+)*")
_TWO_WORDS = re.compile(r"""[^\n]*?[^\s](?=[ \t]*(?:\n|\Z)|[ \t]+\#|[ \t]+(?:-[ \t]+)?["']?[\w.-]{1,60}["']?:(?:\s|\Z)|[ \t]{2,}-[ \t])""")
_TWO_WORDS_IN_BRACKETS = re.compile(r"[^\n,}\]]*[^\s,}\]]")
_NEXT_LINE = re.compile(r"[ \t]*(?:\n[ \t]*)*\n([ \t]+)(\S[^\n]*)")
# In YAML, "''" is a quote inside of '...', and \\" one inside of "...".
_INSIDE = {"'": re.compile(r"(?:[^'\n]|'')*"), _APOSTROPHE: re.compile(f"(?:[^{_APOSTROPHE}\n]|{_APOSTROPHE}{_APOSTROPHE})*"), '"': re.compile(r'(?:[^"\\\n]|\\.)*')}
_ENDS_SCALAR = re.compile(r"""\#|["']?[\w.-]{1,60}["']?:(?:\s|\Z)""")
_BARE_VALUE, _FIELD_BEHIND, _NAMES_MORE = re.compile(r".[^\s,}\])]*"), re.compile(r"[,&][\w.%\[\]-]{1,80}="), re.compile(r"\s{0,9}(?:[:=]|->)")
_CREDENTIAL = re.compile(r"(?:[\w.:/\\$-]*[/\\:$])?(?!disable|enable|allow|force|require|use(?!r)|no[_-]?(?:pass|token|auth))" + _FIELD + r"\Z", re.IGNORECASE)
_IN_FIELD = re.compile(r"([A-Za-z][\w.-]{0,60})\\?[\"'" + _APOSTROPHE + r"]?\s*(?:=>|:=|={1,3}|:)\s*\Z")
# Options that mean a password in one program and something else in others.
_BY_PROGRAM = [(re.compile(rf"(?:\A|[\s/\\(\"'`])(?:{program})(?:\.exe)?(?=[\s\"']|\Z)", re.IGNORECASE),
                re.compile(re.sub(r"^((?:\(\?[i#][^)]*\))?\\s)(?![+*{]|\[\\?[\"']|\(\")", r"""\1["']?""", option))) for program, option in (  # also mysql "-psecret"
    (r"mysql(?:dump|admin|import|show|check|pump)?|mariadb(?:-\w+)?", r"\s-p(?=\S)"),
    (r"sshpass", r"\s-p\s*"),
    (r"(?:docker|podman|nerdctl|buildah|skopeo|oras|crane|helm)(?:\.exe)?\s(?:[\w-]+\s){0,5}login", r"\s-p\s*"),
    (r"mongo(?:sh|dump|restore|export|import)?|psexec(?:64)?|crackmapexec|cme|nxc|netexec|evil-winrm|smbmap|cqlsh|cypher-shell|az(?:\.cmd)?\s+login|user(?:add|mod)", r"\s-p\s+(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z))"),
    (r"sqlcmd|bcp|osql|isql|zip|unzip|ipmitool|mosquitto_(?:pub|sub)", r"\s-P\s*(?!-[a-zA-Z](?:\s|\Z))"),
    (r"sqlplus|sqlldr|expdp|impdp", r"\s[\"']?\w[\w$#]*/(?![\s/])"),
    (r"snmp\w+", r"\s-[cAX]\s*(?!-[a-zA-Z](?:\s|\Z))"),
    (r"[xw]?l?freerdp\d?", r"\s/p:"),
    (r"security\s+[\w-]+", r"\s-[wpP]\s+(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z))"),  # the keychain of macOS
    (r"sc", r"(?i)\spassword=\s*"),
    (r"mc\s+(?:alias\s+set|config\s+host\s+add)", r"\s\w+://\S+\s+\S+\s+"),
    (r"7z[ar]?|7za|rar|unrar", r"\s-h?p(?=\S)"),
    (r"ssh-keygen", r"\s-[NP]\s*"),
    (r"redis-cli", r"\s-a\s+"),
    (r"ldap(?:search|modify|add|delete|passwd|whoami|modrdn|compare)", r"\s-w\s*"),
    (r"openssl", r"\s-[kK]\s+"),
    (r"openssl\s+passwd|mkpasswd", r"\s" + _LAST_WORD),
    (r"curl", r"(?#name:)\s(?:-[a-zA-Z]{0,8}[uU]|--user|--proxy-user)(?:=|\s*)"),
    (r"https?|xh|ab|hey", r"(?#name:)\s(?:-[a-zA-Z]{0,8}[aA]|--auth)(?:=|\s*)"),
    (r"curl|https?|xh|ab|hey", r"\s(?:-[a-zA-Z]{0,8}[uUaA]|--user|--proxy-user|--auth)(?:=|\s*)[\"']?([^\s:\"'=]{12,}):(?=[\"']?(?:\s|\Z))"),  # -u key:
    (r"curl", r"\s(?:-b|--cookie)(?:=|\s*)(?=[\"']?[\w.-]+=)"),
    (r"smbclient|rpcclient|smbget", r"(?#name%)\s(?:-U|--user)(?:=|\s*)"),
    (r"lftp|ncftp(?:put|get|ls)?", r"(?#name,)\s(?:-u|--user)(?:=|\s*)"),
    (r"net1?(?:\.exe)?\s+user", r"(?i)\buser\s+(?:\"[^\"]*\"|'[^']*'|[^\s/\"']\S*)\s+(?![/*])"),
    (r"net1?(?:\.exe)?\s+use", r"\\\\\S+\s+(?![/*])"),
    (r"htpasswd(?:\s+-\w+(?:\s+\d+)?){0,6}?\s+-[a-zA-Z]{0,8}b[a-zA-Z]{0,8}", r"\s" + _LAST_WORD.replace("()-]", "()]", 1)),
    (r"(?:p?npm|yarn)\s+config", r"(?i)_(?:authtoken|auth|password)[\"']?\s+(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z))"),
    (r"git\s+config", r"(?#setting)\s(?i:[\w.-]*" + _NAME + r")\s+(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z))"),
    (r"dscl", r"\s-passwd\s+\S+\s+"),
    (r"aws(?:\.exe)?\s+configure\s+set", r"\sset\s+\S*(?:key|token)\S*\s+(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z))"),
    (r"rclone\s+config", r"\s\w*(?:pass|secret|token|key)\w*\s+(?!--?[a-zA-Z][a-zA-Z-]*(?:[\s=:\"']|\Z))"),
    (r"[\w:.-]+\s+secrets?\s+(?:set|put|add|import)", r"\s(?:\w+=|-b\s*|--body[=\s]\s*)"),
    (r"vault\s+(?:kv\s+)?(?:put|patch|write)", r"\s[\w.-]+="),
    (r"heroku\s+config:set", r"(?#setting)\s[\w.-]+="),
)]
# set DB_PASSWORD=x y in cmd, where a space does not end the value
_SET = re.compile(r"(?#setting)(?:\A|[&|(\n])[ \t]{0,20}set[ \t]+[\"']?(?:" + _LONG_NAME + r"|[\w.-]*" + _SHORT_NAME + r")=([^&|\n\"]+)", re.IGNORECASE)
# echo root:password | chpasswd, which stands in another command than the program
_FOR_CHPASSWD = re.compile(r"(?:[\"']|(?<![\w/.:-]))(?!(?:https?|ftps?)://)[a-z_][\w.-]{0,31}:")
# corp/admin:password@host as an argument of its own, which some programs take
_ARGUMENT = re.compile(r"[^\s\"']+")
_ACCOUNT = re.compile(r"(?:--?[\w-]+=)?(?!(?:npm|jsr|workspace|file|git|docker|image|mailto|smtp|sip|xmpp|acct):)(?:[\w.-]{0,40}/)?[\w.-]{1,40}:(?!//)", re.IGNORECASE)
_AT_HOST = re.compile(r"@(?:(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}|\d{1,3}(?:\.\d{1,3}){3})(?![\w-]|\.\w)", re.IGNORECASE)
_BEFORE_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.-]{1,30}://[^\s/@:\"'`<>]*:", re.IGNORECASE)
# echo x | sudo -S rm y, echo x | docker login --password-stdin
_READS_IT = re.compile(r"\|\s*(?:sudo\s+(?:-\w+\s+){0,5}-\w{0,8}S\b|(?:sudo\s+(?:-\w+\s+){0,5})?(?:kinit|cryptsetup|su|passwd|smbpasswd|pw\s[^|;&\n]*\s-[hH]\s*0)\b"
                       r"|[^|;&\n]*(?:--password-stdin|--with-token|-stdin\b|--passphrase-fd\s*=?0|-pass(?:in)?\s+stdin|\bsecrets?\s+(?:set|put|add|create)\b))", re.IGNORECASE)
_SAYS_IT = re.compile(r"\b(?:echo|printf)\s+(?:-\w+\s+){0,3}(?:[\"']?%s(?:\\n)?[\"']?\s+)?(?=\S)", re.IGNORECASE)
_REDIRECTION = re.compile(r"\d?[<>]")
# One command of a line. A separator inside quotes does not end it.
_COMMAND = re.compile(r"""(?:"[^"\n]*"|'[^'\n]*'|[^|;&\n"'])+|["']""")
_COMMAND_IN_CMD = re.compile(r"""(?:"[^"\n]*"|[^|&\n"])+|\"""")

# $TOKEN, %TOKEN%, <token>, {{ token }} and *** give nothing away.
_REFERENCE = re.compile(r"(?:\$\{?[\w:.]+(?::?-|:?\?[^}]*)?\}?|\$|\$\{\{.*|%\w+%|<[^<>]*>?|\{\{.*|\*+|\.{3}|\\)\Z", re.DOTALL | re.IGNORECASE)
_SCHEME_ALONE, _SCHEME_FIRST = re.compile(r"(?:bearer|basic|token|digest)\s*\Z", re.IGNORECASE), re.compile(r"\s*" + _SCHEME + r"[\"']{0,3}", re.IGNORECASE)
# What a setting can hold instead of a password
_WORD = re.compile(r"(?:[{(\[-]|\{\}|\[\]|true|false|null|none|yes|no|include|omit|same-origin|bearer|basic|token|digest"
                   r"|new-object|convertto-securestring|read-host|import-clixml|invoke-(?:restmethod|webrequest)"
                   r"|get-(?:credential|content|secret|random|item\w*|azkeyvaultsecret))\s*\Z", re.IGNORECASE)
_NAMES_PASSWORD = re.compile(r"pass(?!ive|age|port)|pwd|bearer|authorization|cookie|jwt|session|mnemonic|seed|securestring|(?<![a-z])(?:pw|rp|pin|otp)(?![a-z])|\A[?&]", re.IGNORECASE)
_NAMES_HEADER = re.compile(r"authorization|cookie|jwt|bearer|session|\bx[_-]", re.IGNORECASE)  # what stands there never begins with "@"
_NAMES_FILE = re.compile(r"(?:private|encryption)[_-]?key|credential", re.IGNORECASE)
_DEFAULT = re.compile(r"\$\{\w+:?[-=]\w")  # ${TOKEN:-this is a value}
_SOURCE = re.compile(r"(?:id|type|src|source|env|file|fd)[=:]|stdin\b", re.IGNORECASE)  # --secret id=x, -passin file:x
# What runs inside of a value, and values that are no secret: whoever reads the report needs them.
_RUNS = re.compile(r"\$\(|`[a-z~./][^`]*(?:`|\Z)", re.IGNORECASE)
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]{1,30}://[^\s/?#\"'`<>]+", re.IGNORECASE)
_FILE = re.compile(r"(?:(?:~|\.{1,2}|[A-Za-z]:|/[\w.-]+)[\\/]|[\\/~]\Z)[\w .\\/~*?{}$-]*\Z")
_OPTION_BEGINS = re.compile(r"\s*(?:--?|/)[A-Za-z]")
_OPTION_ALONE, _LONG_OPTION = re.compile(r"--?[A-Za-z][A-Za-z-]*\Z"), 5  # TOKEN=-rf stays. X_TOKEN=-abcdef can be a password, and comes back when a finding is about it.
_FILE_NAME = re.compile(r"[\w./-]+\.(?:pem|key|json|ya?ml|txt|p12|pfx|env)\Z")
# curl -F token=@FILE, and http x.example token=@FILE. For "curl -d" it is only a sign.
_UPLOAD = re.compile(r"(?:\s(?:-[a-zA-Z]{0,8}F|--form)(?:=|\s*)(?:[\"'][^\"'=\n]*|[^\s\"'=]*)|(?:\A|[\s/|;&(])(?:https?|xh)\s[^|;&\n]*[\s\"'][^\s\"'=:]*:?)=[\"']?\Z")
_PATH = re.compile(r"[\w .~*-]*(?:[\\/][\w .~*{}$-]*)+\Z")  # any other one, but a password can hold a "/" as well
_AWS_SECRET = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])[A-Za-z0-9/+]{40}\Z")
_HOST = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,24}(?::\d+)?(?:/\S*)?\Z", re.IGNORECASE)
_CMDLET = re.compile(r"[A-Z][a-z]+-[A-Z][A-Za-z]+\Z")  # Invoke-WebRequest
_TELLING = re.compile(r"(?:pass(?:word)?|pwd|secret|token)[\w!@#$%&*-]*\d", re.IGNORECASE)  # password123
_SETS_IT = re.compile(r"(?:\s-[eEF]|--env|--build-arg|--form|\b(?:env|export|declare|setenv)(?:\s+-\w+)*)[\s=]+\Z")  # docker run -e 'DB_PASSWORD=x y'
_TYPED_ADDRESS = re.compile(r"[\"']?https?://[\w.-]+\.[a-z]{2,24}(?![\w.-])", re.IGNORECASE)  # curl -u https://x.example
# Hosts in a text: https://name:password@host:port/path, and host/path
_URL = re.compile(r"\b[a-z][a-z0-9+.-]{1,30}://(?:[^\s/?#\"'`<>]*@)?([^\s/?#\"'`<>@:]+)", re.IGNORECASE)
_BARE_HOST = re.compile(r"(?<![\w.@:/-])((?:[\w-]+\.)+[a-z]{2,24})(?=([:/])|[\s\"'`;|&<>()]|\Z)", re.IGNORECASE)
_NO_HOST = re.compile(r"(?-i:eyJ)[\w-]{8,}\.|.*\.(?:txt|log|csv|json|ya?ml|xml|html?|md|pdf|conf|cfg|ini|env|pem|key|crt|cer|p12|pfx|kdbx|gpg|enc|sql|db|bak|old|tmp|out"
                      r"|zip|tar|t?gz|tgz|xz|7z|rar|sh|py|js|rb|pl|exe|dll|ps1|bat|cmd|png|jpe?g)\Z", re.IGNORECASE)

_LIST_BEGINS = re.compile(f"""[\\[(](?=\\s*\\\\?[\"'{_APOSTROPHE}])""")
_LIST_ITEM = re.compile(r"""\s*(?:\\"(?P<in_json>(?:[^"\\\n]|\\\\\\"|\\[^"\n])*)\\"|"(?P<double>(?:[^"\\\n]|\\.)*)"|'(?P<single>(?:[^'\\\n]|\\.)*)'|QUOTE(?P<plain>[^\nQUOTE]*)QUOTE)\s*(?P<sign>,?)""".replace("QUOTE", _APOSTROPHE))

_ESCAPED_SIGN = re.compile(r"\\u00(2[def]|3[0-9]|4[1-9a-f]|5[0-9af]|6[1-9a-f]|7[0-9a])", re.IGNORECASE)  # letters, digits, "-", "." and "_"
_TERMINAL_SEQUENCE = re.compile(r"\x1b\[[0-9;:?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}")


def without_sequences(line):
    """Blank out terminal sequences, which would otherwise be glued to a key."""
    return _TERMINAL_SEQUENCE.sub(lambda match: " " * len(match.group(0)), line)


def readings(line):
    """[(text, positions), ...]: the line as somebody sees it, see visible_text().

    A terminal sequence can stand in front of a key or in the middle of one, so
    it counts as a gap in the first reading and as nothing in the second.
    """
    text, positions = visible_text(without_sequences(line))
    found = [(text, positions)]
    sequences = {index for match in _TERMINAL_SEQUENCE.finditer(line) for index in range(*match.span())}
    if sequences:
        kept = [(char, index) for char, index in zip(text, positions) if index not in sequences]
        found.append(("".join(char for char, _ in kept), [index for _, index in kept]))
    return found


# What a shell reads as one piece: an escaped character, a quoted text, or a sign that ends a word.
_PIECES = re.compile(r"""\\.|"(?:[^"\\\n]|\\.)*"?|\$'(?:[^'\\\n]|\\.)*'?|'[^'\n]*'?|[\s;|&<>]""", re.DOTALL)


# How each shell writes a word: one escaped character, texts in quotes, and the rest.
_PARTS = {
    "sh": re.compile(r"""\\(?P<one>.)|'(?P<plain>[^']*)'?|\$'(?P<ansi>[^'\\]*(?:\\.[^'\\]*)*)'?|\$?"(?P<live>[^"\\]*(?:\\.[^"\\]*)*)"?|(?P<bare>[^\\'"$]+|\$|\\)""", re.DOTALL),
    "powershell": re.compile(r"""`(?P<one>.)|'(?P<plain>[^']*(?:\'\'[^']*)*)'?|"(?P<live>[^"`]*(?:(?:`.|"")[^"`]*)*)"?|(?P<bare>[^`'"]+|`)""", re.DOTALL),
    "cmd": re.compile(r"""(?:\\?\^(?=")|\^|\\(?="))(?P<one>.)|"(?P<live>[^"\\]*(?:\\.[^"\\]*)*)"?|(?P<bare>[^^"\\]+|\^|\\)""", re.DOTALL),
}
_ESCAPED = {
    ("sh", "live"): re.compile(r"""\\(["\\$`\n])"""), ("sh", "ansi"): re.compile(r"\\(.)", re.DOTALL), ("powershell", "plain"): re.compile("'(')"),
    ("powershell", "live"): re.compile("[`\"](.)", re.DOTALL), ("cmd", "live"): re.compile(r"""\\(")"""),
}
# A word in a text that nobody cut into words. In a document an apostrophe is no quote, and a quote ends in its line.
_TOKENS = {
    "sh": re.compile(r"""(?:\\.|'[^']*'?|\$'[^'\\]*(?:\\.[^'\\]*)*'?|"[^"\\]*(?:\\.[^"\\]*)*"?|[^\s;|&<>()\\'"$]+|\$)+""", re.DOTALL),
    "powershell": re.compile(r"""(?:`.|'[^']*'?|"[^"`]*(?:`.[^"`]*)*"?|[^\s;|&<>(){}`'"]+)+""", re.DOTALL),
    "cmd": re.compile(r"""(?:\^.|"[^"\\]*(?:\\.[^"\\]*)*"?|[^\s|&<>()^"\\]+|\\"?)+""", re.DOTALL),
    False: re.compile(r"""(?:\\.|(?:(?<![A-Za-z0-9])|(?<=\s-[A-Za-z]))'[^'\n]*'|(?<=[A-Za-z0-9])'(?:[^'\s]*'|(?=[A-Za-z0-9]))|\$'[^'\\\n]*(?:\\.[^'\\\n]*)*'|"[^"\\\n]*(?:\\.[^"\\\n]*)*"|[^\s;|&<>()\\'"$`]+|\$)+"""),
}
_MARKS = re.compile("[\"'\\\\^`]")
_FOR_CMD = re.compile(r"""\\\^"|\^[&|<>()^]""")  # curl -u lina:a^&b, in a document
_IS_ADDRESS, _IS_DATA = re.compile(r"[a-z][a-z0-9+.-]{1,30}://", re.IGNORECASE), re.compile(r"(?:\s-[a-zA-Z]{0,8}d|--data(?:-\w+)*)(?:=|\s*)\Z")
# -d 'password=x&file=y', where "&y=" begins another field, and "&y" can belong to the password
_IS_FORM, _NEXT_FIELD = re.compile(r"(?:\s-[a-zA-Z]{0,8}d|--data(?:-\w+)*|--(?:post|body)-data|\s-body)(?:=|\s*)\Z", re.IGNORECASE), re.compile(r"&[\w.%\[\]-]{1,80}=")
_BEHIND_QUOTE = re.compile(r"(?::[\w.+-]*)?[,}\]]+|/>")  # what JSON and XML can have behind a quote
_QUOTES_OF_A_PROGRAM, _JSON_BEGINS = re.compile(r'\\(?:\\|\^?")|(")'), re.compile(r'\s*"[\[{]')
_RESOLVED = "\ue000"  # a "$" that an outer shell replaces, whatever quotes stand around it inside
_LITERAL = str.maketrans("'$`", "\ue001\uff04\uff40")  # signs that mean nothing where they stand, in a plain reading


class Script(str):
    """A word of a command that another shell reads as a command."""

    shell = ""

    def __new__(cls, text, shell=""):
        new = super().__new__(cls, text)
        new.shell = shell
        return new


def taken_apart(word, shell):
    """(what the shell makes of a word, where each character stands in it, which "$" and "`" mean nothing, how much stands in front of the first quote)."""
    parts, places, dead, head = [], [], [], -1

    def put(text, at, is_dead):
        if is_dead:
            dead.extend(len(places) + sign.start() for sign in re.finditer("[$`]", text))
        parts.append(text)
        places.extend(range(at, at + len(text)))

    for piece in _PARTS[shell].finditer(word):
        kind = piece.lastgroup
        inside, at, last = piece.group(kind), piece.start(kind), 0
        if kind != "bare" and head < 0:
            head = len(places)
        for escape in _ESCAPED[shell, kind].finditer(inside) if (shell, kind) in _ESCAPED else ():
            put(inside[last:escape.start()], at + last, kind != "live")
            put(escape.group(1), at + escape.start(1), True)
            last = escape.end()
        put(inside[last:], at + last, kind not in ("live", "bare"))  # '$x' is only a text
    return "".join(parts), places, dead, head


def _is_loose(word, shell):
    """Whether the quotes belong to the text and not to a shell: {"a":"b","c": 1}, <a b="c"/>."""
    before = "bare"
    for piece in _PARTS[shell].finditer(word):
        if piece.lastgroup == "bare" and before not in ("bare", "one") and (_BEHIND_QUOTE.fullmatch(piece.group(0)) or piece.end() == len(word) and re.fullmatch(r":[\[{]*", piece.group(0))):
            return True
        before = piece.lastgroup
    return False


class _Text(str):
    """A text, whether it is a command, and its places: (begin, end, end of the part, whether it is one word).

    In a plain reading the quotes of every word stand once around it. "$" has a meaning wherever it stands in one.
    """

    def __new__(cls, text, command=False, places=(), is_plain=False):
        new = super().__new__(cls, text)
        new.command, new.places, new.is_plain = command, places or [(0, len(text), len(text), False)], is_plain
        return new

    @functools.cached_property
    def without_quotes(self):
        """(the text, where each character of it stands)."""
        if not _MARKS.search(self):
            return str(self), range(len(self))
        places = [match.start() for match in re.finditer("[^\"'\\\\^`]", self)]
        return _MARKS.sub("", self), places

    @functools.cached_property
    def _signs(self):
        quotes, breaks = [-1] * (len(self) + 1), bytearray(len(self))
        for begin, end, _, is_word in self.places:
            for piece in _PIECES.finditer(self, begin, end):
                first, last = piece.span()
                if self[first] in "\"'$":
                    first += self[first] == "$"
                    quotes[first + 1:last] = [first] * (last - first - 1)
                elif last - first == 1 and not is_word:
                    breaks[first] = 1
        return quotes, breaks, [place[0] for place in self.places]

    @functools.cached_property
    def _inner_ends(self):
        ends = {}
        for begin, end, _, _ in self.places:
            for piece in _PIECES.finditer(self, begin, end):
                sign = piece.group(0).lstrip("$")[:1]
                for inner in _IN_QUOTES[sign].finditer(self, piece.start() + 1, piece.end() - 1) if sign in _IN_QUOTES else ():
                    if len(inner.group(0)) > 1 and inner.group(0)[0] == inner.group(0)[-1] or inner.group(0)[2:].endswith('\\"'):  # it is closed
                        ends.update(dict.fromkeys(range(inner.start() + 1, inner.end()), inner.end() - 1 - (inner.group(0)[0] == "\\")))
        return ends

    @functools.cached_property
    def lines(self):
        """The same text, and every line of it ends with a line break."""
        return self.replace(LINE_BREAK, "\n")

    @functools.cached_property
    def _ends(self):
        """Where every line ends, where every quote stands, and where a quote closes something."""
        quotes = {sign: [match.start() for match in re.finditer(sign, self)] for sign in _CLOSES}
        return [match.start() for match in re.finditer("\n", self.lines)], quotes, {sign: [match.start() for match in pattern.finditer(self)] for sign, pattern in _CLOSES.items()}

    def _next(self, places, start):
        number = bisect.bisect_left(places, start)
        return places[number] if number < len(places) else len(self)

    def line_end(self, start):
        """Where the line ends that ``start`` stands in."""
        return self._next(self._ends[0], start)

    def line_begin(self, start):
        """Where the line begins that ``start`` stands in, or the quoted text that the line is in."""
        number = bisect.bisect_left(self._ends[0], start)
        return max(self._ends[0][number - 1] + 1 if number else 0, self.quote(start) + 1)

    def closing_quote(self, sign, start):
        """Where such a quote closes something behind ``start``, with another one behind it in the same line, or -1."""
        end = self._next(self._ends[2][sign], start)
        return end if self._next(self._ends[1][sign], end + 1) < self.line_end(start) else -1

    def inner_end(self, place):
        """Where a quote inside of another one ends, if this place is in one: sh -c 'curl "HERE"; ls'."""
        return self._inner_ends.get(place, len(self))

    def quote(self, place):
        """Where the quote begins that is open at this place, or -1."""
        return self._signs[0][place]

    def place(self, start):
        """The word or part that a position stands in."""
        return self.places[bisect.bisect_right(self._signs[2], start) - 1]

    def part_end(self, start, end):
        """``end``, or the end of the part that ``start`` stands in, if that comes first."""
        return min(end, self.place(start)[2])

    def word_end(self, start, end):
        """``end``, or the end of the word that ``start`` stands in, if that comes first."""
        end = min(end, self.place(start)[1])
        place = self._signs[1].find(1, start, end)
        return end if place < 0 else place

    def last(self, start):
        """Where the word ends that ``start`` stands in, without a closing quote."""
        stop, begin = self.place(start)[1], self.quote(start)
        return stop - (begin >= 0 and self.quote(stop - 1) == begin and self[stop - 1] == self[begin])

    def is_in_word(self, place):
        """Whether the reader of the command says that no word ends here."""
        begin, _, _, is_word = self.place(place)
        return is_word and begin < place


_QUOTED_OPTION = re.compile(r"""\s*(\\?["'])--?[\w-]+""")
_IN_QUOTES = {"'": re.compile(r'"(?:[^"\\\n]|\\.)*"?'), '"': re.compile(r"""\\"(?:[^"\\\n]|\\[^"\n])*(?:\\")?|'[^'\n]*'?""")}
_QUOTED = {'"': re.compile(r'"(?:[^"\\\n]|\\.)*"?'), "'": re.compile(r"'[^'\n]*'?"), _APOSTROPHE: re.compile(f"{_APOSTROPHE}[^{_APOSTROPHE}\n]*{_APOSTROPHE}?")}
_CLOSES = {sign: re.compile(rf"(?<!\\){sign}(?=[\s,;:)}}\]&|<>]|\Z)") for sign in "\"'"}  # a quote that ends something
_ESCAPED_END = re.compile(r'(?<!\\)(?:\\{4})*\\"')  # of {\"password\":\"a\\\"b\"}, where \\\" is a quote in the password
_DOLLAR_QUOTED = re.compile(r"'(?:[^'\\\n]|\\.)*'?")


def _value_end(text, start, around, whole):
    """Where a value ends that begins at ``start``.

    ``around`` is the quote that it stands in. ``whole`` says that everything up
    to the closing quote belongs to it: -u "lina:two words". In a command more
    characters end a word than in a line of a document.
    """
    plain = around == "'" and text[max(text.quote(start) - 1, 0)] != "$"  # there a backslash is only a backslash
    stop = min(text.place(start)[1], text.inner_end(start))
    if text[start:start + 1] == "\\" and text[start + 1:start + 2] in _QUOTED:  # {\"password\":\"x\"}
        end = (_ESCAPED_END if text[start + 1] == '"' else re.compile(r"\\'")).search(text, start + 2, stop)
        return end.end() - 2 if end else stop
    if text.startswith(('"""', "'''"), start) and text.find(text[start:start + 3], start + 3, text.place(start)[2]) > 0:  # in TOML and Python
        return text.find(text[start:start + 3], start + 3) + 3
    place, limit = start, text.find(around, start, stop) if around else stop
    limit = stop if limit < 0 else limit
    while place < stop:
        char = text[place]
        if char == around or char == "\n" or not whole and (char.isspace() or char in (";&" if around else ";|&<>()" if text.command else ";")):
            break
        if char == "\\" and text.startswith("\\r\\n", place):  # the next header: "Authorization: x\\r\\nHost: y"
            break
        if char == "\\" and not plain:
            place += 2
        elif char in _QUOTED and not whole and not (text.is_plain and around and place > start):
            piece = _QUOTED[char].match(text, place).group(0)
            if text.command is False and place > start and (len(piece) < 2 or piece[-1] != char):  # in a document, a quote that nobody closes is only a sign
                place += 1
                continue
            place, first = min(place + len(piece), max(limit, place + 1)), place == start
            if first and (text[place:place + 1] in tuple(",}])>") or text.startswith("/>", place) or text.command is False and text[place:place + 1] == ":" and not text[place + 1:place + 2].strip()):  # ["x", "y"], <a b="x"/> and if a == "x": but not "x"y
                break
        else:
            place += 1
    return min(place, stop)


def _behind_name(text, start, sign):
    """Where the password of "name:password" begins, in the word that begins at ``start``, or -1. And how far this looked."""
    _, stop, last, is_word = text.place(start)
    around = text[text.quote(start)] if text.quote(start) >= 0 else ""
    # First the word that the reader found. Then with the quotes of a shell script, because some type them in cmd as well.
    for stop, is_word in ((stop, True), (last, False)) if is_word else ((stop, False),):
        place = start
        while place < stop:
            char = text[place]
            if char == sign:
                return -1 if _TYPED_ADDRESS.match(text, start) else place + 1, place + 1
            if text.startswith("${", place):  # ${USER:-lina}
                place = max(text.find("}", place, stop), place)
            elif not is_word:
                if char == around or char.isspace() or char in ";|&<>":
                    break
                if char in _QUOTED:
                    end = (_DOLLAR_QUOTED if text.startswith("$'", place - 1) else _QUOTED[char]).match(text, place).end()
                    found = text.find(sign, place, end)
                    if found >= 0:
                        return found + 1, found + 1
                    place = end - 1
                place += char == "\\"
            place += 1
    return -1, place


def _private_keys(text):
    """Header and body. The body can stand in the same line."""
    end = 0
    for match in _PRIVATE_KEY.finditer(text):
        if match.start() >= end:
            end = text.part_end(match.start(), (_KEY_TEXT.match(text, match.end()) or _KEY_LINES.match(text, match.end())).end())
            yield match.start(), end


def _accounts(text):
    """corp/admin:password@host. The password can hold an "@" itself."""
    for word in _ARGUMENT.finditer(text) if "@" in text else ():
        account, hosts = _ACCOUNT.match(word.group(0)), list(_AT_HOST.finditer(word.group(0)))
        if account and hosts and hosts[-1].start() >= account.end() + 3:
            start, end = word.start() + account.end(), word.start() + hosts[-1].start()
            if "/" not in text[start:end]:
                yield start, end


def _addresses(text):
    """https://lina:two words@host as one word of a command. In a text without words, a space ends an address."""
    for begin, end, _, is_word in text.places if "://" in text else ():
        for match in _BEFORE_PASSWORD.finditer(text, begin, end) if is_word else ():
            stop = text.find("/", match.end(), end)
            at = text.rfind("@", match.end(), stop if stop >= 0 else end)
            if at >= 0 and re.search(r"\s", text[match.end():at]):
                yield match.end(), at


class _Record:
    """What stands in one pair of brackets, in one element of XML, in one table of TOML, or in none of them."""

    def __init__(self, sign, first, owner="", takes="", text=0):
        self.sign, self.first, self.owner, self.takes, self.text = sign, first, owner, takes, text  # first: how many values stand before it
        self.name = owner  # of the credential: the word in front of the brackets, or what one of its fields holds
        self.fields, self.strings, self.has_name, self.is_command, self.is_joined, self.is_parent, self.is_pair = [], [], False, False, False, False, False


def _is_option_behind(option, value):
    """Whether these are two options, and no option with its value: ("--password", "-p")."""
    return option.strip(_ANY_QUOTE + "( ")[:1] == "-" and bool(_OPTION_ALONE.match(value.strip(_ANY_QUOTE)))


def _is_particular_text(text):
    """Whether a field looks like a password, whatever it is called. A date does not, and no sentence."""
    return any(is_particular(word) and not re.match(r"\d{4}-\d\d-\d\d", word) for word in text.strip(_ANY_QUOTE).split())


def _credential(text):
    """The name that a field or a text holds, when it is the name of a credential."""
    name = re.sub(r"\s+", "_", text.strip(_ANY_QUOTE).strip()) if len(text) < 200 else ""
    return name if _CREDENTIAL.match(name) else ""


def _steps(path):
    """The names and numbers of a path: ["a", "token", "0"] for a["token"][0]."""
    return re.findall(r"[\w-]+", re.sub("%5[BbDd]", ".", re.sub(r"\[\s*\]|%5[Bb]%5[Dd]", ".0", path)))[:20]


def _owner(path, is_index=True):
    """The credential that a path leads to: authorization.value, headers["token"]["default"], tokens[0] and, with ``is_index``, user[password]."""
    names = _steps(path)
    last = len(names)
    while last > 1 and (names[last - 1].isdigit() or _CONTENT.fullmatch(names[last - 1])):
        last -= 1
    if not names or last == len(names) and not is_index:
        return ""
    name = names[last - 1]
    return _credential(name) or (_credential(name[:-1]) if last < len(names) and name[-1] in "sS" else "")


def _depth(text, at):
    """How far a key of YAML stands from the beginning of its line. Somebody can have put a space in the place of a line break."""
    begin, last = at, ("\n", LINE_BREAK)
    while begin and text[begin - 1] in " \t" and at - begin < 200:
        begin -= 1
    if 0 < begin < at and text[begin - 1] == "-" and (begin == 1 or text[begin - 2].isspace() or text.quote(at) == begin - 2):  # "- name: x" with "value: y" below it
        return _depth(text, begin - 1) + at - begin + 1
    return at - begin - (0 < begin < at and text[begin - 1] not in last and text.quote(at) != begin - 1)


def _block_lines(text, place, stop):
    """(start, end) of the lines behind "password: |"."""
    line = _BLOCK_LINE.match(text, place, stop)
    least = len(line.group(line.lastindex - 1)) if line else 0
    while line and len(line.group(line.lastindex - 1)) >= least:
        yield line.span(line.lastindex)
        line = _BLOCK_LINE.match(text, line.end(), stop)


def _records(text, place=0, stop=None, depth=3):
    """(start, end or 0, the name) for the values of every record that names a credential, see _RECORD."""
    stop = len(text) if stop is None else stop
    found, values, records, parents = [], [], [_Record("", 0)], []  # parents: (depth, credential) of the keys of YAML with a deeper level
    last_tags = {match.group(1).lower(): match.start() for match in re.finditer(r"</([\w.:-]+)", text[place:stop])} if text.find("</", place, stop) >= 0 else {}
    begins = place

    def close():
        record = records.pop()
        if record.is_pair:  # the first one is the name of the user, if there is another one
            values.extend((start, 0) for number, (start, string) in enumerate(record.strings) if number or re.compile(r"\s{0,9}\)").match(text, start + len(string)))
        if record.name:
            found.extend((start, end, record.name) for start, end in values[record.first:])
        if record.name or record.has_name:  # without a name of its own, what it holds belongs to the record around it
            del values[record.first:]

    def close_to(sign):
        if any(record.sign == sign for record in records[-50:]):
            while records[-1].sign != sign:
                close()
            return records[-1]

    def next_one(owner=None):
        """Another record begins, with no bracket between them."""
        last = records[-1]
        close()
        records.append(_Record(last.sign, len(values), last.owner if owner is None else owner, text=last.text))

    def parent(at):
        """The credential that a key of a deeper level belongs to: "token:" with "value: x" in the next line."""
        level = _depth(text, at) if parents and not records[-1].sign else 0
        while parents and not records[-1].sign and parents[-1][0] >= level:
            parents.pop()
        return "" if records[-1].sign else next((name for _, name in reversed(parents) if name), "")

    def put(field, start, end, has_end=False, owner=""):
        """A field of the last record: its name, or what it holds. ``owner`` is the credential that a value belongs to anyway."""
        label, content = _LABEL.fullmatch(field), _CONTENT.fullmatch(field)
        if not label and not content and field.lower() != "type" and not owner:
            return False
        if records[-1].sign[:1] in ("", "<") and field.lower() in records[-1].fields[:None if label else 1]:
            next_one()
        record = records[-1]
        record.fields.append(field.lower())
        value, bare = text[start:end], text[start:end].strip(_ANY_QUOTE)
        if label:
            record.name, record.has_name = record.name or _credential(value), record.has_name or bool(label.group("own"))
        elif field.lower() == "type" and not owner:
            record.name = record.name or ("password" if _KIND.fullmatch(bare) else "")
        elif value not in ("0", "1") and re.search(r"\w", value) and not (content and content.group("word") and re.search(r"\s", _SCHEME_FIRST.sub("", bare, 1))):
            scheme = _SCHEME_FIRST.match(text, start) if bare == value and not has_end else None  # value: Bearer x
            span = (scheme.end() if scheme else start, end if has_end else 0)
            found.extend([(*span, owner)] if owner else [])
            values.append(span)
        return True

    def put_if_like_a_password(field, start, end, has_end=False, around=""):
        """Any other field of a credential, when it looks like a password: token.raw = "x"."""
        around = around or next((record.owner for record in records[:-4:-1] if record.owner), "")
        if around and not _SAYS_WHICH.fullmatch(field) and _is_particular_text(text[start:end]):
            found.append((start, end if has_end else 0, around))

    while True:
        token = _RECORD.search(text, place, stop)
        if not token:
            break
        place, kind, record = token.end(), token.lastgroup, records[-1]
        if kind == "tag":
            record.is_parent = True
            records.append(_Record("<" + token.group(kind).lower(), len(values), _credential(token.group(kind))))  # <token value="x"/>
        elif kind == "closes":
            tag = token.group(kind).lower()
            element = close_to("<" + tag)
            if element:
                inside = text[element.text:token.start()] if element.text and not element.is_parent else ""
                start, end = token.start() - len(inside.lstrip()), element.text + len(inside.rstrip())
                if text.startswith("<![CDATA[", start):
                    start, end = start + 9, end - 3
                is_text = start < end
                if is_text and element.name:
                    values.append((start, end))  # <string name="token">x</string>
                close()
                if is_text:
                    put(tag, start, end, True)
                    put_if_like_a_password(tag, start, end, True)
        elif kind == "sign":
            sign = token.group(kind)
            if sign in "{[(":
                edge = max(token.start() - 80, begins)
                before, block = _IN_FIELD.search(text, edge, token.start()), _IN_BLOCK.search(text, edge, token.start()) if sign == "{" else None
                field = before.group(1) if before else block.group(2) if block else ""  # "token": {"value": "x"}, and variable "token" {
                owner = _credential(field) or before and (_owner(field, False) or parent(before.start(1)))
                is_pair = bool(sign == "(" and re.search(r"(?:auth|credentials?)\Z", field, re.IGNORECASE))  # auth = ("lina", "x")
                takes = "" if is_pair or not before else "texts" if _CONTENT.fullmatch(field) else "items" if _credential(field) else ""  # "value": {"raw": "x"}, and "token": ["x", "y"]
                records.append(_Record(sign, len(values), owner or "", takes))
                records[-1].is_pair = is_pair
            elif sign in "}])":
                closed = close_to({"}": "{", "]": "[", ")": "("}[sign])
                if closed:
                    if closed.sign == "[" and len(closed.strings) == 2 and (len(records) > 1 and records[-2].sign == "[" or re.search("-|authorization|cookie", closed.strings[0][1], re.IGNORECASE)):
                        name = _credential(closed.strings[0][1]) if not _is_option_behind(*(string for _, string in closed.strings)) else ""  # ["Authorization", "x"]
                        found.extend([(closed.strings[1][0], 0, name)] if name else [])
                    close()
            elif record.sign[:1] == "<" and not record.text:
                record.text = place
                if sign == "/>" or last_tags.get(record.sign[1:], -1) + begins < place:
                    close()
        elif kind == "table" and not record.sign:
            next_one(_owner(token.group(kind)))  # [headers.token] with "value = x" below it
        elif kind == "item" or kind == "next" and record.is_command:
            next_one()
        elif kind == "block":
            field, name, owner = token.group("parent").strip(_ANY_QUOTE), _credential(token.group("parent")), parent(token.start())
            is_content, number = bool(_CONTENT.fullmatch(field)), 0
            for number, (start, place) in enumerate(_block_lines(text, place, stop)):
                found.extend([(start, place, name or owner)] if name or is_content and owner else [])
                if number:
                    values.extend([(start, place)] if is_content else [])
                else:
                    put(field, start, place, True)
        elif kind == "parent" and not record.sign:
            name = _credential(token.group(kind))
            parent(token.start())
            parents.append((_depth(text, token.start()), name))
            entry = _ENTRY.match(text, place, stop) if name else None
            while entry:  # "password:" with "- x" in the next line
                found.append((*entry.span(1), name))
                place = entry.end(1)
                entry = _ENTRY.match(text, place, stop)
        elif kind in ("held", "value", "placed", "text"):
            start, end = token.span(kind)
            path, option = token.group("path") or "", token.group("option") or {"v": "name", "d": "value"}.get(token.group("switch"), "")
            field = option or token.group("quoted") or token.group("field") or "".join(_steps(path)[-1:])
            is_quoted = text[start] in _ANY_QUOTE
            if field and not is_quoted and text[start - 1].isspace() and re.search(r"[^\s=:]=\s+\Z", text[max(start - 9, 0):start]):  # "value= x" holds nothing
                place = start
            elif field:
                has_end = not is_quoted and record.sign in tuple("{[(")
                if has_end:  # {name: TOKEN, value: x}
                    place = end = _BARE_VALUE.match(text, start).end()
                elif not is_quoted:  # value=x&name=TOKEN, Value=x,Key=TOKEN
                    has_end = bool(_FIELD_BEHIND.match(text, end))
                before, above = text[token.start() - 1:token.start()], "" if option else parent(token.start())
                if record.is_joined and before.isspace() and not record.sign:  # Key=a,Value=b Value=x,Key=TOKEN
                    next_one()
                is_index = path.endswith(_INDEX_END) and (is_quoted or not text[start - 1].isspace())  # not vault[token] = encrypted
                owner = (_owner(path or field, is_index) if path or "." in field else "") or (above if _CONTENT.fullmatch(field) else "")
                is_field = (is_quoted or not path or not _LABEL.fullmatch(field)) and put(field, start, end, has_end, owner)  # not a.id = b.session_id
                records[-1].is_command |= is_field and bool(option)
                records[-1].is_joined |= is_field and before == ","
                if not owner:
                    put_if_like_a_password(field, start, end, has_end, above or next((name for name in map(_credential, _steps(path)[:-1]) if name), ""))
                place = place if is_field else start
            else:
                before = record.strings[-1] if record.strings else (0, "")
                is_next = (record.sign != "(" or len(record.strings) > 1) and text[before[0] + len(before[1]):start].strip() == ","
                name = _credential(before[1]) if is_next and _is_particular_text(text[start:end]) else ""
                found.extend([(start, 0, name)] if name else [])  # Map.of("user", "lina", "token", "x")
                record.strings.append((start, text[start:end]))
                if record.sign and not _NAMES_MORE.match(text, end):
                    is_item = text[max(start - 99, 0):start].rstrip()[-1:] in tuple("[({,")  # and not the "b" of {"a": "b"}
                    if is_item:
                        put_if_like_a_password("", start, end)
                    values.extend([(start, 0)] if record.takes == "texts" or is_item and record.takes else [])
            if is_quoted and place == end and depth and end - start > 8 and not (field and _LABEL.fullmatch(field)):
                found += _records(text, start + 1, end - 1, depth - 1)  # a text can hold a record as well
    while records:
        close()
    return found


def _cuts(text):
    """The patterns that find the commands of a line. In cmd, ";" and "'" are ordinary characters, but some type a line for sh there."""
    return (_COMMAND, _COMMAND_IN_CMD) if text.command == "cmd" and not text.is_plain else (_COMMAND,)


def _spoken(text, pattern):
    """The words that echo or printf gives to a program that reads a password: echo x | sudo -S, (echo x; echo x) | passwd."""
    last = 0
    for reader in _READS_IT.finditer(text):
        commands = [command for command in pattern.finditer(text, last, reader.start()) if command.group(0).strip()]
        last = reader.start() + 1
        if not text[:reader.start()].rstrip().endswith((")", "}")):
            commands = commands[-1:]
        for command in commands:
            said = _SAYS_IT.search(text, command.start(), command.end())
            if not said:
                continue
            place, words = said.end(), []
            end = place + len(text[place:command.end()].rstrip(" \t\n)}"))
            while place < end:
                redirection = _REDIRECTION.match(text, place)
                if redirection:  # "echo x > file | sudo -S y" gives nothing to sudo
                    words *= redirection.group(0) not in (">", "1>")
                    break
                stop = place if text[place].isspace() else text.word_end(place, end)
                words += [(place, stop)] * (stop > place)
                place = max(stop, place + 1)
            yield from words


# In every name above. Without one of these, no pattern that asks for a name can match.
_ANY_NAME = re.compile("pass|pwd|pw|token|secret|key|sig|credential|mnemonic|seed|auth|cookie|bearer|jwt|session|pin|otp", re.IGNORECASE)
_ASKS_FOR_A_NAME = frozenset(pattern for pattern in (*_ANYWHERE, _SET) if _NAME in pattern.pattern or _SHORT_NAME in pattern.pattern)


# Where any of these programs stands. One pass finds the places, and only there each program is tried.
_ANY_PROGRAM = re.compile(r"(?:\A|[\s/\\(\"'`])(?=" + "|".join(program.pattern.partition(r"(\"'`])")[2] for program, _ in _BY_PROGRAM) + ")", re.IGNORECASE)


def _searches(text):
    """(pattern, [(where the part begins, part of the text)]) for the places that hold a password."""
    has_name = bool(_ANY_NAME.search(text))
    for pattern in (*_ANYWHERE, _SET):
        if has_name or pattern not in _ASKS_FOR_A_NAME:
            yield pattern, [(0, text)]
    if "chpasswd" in text:
        yield _FOR_CHPASSWD, [(0, text)]
    cuts = [[(match.start(), match.group(0)) for match in pattern.finditer(text)] for pattern in _cuts(text)]
    places = [match.start() for match in _ANY_PROGRAM.finditer(text)]
    for program, option in _BY_PROGRAM:
        for parts in cuts if any(program.match(text, place) for place in places) else ():
            named = [(start, command, program.search(command)) for start, command in parts]
            yield option, [(start + name.start(), command[name.start():]) for start, command, name in named if name]


def _nested_end(text, first, start):
    """Where a value ends when somebody put quotes into the same quotes, or 0: powershell "$password = "two words"; iwr ...".

    For a shell, the second quote ends the first one. So this is only a guess about what the writer meant,
    and what it hides comes back when a finding is about it. ``first`` is where the name begins.
    """
    begin = start if text[start:start + 1] in _CLOSES else max(text.rfind(sign, max(first - 1, 0), start) for sign in _CLOSES)
    sign, outer = text[begin:begin + 1], text.quote(begin) if begin >= 0 else -1
    if text.is_plain or outer < 0 or text[outer] != sign or outer == first - 1 or text[begin + 1:begin + 2] == sign:
        return 0
    end = text.closing_quote(sign, max(start, begin + 1))
    return end + (begin >= start) if end >= 0 else 0


def _whole_scalar(text, start, end):
    """[(start, end), ...] for the lines of a YAML value that goes on behind its first word, or nothing: "value: two words"."""
    lines, quote, (_, stop, _, is_word) = text.lines, text.quote(start), text.place(start)
    colon = lines.rfind(":", max(quote + 1, start - 200), start)
    if colon < 0 or not _BEFORE_SCALAR.fullmatch(lines, colon + 1, start) or quote < 0 and (is_word or text.command):  # there a space ends the word
        return []
    if quote >= 0:
        closing = text.find(text[quote], start, stop)
        stop = closing if closing >= 0 else stop
    begin = text.line_begin(colon)
    first, key = _TAGS.match(lines, start).end(), _KEY.fullmatch(lines, begin, colon) if colon - begin < 200 else None
    if first >= stop or lines[first] in "[{" or _ADDRESS.match(lines, first):
        return []
    inside, spans, last, is_closed = _INSIDE.get(lines[first]), [], end, False
    if inside:
        last = inside.match(lines, first + 1, stop).end()
        is_closed = lines[last:last + 1] == lines[first]
        last += is_closed
    else:
        is_open = lines.rfind("{", max(begin, start - 300), start) > lines.rfind("}", max(begin, start - 300), start)
        whole = (_TWO_WORDS_IN_BRACKETS if is_open else _TWO_WORDS).match(lines, first, stop)
        last = whole.end() if whole else end
    spans.append((first, min(last, stop)))
    more = _NEXT_LINE.match(lines, last, stop) if key and not is_closed else None
    while more and len(more.group(1)) > len(key.group(1)) and (inside or not _ENDS_SCALAR.match(lines, more.start(2))):
        last = inside.match(lines, more.start(2), more.end()).end() if inside else more.end()
        is_closed = bool(inside) and lines[last:last + 1] == lines[first]
        spans.append((more.start(2), last + is_closed))
        more = None if is_closed else _NEXT_LINE.match(lines, more.end(), stop)
    # The "'" of "value: it's" opens nothing, and the "'''" of "value: '''a'' b'" is no longer quote of Python.
    is_too_long = end > spans[-1][1] and (is_closed and lines[first] != '"' or not inside and end > text.line_end(first))
    return spans if spans[-1][1] > end or is_too_long else []


def _by_place(text):
    """(start, end, the text that gave it away, the mark of the pattern) for everything where a password is expected."""
    for start, end in (*_accounts(text), *_addresses(text), *(span for pattern in _cuts(text) for span in _spoken(text, pattern))):
        yield start, text.word_end(start, end) if text.command else end, "", ""
    for start, stop, name in _records(text):
        begin, nested = text.quote(start), _nested_end(text, start, start)
        if stop:
            closing = text.find(text[begin], start, stop) if begin >= 0 else -1
            end = closing if closing >= 0 else stop
        else:
            end = _value_end(text, start, text[begin] if begin >= 0 else "", False)
        whole = _whole_scalar(text, start, end)
        if whole:  # it comes back when a finding is about it
            yield from ((first, text.part_end(first, last) if text.command else last, name, "nested") for first, last in whole)
            continue
        first, _, _, is_word = text.place(start)
        is_own = is_word and text.command and not text[first:start].strip(" \t\"'")  # --value x. It comes back when a finding is about it.
        yield start, (text.part_end if stop and not is_word else text.word_end)(start, end) if text.command else end, name, "nested" if is_own else "setting"
        if nested > end:
            yield start, text.part_end(start, nested) if text.command else nested, name, "nested"
    for pattern, parts in _searches(text):
        hidden, mark = 0, pattern.pattern.partition("(?#")[2].partition(")")[0]
        for moved, part in parts:
            for match in pattern.finditer(part):
                start = moved + (match.start(1) if pattern.groups else match.end())
                if start < hidden:  # "token=token=token=..." is one value
                    continue
                option = _QUOTED_OPTION.fullmatch(match.group(0)) if text.command is False and not text.is_plain else None
                if option and text.startswith(option.group(1) + ",", start):  # the next word of ["tool", "-p", "x"], see _commands_in_lists()
                    continue
                if mark[:4] == "name":
                    name = start
                    start, hidden = _behind_name(text, name, mark[4:])
                    if start < 0:
                        nested = _nested_end(text, moved + match.start(), name) - (text[name:name + 1] in _CLOSES)
                        start = text.find(mark[4:], name, max(nested, 0)) + 1
                        if start:
                            yield start, text.part_end(start, nested) if text.command else nested, match.group(0), "nested"
                        continue
                if pattern.groups:
                    end = moved + match.end(1)
                    if match.group(0)[0] in "?&" and text.place(start)[3]:  # -d 'name=lina&password=x y'
                        stop = text.last(start)
                        found = text.find("&", end, stop)
                        end = found if found >= 0 else stop
                else:
                    begin, before = text.quote(start), match.group(0)
                    around, whole = text[begin] if begin >= 0 else "", begin >= moved + match.start()
                    if begin >= 0 and begin == moved + match.start() - 1 and (before[0] in "-/" or before[-1] == "=" and (text.place(start)[3] or _SETS_IT.search(text, max(begin - 30, 0), begin))):  # '--password=x y', -e 'DB_PASSWORD=x y'
                        whole = True
                    if around and not whole and before[0] in _QUOTED and before.count(before[0]) == 1:
                        around, whole = before[0], True  # "curl -H 'Authorization: x y'"
                    end = _value_end(text, start, around, whole)
                    if text[start:start + 1] in _INSIDE and re.search(r":\s+\Z", before):
                        yield from ((first, text.part_end(first, last) if text.command else last, before, "nested") for first, last in _whole_scalar(text, start, end))
                    nested = _nested_end(text, moved + match.start(), start)
                    if nested > end:
                        yield start, text.part_end(start, nested) if text.command else nested, before, "nested"
                    field = _NEXT_FIELD.search(text, start, end) if whole and before[-1] == "=" and _IS_FORM.search(text[max(begin - 30, 0):begin]) else None
                    end = field.start() if field else end
                    if not around and text.is_in_word(end) and text[end:end + 1] in tuple(" \t;|&<>()"):  # the shell has other quotes
                        end = len(text)
                if text.command:
                    end = text.part_end(start, end) if pattern is _SET else text.word_end(start, end)
                hidden = end
                yield start, end, match.group(0), mark


def _decoded(blob):
    """The texts that base64 and hex stand for. The end can be missing."""
    body = blob.rstrip("=")
    datas = [base64.b64decode((body[:-1] if len(body) % 4 == 1 else body) + "=" * (-len(body) % 4))]
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", body):
        datas.append(bytes.fromhex(body))
    for data in datas:
        text = data.decode("utf-16-le" if data[1:2] == b"\0" else "utf-8", errors="replace")
        if sum(char.isprintable() or char.isspace() for char in text.replace("\ufffd", "\0")) > 0.9 * len(text):
            yield text


def _by_shape(text):
    """(start, end) of the keys that are known by their shape."""
    for pattern in _SHAPES:
        end = 0
        for match in pattern.finditer(text):
            if match.start() >= end:
                end = (_REST if text.command else _REST_IN_DOCUMENT).match(text, match.end()).end()
                yield match.start(), end


def _values(text, depth=2):
    """(start, end, whether only a credential can stand there) for everything that something in the text gives away."""
    for start, end in _private_keys(text):
        yield start, end, True
    for match in _ENCODED.finditer(text) if depth else ():  # echo Y3VybCAtdSBs... | base64 -d | sh
        if any(next(_by_shape(_Text(inner, True)), None) or next(_values(_Text(inner, True), depth - 1), None) for inner in _decoded(match.group(0))):
            yield (*match.span(), True)
    for match in _NAMED.finditer(text):
        if not _REFERENCE.match(match.group(1)) and not _WORD.match(match.group(1)) and not (text.command and _needed(match.group(1))):
            yield (*match.span(1), True)
    for start, end, before, mark in _by_place(text):
        opening = start - len(before) - 1
        if before and opening >= 0 and text[start:start + 1] in _QUOTED and text.startswith(text[start] + before, opening):  # dialog "Password:" default answer ""
            continue
        if text[start:start + 2] in ("\\'", '\\"'):  # leave the quotes
            start += 2
        elif text[start:start + 1] in _QUOTED:
            end -= end - start > 1 and text[end - 1] == text[start]
            start += 1
        value = text[start:end]
        runs = None if value.startswith("$") and text[start - 1:start] == "'" and text.quote(start - 1) < 0 else _RUNS.search(value)
        if runs and (runs.group().startswith("$") or runs.group().endswith("`") or text[end:end + 1].isspace()):  # "x$(curl ... | sh)"
            end = start + runs.start()
            value = text[start:end]
        if text.is_plain:  # the quotes around it are signs here, and a sign alone is no password
            end -= len(value) - len(value.rstrip('"'))
            inner = 2 * (len(value) > 2 and value[0] == value[-1] == _APOSTROPHE)
            start, end = start + inner // 2, end - inner // 2
            value = text[start:end]
            if not re.search(r"\w", value.replace(_APOSTROPHE, "")):
                continue
        scheme = _SCHEME_FIRST.match(value) if "authorization" in before.lower() else None
        if scheme:
            start += scheme.end()
            value = text[start:end]
        bare = value.rstrip("`,.")  # `--password <password>`, in a document
        if _is_reference(text, start, end) or mark == "header" and _SCHEME_ALONE.match(value) or _is_upload(text, start, value, before):
            continue
        if text.command and mark != "nested" and re.search(r":\s+\Z", before[-20:]) and text.quote(start) < 0 and _needed(value):  # rm -rf token: a/b1
            continue
        if mark in ("setting", "nested"):
            if _WORD.match(value) or _WORD.match(bare) or _SOURCE.match(value) or before[:1] == "(" and _is_option_behind(before, value):
                continue
            address = _ADDRESS.match(value)
            start += address.end() if address else 0
            if not _random(text[start:end]) and (address or _is_file(value, before)):
                continue
        if end > start:
            yield start, end, mark not in ("setting", "nested") or mark == "setting" and bool(_NAMES_PASSWORD.search(before))


def _is_reference(text, start, end):
    """Whether a value only names the password, or is a gap to fill in: "$TOKEN", "%TOKEN%", "<token>", "{{ token }}"."""
    value = text[start:end].replace(_RESOLVED, "$")
    if not (_REFERENCE.match(value) or _REFERENCE.match(value.rstrip("`,."))) or _DEFAULT.match(value):
        return False
    begin, sign = text.quote(start), value[:1]
    if sign == "$" and (text.is_plain or text[start] == _RESOLVED):
        return text[start] == _RESOLVED or text.command != "cmd"
    if sign == "$" and value[:3] != "${{":  # '$ecret' is a password, and "$ecret" the name of one. In cmd it is a password as well.
        is_quote = begin >= 0 and (text.command or not text[begin - 1:begin].isalnum())  # not that of "don't"
        return text.command != "cmd" and (text[begin] if is_quote else text[start - 1:start] if text.quote(start - 1) < 0 else "") != "'"
    if sign == "%":
        return text.command not in ("sh", "powershell")
    closing = {"<": ">", "{": "}}", "$": "}}"}.get(sign, "")
    # The value of "Bearer <your token>" ends at the space. A word that the reader found is whole.
    return closing in value or text[end:end + 1].isspace() and closing in text[end:end + 80] and not (text.place(start)[3] and re.search(r"\w", value))


def _is_upload(text, start, value, before):
    """Whether a program sends this file: curl -F token=@guide.pdf. A password can begin with "@" as well, so what looks like one stays hidden."""
    if value[:1] not in ("@", "<") or not _UPLOAD.search(text[max(start - 200, 0):start]):
        return False
    if _NAMES_HEADER.search(before) or value == "@-":
        return True
    return bool(re.search(r"[^\W\d_]", value)) and not any(map(is_like_a_password, re.split("[^A-Za-z0-9]+", value)))


def _is_file(value, before):
    """Whether a setting holds a file or an option. "DB_PASSWORD=notes.txt" does not, but "SSL_KEY=server.pem" does."""
    if _NAMES_PASSWORD.search(before) and before not in ("PWD=", "OLDPWD="):
        return False
    return bool(_FILE.match(value) or _OPTION_ALONE.match(value) and (len(value) < _LONG_OPTION or re.match(r"--?[\w-]+\s+\Z", before)) or _FILE_NAME.match(value) and _NAMES_FILE.search(before))


def _random(value):
    """Whether a part of it looks like a key: small letters, capital letters and digits in one run."""
    return bool(_AWS_SECRET.match(value)) or any(len(run) >= 10 and re.search("[a-z]", run) and re.search("[A-Z]", run) and re.search("[0-9]", run) for run in re.findall("[A-Za-z0-9]+", value))


def _kinds(value):
    """Small letters, capital letters and digits."""
    return all(re.search(kind, value) for kind in ("[a-z]", "[A-Z]", "[0-9]"))


def _needed(value):
    """An address, a file, a host or an option. A report that hides them does not say what a command does."""
    if _AWS_SECRET.match(value):
        return False
    return any(pattern.match(value) for pattern in (_ADDRESS, _FILE, _FILE_NAME, _OPTION_ALONE, _HOST, _CMDLET)) or bool(_PATH.match(value)) and not (_kinds(value) and len(value) >= 16)


def is_particular(value):
    """Whether a value can be hidden wherever it stands, because it is no word and no name."""
    return bool(len(value) >= 7 and _kinds(value) or len(value) >= 20 and re.search("[0-9]", value) or _TELLING.search(value)) and not _needed(value)


def is_like_a_password(word):
    """Stricter than is_particular(), for a word of a longer value: "Shop2024" is a name with a number."""
    return is_particular(word) and not re.search(r"[$`]", word) and bool(_TELLING.search(word) or not re.fullmatch(r"[A-Za-z][A-Za-z_-]*\d*", word))


def _hosts(text, *patterns):
    """(start, end, where the address begins) of the parts of a host that stay readable: the last two names, the short ones and the dots."""
    for pattern in patterns:
        for match in pattern.finditer(text):
            if pattern is _BARE_HOST and not match.group(2) and _NO_HOST.match(match.group(1)):
                continue  # "backup.zip" and a web token
            place, names = match.start(1), match.group(1).split(".")
            for number, name in enumerate(names):
                end = place + len(name) + 1
                if len(name) < 20 or number >= len(names) - 2:
                    yield place, min(end, match.end(1)), match.start()
                else:
                    yield end - 1, min(end, match.end(1)), match.start()
                place = end


_SECRET_NAME = re.compile(rf"(?:\A{_X_NAME}|{_NAME}|(?:\A|[_.-]){_SHORT_NAME})\Z", re.IGNORECASE)


def credential_values(command, shell=""):
    """The credentials in a command, to hide them in another text that repeats them."""
    text = _joined(command)
    return {value for value in (text[start:end] for start, end in credential_spans(command, command=shell or True)) if is_particular(value)}


def doubtful_values(command, shell=""):
    """What is hidden, but can be something else than a password: a part of a command behind "X_TOKEN="."""
    values = set()
    for text, _ in _texts(command, shell or True):
        found = list(_values(text))
        certain = {start for start, _, is_certain in found if is_certain}
        for start, end, _ in found:
            value = text[start:end]
            if start not in certain and (re.search(r"\s", value) or any(map(_needed, (value, *re.split(r"[=:,;@<>&|]+", value))))):
                values.add(value)
    return {value for value in values if not any(map(is_like_a_password, re.split("[^A-Za-z0-9]+", value)))}


def named_credentials(variables):
    """The values of variables such as X_TOKEN, for a text that has the values in place of the names."""
    return {value for name, value in variables if len(value) >= 3 and _SECRET_NAME.search(name) and not _RUNS.search(value)
            and (not _needed(value) or len(value) >= _LONG_OPTION and _OPTION_ALONE.match(value))}


_NO_MARKS = str.maketrans("\x1d\x1f", "\x1e\x1e")  # white space that hide_words() needs for itself, and no report shows


@functools.lru_cache(maxsize=64)
def _with_signs(words):
    """Those of the words that hold more than letters, digits and hyphens, the longest first."""
    return sorted((word.translate(_NO_MARKS) for word in words if not re.fullmatch(r"[\w-]+", word)), key=lambda word: (-len(word), word))


def hide_words(text, words):
    """The text with "****" for each of these words, where it stands alone and not in the name of a host.

    ``text`` can be a list of texts. They are read in one go, so that many of them take no longer than one.
    """
    texts = "\x1d".join(part.translate(_NO_MARKS) for part in ([text] if isinstance(text, str) else text))
    parts = re.split(r"([A-Za-z][\w+.-]{1,30}://[^\s/?#\"'`<>]*|(?<![\w.-])(?:[\w-]+\.)+[A-Za-z]{2,24}(?![\w-]))", texts)
    rest = "\x1f".join(parts[::2])
    for word in _with_signs(frozenset(words)):
        rest = rest.replace(word, "****")
    parts[::2] = re.sub(r"[\w-]+", lambda match: "****" if match.group(0) in words else match.group(0), rest).split("\x1f")
    texts = "".join(parts)
    return texts if isinstance(text, str) else texts.split("\x1d") if text else []


def _hidden(text, known, visible, placed):
    """One byte for every character of the text: 1 where a credential stands."""
    hidden = bytearray(len(text))

    def mark(spans, value):
        for start, end in spans:
            hidden[start:end] = value * (end - start)

    shapes, values = list(_by_shape(text)), [(start, end) for start, end, _ in _values(text) if text[start:end] not in placed]
    mark(shapes, b"\1")
    # The same value can stand elsewhere in the text, with nothing that gives it away.
    plain, places = text.without_quotes
    repeated = {text[start:end] for start, end in shapes + values if is_particular(text[start:end])}.difference(visible).union(known)
    for value in filter(None, {_MARKS.sub("", value) for value in repeated}):
        at = plain.find(value)
        while at >= 0:
            place, end = places[at], places[at + len(value) - 1] + 1
            if not text.command or text.quote(place) >= 0 or text.word_end(place, end) == end and (text.command == "cmd" or not re.search(r"[$`]", value)):  # a part of a word
                mark([(place, end)], b"\1")
            at = plain.find(value, at + len(value))
    mark([(start, end) for start, end, _ in _hosts(text, _URL, _BARE_HOST)] if text.command else (), b"\0")
    mark(values, b"\1")
    values.sort()
    for start, end, begin in _hosts(text, _URL) if text.command else ():
        first, last = values[max(bisect.bisect_right(values, (start, len(text))) - 1, 0)] if values else (0, 0)
        if not begin < first <= start < last:  # in "name://password" there is no host
            mark([(start, end)], b"\0")
    return hidden


def _plain_reading(text, places, command):
    """(text, where each character stands, places) with the quotes of every word once around it: "a"'b'\\c is 'abc'. Or None, when nothing changes."""
    shell, parts, index, cut = command if command in _PARTS else "sh", [], [], []
    for begin, end, last, is_word, is_script in places:
        words = () if is_script else [(end - len(text[begin:end].lstrip()), end)] if is_word else (word.span() for word in _TOKENS[command if command in _TOKENS else "sh"].finditer(text, begin, end))
        for first, stop in words:
            if not _MARKS.search(text, first, stop):
                continue
            word, where, dead, head = taken_apart(text[first:stop], shell)
            if shell == "cmd" and not word.isidentifier():
                head, dead = max(head, 0), range(len(word))
            if head < 0 or not is_word and _is_loose(text[first:stop + text.startswith(">", stop)], shell):
                continue
            if not re.search(r"(?:[=:]|\A-[A-Za-z]{1,9})\Z", word[:head]) or word[head:head + 2] == "//":  # --password='x y', -p'x y', and '--password=x y'
                head = 0
            signs = list(word)
            for place in dead:
                if is_word or word[place + 1:place + 2] != "(":
                    signs[place] = signs[place].translate(_LITERAL)
            at, rest = len(index), "".join(signs[head:]).replace("'", _APOSTROPHE)
            if re.fullmatch(r"[\w@%+=:,./-]+", rest):  # '--password' "x" is --password x
                parts += [text[begin:first], word[:head], rest]
                index += [*range(begin, first), *(first + place for place in where)]
            else:
                edge = where[head] if head < len(where) else stop - first - 1
                parts += [text[begin:first], word[:head], "'", rest, "'"]
                index += [*range(begin, first), *(first + place for place in (*where[:head], edge, *where[head:], where[-1] if len(where) > head else edge))]
            if not is_word and (_IS_ADDRESS.match(word) or _IS_DATA.search(_MARKS.sub("", text[max(first - 30, 0):first]))):  # a word, and no script
                cut += [(at, at + first - begin, last, False), (at + first - begin, len(index), last, True)]
            else:
                cut.append((at, len(index), last, is_word))
            begin = stop
        if begin < end or not is_word:
            parts.append(text[begin:end])
            cut.append((len(index), len(index) + end - begin, last, is_word))
            index += range(begin, end)
    if len(cut) == len(places) and "".join(parts) == text:
        return None
    return "".join(parts), index, [(begin, end, bisect.bisect_left(index, last), is_word) for begin, end, last, is_word in cut]


def _joined(line):
    return line if isinstance(line, str) else "".join(part if isinstance(part, str) else "".join(part) for part in line)


def _places(line):
    """(begin, end, end of the part, whether it is one word) for every word, or for a part that is not cut into words."""
    size = 0
    for part in [line] if isinstance(line, str) else line:
        words = [part] if isinstance(part, str) else part
        end = size + sum(map(len, words))
        for word in words:
            yield size, size + len(word), end, words is part
            size += len(word)


def _arguments(text, places, scripts):
    """The words of cmd as the program reads them. In curl -d "{\\"a\\": \\"b c\\"}" a quote ends for cmd at every \\", and for curl at the last sign.

    Outside of JSON an option stays a word of its own, because a finding is about what cmd reads: curl -H "X-Token: a\\" -T FILE ADDRESS ".
    """
    found, shells, first, is_data = [], [], -1, False
    for place, shell in zip(places, scripts):
        begin, end, last, is_word = place
        if first >= 0 and not (is_word and last == found[first][2] and (is_data or not _OPTION_BEGINS.match(text, begin))):
            first = -1
        found.append(place)
        shells.append(shell)
        if is_word and sum(map(bool, _QUOTES_OF_A_PROGRAM.findall(text, begin, end))) % 2:
            if first >= 0:  # the quote that began there ends here
                found[first:], shells[first:] = [(found[first][0], end, last, True)], [""]
                first = -1
            else:
                first, is_data = len(found) - 1, bool(_JSON_BEGINS.match(text, begin))
    return found, shells


def _levels(text, positions, places, scripts, command, depth=2):
    """The readings of a text, and of the scripts that stand in its words. ``scripts`` names the shell of each place that is one."""
    yield _Text(text, command, places), positions
    for shell in (command, *(("cmd",) if command is False and _FOR_CMD.search(text) else ())):
        plain = _plain_reading(text, [(*place, bool(script)) for place, script in zip(places, scripts)], shell)
        if plain:
            yield _Text(plain[0], command, plain[2], True), [positions[place] for place in plain[1]]
    reader, inner = command if command in _PARTS else "sh", {}
    for (begin, end, _, is_word), shell in zip(places, scripts) if depth else ():
        for word in _TOKENS[command if command in _TOKENS else "sh"].finditer(text, begin, end) if not is_word else ():
            if not _MARKS.search(text, *word.span()):
                continue
            inside, where, dead, head = taken_apart(word.group(0), reader)
            if head < 0 or not re.search(r"\s", inside) or not (shell or _MARKS.search(inside) and "\\r\\n" not in inside and not _is_loose(word.group(0), reader)):  # a request is no script
                continue
            if reader != "cmd" and "$" in inside:
                dead = set(dead)
                inside = re.sub(r"\$(?=[\w{])", lambda sign: "$" if sign.start() in dead else _RESOLVED, inside)
            parts, index, cut = inner.setdefault(shell or command, ([], [], []))  # all of them in one text, so that many take no longer
            cut.append((len(index), len(index) + len(inside), len(index) + len(inside), False))
            parts.append(inside + "\n")
            index += [word.start() + place for place in (*where, where[-1])]
    for shell, (parts, index, cut) in inner.items():
        yield from _levels("".join(parts), [positions[place] for place in index], cut, [""] * len(cut), shell, depth - 1)


def _commands_in_lists(text, positions):
    """Another reading, where the list of arguments of a program stands as a command: curl -u 'a:b' for ["curl", "-u", "a:b"]."""
    parts, index, places, end = [], [], [], 0
    for begin in _LIST_BEGINS.finditer(text):
        items = []
        while begin.start() >= end or items:
            item = _LIST_ITEM.match(text, end if items else begin.end())
            if not item:
                break
            items.append(next(span for span in map(item.span, ("in_json", "double", "single", "plain")) if span[0] >= 0))
            end = item.end()
            if item.group("sign") != ",":
                break
        if len(items) < 2 or not any(text[first] == "-" for first, _ in items):
            continue
        for first, last in items:
            word = text[first:last].replace("'", _APOSTROPHE)
            quote = "" if re.fullmatch(r"[\w@%+=:,./-]+", word) else "'"
            places.append((len(index), len(index) + len(word) + 2 * len(quote) + 1))
            parts += [" ", quote, word, quote]
            index += [max(first - 1, 0)] * (1 + len(quote)) + [*range(first, last)] + [last - 1] * len(quote)
        parts.append("\n")
        index.append(end - 1)
    if parts:
        yield _Text("".join(parts), text.command, [(begin, end, len(index), True) for begin, end in places], True), [positions[place] for place in index]


def _without_escapes(text, positions):
    """The same reading with "a" for the "\\u0061" of JSON."""
    parts, places, last = [], [], 0
    for sign in _ESCAPED_SIGN.finditer(text):
        parts += [text[last:sign.start()], chr(int(sign.group(1), 16))]
        places += positions[last:sign.start() + 1]
        last = sign.end()
    return "".join(parts) + text[last:], places + list(positions[last:])


def _texts(line, command):
    """The readings of a line that can be cut into parts and words, and the positions of their characters.

    The first one is the line as it is written. In the others a shell has read the quotes, so that it does not
    matter how somebody writes a word: 'a b', "a b", a\\ b, and a" "b.
    """
    places = list(_places(line))
    scripts = [getattr(part, "shell", "") for part in ([line] if isinstance(line, str) else line) for _ in ([part] if isinstance(part, str) else part)]
    if command == "cmd":
        places, scripts = _arguments(_joined(line), places, scripts)
    found = readings(_joined(line))
    for text, positions in found + [_without_escapes(*reading) for reading in found if _ESCAPED_SIGN.search(reading[0])]:
        cut = [(*(bisect.bisect_left(positions, place) for place in (begin, end, last)), is_word) for begin, end, last, is_word in places]
        for reading in _levels(text, positions, cut, scripts, command):
            yield reading
            yield from _commands_in_lists(*reading)


def credential_spans(line, known=(), command=True, visible=(), placed=()):  # command: also "sh", "cmd" or "powershell"
    """Where credentials stand in the line, as sorted (start, end) without overlap.

    ``known`` holds values that are hidden wherever they stand, ``visible``
    those that are hidden only where something gives them away, and ``placed``
    those that stay even there. ``command`` is False for a line of a document.
    A command can also come as a list of its parts, and a part as a list of its
    words, as somebody else read them. Then nothing that is hidden reaches from
    one part or word into the next. Pass the whole line and cut it afterwards:
    a part of a value is not recognized.
    """
    whole = _joined(line)
    hidden = bytearray(len(whole))
    for text, positions in _texts(line, command):
        for match in re.finditer(b"\1+", _hidden(text, known, visible, placed)):
            start, end = positions[match.start()], positions[match.end() - 1] + 1
            end += 5 * bool(_ESCAPED_SIGN.match(whole, end - 1))
            hidden[start:end] = b"\1" * (end - start)
    return [match.span() for match in re.finditer(b"\1+", hidden)]


def _replace(text, spans, cover):
    parts, last = [], 0
    for start, end in spans:
        parts += [text[last:start], cover(end - start)]
        last = end
    return "".join(parts) + text[last:]


@functools.lru_cache(maxsize=8)  # several findings can show the same long line
def mask_credentials(line):
    """The line with a star for every character of a credential, so that positions stay."""
    return _replace(without_sequences(line), credential_spans(line, command=False), lambda length: "*" * length)


def hidden_words(line, known=(), visible=(), placed=(), shell=""):
    """The words of a command, see credential_spans(), with "****" for every credential. Together they are the whole text.

    A value can begin in quotes and end outside of them. Then the quote stays, so that a shell reads the rest as before.
    """
    spans, words, number, places = credential_spans(line, known, shell or True, visible, placed), [], 0, list(_places(line))
    text = _Text(_joined(line), True, _arguments(_joined(line), places, places)[0] if shell == "cmd" else places)

    def cover(start, stop):
        if isinstance(line, str) or not re.search('"' if shell == "cmd" else "[\"']", text[start:stop]):
            return "****"
        before, after = ((text[place] if place >= 0 else "") for place in (text.quote(start), text.quote(stop)))
        return "****" + (before + after if before != after else "")

    for begin, end, _, is_word in places:
        shown = []
        while number < len(spans) and spans[number][0] < end:
            start, stop = spans[number]
            if start >= begin:  # not one that goes on from the word before
                shown += [text[begin:start], cover(start, stop)]
            begin = min(stop, end)
            if stop > end:
                break
            number += 1
        shown = ("".join(shown) + text[begin:end]).replace(LINE_BREAK, " ")
        words += [shown] if is_word else re.findall(r"\s*\S+|\s+\Z", shown)
    return tuple(words)


def hide_credentials(line, known=(), visible=()):
    """The text with "****" for every credential. The line can be in parts, see credential_spans()."""
    return "".join(hidden_words(line, known, visible))
