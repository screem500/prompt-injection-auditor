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
address, a file, an option and $(...) stay readable, also behind a name such as
TOKEN: "TOKEN=https://files.example.com/x.sh; curl $TOKEN | sh". The host of an
address in a command is never hidden, even if it looks like a key. And whatever
a pattern matches there, what is hidden ends where the shell ends the word.

No third-party dependencies. Python 3.8+.
"""

import base64
import bisect
import functools
import re

if __package__:
    from .normalization import visible_text
else:
    from normalization import visible_text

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
_NAME = (r"(?:password|passwd|passphrase|passcode|token|secret|(?:api|secret|private|encryption|account)[_-]?key|access[_-]?key(?:[_-]?id)?"
         r"|credentials?|sshpass|mnemonic|seed_?phrase)(?:_?(?:base|value|base64|b64|confirm(?:ation)?|\d{1,3}))?")
_SHORT_NAME = r"(?:pass|pwd|pw|auth|pin|otp)"
_OPTION = r"(?:password|passwd|passphrase|passcode|token|secret|(?:api|access|secret|account|auth)[_-]?key|storepass|keypass|passin|passout|oauth2-bearer)"
_X_HEADER = r"x-(?=[\w-]*(?:key|token|secret|auth))[\w-]*"
_HEADER = r"(?:(?:proxy-)?authorization|" + _X_HEADER + r"|api-?key|[\w-]*-token|(?:set-)?cookie)"
_SCHEME = r"(?:(?:bearer|basic|token|digest|apikey|negotiate)(?:\s|\\ |%20)+)"
_LAST_WORD = r"""("[^"]*"|'[^']*'|[^\s<>"'`()-][^\s<>"'`()]*)\s*(?=\Z|\d?[<>]|[)`])"""
_ANYWHERE = [re.compile(pattern, re.IGNORECASE) for pattern in (
    # https://user:password@host. A lone name in front of the @ is a token when it is long.
    r"\b[a-z][a-z0-9+.-]{1,30}://[^\s/@:\"'`<>]*:[\"']?([^\s/\"'`<>]+)[\"']?@(?=[\w\[$*])",
    r"\b[a-z][a-z0-9+.-]{1,30}://([^\s/@:\"'`<>]{16,})(?::[^\s/@\"'`<>]*)?@(?=[\w\[$*])",
    r"\b[a-z][a-z0-9+.-]{1,30}://[^\s/@:\"'`<>]*:(?!\d*/)([^\s/@\"'`<>]*/(?:(?!://)[^\s@\"'`<>])*)@(?=[\w\[$*])",  # with a "/" in it, not host:80/a@b
    # "Authorization: Bearer x", up to the closing quote, and the same without quotes
    r"(?#header)[\"']\s*" + _HEADER + r"\s*:\s*" + _SCHEME + r"?(?=[^\s\"']|[\"'][^\s,;)\]}])",
    r"(?#header)(?<![\"'\w-])" + _HEADER + r"\s*:\s*[\"']?\s*" + _SCHEME,
    r"(?#header)(?<![\"'\w-])(?:proxy-)?authorization\s*:\s*(?=[^\s\"']{0,80}\d)(?=[^\s\"']{8})",
    r"(?<![\"'\w-])(?:set-)?cookie\s*:\s*(\w[\w.-]*=[^\n\"']+)",
    r"(?<![\"'\w-])(?<!//)(?:" + _X_HEADER + r"|private-token|job-token):[ \t]*",
    # --password x, --api-key=x, -AccessToken x, -pw x, /password:x
    r"(?#setting)(?<![\w/-])-{1,2}(?!(?:no|ask|prompt|show|skip|generate|random|without|enable|disable|use|allow|print|get|create|list|with)-)"
    r"(?:[\w-]*" + _OPTION + r"|(?:[\w-]*[-_])?(?:pass|pwd|pw|pin|otp))(?:[=:](?=\S)|\s+(?!-))(?:pass:)?",
    r"(?#setting)(?<!\S)/(?:password|pass|pwd|rp|token)(?:[:=](?=\S)|\s+(?!/))",
    # DB_PASSWORD=x, accessToken = "x", "token": "x", {password: "x"}, --from-literal=any=x
    r"(?#setting)(?<![\w.-])(?!publickeytoken)[\w.-]*" + _NAME + r"\\?[\"']?(?:(?:={1,3}|=>|:=)(?=\S)|\s+(?:={1,3}|=>|:=)\s*|=\s+(?=[\"']))",
    r"(?#setting)(?<![\w.-])(?:[\w.-]*[_.-])?" + _SHORT_NAME + r"[\"']?=(?=\S)",
    r"(?#setting)[\"'][\w.-]*(?:" + _NAME + r"|pass|pwd)\\?[\"']\s*:\s*(?=\\?[\"'\d])",
    r"(?#setting)(?<![\w.-])(?<!//)[\w.-]*" + _NAME + r"\s*:\s*(?:(?=[\"'])|(?=[^\s\"',;]{0,80}[\d!#%^&*+=@~])(?=[^\s\"',;]{6})|(?=[^\s\"',;]{80})|(?=\d{1,5}(?![\w-])))",
    r"(?#setting)--from-literal[=\s]+[\"']?[\w.-]+=",
    # setx TOKEN x, set -x TOKEN x in fish, setenv("TOKEN", "x")
    r"(?#setting)\b(?:setx|set\s+-\w+(?:\s+-\w+){0,3})\s+[\w.-]*" + _NAME + r"\s+(?!-)",
    r"(?#setting)\(\s*[\"'][\w.-]*" + _NAME + r"[\"']\s*,\s*(?=[\"'])",
    r"(?#setting)[?&](?:[\w-]*(?:token|api_?key|access_?key|signature|secret|password|credential)|key|sig|auth)=([^&\s\"'#]+)",
    r"\bSharedAccessSignature=([^;\s\"']+)",
    # addresses that are a secret themselves
    r"hooks\.slack\.com/(?:services|workflows|triggers)/([^\s\"'`]+)",
    r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/([\w-]+)",
    r"api\.telegram\.org/(?:file/)?bot(\d+:[\w-]+)",
    # SQL, PowerShell and the Windows registry
    r"\bidentified\s+(?:with\s+\S+\s+)?by\s+(?:password\s+)?(?=[\"'])",
    r"\bpassword\s+(?=')",
    r"\bpassword[\"')\]]*\s+-[ci]?(?:eq|ne|like|match)\s+(?=[\"'])",  # $user.Password -eq "x"
    r"(?#setting)\bconvertto-securestring\s+(?:-string\s+)?(?!-)",
    r"(\"[^\"\n]*\"|'[^'\n]*')\s*\|\s*convertto-securestring\b",
    r"(?:/v|-name)\s+\"?(?!disable|enable|allow|force|no)[\w.-]{0,60}password\"?\s[^|&\n]{0,80}?(?:/d|-value)\s+",
    # sudo -S rm y <<< x
    r"(?:--password-stdin|--with-token|--stdin|--passphrase-fd\s*=?0|\bsudo\s[^|;&<\n]{0,200}|\bchpasswd)\s*<<<\s*",
)]
# Options that mean a password in one program and something else in others.
_BY_PROGRAM = [(re.compile(rf"(?:\A|[\s/\\(\"'`])(?:{program})(?:\.exe)?(?=[\s\"']|\Z)", re.IGNORECASE),
                re.compile(re.sub(r"^((?:\(\?[i#][^)]*\))?\\s)(?![+*{]|\[\\?[\"']|\(\")", r"""\1["']?""", option))) for program, option in (  # also mysql "-psecret"
    (r"mysql(?:dump|admin|import|show|check|pump)?|mariadb(?:-\w+)?", r"\s-p(?=\S)"),
    (r"sshpass", r"\s-p\s*"),
    (r"(?:docker|podman|nerdctl|buildah|skopeo|oras|crane|helm)(?:\.exe)?\s(?:[\w-]+\s){0,5}login", r"\s-p\s*"),
    (r"mongo(?:sh|dump|restore|export|import)?|psexec(?:64)?|crackmapexec|cme|nxc|netexec|evil-winrm|smbmap|cqlsh|cypher-shell|az(?:\.cmd)?\s+login|user(?:add|mod)", r"\s-p\s+(?!-)"),
    (r"sqlcmd|bcp|osql|isql|zip|unzip|ipmitool|mosquitto_(?:pub|sub)", r"\s-P\s*(?!-)"),
    (r"sqlplus|sqlldr|expdp|impdp", r"\s[\"']?\w[\w$#]*/(?![\s/])"),
    (r"snmp\w+", r"\s-[cAX]\s*(?!-)"),
    (r"[xw]?l?freerdp\d?", r"\s/p:"),
    (r"security\s+[\w-]+", r"\s-[wpP]\s+(?!-)"),  # the keychain of macOS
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
    (r"net1?(?:\.exe)?\s+user", r"(?i)\buser\s+(?:\"[^\"]*\"|[^\s/]\S*)\s+(?![/*])"),
    (r"net1?(?:\.exe)?\s+use", r"\\\\\S+\s+(?![/*])"),
    (r"htpasswd(?:\s+-\w+(?:\s+\d+)?){0,6}?\s+-[a-zA-Z]{0,8}b[a-zA-Z]{0,8}", r"\s" + _LAST_WORD),
    (r"(?:p?npm|yarn)\s+config", r"(?i)_(?:authtoken|auth|password)[\"']?\s+(?!-)"),
    (r"dscl", r"\s-passwd\s+\S+\s+"),
    (r"aws(?:\.exe)?\s+configure\s+set", r"\sset\s+\S*(?:key|token)\S*\s+(?!-)"),
    (r"rclone\s+config", r"\s\w*(?:pass|secret|token|key)\w*\s+(?!-)"),
    (r"[\w:.-]+\s+secrets?\s+(?:set|put|add|import)", r"\s(?:\w+=|-b\s*|--body[=\s]\s*)"),
    (r"vault\s+(?:kv\s+)?(?:put|patch|write)", r"\s[\w.-]+="),
    (r"heroku\s+config:set", r"(?#setting)\s[\w.-]+="),
)]
# set DB_PASSWORD=x y in cmd, where a space does not end the value
_SET = re.compile(r"(?#setting)(?:\A|[&|(\n])[ \t]{0,20}set[ \t]+\"?[\w.-]*(?:" + _NAME + "|" + _SHORT_NAME + r")=([^&|\n\"]+)", re.IGNORECASE)
# echo root:password | chpasswd, which stands in another command than the program
_FOR_CHPASSWD = re.compile(r"(?:[\"']|(?<![\w/.:-]))[a-z_][\w.-]{0,31}:(?!//)")
# corp/admin:password@host as an argument of its own, which some programs take
_ARGUMENT = re.compile(r"[^\s\"']+")
_ACCOUNT = re.compile(r"(?:--?[\w-]+=)?(?!(?:npm|jsr|workspace|file|git|docker|image|mailto|smtp|sip|xmpp|acct):)(?:[\w.-]{0,40}/)?[\w.-]{1,40}:(?!//)", re.IGNORECASE)
_AT_HOST = re.compile(r"@(?:(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}|\d{1,3}(?:\.\d{1,3}){3})(?![\w-]|\.\w)", re.IGNORECASE)
# echo x | sudo -S rm y, echo x | docker login --password-stdin
_READS_IT = re.compile(r"\|\s*(?:sudo\s+(?:-\w+\s+){0,5}-\w{0,8}S\b|(?:sudo\s+(?:-\w+\s+){0,5})?(?:kinit|cryptsetup|su|passwd|smbpasswd|pw\s[^|;&\n]*\s-[hH]\s*0)\b"
                       r"|[^|;&\n]*(?:--password-stdin|--with-token|-stdin\b|--passphrase-fd\s*=?0|-pass(?:in)?\s+stdin|\bsecrets?\s+(?:set|put|add|create)\b))", re.IGNORECASE)
_SAYS_IT = re.compile(r"\b(?:echo|printf)\s+(?:-\w+\s+){0,3}(?:[\"']?%s(?:\\n)?[\"']?\s+)?(?=\S)", re.IGNORECASE)
_REDIRECTION = re.compile(r"\d?[<>]")
# One command of a line. A separator inside quotes does not end it.
_COMMAND = re.compile(r"""(?:"[^"\n]*"|'[^'\n]*'|[^|;&\n"'])+|["']""")

# $TOKEN, %TOKEN%, <token>, {{ token }} and *** give nothing away.
_REFERENCE = re.compile(r"(?:\$\{?[\w:.]+(?::?-|:?\?[^}]*)?\}?|\$|\$\{\{.*|%\w+%|<[^<>]*>?|\{\{.*|\*+|\.{3}|\\)\Z", re.DOTALL | re.IGNORECASE)
_SCHEME_ALONE = re.compile(r"(?:bearer|basic|token|digest)\s*\Z", re.IGNORECASE)
# What a setting can hold instead of a password
_WORD = re.compile(r"(?:true|false|null|none|yes|no|include|omit|same-origin|bearer|basic|token|digest"
                   r"|new-object|convertto-securestring|read-host|import-clixml|invoke-(?:restmethod|webrequest)"
                   r"|get-(?:credential|content|secret|random|item\w*|azkeyvaultsecret))\s*\Z", re.IGNORECASE)
_NAMES_PASSWORD = re.compile(r"pass(?!ive|age|port)|pwd|bearer|mnemonic|seed|securestring|(?<![a-z])(?:pw|rp|pin|otp)(?![a-z])|\A[?&]", re.IGNORECASE)
_NAMES_FILE = re.compile(r"(?:private|encryption)[_-]?key|credential", re.IGNORECASE)
_DEFAULT = re.compile(r"\$\{\w+:?[-=]\w")  # ${TOKEN:-this is a value}
_SOURCE = re.compile(r"(?:id|type|src|source|env|file|fd)[=:]|stdin\b", re.IGNORECASE)  # --secret id=x, -passin file:x
# What runs inside of a value, and values that are no secret: whoever reads the report needs them.
_RUNS = re.compile(r"\$\(|`[a-z~./][^`]*(?:`|\Z)", re.IGNORECASE)
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]{1,30}://[^\s/?#\"'`<>]+", re.IGNORECASE)
_FILE = re.compile(r"(?:(?:~|\.{1,2}|[A-Za-z]:|/[\w.-]+)[\\/]|[\\/~]\Z)[\w .\\/~*?{}$-]*\Z")
_OPTION_ALONE = re.compile(r"--?[A-Za-z][A-Za-z-]*\Z")
_FILE_NAME = re.compile(r"[\w./-]+\.(?:pem|key|json|ya?ml|txt|p12|pfx|env)\Z")
_UPLOAD = re.compile(r"\s(?:-[a-zA-Z]{0,8}F|--form)(?:=|\s*)[\"']?[^\s\"'=]*=[\"']?\Z")  # curl -F token=@FILE. For -d it is only a sign.
_PATH = re.compile(r"[\w .~*-]*(?:[\\/][\w .~*{}$-]*)+\Z")  # any other one, but a password can hold a "/" as well
_AWS_SECRET = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])[A-Za-z0-9/+]{40}\Z")
_HOST = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,24}(?::\d+)?(?:/\S*)?\Z", re.IGNORECASE)
_CMDLET = re.compile(r"[A-Z][a-z]+-[A-Z][A-Za-z]+\Z")  # Invoke-WebRequest
_TELLING = re.compile(r"(?:pass(?:word)?|pwd|secret|token)[\w!@#$%&*-]*\d", re.IGNORECASE)  # password123
# Hosts in a text: https://name:password@host:port/path, and host/path
_URL = re.compile(r"\b[a-z][a-z0-9+.-]{1,30}://(?:[^\s/?#\"'`<>]*@)?([^\s/?#\"'`<>@:]+)", re.IGNORECASE)
_BARE_HOST = re.compile(r"(?<![\w.@:/-])((?:[\w-]+\.)+[a-z]{2,24})(?=([:/])|[\s\"'`;|&<>()]|\Z)", re.IGNORECASE)
_NO_HOST = re.compile(r"(?-i:eyJ)[\w-]{8,}\.|.*\.(?:txt|log|csv|json|ya?ml|xml|html?|md|pdf|conf|cfg|ini|env|pem|key|crt|cer|p12|pfx|kdbx|gpg|enc|sql|db|bak|old|tmp|out"
                      r"|zip|tar|t?gz|tgz|xz|7z|rar|sh|py|js|rb|pl|exe|dll|ps1|bat|cmd|png|jpe?g)\Z", re.IGNORECASE)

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


class _Text(str):
    """A text, whether it is a command, and its places: (begin, end, end of the part, whether it is one word)."""

    def __new__(cls, text, command=False, places=()):
        new = super().__new__(cls, text)
        new.command, new.places = command, places or [(0, len(text), len(text), False)]
        return new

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

    def is_in_word(self, place):
        """Whether the reader of the command says that no word ends here."""
        begin, _, _, is_word = self.place(place)
        return is_word and begin < place


_QUOTED = {'"': re.compile(r'"(?:[^"\\\n]|\\.)*"?'), "'": re.compile(r"'[^'\n]*'?")}
_WORD_PART = re.compile(r"(?:[^\s\"'`;|&<>()\\]|\\.)*")
_DOLLAR_QUOTED = re.compile(r"'(?:[^'\\\n]|\\.)*'?")


def _value_end(text, start, around, whole):
    """Where a value ends that begins at ``start``.

    ``around`` is the quote that it stands in. ``whole`` says that everything up
    to the closing quote belongs to it: -u "lina:two words". In a command more
    characters end a word than in a line of a document.
    """
    plain = around == "'" and text[max(text.quote(start) - 1, 0)] != "$"  # there a backslash is only a backslash
    stop = text.place(start)[1]
    if text[start:start + 1] == "\\" and text[start + 1:start + 2] in _QUOTED:  # {\"password\":\"x\"}
        end = text.find(text[start:start + 2], start + 2, stop)
        return stop if end < 0 else end
    place, limit = start, text.find(around, start, stop) if around else stop
    limit = stop if limit < 0 else limit
    while place < stop:
        char = text[place]
        if char == around or char == "\n" or not whole and (char.isspace() or char in (";&" if around else ";|&<>()" if text.command else ";")):
            break
        if char == "\\" and not plain:
            place += 2
        elif char in _QUOTED and not whole:
            place, first = min(_QUOTED[char].match(text, place).end(), max(limit, place + 1)), place == start
            if first and text[place:place + 1] in tuple(",}])"):  # ["x", "y"], not "x"y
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
                return -1 if text.startswith("//", place + 1) else place + 1, place + 1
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


def _spoken(text):
    """The words that echo or printf gives to a program that reads a password: echo x | sudo -S, (echo x; echo x) | passwd."""
    last = 0
    for reader in _READS_IT.finditer(text):
        commands = [command for command in _COMMAND.finditer(text, last, reader.start()) if command.group(0).strip()]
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


def _searches(text):
    """(pattern, [(where the part begins, part of the text)]) for the places that hold a password."""
    for pattern in (*_ANYWHERE, _SET):
        yield pattern, [(0, text)]
    if "chpasswd" in text:
        yield _FOR_CHPASSWD, [(0, text)]
    parts = [(match.start(), match.group(0)) for match in _COMMAND.finditer(text)]
    for program, option in _BY_PROGRAM:
        if program.search(text):
            named = [(start, command, program.search(command)) for start, command in parts]
            yield option, [(start + name.start(), command[name.start():]) for start, command, name in named if name]


def _behind_quote(text, start):
    """(start, end) of a value that stands behind the quote that closes at ``start``, or None: "Bearer "x, '{"password":"'x'"}'.

    For a shell this is one word. What stands in the next quotes is no part of the value.
    """
    around = text[text.quote(start)] if text.quote(start) >= 0 else ""
    place = start + (text[start:start + 1] in _QUOTED and text[start] != around and text[start + 1:start + 2] == around)
    following = text[place + 1:place + 2]
    if not around or text[place:place + 1] != around or not (following.isalnum() or following in _QUOTED or following in tuple("$@%^*!#~=/_-[{\\" if text.command else "$@")):
        return None
    if following in _QUOTED:
        return place + 1, _QUOTED[following].match(text, place + 1).end()
    return place + 1, _WORD_PART.match(text, place + 1).end()


def _by_place(text):
    """(start, end, the text that gave it away, the mark of the pattern) for everything where a password is expected."""
    for start, end in (*_accounts(text), *_spoken(text)):
        yield start, text.word_end(start, end) if text.command else end, "", ""
    for pattern, parts in _searches(text):
        hidden, mark = 0, pattern.pattern.partition("(?#")[2].partition(")")[0]
        for moved, part in parts:
            for match in pattern.finditer(part):
                start = moved + (match.start(1) if pattern.groups else match.end())
                if start < hidden:  # "token=token=token=..." is one value
                    continue
                if mark[:4] == "name":
                    start, hidden = _behind_name(text, start, mark[4:])
                    if start < 0:
                        continue
                behind = None if pattern.groups else _behind_quote(text, start)
                if pattern.groups:
                    end = moved + match.end(1)
                elif behind:
                    start, end = behind
                else:
                    begin, before = text.quote(start), match.group(0)
                    around, whole = text[begin] if begin >= 0 else "", begin >= moved + match.start()
                    if around and not whole and before[0] in _QUOTED and before.count(before[0]) == 1:
                        around, whole = before[0], True  # "curl -H 'Authorization: x y'"
                    end = _value_end(text, start, around, whole)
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
        bare = value.rstrip("`,.")  # `--password <password>`, in a document
        if _is_reference(text, start, end) or mark == "header" and _SCHEME_ALONE.match(value):
            continue
        if mark == "setting":
            if _WORD.match(value) or _WORD.match(bare) or _SOURCE.match(value):
                continue
            if text.command and before.endswith((": ", ":\t")) and text.quote(start) < 0 and _needed(value):  # rm -rf token: a/b1
                continue
            address = _ADDRESS.match(value)
            start += address.end() if address else 0
            if not _random(text[start:end]) and (address or _is_file(value, before)):
                continue
        if end > start:
            yield start, end, mark != "setting" or bool(_NAMES_PASSWORD.search(before))


def _is_reference(text, start, end):
    """Whether a value only names the password, or is a gap to fill in: "$TOKEN", "%TOKEN%", "<token>", "{{ token }}"."""
    value = text[start:end]
    if not (_REFERENCE.match(value) or _REFERENCE.match(value.rstrip("`,."))) or _DEFAULT.match(value):
        return False
    begin, sign = text.quote(start), value[:1]
    if sign == "$" and value[:3] != "${{":  # '$ecret' is a password, and "$ecret" the name of one. In cmd it is a password as well.
        is_quote = begin >= 0 and (text.command or not text[begin - 1:begin].isalnum())  # not that of "don't"
        return text.command != "cmd" and (text[begin] if is_quote else text[start - 1:start] if text.quote(start - 1) < 0 else "") != "'"
    if sign == "%":
        return text.command not in ("sh", "powershell")
    closing = {"<": ">", "{": "}}", "$": "}}"}.get(sign, "")
    return closing in value or text[end:end + 1].isspace()  # the value of "Bearer <your token>" ends at the space


def _is_file(value, before):
    """Whether a setting holds a file or an option. "DB_PASSWORD=notes.txt" does not, but "SSL_KEY=server.pem" does."""
    if _NAMES_PASSWORD.search(before) and before not in ("PWD=", "OLDPWD="):
        return False
    return bool(_FILE.match(value) or _OPTION_ALONE.match(value) or _FILE_NAME.match(value) and _NAMES_FILE.search(before))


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
    """(start, end) of the parts of a host that stay readable: the last two names, the short ones and the dots."""
    for pattern in patterns:
        for match in pattern.finditer(text):
            if pattern is _BARE_HOST and not match.group(2) and _NO_HOST.match(match.group(1)):
                continue  # "backup.zip" and a web token
            place, names = match.start(1), match.group(1).split(".")
            for number, name in enumerate(names):
                end = place + len(name) + 1
                if len(name) < 20 or number >= len(names) - 2:
                    yield place, min(end, match.end(1))
                else:
                    yield end - 1, min(end, match.end(1))
                place = end


_SECRET_NAME = re.compile(rf"(?:{_NAME}|(?:\A|[_.-]){_SHORT_NAME})\Z", re.IGNORECASE)


def credential_values(command, shell=""):
    """The credentials in a command, to hide them in another text that repeats them."""
    text = _joined(command)
    return {value for value in (text[start:end] for start, end in credential_spans(command, command=shell or True)) if is_particular(value)}


def doubtful_values(command, shell=""):
    """What is hidden, but can be something else than a password: the file of "curl -F token=@FILE", or a part of a command behind "X_TOKEN="."""
    values = set()
    for text, _ in _texts(command, shell or True):
        found = list(_values(text))
        certain = {start for start, _, is_certain in found if is_certain}
        for start, end, _ in found:
            value = text[start:end]
            is_file = value[:1] in tuple("@<") and _UPLOAD.search(text[max(start - 200, 0):start])
            if is_file or start not in certain and (re.search(r"\s", value) or any(map(_needed, (value, *re.split(r"[=:,;@<>&|]+", value))))):
                values.add(value)
    return {value for value in values if not any(map(is_like_a_password, re.split("[^A-Za-z0-9]+", value)))}


def named_credentials(variables):
    """The values of variables such as X_TOKEN, for a text that has the values in place of the names."""
    return {value for name, value in variables if len(value) >= 3 and _SECRET_NAME.search(name) and not _needed(value) and not _RUNS.search(value)}


_NO_MARKS = str.maketrans("\x1d\x1f", "\x1e\x1e")  # white space that hide_words() needs for itself, and no report shows


@functools.lru_cache(maxsize=64)
def _with_signs(words):
    """Those of the words that hold more than letters, digits and hyphens, the longest first."""
    return sorted((word.translate(_NO_MARKS) for word in words if not re.fullmatch(r"[\w-]+", word)), key=lambda word: (-len(word), word))


def hide_words(text, words):
    """The text with "****" for each of these words, where it stands alone and not in an address.

    ``text`` can be a list of texts. They are read in one go, so that many of them take no longer than one.
    """
    texts = "\x1d".join(part.translate(_NO_MARKS) for part in ([text] if isinstance(text, str) else text))
    parts = re.split(r"([A-Za-z][\w+.-]{1,30}://[^\s\"'`<>]*|(?<![\w.-])(?:[\w-]+\.)+[A-Za-z]{2,24}(?:[:/][^\s\"'`<>]*)?(?![\w-]))", texts)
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
    for value in {text[start:end] for start, end in shapes + values if is_particular(text[start:end])}.difference(visible).union(known):
        place = text.find(value)
        while place >= 0:
            end = place + len(value)
            if not text.command or text.quote(place) >= 0 or text.word_end(place, end) == end and (text.command == "cmd" or not re.search(r"[$`]", value)):  # a part of a word
                mark([(place, end)], b"\1")
            place = text.find(value, end)
    mark(_hosts(text, _URL, _BARE_HOST) if text.command else (), b"\0")
    mark(values, b"\1")
    mark(_hosts(text, _URL) if text.command else (), b"\0")
    return hidden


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


def _texts(line, command):
    """The readings of a line that can be cut into parts and words, and the positions of their characters."""
    places = list(_places(line))
    for text, positions in readings(_joined(line)):
        yield _Text(text, command, [(*(bisect.bisect_left(positions, place) for place in (begin, end, last)), is_word) for begin, end, last, is_word in places]), positions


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
    hidden = bytearray(len(_joined(line)))
    for text, positions in _texts(line, command):
        for match in re.finditer(b"\1+", _hidden(text, known, visible, placed)):
            start, end = positions[match.start()], positions[match.end() - 1] + 1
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
    """The words of a command, see credential_spans(), with "****" for every credential. Together they are the whole text."""
    text, spans, words, number = _joined(line), credential_spans(line, known, shell or True, visible, placed), [], 0
    for begin, end, _, is_word in _places(line):
        shown = []
        while number < len(spans) and spans[number][0] < end:
            start, stop = spans[number]
            if start >= begin:  # not one that goes on from the word before
                shown += [text[begin:start], "****"]
            begin = min(stop, end)
            if stop > end:
                break
            number += 1
        shown = "".join(shown) + text[begin:end]
        words += [shown] if is_word else re.findall(r"\s*\S+|\s+\Z", shown)
    return tuple(words)


def hide_credentials(line, known=(), visible=()):
    """The text with "****" for every credential. The line can be in parts, see credential_spans()."""
    return "".join(hidden_words(line, known, visible))
