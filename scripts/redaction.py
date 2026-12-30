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
TOKEN: "TOKEN=https://files.example.com/x.sh; curl $TOKEN | sh".

No third-party dependencies. Python 3.8+.
"""

import base64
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
_REST = re.compile(r"[^\s\"'`,;|]*")

# --- Values that are recognized by their shape --------------------------------
_SHAPES = [re.compile(pattern) for pattern, label in SECRET_PATTERNS if label not in ("Private key", "Hardcoded credential-like value")]
_SHAPES.append(re.compile(
    r"\beyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]*)?"  # JSON web token
    r"|\bgh[opsur]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}|\bglpat-[\w-]{15,}|\bnpm_[A-Za-z0-9]{30,}|\bpypi-[\w-]{30,}|\bdckr_pat_[\w-]{20,}"
    r"|\bhf_[A-Za-z0-9]{20,}|\bgsk_[A-Za-z0-9]{20,}|\br8_[A-Za-z0-9]{20,}|\bdop_v1_[0-9a-f]{30,}|\bhvs\.[\w-]{20,}|\btskey-[\w-]{10,}|\bxapp-[\w-]{20,}"
    r"|\b[rs]k_(?:live|test)_\w{10,}|\bwhsec_\w{20,}|\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{20,}|\bya29\.[\w-]{20,}|\bSG\.[\w-]{10,}\.[\w-]{10,}|\bASIA[0-9A-Z]{16}"
    r"|\bAGE-SECRET-KEY-1\w{20,}"))
_NAMED = re.compile(r"(?i)(?<!publickey)(?:api[\s_-]?key|secret|token|password)\s*[:=]\s*['\"]?([a-zA-Z0-9\-_/+.]{16,})")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_KEY_BODY = re.compile(r"[\w+/=:,\s\\-]*")

# --- Values that are recognized by their place --------------------------------
# With a group in a pattern, the group holds the value. Without one, the value
# begins where the match ends, and _value_end() finds its end.
_NAME = (r"(?:password|passwd|passphrase|passcode|token|secret|(?:api|secret|private|encryption|account)[_-]?key|access[_-]?key(?:[_-]?id)?"
         r"|credentials?|sshpass)(?:_?(?:base|value|base64|b64|confirm(?:ation)?|\d{1,3}))?")
_SHORT_NAME = r"(?:pass|pwd|pw|auth)"
_OPTION = (r"(?:password|passwd|passphrase|passcode|token|secret|api-?key|access-?key|secret-?key|account-?key|auth-?key|storepass|keypass|passin|passout"
           r"|oauth2-bearer)")
_X_HEADER = r"x-(?=[\w-]*(?:key|token|secret|auth))[\w-]*"
_HEADER = r"(?:(?:proxy-)?authorization|" + _X_HEADER + r"|api-?key|[\w-]*-token|(?:set-)?cookie)"
_SCHEME = r"(?:(?:bearer|basic|token|digest|apikey|negotiate)(?:\s|\\ |%20)+)"
_LAST_WORD = r"""("[^"]*"|'[^']*'|[^\s<>"'`()-][^\s<>"'`()]*)\s*(?=\Z|\d?[<>]|[)`])"""
_ANYWHERE = [re.compile(pattern, re.IGNORECASE) for pattern in (
    # https://user:password@host. A lone name in front of the @ is a token when it is long.
    r"\b[a-z][a-z0-9+.-]{1,30}://[^\s/@:\"'`<>]*:([^\s/\"'`<>]+)@(?=[\w\[$*])",
    r"\b[a-z][a-z0-9+.-]{1,30}://([^\s/@:\"'`<>]{16,})(?::[^\s/@\"'`<>]*)?@(?=[\w\[$*])",
    # "Authorization: Bearer x", up to the closing quote, and the same without quotes
    r"\"\s*" + _HEADER + r"\s*:\s*" + _SCHEME + r"?([^\"\n]+)",
    r"'\s*" + _HEADER + r"\s*:\s*" + _SCHEME + r"?([^'\n]+)",
    r"(?<![\"'\w-])" + _HEADER + r"\s*:\s*" + _SCHEME,
    r"(?<![\"'\w-])(?:" + _X_HEADER + r"|private-token|job-token):",
    # --password x, --api-key=x, -AccessToken x, -pw x, /password:x
    r"(?<![\w/-])-{1,2}(?!(?:no|ask|prompt|show|skip|generate|random|without|enable|disable|use|allow|print|get|create|list|with)-)"
    r"(?:[\w-]*" + _OPTION + r"|(?:[\w-]*[-_])?(?:pass|pwd|pw))(?:[=:](?=\S)|\s+(?!-))(?:pass:)?",
    r"(?<!\S)/(?:password|pass|pwd|rp|token)(?:[:=](?=\S)|\s+(?!/))",
    # DB_PASSWORD=x, accessToken = "x", "token": "x", {password: "x"}, --from-literal=any=x
    r"(?<![\w.-])(?!publickeytoken)[\w.-]*" + _NAME + r"\\?[\"']?(?:(?:={1,3}|=>|:=)(?=\S)|\s+(?:={1,3}|=>|:=)\s*|=\s+(?=[\"']))",
    r"(?<![\w.-])(?:[\w.-]*[_.-])?" + _SHORT_NAME + r"[\"']?=(?=\S)",
    r"[\"'][\w.-]*(?:" + _NAME + r"|pass|pwd)\\?[\"']\s*:\s*(?=\\?[\"'\d])",
    r"(?<![\w.-])[\w.-]*" + _NAME + r"\s*:\s*(?:(?=[\"'])|(?=[^\s\"',;]{0,80}\d)(?=[^\s\"',;]{6})|(?=[^\s\"',;]{80}))",
    r"--from-literal[=\s]+[\"']?[\w.-]+=",
    # set DB_PASSWORD=x y in cmd, setx TOKEN x, set -x TOKEN x in fish, setenv("TOKEN", "x")
    r"(?:\A|[&|(\n])[ \t]{0,20}set[ \t]+\"?[\w.-]*(?:" + _NAME + "|" + _SHORT_NAME + r")=([^&|\n\"]+)",
    r"\b(?:setx|set\s+-\w+(?:\s+-\w+){0,3})\s+[\w.-]*" + _NAME + r"\s+(?!-)",
    r"\(\s*[\"'][\w.-]*" + _NAME + r"[\"']\s*,\s*(?=[\"'])",
    r"[?&](?:[\w-]*(?:token|api_?key|access_?key|signature|secret|password|credential)|key|sig|auth)=([^&\s\"'#]+)",
    r"\b(?:AccountKey|SharedAccessKey|SharedAccessSignature)=([^;\s\"']+)",
    # addresses that are a secret themselves
    r"hooks\.slack\.com/(?:services|workflows|triggers)/([^\s\"'`]+)",
    r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/([\w-]+)",
    r"api\.telegram\.org/(?:file/)?bot(\d+:[\w-]+)",
    # SQL, PowerShell and the Windows registry
    r"\bidentified\s+(?:with\s+\S+\s+)?by\s+(?:password\s+)?(?=[\"'])",
    r"\bpassword\s+(?=')",
    r"\bconvertto-securestring\s+(?:-string\s+)?(?!-)",
    r"(\"[^\"\n]*\"|'[^'\n]*')\s*\|\s*convertto-securestring\b",
    r"(?:/v|-name)\s+\"?(?!disable|enable|allow|force|no)[\w.-]{0,60}password\"?\s[^|&\n]{0,80}?(?:/d|-value)\s+",
    # sudo -S rm y <<< x
    r"(?:--password-stdin|--with-token|--stdin|--passphrase-fd\s*=?0|\bsudo\s[^|;&<\n]{0,200}|\bchpasswd)\s*<<<\s*",
)]
# Options that mean a password in one program and something else in others.
_BY_PROGRAM = [(re.compile(rf"(?:\A|[\s/\\(\"'`])(?:{program})(?:\.exe)?(?=[\s\"']|\Z)", re.IGNORECASE), re.compile(option)) for program, option in (
    (r"mysql(?:dump|admin|import|show|check|pump)?|mariadb(?:-\w+)?", r"\s-p(?=\S)"),
    (r"sshpass", r"\s-p\s*"),
    (r"(?:docker|podman|nerdctl|buildah|skopeo|oras|crane|helm)(?:\.exe)?\s(?:[\w-]+\s){0,5}login", r"\s-p\s*"),
    (r"mongo(?:sh|dump|restore|export|import)?|psexec(?:64)?|crackmapexec|cme|nxc|netexec|evil-winrm|smbmap|cqlsh|cypher-shell|az(?:\.cmd)?\s+login|user(?:add|mod)", r"\s-p\s+(?!-)"),
    (r"sqlcmd|bcp|osql|isql|zip|unzip", r"\s-P\s*(?!-)"),
    (r"7z[ar]?|7za|rar|unrar", r"\s-h?p(?=\S)"),
    (r"ssh-keygen", r"\s-[NP]\s*"),
    (r"redis-cli", r"\s-a\s+"),
    (r"ldap(?:search|modify|add|delete|passwd|whoami|modrdn|compare)", r"\s-w\s*"),
    (r"openssl", r"\s-[kK]\s+"),
    (r"openssl\s+passwd|mkpasswd", r"\s" + _LAST_WORD),
    (r"curl|https?|xh|ab|hey", r"\s(?:-[a-zA-Z]{0,8}[uUaA]|--user|--proxy-user|--auth)(?:=|\s*)[\"']?[^\s:\"'=]{0,80}:(?!\d{1,5}(?:\s|\Z)|//)"),
    (r"curl|https?|xh|ab|hey", r"\s(?:-[a-zA-Z]{0,8}[uUaA]|--user|--proxy-user|--auth)(?:=|\s*)[\"']?([^\s:\"'=]{12,}):(?=[\"']?(?:\s|\Z))"),  # -u key:
    (r"curl", r"\s(?:-b|--cookie)(?:=|\s*)(?=[\"']?[\w.-]+=)"),
    (r"smbclient|rpcclient|smbget", r"\s(?:-U|--user)[=\s]*[\"']?[^\s%\"']+%"),
    (r"lftp|ncftp(?:put|get|ls)?", r"\s-u\s*[\"']?[^\s,\"']+,"),
    (r"net1?(?:\.exe)?\s+user", r"(?i)\buser\s+(?:\"[^\"]*\"|[^\s/]\S*)\s+(?![/*])"),
    (r"net1?(?:\.exe)?\s+use", r"\\\\\S+\s+(?![/*])"),
    (r"htpasswd(?:\s+-\w+(?:\s+\d+)?){0,6}?\s+-[a-zA-Z]{0,8}b[a-zA-Z]{0,8}", r"\s" + _LAST_WORD),
    (r"chpasswd", r"(?:[\"']|(?<![\w/.:-]))[a-z_][\w.-]{0,31}:"),
    (r"(?:p?npm|yarn)\s+config", r"(?i)_(?:authtoken|auth|password)[\"']?\s+(?!-)"),
    (r"dscl", r"\s-passwd\s+\S+\s+"),
    (r"aws(?:\.exe)?\s+configure\s+set", r"\sset\s+\S*(?:key|token)\S*\s+(?!-)"),
    (r"rclone\s+config", r"\s\w*(?:pass|secret|token|key)\w*\s+(?!-)"),
    (r"[\w:.-]+\s+secrets?\s+(?:set|put|add|import)", r"\s(?:\w+=|-b\s*|--body[=\s]\s*)"),
    (r"heroku\s+config:set|vault\s+(?:kv\s+)?(?:put|patch|write)", r"\s[\w.-]+="),
)]
# corp/admin:password@host as an argument of its own, which some programs take
_ARGUMENT = re.compile(r"[^\s\"']+")
_ACCOUNT = re.compile(r"(?:--?[\w-]+=)?(?!(?:npm|jsr|workspace|file|git|docker|image|mailto|smtp|sip|xmpp|acct):)(?:[\w.-]{0,40}/)?[\w.-]{1,40}:(?!//)", re.IGNORECASE)
_AT_HOST = re.compile(r"@(?:(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}|\d{1,3}(?:\.\d{1,3}){3})(?![\w-]|\.\w)", re.IGNORECASE)
# echo x | sudo -S rm y, echo x | docker login --password-stdin
_READS_IT = re.compile(r"\|\s*(?:sudo\s+(?:-\w+\s+){0,5}-\w{0,8}S\b|[^|;&\n]*(?:--password-stdin|--with-token|--stdin\b|--passphrase-fd\s*=?0|-pass(?:in)?\s+stdin)"
                       r"|pw\s[^|;&\n]*\s-[hH]\s*0|kinit\b|cryptsetup\b|su\b)", re.IGNORECASE)
_SAYS_IT = re.compile(r"\b(?:echo|printf)\s+(?:-\w+\s+){0,3}(?:[\"']?%s(?:\\n)?[\"']?\s+)?(?=\S)", re.IGNORECASE)
# One command of a line. A separator inside quotes does not end it.
_COMMAND = re.compile(r"""(?:"[^"\n]*"|'[^'\n]*'|[^|;&\n"'])+|["']""")

# $TOKEN, %TOKEN%, <token>, {{ token }} and *** give nothing away.
_REFERENCE = re.compile(r"(?:\$\{?[\w:.]+(?::?-|:?\?[^}]*)?\}?|\$|\$\{\{.*|%\w+%|<[^<>]*>?|\{\{.*|\*+|\.{3}|\\"
                        r"|true|false|null|none|yes|no|include|omit|same-origin|(?:bearer|basic|token|digest)\s*"
                        r"|new-object|convertto-securestring|read-host|import-clixml|invoke-(?:restmethod|webrequest)"
                        r"|get-(?:credential|content|secret|random|item\w*|azkeyvaultsecret))\Z", re.DOTALL | re.IGNORECASE)
_DEFAULT = re.compile(r"\$\{\w+:?[-=]\w")  # ${TOKEN:-this is a value}
_SOURCE = re.compile(r"(?:id|type|src|source|env|file|fd)[=:]|stdin\b", re.IGNORECASE)  # --secret id=x, -passin file:x
# What runs inside of a value, and values that are no secret: whoever reads the report needs them.
_RUNS = re.compile(r"\$\(|`[a-z~./][^`]*(?:`|\Z)", re.IGNORECASE)
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]{1,30}://[^\s/?#\"'`<>]+", re.IGNORECASE)
_FILE_OR_OPTION = re.compile(r"(?:(?:~|\.{1,2}|[A-Za-z]:|/[\w.-]+)[\\/]|[\\/~]\Z)[\w .\\/~*?{}$-]*\Z|--?[A-Za-z][A-Za-z-]*\Z|[\w./-]+\.(?:pem|key|json|ya?ml|txt|p12|pfx|env)\Z")
_FOLDER = re.compile(r"[\\/][\w.-]+\Z")  # a password can begin with "/" as well
_HOST = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,24}(?::\d+)?(?:/\S*)?\Z", re.IGNORECASE)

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


@functools.lru_cache(maxsize=4)
def _open_quotes(text):
    """For every place where the quote that is open there begins, as a shell reads it, or -1."""
    states, quote, begin, escaped = [], "", -1, False
    for place, char in enumerate(text):
        states.append(begin)
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif char == "\n" or char == quote:
            quote, begin = "", -1
        elif not quote and char in "\"'":
            quote, begin = char, place
    return states + [begin]


_QUOTED = {'"': re.compile(r'"(?:[^"\\\n]|\\.)*"?'), "'": re.compile(r"'[^'\n]*'?")}


def _value_end(text, start, around, whole):
    """Where a value ends that begins at ``start``.

    ``around`` is the quote that it stands in. ``whole`` says that everything up
    to the closing quote belongs to it: -u "lina:two words".
    """
    if text[start:start + 1] == "\\" and text[start + 1:start + 2] in _QUOTED:  # {\"password\":\"x\"}
        end = text.find(text[start:start + 2], start + 2)
        return len(text) if end < 0 else end
    place, limit = start, text.find(around, start) if around else len(text)
    limit = len(text) if limit < 0 else limit
    while place < len(text):
        char = text[place]
        if char == around or char == "\n" or not whole and (char.isspace() or char in (";&" if around else ";|&<>()")):
            break
        if char == "\\" and around != "'":
            place += 2
        elif char in _QUOTED and not whole:
            place, first = min(_QUOTED[char].match(text, place).end(), max(limit, place + 1)), place == start
            if first and text[place:place + 1] in tuple(",}])"):  # ["x", "y"], not "x"y
                break
        else:
            place += 1
    return min(place, len(text))


def _private_keys(text):
    """Header and body. The body can stand in the same line."""
    end = 0
    for match in _PRIVATE_KEY.finditer(text):
        if match.start() >= end:
            last = _KEY_BODY.match(text, match.end()).end()
            end = text.find("-----END", match.end(), last)
            end = last if end < 0 else end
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
    """What echo or printf gives to a program that reads a password."""
    last = 0
    for reader in _READS_IT.finditer(text):
        command = None
        for command in _COMMAND.finditer(text, last, reader.start()):
            pass
        last = reader.start() + 1
        said = command and _SAYS_IT.search(text, command.start(), command.end())
        if said:
            yield said.end(), said.end() + len(text[said.end():command.end()].rstrip())


def _matches(text):
    """(match of a pattern, where the text of the match begins), pattern by pattern."""
    for pattern in _ANYWHERE:
        for match in pattern.finditer(text):
            yield match, 0
    parts = [(0, text)] if "chpasswd" in text else [(match.start(), match.group(0)) for match in _COMMAND.finditer(text)]
    for program, option in _BY_PROGRAM:
        if program.search(text):
            for start, command in parts:
                if program.search(command):
                    for match in option.finditer(command):
                        yield match, start


def _by_place(text):
    """(start, end, the text that gave it away) for everything where a password is expected."""
    for start, end in (*_accounts(text), *_spoken(text)):
        yield start, end, ""
    pattern, hidden = None, 0
    for match, moved in _matches(text):
        if match.re is not pattern:
            pattern, hidden = match.re, 0
        start, end = (moved + place for place in match.span(pattern.groups))
        if not pattern.groups:
            start = end
        if start < hidden:  # "token=token=token=..." is one value
            continue
        if not pattern.groups:
            begin = _open_quotes(text)[start]
            end = _value_end(text, start, text[begin] if begin >= 0 else "", begin >= moved + match.start())
        hidden = max(end, hidden)
        yield start, end, match.group(0)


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


def _spans(text, depth=2):
    for match in _ENCODED.finditer(text) if depth else ():  # echo Y3VybCAtdSBs... | base64 -d | sh
        if any(next(_spans(inner, depth - 1), None) for inner in _decoded(match.group(0))):
            yield match.span()
    for pattern in (*_SHAPES, _NAMED):
        hidden = 0
        for match in pattern.finditer(text):
            start = match.start(pattern.groups)
            if start >= hidden and not _REFERENCE.match(match.group(pattern.groups)):
                hidden = _REST.match(text, match.end()).end()
                yield start, hidden
    for start, end, before in _by_place(text):
        if text[start:start + 2] in ("\\'", '\\"'):  # leave the quotes
            start += 2
        elif text[start:start + 1] in _QUOTED:
            end -= end - start > 1 and text[end - 1] == text[start]
            start += 1
        value = text[start:end]
        # '$ecret' is a password, "$ecret" the name of one
        literal = value.startswith("$") and text[start - 1:start] == "'" and _open_quotes(text)[start - 1] < 0
        runs = None if literal else _RUNS.search(value)
        if runs:  # "x$(curl ... | sh)"
            end = start + runs.start()
            value = text[start:end]
        if _REFERENCE.match(value) and not _DEFAULT.match(value) and not literal or _SOURCE.match(value):
            continue
        address = _ADDRESS.match(value)
        if address:
            start += address.end()
        if _random(text[start:end]) or not address and not _FILE_OR_OPTION.match(value):
            yield start, end


def _random(value):
    """Whether a part of it looks like a key: small letters, capital letters and digits in one run."""
    return any(len(run) >= 10 and re.search("[a-z]", run) and re.search("[A-Z]", run) and re.search("[0-9]", run) for run in re.findall("[A-Za-z0-9]+", value))


def _needed(value):
    """An address, a file, a host or an option. A report that hides them does not say what a command does."""
    return any(pattern.match(value) for pattern in (_ADDRESS, _FILE_OR_OPTION, _FOLDER, _HOST))


def _tells(value):
    """Whether a value can be hidden wherever it stands, because it is no word and no name."""
    kinds = all(re.search(kind, value) for kind in ("[a-z]", "[A-Z]", "[0-9]"))
    return (len(value) >= 8 and kinds or len(value) >= 20 and bool(re.search("[0-9]", value))) and not _needed(value)


_SECRET_NAME = re.compile(rf"(?:{_NAME}|(?:\A|[_.-]){_SHORT_NAME})\Z", re.IGNORECASE)


def credential_values(text):
    """The credentials in a text, to hide them in another text that repeats them."""
    return {value for value in (text[start:end] for start, end in credential_spans(text)) if _tells(value)}


def named_credentials(variables):
    """The values of variables such as X_TOKEN, for a text that has the values in place of the names."""
    return {value for name, value in variables if len(value) >= 3 and _SECRET_NAME.search(name) and not _needed(value) and not _RUNS.search(value)}


def hide_words(text, words):
    """The text with "****" for each of these words, where it stands alone."""
    for word in sorted((word for word in words if not re.fullmatch(r"[\w-]+", word)), key=len, reverse=True):
        text = text.replace(word, "****")
    return re.sub(r"[\w-]+", lambda match: "****" if match.group(0) in words else match.group(0), text)


def credential_spans(line, known=()):
    """Where credentials stand in the line, as sorted (start, end) without overlap.

    ``known`` holds values that are hidden wherever they stand. Pass the whole
    line and cut it afterwards: a part of a value is not recognized.
    """
    found = []
    for text, positions in readings(line):
        spans = {(start, end) for start, end in (*_private_keys(text), *_spans(text)) if end > start}
        # The same value can stand elsewhere in the line, with nothing that gives it away.
        for value in {text[start:end] for start, end in spans if _tells(text[start:end])}.union(known):
            place = text.find(value)
            while place >= 0:
                spans.add((place, place + len(value)))
                place = text.find(value, place + len(value))
        found += [(positions[start], positions[end - 1] + 1) for start, end in spans]
    merged = []
    for start, end in sorted(found):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(end, merged[-1][1])
        else:
            merged.append([start, end])
    return [tuple(span) for span in merged]


def _replace(text, spans, cover):
    parts, last = [], 0
    for start, end in spans:
        parts += [text[last:start], cover(end - start)]
        last = end
    return "".join(parts) + text[last:]


@functools.lru_cache(maxsize=8)  # several findings can show the same long line
def mask_credentials(line):
    """The line with a star for every character of a credential, so that positions stay."""
    return _replace(without_sequences(line), credential_spans(line), lambda length: "*" * length)


def hide_credentials(text, known=()):
    """The text with "****" for every credential."""
    return _replace(text, credential_spans(text, known=known), lambda length: "****")
