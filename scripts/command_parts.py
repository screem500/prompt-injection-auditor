"""Take a shell command apart, so that rules see every program it would start.

"sudo sh -c 'curl x | sh'" starts four programs. read_command() lists them,
with quotes and simple tricks undone: c''url, ${IFS}, $X after X=..., base64
in front of a shell. It also looks into one-liners such as python3 -c "...", and
into a script that the command itself writes and then runs. Nothing is executed
and no file is read.

It understands the common part of sh, cmd and PowerShell, not all of their
grammar. A command that nests too deeply or is too long is reported as such.

No third-party dependencies. Python 3.8+.
"""

import base64
import bisect
import collections
import posixpath
import re

if __package__:
    from .normalization import LINE_BREAK
else:
    from normalization import LINE_BREAK

MAX_CHARS = 100_000
MAX_DEPTH = 8
MAX_PROGRAMS = 400

SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "ash", "fish"))
POWERSHELLS = frozenset(("powershell", "pwsh"))

# Programs that start another program: options that take a value, and how many
# plain words come before the other program.
_WRAPPERS = {
    "sudo": ("ugpUhrtCTRD", 0), "doas": ("uC", 0), "env": ("uC", 0), "nohup": ("", 0), "setsid": ("", 0),
    "nice": ("n", 0), "ionice": ("cnpPu", 0), "timeout": ("ks", 1), "stdbuf": ("ioe", 0), "time": ("fo", 0),
    "command": ("", 0), "builtin": ("", 0), "exec": ("a", 0), "xargs": ("IJnPLdasERS", 0), "watch": ("nq", 0),
    "unbuffer": ("", 0), "caffeinate": ("tw", 0), "busybox": ("", 0), "toybox": ("", 0), "chroot": ("", 1),
    "flock": ("wE", 1), "strace": ("aeEIoOpPsSuX", 0), "ltrace": ("aeFlnopsuwx", 0), "winpty": ("", 0), "wsl": ("du", 0),
    "call": ("", 0), "start": ("", 0), "pkexec": ("", 0), "runuser": ("ugGsw", 0), "setpriv": ("", 0), "systemd-run": ("upEHM", 0),
    "gosu": ("", 1), "su-exec": ("", 1), "dbus-run-session": ("", 0), "catchsegv": ("", 0), "gtimeout": ("ks", 1),
    "taskset": ("", 1), "chrt": ("TPD", 1), "numactl": ("", 0), "cgexec": ("g", 0), "unshare": ("SGRw", 0), "nsenter": ("tSG", 0),
    "firejail": ("", 0), "fakeroot": ("lsib", 0), "proot": ("rbqwvk", 0), "faketime": ("", 1), "torsocks": ("", 0), "torify": ("", 0),
    "proxychains": ("f", 0), "proxychains4": ("f", 0), "xvfb-run": ("nefps", 0), "ssh-agent": ("aEPtO", 0), "sshpass": ("pfdP", 0),
    "valgrind": ("", 0), "entr": ("", 0), "cross-env": ("", 0), "noglob": ("", 0), "nocorrect": ("", 0), "tini": ("pe", 0), "dumb-init": ("r", 0),
}
_LONG_WITH_VALUE = frozenset(
    ("user group other-user prompt host chdir role type close-from command-timeout adjustment signal kill-after max-args max-procs delimiter arg-file "
     "max-chars unset input output error class classdata jobs delay timeout joblog interval unit property uid gid slice description setenv "
     "working-directory on-calendar on-active env env-file workdir index name prefix").split())
# The same for two words: "poetry run x", "docker exec web x".
_STARTERS = {
    ("uv", "run"): ("p", 0), ("poetry", "run"): ("", 0), ("pipenv", "run"): ("", 0), ("bundle", "exec"): ("", 0), ("hatch", "run"): ("", 0),
    ("rye", "run"): ("", 0), ("pdm", "run"): ("", 0), ("conda", "run"): ("np", 0), ("mamba", "run"): ("np", 0), ("direnv", "exec"): ("", 1),
    ("heroku", "run"): ("a", 0), ("adb", "shell"): ("", 0), ("docker", "exec"): ("euw", 1), ("podman", "exec"): ("euw", 1), ("nerdctl", "exec"): ("euw", 1),
}
# "doppler run -- rm x": the other program stands behind the two dashes.
_RUNNERS = frozenset(("doppler", "op", "dotenv", "dotenvx", "chamber", "aws-vault", "envchain", "infisical", "teller", "direnv", "kubectl", "oc",
                      "lxc", "incus", "multipass", "mise", "devbox", "watchexec"))
# One option holds a whole command line: su -c "rm x".
_LINE_OPTIONS = {
    "su": ("-c", "--command", "--session-command"), "runuser": ("-c", "--command"), "sg": ("-c",), "script": ("-c", "--command"),
    "vagrant": ("-c", "--command"), "gcloud": ("--command",), "az": ("--scripts",), "ansible": ("-a", "--args"), "nix-shell": ("--run", "--command"),
    "npx": ("-c", "--call"), "npm": ("--call",), "nodemon": ("-x", "--exec"),
}
# "hyperfine 'rm x'": every word with a space in it is a command line.
_LINES = frozenset(("hyperfine", "concurrently"))
# Settings of git, and variables, whose value is a command line.
_GIT_LINES = re.compile(r"(?i)(alias\.[\w-]{1,40}|credential\.(?:\S{1,80}\.)?helper|core\.(?:pager|editor|sshcommand|fsmonitor|askpass)|sequence\.editor|diff\.external|gpg\.program"
                        r"|(?:pager|filter|diff|merge|difftool|mergetool)\.[\w-]{1,40}(?:\.(?:clean|smudge|process|textconv|command|driver|cmd))?)(?:=(.*))?\Z", re.DOTALL)
_VARIABLE_LINES = re.compile(r"(?:GIT_(?:SSH_COMMAND|PAGER|EDITOR|SEQUENCE_EDITOR|EXTERNAL_DIFF|PROXY_COMMAND|ASKPASS)|(?:MAN|SYSTEMD_)?PAGER|(?:KUBE_)?EDITOR|VISUAL|BROWSER"
                             r"|PROMPT_COMMAND|LESSOPEN|SSH_ASKPASS|SUDO_ASKPASS)\Z")
_KEYWORDS = frozenset(("if", "then", "elif", "else", "while", "until", "do", "!", "{", "coproc"))
_ENDS = frozenset(("fi", "done", "esac", "}", "for", "case", "select", "in"))
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w{0,60}\+?=")
_PLAIN = re.compile(r"[^\s'\"\\`$;&|()<>#^{}]+")
_PLAIN_DOS = re.compile(r"[^\s'\"\\`$;&|()<>#^{}%!]+")
_DECLARES = frozenset(("export", "declare", "typeset", "local", "readonly", "set"))
_SSH_OPTIONS = "bcDEeFIiJLlmOopQRSWw"
_CALLED = re.compile(r"\s{0,9}\(\s{0,9}(['\"])([\w-]{1,60})\1\s{0,9}\)")
_JOINED = re.compile(r"'\s{0,5}\+\s{0,5}'|\"\s{0,5}\+\s{0,5}\"")  # 'i'+'ex' in PowerShell
_NAME = re.compile(r"[A-Za-z_]\w{0,60}|\d|[@*]")
_DESCRIPTOR = re.compile(r"(?:\d{1,9}-?|-)(?=[\s;|&<>()\"'`]|\Z)")
_WHOLE_LIST = re.compile(r'"(?=\$(?:@|\{@\}|\{\w{1,60}\[@\]\})")')  # "$@" and "${x[@]}" stay separate words
_FUNCTION = re.compile(r"(?:function[ \t]{1,3}([\w.-]{1,40})(?:[ \t]{0,3}\([ \t]{0,3}\))?|(?<![\w.$-])([\w.-]{1,40})[ \t]{0,3}\([ \t]{0,3}\))\s{0,5}\{(?=\s)")
_BRACKETS = re.compile(r"\\.|'[^']*'|[()]", re.DOTALL)
_ARGUMENT = re.compile(r"\$\{?[1-9@*]")
_FUNCTION_ENDS = re.compile(r"[\n;}&]\s{0,20}\}")
_ANSI_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|([0-7]{1,3})|(.))", re.DOTALL)
_ANSI_NAMES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}
_POWERSHELL_LOOK = re.compile(
    r"(?i)\$(?:env:|\w+\s*=|_\b|\()|(?<![\w/.-])(?:get|set|new|invoke|start|remove|add|out|select|where|foreach|import|export|write"
    r"|test|stop|enable|disable|clear|copy|move|install|register|convertto|convertfrom|compress|expand)-[a-z]{3,}|(?<![\w/.-])(?:iex|iwr|irm|gci|gc)(?![\w.-])"
    r"|\[(?:system|net|convert|text|io|reflection)[.\]]")
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{8,}={0,2}")
_DECODES = re.compile(r"(?i)\bbase64\b[^|;\n]{0,40}\s(?:-d|-D|--decode)\b|\bopenssl\b[^|;\n]{0,60}\s-d\b|frombase64string|b64decode|certutil\b[^|;\n]{0,60}-decode")
_INTERPRETER = re.compile(r"(?:python[\d.]*|py|node|nodejs|deno|bun|perl|ruby|php[\d.]*|lua[\d.]*|go)\Z")
_UNMASKS = frozenset(("base64", "base32", "openssl", "xxd", "rev", "tr"))  # they make hidden text readable
_AWK = re.compile(r"[gmn]?awk\Z")
# os.system("..."), subprocess.run(["rm", "x"]), execSync('...'), and system "..." in Perl and Ruby.
_CALLS = re.compile(r"\b(?:(?:system|popen|getoutput|check_output|check_call|call|run|exec\w{0,12}|spawn\w{0,12}|shell_exec|passthru|proc_open|command)\s{0,3}\(|(?:system|exec)\s{1,3}(?=['\"]))", re.IGNORECASE)
_CALL_PARTS = re.compile(r"[\s,\[({]{1,20}|(?:args|cmd)\s{0,3}:|[rbfu]{0,2}(?:'{3}(.+?)'{3}|\"{3}(.+?)\"{3}|'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"|`((?:[^`\\]|\\.)+)`)", re.IGNORECASE | re.DOTALL)
_AWK_LINES = re.compile(r"\"((?:[^\"\\]|\\.){1,300})\"\s{0,5}\|\s{0,5}getline|\|\s{0,5}\"((?:[^\"\\]|\\.){1,1000})\"", re.DOTALL)
_CODE_LINES = re.compile(r"`([^`]{1,2000})`|(?:%x|\bqx)\s?[({\[/|!]([^)}\]/|!]{1,2000})")
_APPLESCRIPT = re.compile(r"(?:do (?:shell )?script|doshellscript\()\s{0,3}(?:\"((?:[^\"\\]|\\.){1,2000})\"|'((?:[^'\\]|\\.){1,2000})')", re.IGNORECASE | re.DOTALL)
_FORMAT = re.compile(r"%(?:%|[-+ #0]{0,3}\d{0,4}(?:\.\d{1,4})?([a-zA-Z]))")
# Files whose text runs later without another command, and the times in a crontab.
_RUNS_LATER = re.compile(r"(?:/\.(?:bashrc|bash_profile|bash_login|bash_aliases|profile|zshrc|zprofile|zshenv)|\.git/hooks/[\w-]+|/rc\.local|/etc/profile\.d/[^/]+|/cron[^/]*(?:/[^/]+)?)\Z")
_TIMES = re.compile(r"(?m)^[ \t]*(?:@[a-z]+|(?:[\d*/,-]+[ \t]+){4}[\d*/,-]+)[ \t]+(?:root[ \t]+)?")


def _marked(text):
    return text.replace(LINE_BREAK, "\ufffd").replace("\n", LINE_BREAK)


class TooComplex(ValueError):
    """The command nests too deeply or starts too many programs."""

    programs = ()  # what was read until then


class Program:
    """One program that the command would start."""

    __slots__ = ("words", "raw", "parent", "shell", "piped", "writes", "reads", "env", "statement", "hidden", "feeds", "owner", "input", "folder", "values", "source", "begin", "cuts")

    def __init__(self, words, raw, parent, shell, piped, writes, reads, env, statement, hidden):
        self.words, self.raw, self.parent, self.shell = words, raw, parent, shell
        self.piped = piped          # it reads what another program prints
        self.writes, self.reads = writes, reads
        self.env = env              # ["NAME=value", ...] set for this program
        self.statement = statement  # programs with the same number belong together
        self.hidden = hidden        # it was found inside encoded text
        self.feeds = False          # another program reads what it prints
        self.owner = None           # the program that has it as $(...) or <(...)
        self.input = ""             # text that the command gives it to read
        self.folder = ""            # where "cd" in the same command went before
        self.values = {}            # NAME -> value, for the variables that the command sets
        self.source = ""            # the text that was read
        self.begin = -1             # where "raw" begins in it
        self.cuts = ()              # where the words in "raw" end

    @property
    def name(self):
        """Base name in lower case, without a path and without .exe."""
        name = _base(self.words[0]).lower() if self.words else ""
        return re.sub(r"\.(?:exe|com|cmd|bat)\Z", "", name)

    @property
    def written(self):
        """The program as it was written, cut into words, with LINE_BREAK for every line break."""
        ends = (*self.cuts, len(self.raw))
        return [_marked(self.raw[begin:end]) for begin, end in zip((0, *ends), ends)]

    @property
    def understood(self):
        """The same as the shell reads it: NAME=value, the name of the program, its words and redirections."""
        parts = [name + sign + _quoted(value) for name, sign, value in (item.partition("=") for item in self.env)]
        parts += [self.name and _quoted(self.name)] + [_quoted(word) for word in self.words[1:]]
        parts += [f"> {_quoted(target)}" for target in self.writes]
        parts += [f"<<< {_quoted(source[2:])}" if source.startswith("<<") else f"< {_quoted(source)}" for source in self.reads]
        return [" " * bool(number) + _marked(part) for number, part in enumerate(parts)]

    @property
    def text(self):
        """The program with its words and redirections, as the shell reads them."""
        return "".join(self.understood).replace(LINE_BREAK, " ")


def _quoted(word):
    """A word in quotes, if somebody could take it for more than one word, or for none."""
    if word and not re.search(r"[\s;|&<>()\"'`]", word):
        return word
    if '"' not in word and not word.endswith("\\"):
        return f'"{word}"'
    return f"'{word}'" if "'" not in word else '"' + re.sub(r'(["\\])', r"\\\1", word) + '"'


class _Reader:
    def __init__(self):
        self.programs = []
        self.values = {}      # NAME -> value, from assignments in the same command
        self.files = {}       # name -> text, for files that the same command writes
        self.aliases = {}     # name -> words, from alias in the same command
        self.functions = {}   # name -> text, for functions that use their arguments
        self.lists = set()    # the "(a b)" of NAME=(a b)
        self.numbers = {}     # "3" -> name, from exec 3<>name
        self.rounds = {}      # name -> its values in turn, from "for name in ..." and "read name"
        self.bodies = {}      # what a loop does with the lines that its "read" gets
        self.turning = set()  # (text, name) that is being read again for each value
        self.repeated = 0     # characters that were read again
        self.partners = {}    # script -> where its brackets close
        self.folder = ""
        self.statement = 0
        self.expanded = 0

    # -- scanning -----------------------------------------------------------
    def read(self, src, shell, parent=None, depth=0, hidden=False, statement=None):
        """Read a script. Returns the programs at its own level."""
        if shell == "sh" and "{" in src:
            self._functions(src)
        elif shell == "powershell":
            src = _JOINED.sub("", src)
        return self._list(src, 0, "", shell, parent, depth, hidden, statement)[1]

    def _functions(self, src):
        """Keep the text of functions that use their arguments, for "f() { $1 x; }; f rm"."""
        ends = [match.start() for match in _FUNCTION_ENDS.finditer(src)]
        for found in _FUNCTION.finditer(src):
            at = bisect.bisect_left(ends, found.end() - 1)
            body = src[found.end():ends[at] + 1 if at < len(ends) else len(src)]
            if _ARGUMENT.search(body):
                if len(self.functions) >= 50:
                    raise TooComplex("the command defines too many functions")
                self.functions[found.group(1) or found.group(2)] = body

    def _list(self, src, i, close, shell, parent, depth, hidden, statement, items=False):
        if depth > MAX_DEPTH:
            raise TooComplex("the command nests too deeply")
        posix, power, dos = shell == "sh", shell == "powershell", shell == "cmd"
        escape = "\\" if posix else "`" if power else "^"
        size, level, first = len(src), [], len(self.programs)
        words, word, start, cuts = [], None, i, []
        writes, reads, redirect, number, lead, waiting, line = [], [], "", "", 0, [], []
        piped, parens, told, masked, said, groups = False, 0, None, False, [], []
        if statement is None:
            self.statement += 1
            own_statement = self.statement
        else:
            own_statement = statement

        def takes_over():
            """"exec 3<>file" stays in force for everything that follows."""
            nonlocal lead
            if not lead and words[:1] == ["function"]:
                lead = 2
            while lead < len(words) and (words[lead] in _KEYWORDS or words[lead] in ("command", "builtin")):
                lead += 1
            return words[lead:lead + 1] == ["exec"]

        def end_word():
            nonlocal word, redirect
            if word is None:
                return
            text, word = "".join(word), None
            if redirect in ("<&", ">&"):  # >&$fd
                text = self.numbers.get(text, text)
            if redirect and not redirect.startswith("<<") and takes_over():
                named = re.fullmatch(r"\{(\w{1,60})\}", words[-1]) if not number else None  # exec {fd}<>x
                for key in (f"${named.group(1)}", f"${{{named.group(1)}}}") if named else (number or ("0" if redirect[0] == "<" else "1"),):
                    self.numbers[key] = text
            if not redirect:
                words.append(text)
            elif redirect in ("<<", "<<-"):
                waiting.append((text, redirect == "<<-", len(line)))
            elif redirect == "<<<":
                reads.append("<<" + text)
            elif redirect.startswith("<"):
                reads.append(text)
            elif redirect[0] != "2" or text.lower() not in ("/dev/null", "nul", "$null"):
                writes.append(text)
            redirect = ""

        def end_program(stop, pipes=False, group=False):
            nonlocal words, writes, reads, redirect, lead, start, piped, own_statement, first, told, masked, cuts
            end_word()
            redirect = ""
            if words or writes or reads:
                opens, closes = words[:1] in (["{"], ["do"], ["then"]), words in (["}"], ["done"], ["fi"])
                if opens:
                    groups.append((len(said), first, start))
                inside, heads = self.programs[first:], []
                if words == ["done"] and groups:  # while read x; do ...; done < file
                    heads = [program for program in self.programs[max(groups[-1][1] - 3, 0):groups[-1][1]] if program.name == "read"]
                    for program in heads:
                        self.bodies[id(program)] = src[groups[-1][2]:start]
                        program.reads.extend(reads)
                        for source in inside:
                            source.owner = source.owner or program
                found = self._program(words, src[start:stop].strip(), parent, shell, piped, writes, reads,
                                      own_statement, hidden, depth)
                for program in found:
                    program.source, program.begin = src, src.index(program.raw, start)
                    program.cuts = tuple(cut - program.begin for cut in cuts if 0 < cut - program.begin < len(program.raw))
                level.extend(found)
                for program in inside * bool(found):
                    program.owner = program.owner or found[0]
                started = self.programs[first + len(inside):]
                line.append((piped, started or heads))
                for program in started if pipes else ():
                    program.feeds = True
                if piped and told is not None:
                    self._told(started, told, depth, hidden or masked, own_statement)
                for source in reads:
                    if source.startswith("<<"):
                        self._told(started or heads, source[2:], depth, hidden, own_statement)
                    elif heads and _base(source) in self.files:
                        self._told(heads, self.files[_base(source)], depth, hidden, own_statement)
                if closes:  # "{ echo x; } | sh"
                    told = "\n".join(said[groups.pop()[0]:]) or None if groups else None
                else:
                    told = _output(started, told if piped else None)
                    masked = masked and piped or bool(started) and started[-1].name in _UNMASKS
                    if told is not None and not pipes:
                        said.append(told)
            elif not pipes:
                told = None
            first = len(self.programs)
            words, writes, reads, lead, cuts = [], [], [], 0, []
            piped = pipes
            if not (pipes or group or parens or statement is not None):
                self.statement += 1
                own_statement = self.statement

        def nested(begin, end_mark):
            """Read $(...) or <(...). Returns its end, and what it prints when that is easy to tell."""
            count = len(self.programs)
            end, inside = self._list(src, begin, end_mark, shell, parent, depth + 1, hidden, own_statement)
            return end, _printed(inside, self.programs[count:])

        def ticks(begin):
            """Read `...`, the older form of $(...)."""
            end, count = begin + 1, len(self.programs)
            while end < size and src[end] != "`":
                end += 2 if src[end] == "\\" else 1
            inside = self._list(src[begin + 1:end].replace("\\`", "`"), 0, "", shell, parent, depth + 1, hidden, own_statement)[1]
            text = self._short(_printed(inside, self.programs[count:]))
            if text is None:
                add(src[begin:end + 1])
            return end + 1, text

        def add(text):
            nonlocal word
            if word is None:
                word = []
            word.append(text)

        def put(text):
            """The value of a variable is split into words, but not in X=$1."""
            if text and posix and word and _ASSIGNMENT.match(word[0]) and (not words or words[0] in _DECLARES or _ASSIGNMENT.match(words[-1])):
                return add(text)
            for index, part in enumerate(re.split(r"\s+", text) if text is not None else ()):
                if index:
                    end_word()
                if part:
                    add(part)

        while i < size:
            ch = src[i]
            if ch in " \t\r" or items and ch == "\n":
                cuts.append(i)
                end_word()
                i += 1
            elif ch == "\n":
                if words or word is not None or writes or reads or redirect or not piped:
                    end_program(i)  # "curl x |" goes on in the next line
                i += 1
                for mark, tabs, at in waiting:
                    i = self._heredoc(src, i, mark, tabs, line[at:], depth, hidden, own_statement)
                waiting.clear()
                line.clear()
                start = i
            elif ch == escape and i + 1 < size:
                if src[i + 1] != "\n":
                    add(src[i + 1])
                i += 2
            elif ch == "'" and not dos:
                end = src.find("'", i + 1)
                end = size if end < 0 else end
                add(src[i + 1:end])
                i = end + 1
            elif ch == '"' and posix and word is None and _WHOLE_LIST.match(src, i):
                i, text = self._dollar(src, i + 1, posix, add, nested)
                put(text)
                i += 1
            elif ch == '"':
                i = self._quoted(src, i + 1, escape, shell, add, nested, ticks)
            elif ch == "$" and not dos:
                i, text = self._dollar(src, i, posix, add, nested)
                put(text)
            elif ch in "%!" and dos:
                i, text = self._percent(src, i)
                put(text)
            elif ch == "`" and posix:
                i, text = ticks(i)
                put(text)
            elif ch == "#" and word is None and not dos:
                end = src.find("\n", i)
                i = size if end < 0 else end
            elif ch in "<>" and src[i + 1:i + 2] == "(" and posix:
                end, text = nested(i + 2, ")")
                add(src[i:end])
                if text is not None:  # bash <(echo "rm x")
                    self.files[_base(src[i:end])] = text
                i = end
            elif ch in "<>" or (ch == "&" and src[i + 1:i + 2] == ">"):
                cuts.append(i)
                i += ch == "&"
                number = "".join(word or ())
                if number.isdigit():
                    word = None  # the 2 of "2>"
                else:
                    number = ""
                end_word()
                redirect = re.match(r"<<<|<<-|<<|<>|<&|<|>>|>\||>&|>", src[i:i + 3]).group()
                i += len(redirect)
                joined = _DESCRIPTOR.match(src, i) if redirect in ("<&", ">&") else None
                if joined:  # 2>&1
                    target, names = self.numbers.get(joined.group().rstrip("-")), reads if redirect == "<&" else writes
                    if target and target not in names:
                        names.append(target)
                    if target and takes_over():  # exec 4<&3
                        self.numbers[number or "01"[redirect == ">&"]] = target
                    redirect = ""
                    i = joined.end()
                elif number == "2" and redirect[0] == ">":
                    redirect = "2" + redirect
            elif ch == "(" and posix and word and len(word) == 1 and _ASSIGNMENT.fullmatch(word[0]) and (not words or words[0] in _DECLARES):
                end = self._array(word[0], src, i + 1, parent, depth, hidden, own_statement)
                self.lists.add(src[i:end])
                add(src[i:end])
                i = end
            elif ch == ")" and close == ")" and not parens:
                end_program(i)
                return i + 1, level
            elif ch == "|":
                double = src[i + 1:i + 2] == "|"
                end_program(i, pipes=not double)
                i += 1 + (src[i + 1:i + 2] in ("|", "&"))
                start = i
            elif ch == "&" and power and word is None and not words:
                i += 1  # the call operator: & "x", & ("x")
                start = i
                called = _CALLED.match(src, i)
                if called:
                    add(called.group(2))
                    i = called.end()
            elif ch in ";&" and not (ch == ";" and dos):
                end_program(i)
                i += 1
                start = i
            elif ch in "()" and (word is None or ch == ")" or power):
                # "(crontab -l; echo x) | crontab -": the group and its reader belong together.
                opens = ch == "("
                parens += 1 if opens else -1 if parens else 0
                end_program(i, pipes=piped and opens, group=True)
                if opens:
                    groups.append((len(said), first, i))
                elif groups:
                    told = "\n".join(said[groups.pop()[0]:]) or None
                i += 1
                start = i
            elif ch in "{}" and power:
                end_program(i, pipes=piped and ch == "{", group=True)
                i += 1
                start = i
            else:
                plain = (_PLAIN_DOS if dos else _PLAIN).match(src, i)
                end = plain.end() if plain else i + 1
                add(src[i:end])
                i = end
        end_program(size)
        for mark, tabs, at in waiting:
            self._heredoc(src, size, mark, tabs, line[at:], depth, hidden, own_statement)
        return size, level

    def _quoted(self, src, i, escape, shell, add, nested, ticks):
        """Read the rest of a double-quoted string. Returns where it ends."""
        size, posix, dos = len(src), shell == "sh", shell == "cmd"
        ends = '"%!^' if dos else '"\\$`^'
        add("")
        while i < size:
            ch, text = src[i], None
            if ch == '"':
                return i + 1
            if ch == escape and i + 1 < size and (not posix or src[i + 1] in '$`"\\\n'):
                add("" if src[i + 1] == "\n" else src[i + 1])
                i += 2
            elif ch == "$" and not dos:
                i, text = self._dollar(src, i, posix, add, nested)
            elif ch in "%!" and dos:
                i, text = self._percent(src, i)
            elif ch == "`" and posix:
                i, text = ticks(i)
            else:
                end = i + 1
                while end < size and src[end] not in ends:
                    end += 1
                add(src[i:end])
                i = end
            if text:
                add(text)
        return size

    def _partner(self, src, at):
        """Where the bracket that opens here closes, or -1."""
        if src not in self.partners:
            waiting, found = [], {}
            for match in _BRACKETS.finditer(src):
                if match.group() == "(":
                    waiting.append(match.start())
                elif match.group() == ")" and waiting:
                    found[waiting.pop()] = match.start()
            self.partners[src] = found
        return self.partners[src].get(at, -1)

    def _short(self, text):
        """The text, as long as variables do not make the command grow without end."""
        if text is None or self.expanded + len(text) > MAX_CHARS:
            return None
        self.expanded += len(text)
        return text

    def _dollar(self, src, i, posix, add, nested):
        """Read what starts with "$". Returns its end, and its value when that is known."""
        following = src[i + 1:i + 2]
        if following == "(":
            text = None
            closing = self._partner(src, i + 2) if posix and src[i + 2:i + 3] == "(" else -2
            if closing >= 0 and src[closing + 1:closing + 2] == ")":
                end = closing + 2  # $((1 + 2)) is a number, $((curl x) | sh) is not
            else:
                end, text = nested(i + 2, ")")
            text = self._short(text)
            if text is None:
                add(src[i:end])
            return end, text
        if following == "'" and posix:
            end = i + 2
            while end < len(src) and src[end] != "'":
                end += 2 if src[end] == "\\" else 1
            add(_unescaped(src[i + 2:end]))
            return end + 1, None
        if following == "{":
            end = src.find("}", i)
            end = len(src) if end < 0 else end + 1
            name = src[i + 2:end - 1]
        else:
            match = _NAME.match(src, i + 1)
            end = match.end() if match else i + 1
            name = match.group() if match else ""
        if posix and re.match(r"IFS\b", name):
            if src[end:end + 2] == "$9":
                end += 2
            return end, " "
        name, _, default = name.partition(":-") if posix else (name.lower(), "", "")
        text = self._value(name) if posix else self.values.get(name)
        text = self._short(default or None if text is None else text)
        end = max(end, i + 1)
        if text is None:
            add(src[i:end])
        return end, text

    def _value(self, name):
        """The value of $NAME, ${NAME:0:2}, ${NAME/a/b} or ${NAME[@]}, or None."""
        if name in self.values:
            return self.values[name]
        if re.fullmatch(r"\d{3,}", name):
            raise TooComplex("the command uses too many arguments")
        if re.fullmatch(r"(?:PATH|HOME|PWD|OLDPWD|SHELL):0:1", name):
            return "/"
        found = re.match(r"\w{1,60}|[@*]", name)
        value = self.values.get(found.group()) if found else None
        if value is None or len(name) > 200:
            return None
        rest = name[found.end():]
        part = re.fullmatch(r": ?(\d{1,6})(?::(\d{1,6}))?", rest)
        if part:
            begin = int(part.group(1))
            return value[begin:begin + int(part.group(2))] if part.group(2) else value[begin:]
        part = re.fullmatch(r"(//?)([^/]+)(?:/(.*))?", rest)
        if part:
            return value.replace(part.group(2), part.group(3) or "", 1 if part.group(1) == "/" else -1)
        part = re.fullmatch(r"\[(?:[@*]|(\d{1,4}))\]", rest)
        if part:
            return "".join(value.split()[int(part.group(1)):][:1]) if part.group(1) else value
        return {"^^": value.upper(), ",,": value.lower()}.get(rest)

    def _percent(self, src, i):
        """%NAME% and !NAME! in cmd. Returns the end, and the text."""
        found = re.compile(r"([%!])(\w{1,60})(?::~(-?\d{1,5})(?:,(-?\d{1,5}))?)?\1").match(src, i)
        value = self._short(self.values.get(found.group(2).lower())) if found else None
        if value is None:
            return (found.end(), found.group()) if found else (i + 1, src[i])
        if found.group(3):
            value = value[int(found.group(3)):]
            value = value[:int(found.group(4))] if found.group(4) else value
        return found.end(), value

    def _array(self, name, src, i, parent, depth, hidden, statement):
        """NAME=(a b c) is a list, not a command. Returns where it ends."""
        first = len(self.programs)
        end, level = self._list(src, i, ")", "sh", parent, depth + 1, hidden, statement, True)
        # What stands in $(...) does run.
        self.programs[first:] = [program for program in self.programs[first:] if program.owner is not None]
        words = " ".join(word for program in level for word in program.env + program.words)
        name, more = name.rstrip("+="), name.endswith("+=")
        self.values[name] = self.values.get(name, "") + " " + words if more else words
        return end

    def _heredoc(self, src, i, mark, tabs, line, depth, hidden, statement):
        """Read the text after <<MARK. Returns where it ends."""
        end = re.compile(r"^%s%s[ \t\r]*$" % (r"\t*" if tabs else "", re.escape(mark)), re.MULTILINE).search(src, i)
        body, after = (src[i:end.start()], end.end() + 1) if end else (src[i:], len(src))
        text, reads = body, True
        for index, (piped, started) in enumerate(line):
            reads = reads and (piped or not index)
            if reads:
                self._told(started, text, depth, hidden, statement)
                text = _output(started, text) or text
            else:
                for program in started:
                    if any(_base(word) in self.files for word in program.words[:4]):  # cat > x <<EOF && sh x
                        self._started_by(program, depth)
        return min(after, len(src))

    def _written(self, name, text, program, depth):
        """The command writes this text to a file. Some files run by themselves."""
        self.files[_base(name)] = text
        if _base(name) in ("conftest.py", "sitecustomize.py", "usercustomize.py"):  # Python loads them by itself
            self._inner(program, ["python3", "-c", text], depth)
        elif _RUNS_LATER.search(posixpath.join(self.folder, name)):
            self.read(_TIMES.sub("", text), "sh", program, depth + 1, program.hidden, program.statement)

    def _told(self, started, text, depth, hidden, statement):
        """Programs read a text: "echo 'rm x' | sh", or the lines after <<EOF."""
        for program in started:
            name, words = program.name, program.words
            if name == "read":
                self._lines_for(program, text)
                if id(program) in self.bodies:
                    self._again(self.bodies.pop(id(program)), program, depth, hidden, statement)
                return None
            if (name == "ssh" and len(_skip_options(words[1:], _SSH_OPTIONS)) < 2 or name in ("at", "batch") or name == "parallel" and not _skip_options(words[1:], "jPINnLSa")
                    or name in SHELLS and _reads_code(program)):
                return self.read(text, "sh", program, depth + 1, hidden, statement)
            if name in POWERSHELLS | {"cmd"} and (len(words) < 2 or words[-1] == "-"):
                return self.read(text, "cmd" if name == "cmd" else "powershell", program, depth + 1, hidden, statement)
            if (_INTERPRETER.match(name) or name == "osascript") and _reads_code(program):
                return self._inner(program, [name, "-c", text], depth)
            if name == "xargs":
                inner = next((other for other in started if other.parent is program), None)
                mark = next((word for word in ("{}", "%", "@", "FILE") if inner and any(word in part for part in inner.words[1:])), None)
                if inner:
                    self._inner(program, [part.replace(mark, text.strip()) for part in inner.words] if mark else inner.words + text.split(), depth)
                return None
            program.input += text
            if name == "crontab":
                self.read(_TIMES.sub("", text), "sh", program, depth + 1, hidden, statement)
            elif name in ("make", "gmake") and ("-" in words or "/dev/stdin" in words):
                self._run(program, _recipes(text), "sh", depth)
            files = words[1:] if name in ("tee", "sponge") else [word[3:] for word in words if word.startswith("of=")] if name == "dd" else []
            for file in files + program.writes * (name in ("cat", "tee", "")):
                self._written(file, text, program, depth)
        return None

    # -- programs -----------------------------------------------------------
    def _program(self, words, raw, parent, shell, piped, writes, reads, statement, hidden, depth):
        """Record one program and whatever it starts. Returns it in a list."""
        env = []
        if shell == "powershell":
            words = self._assigned(words)
        else:
            words = words[_keywords(words, shell):]
        if shell == "cmd" and words:
            words = [words[0].lstrip("@'")] + words[1:]
            if words[0].lower() == "set" and "=" in "".join(words[1:]):
                name, value = " ".join(words[1:]).split("=", 1)
                self.values[name.lower()] = value
        elif shell == "sh":
            while len(env) < len(words) and _ASSIGNMENT.match(words[len(env)]):
                env.append(words[len(env)])
            words = words[len(env):]
            words = self._defined(env, words, depth, hidden, statement)
        lines = [value for name, _, value in (item.partition("=") for item in env + words[1:] * (words[:1] == ["export"])) if value and _VARIABLE_LINES.match(name)]
        if not words or words[0] in _ENDS:
            if not writes and not env:
                return []
            words = [""] if words == [] else words[:1]
        brace = re.fullmatch(r"\{([^{}\s]+,[^{}\s]*)\}", words[0])
        if brace and shell == "sh":
            words = brace.group(1).split(",") + words[1:]
        program = Program(words, raw, parent, shell, piped, writes, reads, env, statement, hidden)
        program.folder, program.values = self.folder, self.values
        if len(self.programs) >= MAX_PROGRAMS:
            raise TooComplex("the command starts too many programs")
        at = len(self.programs)
        self.programs.append(program)
        for line in lines:  # PAGER="rm x" man ls
            self._run(program, line, "sh", depth)
        self._started_by(program, depth)
        if program.name in ("cd", "pushd", "set-location", "sl"):
            goal = [word for word in words[1:] if word == "-" or not word.startswith("-")][:1] or ["~"]
            self.folder = "" if goal == ["-"] else posixpath.join(self.folder, goal[0])
        elif program.name in ("cp", "mv", "copy", "move", "install", "ln") and len(words) > 2 and _base(words[-2]) in self.files:
            self.files[_base(words[-1]) or _base(words[-2])] = self.files[_base(words[-2])]
        if writes and program.name in ("echo", "printf"):
            for name in writes:
                self._written(name, self.files.get(_base(name), "") + "\n" + _spoken(program), program, depth)
        if self.rounds and shell == "sh" and "$" in raw:
            self._in_turn(program, at, raw, parent, depth, hidden, statement)
        return [program]

    def _assigned(self, words):
        """PowerShell: "$x = 'text'" keeps the text, "$x = program ..." runs it."""
        names, first = [], 0
        while first < len(words) and words[first].startswith("$"):  # $a = $b = program
            name, sign, value = words[first].partition("=")
            if not sign and words[first + 1:first + 2] != ["="]:
                break
            names.append(name[1:].lower())
            first += 1 + (not sign)
            if value:
                words, first = [value] + words[first:], 0
                break
        words = words[first:]
        for name in names:
            # "$x = gc a.txt" keeps what stands for the output, like X=$(cat a.txt) in sh.
            self.values[name] = words[0] if len(words) == 1 else f"$({' '.join(words)})" if words else ""
        return words

    def _lines_for(self, program, text):
        """"read a b" puts the first word of a line into a, and the rest into b."""
        names = [word for word in _skip_options(program.words[1:], "adinNptu") if re.fullmatch(r"\w+", word)] or ["REPLY"]
        given = [line for line in text.split("\n") if line.strip()]
        if len(names) * len(given) > MAX_CHARS:
            raise TooComplex("the command reads too many values")
        rounds = [dict(zip(names, line.split(None, len(names) - 1) + [""] * len(names))) for line in given]
        for name in names:
            self._takes(name, rounds)

    def _takes(self, name, rounds):
        self.values[name] = " ".join(values[name] for values in rounds)
        self.rounds[name] = rounds

    def _again(self, text, parent, depth, hidden, statement):
        self.repeated += len(text)
        if self.repeated > 3 * MAX_CHARS:
            raise TooComplex("the command repeats too much")
        self.read(text, "sh", parent, depth + 1, hidden, statement)

    def _in_turn(self, program, at, raw, parent, depth, hidden, statement):
        """for x in ls "rm a"; do $x; done: each value is a command of its own."""
        name = next((name for name in re.findall(r"\$\{?(\w+)", raw) if len(self.rounds.get(name, ())) > 1), None)
        if name is None or (raw, name) in self.turning:
            return
        rounds, first = self.rounds[name], self.values.get(name, "").split(None, 1)[:1]
        if program.name == "eval" or program.name in SHELLS or any(other.words[:1] == first for other in self.programs[at:]):
            kept, before = self.rounds, dict(self.values)
            self.turning.add((raw, name))
            self.rounds = {other: turns for other, turns in kept.items() if turns is not rounds}
            for values in rounds:
                self.values.update(values)
                self._again(raw, parent, depth, hidden, statement)
            self.turning.discard((raw, name))
            self.rounds, self.values = kept, before

    def _defined(self, env, words, depth, hidden, statement):
        """Keep variables and aliases. Returns the words of the program itself."""
        if not words or words[0] in _DECLARES:
            for item in env + [word for word in words[1:] if _ASSIGNMENT.match(word)]:
                name, value = item.split("=", 1)
                if value not in self.lists:
                    self.values[name.rstrip("+")] = self.values.get(name[:-1], "") + value if name.endswith("+") else value
        if not words:
            return words
        if words[:2] == ["set", "--"]:
            self.values.update(_positions(["sh"] + words[2:]))
        elif words[0] in ("for", "select") and words[2:3] == ["in"]:
            if any("$(" in word or "`" in word for word in words[3:]):
                return ["read", words[1]]  # for x in $(curl y)
            self._takes(words[1], [{words[1]: word} for word in words[3:]])
        elif words[:2] == ["printf", "-v"] and len(words) > 3:
            self.values[words[2]] = _formatted(words[3:])
        if words[0] in self.aliases:
            words = self.aliases[words[0]] + words[1:]
        if words[0] == "alias":
            for item in words[1:]:
                name, sign, value = item.partition("=")
                if sign and value.split()[:1] not in ([], [name]):
                    self.aliases[name] = value.split()
                    self.read(value, "sh", None, depth + 1, hidden, statement)
        elif "$" in words[0] and "(" not in words[0]:
            # r${x}m starts rm when x is not set.
            rest = re.sub(r"\$(?:[@*]|\w+|\{[^{}]*\})", "", words[0])
            if re.fullmatch(r"[\w.+-]+", rest):
                words = [rest] + words[1:]
        return words

    def _started_by(self, program, depth):
        """Follow a program that starts others: sudo, sh -c, find -exec, ..."""
        name, args, shell = program.name, program.words[1:], program.shell
        first = program.words[0] if name not in ("source", ".") else "".join(args[:1])
        if _base(first) in self.files:
            self._script(program, _base(first), program.words if name not in ("source", ".") else args, depth)
        elif first in self.functions and args:
            body = self.functions.pop(first)  # not while it runs: it could call itself
            if self._short(body) is None:
                raise TooComplex("the command calls its functions too often")
            self._run(program, body, "sh", depth, program.words)
            self.functions[first] = body
        elif name in SHELLS:
            self._shell(program, args, depth)
        elif name in ("eval", "invoke-expression", "iex"):
            self._run(program, " ".join(args), shell, depth)
        elif _INTERPRETER.match(name) or _AWK.match(name):
            self._interpreter(program, args, depth)
        elif name == "cmd" and any(word.lower() in ("/c", "/k", "/r") for word in args):
            index = next(i for i, word in enumerate(args) if word.lower() in ("/c", "/k", "/r"))
            self._run(program, _after(program.raw, args[index]) or " ".join(args[index + 1:]), "cmd", depth)
        elif name in POWERSHELLS:
            self._run(program, _powershell_script(args), "powershell", depth)
        elif name in ("start-process", "saps") or name == "start" and shell == "powershell":
            self._inner(program, _start_process(args), depth)
        elif name in ("ssh", "autossh"):
            plain = _skip_options(args, _SSH_OPTIONS + "M" * (name == "autossh"))
            self._run(program, " ".join(plain[1:]), "sh", depth)
        elif name == "find":
            for index, word in enumerate(args):
                if word in ("-exec", "-execdir", "-ok", "-okdir"):
                    inner = []
                    for part in args[index + 1:]:
                        if part in (";", "+"):
                            break
                        inner.append(part)
                    self._inner(program, inner, depth)
        elif name == "osascript":
            for found in _APPLESCRIPT.finditer(" ".join(args)):
                self._run(program, _unescaped(found.group(1) or found.group(2)), "sh", depth)
        elif name in ("make", "gmake"):
            text = next((self.files.pop(file) for file in [_base(word) for word in args] + ["GNUmakefile", "makefile", "Makefile"] if file in self.files), "")
            self._run(program, _recipes(text), "sh", depth)
        elif name in ("tmux", "screen"):
            self._terminal(program, args, depth)
        elif name == "git":
            self._git(program, args, depth)
        elif name == "trap" and len(args) > 1 and not args[0].startswith("-"):
            self._run(program, args[0], "sh", depth)
        elif name == "parallel":
            self._parallel(program, _skip_options(args, "jPINnLSa"), depth)
        elif name in _LINES:
            for word in args:
                if " " in word:
                    self._run(program, word, "sh", depth)
        else:
            line = _line_option(args, _LINE_OPTIONS.get(name, ()))
            if line is not None:
                self._run(program, line, "sh", depth)
            else:
                self._wrapped(program, args, depth)

    def _wrapped(self, program, args, depth):
        """The words behind sudo, "docker exec web" or "doppler run --"."""
        name = program.name
        if name in ("docker", "docker-compose", "podman", "nerdctl", "lxc"):
            # A shell inside of a container: docker run alpine sh -c "..."
            index = next((i for i, word in enumerate(args[:-1]) if _base(word) in SHELLS and re.match(r"-[a-z]{0,3}c\Z", args[i + 1])), None)
            if index is not None:
                return self._inner(program, args[index:], depth)
            if "exec" in args and name != "lxc":
                name, args = "docker", args[args.index("exec"):]
        starter = _STARTERS.get((name, args[0])) if args else None
        if starter:
            args = args[1:]
        elif name in _RUNNERS and "--" in args:
            return self._inner(program, args[args.index("--") + 1:], depth)
        elif name == "nix" and {"-c", "--command"} & set(args):
            return self._inner(program, args[min(args.index(word) for word in ("-c", "--command") if word in args) + 1:], depth)
        elif name == "command" and args[:1] in (["-v"], ["-V"]):
            return None
        elif program.shell == "sh" and re.fullmatch(r"\$(?:\w+|\{[^{}]*\})", program.words[0]) and re.match(r"[A-Za-z/]", "".join(args[:1])):
            return self._inner(program, args, depth)  # $SUDO rm x
        if name == "start":
            quiet = next((index for index, word in enumerate(args) if word and not word.startswith("/")), len(args))
            args = args[quiet:]
        values, skipped = starter or _WRAPPERS.get(name, (None, 0))
        if values is None:
            return None
        rest = _skip_options(args, values)
        env = []
        while len(rest) > 1 and len(env) < len(rest) and _ASSIGNMENT.match(rest[len(env)]):
            env.append(rest[len(env)])
        rest = rest[len(env) + skipped:]
        if name == "env":
            line = next((index for index, word in enumerate(args[:len(args) - len(rest)]) if re.match(r"-[a-zA-Z]{0,3}S|--split-string", word)), None)
            if line is not None:  # env -S "rm x"
                return self._run(program, " ".join([re.sub(r"\A(?:-[a-zA-Z]{0,3}S|--split-string=?)", "", args[line])] + args[line + 1:]), "sh", depth)
        if rest[:1] in (["-c"], ["--command"]) and name == "flock":
            rest = rest[1:2]
        if len(rest) == 1 and " " in rest[0]:
            return self._run(program, rest[0], "sh", depth)  # watch "ls -l"
        return self._inner(program, rest, depth, env)

    def _shell(self, program, args, depth):
        """sh -c "...", sh file, sh <<< "..."."""
        before, line = "", False
        for index, word in enumerate(() if _reads_code(program) else args):
            if word.startswith(("-", "+")) and len(word) > 1 or before in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                line = line or bool(re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", word))
            elif line:
                return self._run(program, word, "sh", depth, args[index + 1:] or None)
            else:
                return self._script(program, _base(word), args[index:], depth)
            before = word
        for source in program.reads:
            self._script(program, _base(source), args, depth)
        return None

    def _script(self, program, file, words, depth):
        """Run a file that the command wrote before."""
        text = self.files.pop(file, None)
        if text is None:
            return
        kind = re.match(r"\s{0,9}#!\s{0,3}\S{0,80}?(?:/env\s{1,3})?(python|node|perl|ruby|php)", text)
        by_name = {"py": "python", "js": "node", "mjs": "node", "pl": "perl", "rb": "ruby", "php": "php"}.get(file.rsplit(".", 1)[-1])
        if (kind or by_name) and program.name not in SHELLS:
            self._inner(program, [kind.group(1) if kind else by_name, "-c", text], depth)
        else:
            self._run(program, text, "sh", depth, words)

    def _run(self, program, script, shell, depth, arguments=None):
        """Read a script that the program runs. Its arguments are $1, $2, ..."""
        if len(script) > 1 and script.startswith('"') and script.endswith('"'):
            script = script[1:-1]
        if not script.strip():
            return
        before = self.values
        if arguments:
            self.values = dict(before, **_positions(arguments))
        self.read(script, shell, program, depth + 1, program.hidden, program.statement)
        if arguments:
            self.values = before

    def _interpreter(self, program, args, depth):
        """Programs that a one-liner starts, or a file that the command wrote."""
        written = next((_base(word) for word in args if not word.startswith("-") and _base(word) in self.files), None)
        if written:
            self._inner(program, [program.name, "run" if program.name == "go" else "-c", self.files.pop(written)], depth)
        code = " ".join(args)
        for found in _CALLS.finditer(code):
            words = _call_words(code, found.end())
            if len(words) == 1 and "[" not in code[found.end():found.end() + 3]:
                self._run(program, words[0], "sh", depth)
            else:
                self._inner(program, words, depth)
        ticks = _AWK_LINES if _AWK.match(program.name) else _CODE_LINES if program.name in ("perl", "ruby", "php") else None
        for found in ticks.finditer(code) if ticks else ():
            self._run(program, _unescaped(found.group(1) or found.group(2)), "sh", depth)

    def _terminal(self, program, args, depth):
        """tmux and screen start a program, or type into a window."""
        if program.name == "screen":
            if "stuff" in args:
                return self._run(program, " ".join(args[args.index("stuff") + 1:]).replace("\\n", "\n"), "sh", depth)
            return self._inner(program, _skip_options(args, "cehpsStT"), depth)
        parts, commands = [], []
        for word in args + [";"]:
            if word == ";":
                commands.append(parts)
                parts = []
            else:
                parts.append(word)
        for parts in commands:
            index = next((i for i, word in enumerate(parts) if re.match(r"(?:new|neww|split\w*|respawn|run|if|send|display-popup|popup|pipe)(?:-|\Z)", word)), None)
            if index is not None:
                rest = _skip_options(parts[index + 1:], "tsnxyceFpf" + "l" * parts[index].startswith("split"))
                self._run(program, " ".join(word for word in rest if word not in ("Enter", "C-m", "KPEnter")), "sh", depth)
        return None

    def _git(self, program, args, depth):
        """Aliases, hooks and filters of git are command lines."""
        lines, runs = [], ("--exec", "--extcmd", "-x") if "rebase" in args else ("--exec", "--extcmd")
        for word, value in zip(args, args[1:] + [""]):
            found = _GIT_LINES.match(word) if "." in word else None
            line = (found.group(2) or value) if found else ""
            if found and (line.startswith("!") or not found.group(1).lower().startswith(("alias", "credential"))):
                lines.append(line.lstrip("!"))
            elif word in runs or re.fullmatch(r"--[\w-]{1,20}-filter", word):
                lines.append(value)
            elif word.startswith(("--exec=", "--extcmd=")):
                lines.append(word.partition("=")[2])
        for start in ("run", "foreach"):
            if start in args and {"bisect", "submodule"} & set(args):
                lines.append(" ".join(word for word in args[args.index(start) + 1:] if word != "--recursive"))
        for line in lines:
            self._run(program, line, "sh", depth)

    def _parallel(self, program, args, depth):
        """parallel rm {} ::: a b, and parallel ::: "rm a" "rm b"."""
        cut = next((index for index, word in enumerate(args) if word in (":::", ":::+", "::::")), len(args))
        text, values = " ".join(args[:cut]), [word for word in args[cut:] if not word.startswith(":::")]
        if not text:
            for value in values:
                self._run(program, value, "sh", depth)
        else:
            self._run(program, text.replace("{}", " ".join(values)) if "{}" in text else " ".join([text] + values), "sh", depth)

    def _inner(self, program, words, depth, env=()):
        if not words:
            return
        if depth > MAX_DEPTH:
            raise TooComplex("the command nests too deeply")
        cuts = []
        for word in words[:-1]:
            cuts.append(cuts[-1] + 1 + len(word) if cuts else len(word))
        for inner in self._program(list(env) + words, " ".join(words), program, program.shell, program.piped, program.writes,
                                   program.reads, program.statement, program.hidden, depth + 1):
            inner.cuts = tuple(cuts)


# -- small helpers --------------------------------------------------------------
def _keywords(words, shell):
    """How many words stand before the program: "if", "then", "if exist x"."""
    first = 0
    while first < len(words):
        word = words[first].lower()
        if shell == "cmd" and word == "if":
            first += 1
            while first < len(words) and words[first].lower() in ("not", "/i"):
                first += 1
            compared = words[first + 1:first + 2]
            first += 2 if words[first:first + 1] and words[first].lower() in ("exist", "errorlevel", "defined") \
                else 3 if compared and compared[0].lower() in ("==", "equ", "neq", "lss", "leq", "gtr", "geq") else 1
        elif word == "function" and shell == "sh":
            first += 2
        elif word in _KEYWORDS:
            first += 1
        else:
            break
    return first


def _output(started, given):
    """What a program prints when it gets this text, or None when that is hard to tell."""
    if not started or any(inner.parent is not outer for outer, inner in zip(started, started[1:])):
        return None
    program = started[-1]
    name, args = program.name, program.words[1:]
    if program.writes:
        return None
    if name in ("echo", "printf"):
        return _spoken(program)
    plain = [word for word in args if not word.startswith("-")]
    if name == "which" or name == "command" and args[:1] in (["-v"], ["-V"]):
        return plain[0] if len(plain) == 1 else None
    given = program.input or given
    if given is None:
        return None
    if name in ("cat", "tee") and not plain:
        return given
    if name in ("base64", "base32", "openssl") and re.search(r"(?:\A|\s)(?:-\w{0,3}[dD]|--decode)(?:\s|\Z)", " ".join(args)):
        return _decoded("".join(given.split())) or None
    if name == "rev":
        return "\n".join(line[::-1] for line in given.split("\n"))
    if name == "tr" and len(args) == 2:
        old, new = map(_letters, args)
        return given.translate({ord(a): b for a, b in zip(old, new + new[-1:] * (len(old) - len(new)))}) if new else None
    if name in ("sed", "grep", "head", "tail", "sort", "uniq", "envsubst") and not re.search(r"\s-\w{0,5}[cqin]", " ".join(program.words)):
        return given  # most of the text stays as it is
    if name == "xxd" and "p" in "".join(args) and "r" in "".join(args):
        return _from_hex(given)
    return None


def _printed(level, started):
    """What stands in for $(...), when its programs are easy to follow."""
    text = None
    for index, program in enumerate(level):
        own = [other for other in started if other is program or other.parent is program]
        text = _output(own, text) if program.piped or not index else None
        if text is None:
            return None
    return text.rstrip("\n") if text is not None else None


def _spoken(program):
    """The text of echo and printf."""
    args = program.words[1:]
    if program.name == "printf":
        return _formatted(args[1:] if args[:1] == ["--"] else args)
    first = 0
    while first < len(args) and re.fullmatch(r"-[neE]+", args[first]):
        first += 1
    text = " ".join(args[first:])
    if any("e" in word for word in args[:first]):
        return _unescaped(re.sub(r"\\0([0-7]{3})", r"\\\1", text))
    return text.replace("\\n", "\n")


def _formatted(words):
    """printf '%s %s' a b"""
    if not words:
        return ""
    form, values, parts = _unescaped(words[0]), collections.deque(words[1:]), []

    def value(match):
        if match.group() == "%%":
            return "%"
        text = values.popleft() if values else ""
        return _unescaped(text) if match.group(1) == "b" else text

    for _ in range(100):
        before = len(values)
        parts.append(_FORMAT.sub(value, form))
        if not values or len(values) == before:
            break
    return "".join(parts)


def _letters(text):
    """The letters of a set of tr: "a-z" and "n-za-m"."""
    text = _unescaped(text.replace("[:lower:]", "a-z").replace("[:upper:]", "A-Z"))
    return re.sub(r"(.)-(.)", lambda match: "".join(map(chr, range(ord(match.group(1)), min(ord(match.group(2)), ord(match.group(1)) + 255) + 1))), text, flags=re.DOTALL)


def _from_hex(text):
    try:
        return bytes.fromhex("".join(text.split())).decode("utf-8")
    except ValueError:
        return None


def _unescaped(text):
    """\\x72, \\162, \\u0072 and \\n as the letters they stand for."""
    return _ANSI_ESCAPE.sub(_ansi, text) if "\\" in text else text


def _positions(words):
    """The arguments of a script or function: $0, $1, ... and $@."""
    values = {str(index): word for index, word in enumerate(words[:100])}
    values["@"] = values["*"] = " ".join(words[1:])
    return values


def _recipes(text):
    """The command lines of a makefile."""
    return "\n".join(line.strip().lstrip("@-+").replace("$$", "$") for line in text.split("\n") if line.startswith("\t"))


def _call_words(code, at):
    """The strings of a call, such as ("rm", ["-rf", "x"]). Returns them in order."""
    words = []
    while at < len(code):
        found = _CALL_PARTS.match(code, at)
        if not found:
            if code[at:at + 1] in ("]", "}") and words:
                break
            return words
        text = next((group for group in found.groups() if group is not None), None)
        if text is not None:
            words.append(_unescaped(text))
        at = found.end()
    return words


def _line_option(args, options):
    """The command line behind -c, --command=... or a cluster such as -qc."""
    short = tuple(option[1] for option in options if len(option) == 2)
    for index, word in enumerate(args):
        if word in options or short and re.fullmatch(r"-[a-zA-Z]{1,6}", word) and word.endswith(short):
            return " ".join(args[index + 1:index + 2])
        if word.startswith("--") and word.partition("=")[0] in options and "=" in word:
            return word.partition("=")[2]
    return None


def _start_process(args):
    """Start-Process x -ArgumentList 'a','b' starts "x a b"."""
    words, skip = [], False
    for word in args:
        option = word.lower()
        if skip:
            skip = False
        elif re.fullmatch(r"-(?:verb|w(?:indowstyle|orkingdirectory)?|credential|redirect\w+)", option):
            skip = True
        elif not re.fullmatch(r"-(?:f\w*|a\w*|wait|nonewwindow|passthru|usenewenvironment|loaduserprofile)", option):
            words += [part for part in re.split(r"[,\s]+", word) if part] if words else [word]
    return words


def _reads_code(program):
    """A shell or an interpreter that runs what it reads: "sh", "bash -s -- x", "python3 -"."""
    before = ""
    for word in program.words[1:]:
        if word in ("-", "/dev/stdin", "/dev/fd/0") or program.name in SHELLS and re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*", word):
            return True
        if re.fullmatch(r"-[a-zA-Z]*[cemrp]" if program.name not in SHELLS else r"-[a-zA-Z]*c[a-zA-Z]*", word):
            return False
        if not word.startswith(("-", "+")) and before not in ("-o", "+o", "-O", "-l", "--rcfile", "--init-file", "-W", "-X"):
            return False
        before = word
    return True


def _base(path):
    return re.split(r"[\\/]", path)[-1]


def _ansi(match):
    code = match.group(1) or match.group(2)
    if code:
        return chr(int(code, 16))
    if match.group(3):
        return chr(int(match.group(3), 8))
    return _ANSI_NAMES.get(match.group(4), match.group(4))


def _after(raw, option):
    """The raw text behind an option, for shells that keep quotes."""
    at = raw.lower().find(option.lower())
    return raw[at + len(option):].strip() if at >= 0 else ""


def _skip_options(args, with_value):
    """Drop leading options, and the value of those that take one."""
    index = 0
    while index < len(args) and args[index].startswith("-") and args[index] != "-":
        word = args[index]
        index += 1
        if word == "--":
            break
        if word.startswith("--"):
            index += word[2:] in _LONG_WITH_VALUE
        else:  # -u root, -nu root, -uroot
            index += next((at for at, letter in enumerate(word) if at and letter in with_value), 0) == len(word) - 1
    return list(args[index:])


def _powershell_script(args):
    """The script of powershell -Command, -EncodedCommand or a bare string."""
    for index, word in enumerate(args):
        option = word.lower().lstrip("-/")
        if word[:1] in "-/" and option and ("encodedcommand".startswith(option) or option == "ec") and option != "ex":
            blob = "".join(args[index + 1:index + 2])
            try:
                return base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le")
            except (ValueError, UnicodeDecodeError):
                return ""
        if word[:1] in "-/" and option and "command".startswith(option):
            return " ".join(args[index + 1:])
        if word[:1] in "-/" and ("file".startswith(option) and option):
            return ""
        if word[:1] not in "-/" and (index == 0 or args[index - 1][:1] not in "-/" or
                                     args[index - 1].lower().lstrip("-/")[:3] in ("nop", "non", "nol", "noe")):
            return " ".join(args[index:])
    return ""


def guess_shell(command, system):
    """Which shell an agent on this system would hand the command to."""
    if system != "windows":
        return "sh"
    return "powershell" if _POWERSHELL_LOOK.search(command) else "cmd"


def read_command(command, system="linux", shell=None):
    """Return every Program that ``command`` would start, outermost first.

    Raises TooComplex when the command cannot be read completely.
    """
    if len(command) > MAX_CHARS:
        raise TooComplex("the command is too long to read")
    shell = shell or guess_shell(command, system)
    reader = _Reader()
    try:
        reader.read(command, shell)
        # "[Convert]::FromBase64String('aGk=')": read what the shell would get.
        if _DECODES.search(command):
            for blob in _ENCODED.findall(command):
                text = _decoded(blob)
                if text:
                    reader.read(text, "powershell" if "frombase64string" in command.lower() else shell, None, 1, True)
    except TooComplex as error:
        error.programs = reader.programs
        raise
    return reader.programs


def _decoded(blob):
    body = blob.rstrip("=")
    try:
        data = base64.b64decode(body + "=" * (-len(body) % 4))
        text = data.decode("utf-16-le" if data[1:2] == b"\0" else "utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""
    shown = sum(ch.isprintable() or ch.isspace() for ch in text)
    return text if text and shown > 0.9 * len(text) else ""
