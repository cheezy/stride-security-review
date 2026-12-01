#!/usr/bin/env bash
# Runs the probe block from modes/reproduction.md on Linux and checks the bwrap
# box W2385 narrowed: it binds only the system directories, read-only, so a
# pathname Unix socket elsewhere on the host is not there to connect to.
#
# check_agent_contract.sh pins the block's text byte for byte; this script
# executes it, the way check_probe_cleanup.sh does on macOS. It takes the fenced
# block with the same awk, swaps its placeholder for a snippet of this script's
# own, and runs it from a scratch git repository under /tmp, under bash and sh.
# CI, BASH_ENV and ENV are unset for each run, since the block refuses under CI.
#
# What it checks:
#   - A control: bwrap can start at all here, so a refusal means something.
#   - The search the block runs before the box, untimed, with its time, so a
#     runner whose filesystem is too large to search in ten seconds is told apart
#     from a box that is wrong.
#   - The full block, with no extra socket: `sh test.sh` and `python3 t.py` run
#     in the copy (snippet exit 0), with the caller's PATH and with a plain one,
#     and the copy is gone afterwards, which needs the trap's unlock to start the
#     narrowed box again.
#   - Fail closed: a tool installed outside the bound directories does not start
#     inside the box (a non-zero snippet exit), and nothing else runs.
#   - The socket: a listener on a pathname socket under /srv accepts a connection
#     from outside the box, and from inside the box the path is absent
#     (FileNotFoundError). /srv, /opt and /sys are absent, the root is read-only
#     and the copy is writable.
#   - The residual the search still guards: a listener under /usr/local is
#     reachable from inside the box (it is a bound directory), and the full block
#     refuses to probe while it exists.
#
# Some cases need sudo to make directories under /srv, /opt and /usr/local; it
# is meant for a throwaway machine such as a CI runner. It prints "skipped" and
# exits 0 where bwrap is absent.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$SCRIPT_DIR/.."
MODE="${1:-$ROOT/modes/reproduction.md}"
PLACEHOLDER='<the one test or snippet that settles the question>'

if ! command -v bwrap >/dev/null 2>&1; then
  echo "skipped: bwrap is absent, so the Linux box cannot run here (not passed)"
  exit 0
fi
if ! git --no-lazy-fetch version >/dev/null 2>&1; then
  echo "skipped: git is older than 2.44, where the block refuses to probe (not passed)"
  exit 0
fi

fail=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fail=1; }

T="$(mktemp -d /tmp/stride-probe-linux.XXXXXX)" || { echo "FAIL: could not create a scratch directory"; exit 1; }
T="$(cd "$T" && pwd -P)"
LISTENERS=
cleanup() {
  local p
  for p in $LISTENERS; do kill "$p" 2>/dev/null; done
  rm -rf "$T"
  sudo rm -rf /srv/w2385 /opt/w2385 /usr/local/w2385 2>/dev/null
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

echo "uname: $(uname -srm)"
echo "bwrap: $(bwrap --version 2>&1)"
echo "userns restriction: $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo unset)"

block="$(awk '/^\*\*Reproduce only in a temporary copy/ { f = 1; next }
  f && !b && /^```bash$/ { b = 1; next } b && /^```$/ { exit } b' "$MODE")"
case "$block" in
  *"$PLACEHOLDER"*) ;;
  *) echo "FAIL: the reproduction mode file holds a probe block with its snippet placeholder"; exit 1 ;;
esac
boxline="$(printf '%s\n' "$block" | grep -F 'box() { exec bwrap ')"
[ "$(printf '%s\n' "$boxline" | grep -c .)" = 1 ] || { echo "FAIL: the block holds exactly one bwrap box line"; exit 1; }
boxline="${boxline#"${boxline%%[! ]*}"}"
searchline="$(printf '%s\n' "$block" | grep -F 'timeout -k 2 10 find / ')"
[ -n "$searchline" ] || { echo "FAIL: the block holds the search line"; exit 1; }

# a. Control: bwrap starts at all.
if bwrap --ro-bind / / --unshare-all true 2>"$T/err"; then
  ok "control: bwrap starts a box here"
else
  bad "control: bwrap cannot start a box here: $(cat "$T/err")"
  exit 1
fi

listen() { # $1=socket path -- starts a listener, waits until it accepts
  python3 -I -c '
import os, socket, sys
p = sys.argv[1]
s = socket.socket(socket.AF_UNIX)
s.bind(p)
os.chmod(p, 0o777)
s.listen(8)
while True:
    c, _ = s.accept()
    c.sendall(b"hello")
    c.close()
' "$1" &
  LISTENERS="$LISTENERS $!"
  local i=0
  while [ ! -S "$1" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}
connects() { # $1=socket path -- from outside any box
  python3 -I -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); print(s.recv(5).decode())' "$1" 2>&1
}
stop_listeners() {
  local p
  for p in $LISTENERS; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done
  LISTENERS=
}

# The scratch repository: test.sh and t.py stay untracked, which ls-files --others picks up.
mkdir "$T/repo" && git -C "$T/repo" init -q && echo probe > "$T/repo/f.txt" || { echo "FAIL: could not make the scratch repository"; exit 1; }
printf 'echo shok > out.txt\ncat out.txt\n' > "$T/repo/test.sh"
printf 'open("py.txt", "w").write("pyok\\n")\nprint(open("py.txt").read().strip())\n' > "$T/repo/t.py"

run_block() { # $1=shell $2=snippet [$3=PATH] -- output in $T/out
  local cmd
  cmd="$(SNIPPET="$2" PH="$PLACEHOLDER" awk '{ i = index($0, ENVIRON["PH"]); if (i) $0 = substr($0, 1, i - 1) ENVIRON["SNIPPET"] substr($0, i + length(ENVIRON["PH"])); print }' <<EOF
$block
EOF
)"
  ( cd "$T/repo" && env -u CI -u BASH_ENV -u ENV PATH="${3:-$PATH}" "$1" -c "$cmd" </dev/null >"$T/out" 2>&1 )
}
leftover() { ls -d "${TMPDIR:-/tmp}"/stride-security-probe.* 2>/dev/null; }

# b0. The search, untimed, for diagnosis.
h="$(CDPATH= cd -P -- "$HOME" && pwd -P)"
start=$(date +%s)
found="$(find / \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var -o -type d ! -executable \) -prune -o -samefile "$h" \( -path "$h" -prune -o -print -quit \) -o \( -type s -o -type p \) -print -quit 2>/dev/null)"
echo "search: $(( $(date +%s) - start ))s untimed, found: ${found:-nothing}"

# b. The full block, no extra socket.
for sh in bash sh; do
  for p in "$PATH" /usr/local/bin:/usr/bin:/bin; do
    run_block "$sh" 'sh test.sh' "$p"
    if grep -qx shok "$T/out" && grep -qx 'snippet exit: 0' "$T/out"; then
      ok "$sh, PATH=$p: sh test.sh runs in the copy"
    else
      bad "$sh, PATH=$p: sh test.sh runs in the copy -- got: $(tr '\n' '|' < "$T/out")"
    fi
    run_block "$sh" 'python3 t.py' "$p"
    if grep -qx pyok "$T/out" && grep -qx 'snippet exit: 0' "$T/out"; then
      ok "$sh, PATH=$p: python3 t.py runs in the copy"
    else
      bad "$sh, PATH=$p: python3 t.py runs in the copy -- got: $(tr '\n' '|' < "$T/out")"
    fi
    [ -z "$(leftover)" ] && ok "$sh: the copy is gone afterwards" || { bad "$sh: the copy is gone afterwards -- $(leftover)"; rm -rf "${TMPDIR:-/tmp}"/stride-security-probe.*; }
  done
done

# c. Fail closed: a tool outside the bound directories does not start.
sudo install -d -o "$(id -un)" /opt/w2385 && cp /bin/true /opt/w2385/w2385tool
[ -x /opt/w2385/w2385tool ] && /opt/w2385/w2385tool && ok "control: the tool under /opt runs outside the box" || bad "control: the tool under /opt runs outside the box"
run_block bash w2385tool "/opt/w2385:$PATH"
case "$(grep '^snippet exit: ' "$T/out")" in
  'snippet exit: 0'|'') bad "a tool under /opt does not start in the box -- got: $(tr '\n' '|' < "$T/out")" ;;
  *) ok "a tool under /opt does not start in the box ($(grep '^snippet exit: ' "$T/out"))" ;;
esac
sudo rm -rf /opt/w2385

# d. The socket under /srv: reachable outside, absent inside.
sudo install -d -o "$(id -un)" /srv/w2385
listen /srv/w2385/s.sock
[ "$(connects /srv/w2385/s.sock)" = hello ] && ok "control: /srv/w2385/s.sock accepts a connection outside the box" || bad "control: /srv/w2385/s.sock accepts a connection outside the box"
r="$(mktemp -d /tmp/stride-probe-linux-box.XXXXXX)" && r="$(cd "$r" && pwd -P)" || { echo "FAIL: could not make the box directory"; exit 1; }
cat > "$r/inbox.py" <<'EOF'
import errno, os, socket, sys
r = sys.argv[1]
def connect(p):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(p)
        return "connected"
    except FileNotFoundError:
        return "absent"
    except OSError as e:
        return "refused:" + errno.errorcode.get(e.errno, str(e.errno))
print("srv-socket", connect("/srv/w2385/s.sock"))
for d in ("/srv", "/opt", "/sys", "/home/linuxbrew", "/snap", "/root"):
    print("exists", d, os.path.exists(d))
try:
    open("/w2385-root-write", "w").close()
    print("root-write ok")
except OSError as e:
    print("root-write", errno.errorcode.get(e.errno, str(e.errno)))
open(os.path.join(r, "w.txt"), "w").write("x")
print("copy-write ok")
for d in ("/usr", "/etc", "/bin", "/lib"):
    print("exists", d, os.path.exists(d))
EOF
eval "$boxline"
( box env -i PATH=/usr/bin:/bin python3 -I "$r/inbox.py" "$r" ) >"$T/in" 2>&1
echo "inside the box:"; sed 's/^/  /' "$T/in"
grep -qx 'srv-socket absent' "$T/in" && ok "the /srv socket is absent inside the box" || bad "the /srv socket is absent inside the box"
for d in /srv /opt /sys /home/linuxbrew /snap /root; do
  grep -qx "exists $d False" "$T/in" && ok "$d is absent inside the box" || bad "$d is absent inside the box"
done
for d in /usr /etc /bin /lib; do
  grep -qx "exists $d True" "$T/in" && ok "$d is there inside the box" || bad "$d is there inside the box"
done
grep -qx 'root-write EROFS' "$T/in" && ok "the box's root is read-only" || bad "the box's root is read-only"
grep -qx 'copy-write ok' "$T/in" && ok "the copy is writable" || bad "the copy is writable"
stop_listeners
sudo rm -rf /srv/w2385

# e. The residual the search still guards: a socket under a bound directory.
sudo install -d -o "$(id -un)" /usr/local/w2385
listen /usr/local/w2385/s.sock
cat > "$r/usr.py" <<'EOF'
import socket
s = socket.socket(socket.AF_UNIX)
try:
    s.connect("/usr/local/w2385/s.sock")
    print("usr-socket connected")
except OSError as e:
    print("usr-socket", type(e).__name__)
EOF
( box env -i PATH=/usr/bin:/bin python3 -I "$r/usr.py" ) >"$T/in" 2>&1
grep -qx 'usr-socket connected' "$T/in" && ok "a socket under /usr is reachable inside the box (the residual the search guards)" || bad "a socket under /usr is reachable inside the box -- got: $(cat "$T/in")"
run_block bash 'sh test.sh'
if grep -q 'a socket, a named pipe or a second path to HOME outside the hidden trees' "$T/out" && ! grep -q '^snippet exit' "$T/out"; then
  ok "the block refuses to probe while a socket sits under /usr"
else
  bad "the block refuses to probe while a socket sits under /usr -- got: $(tr '\n' '|' < "$T/out")"
fi
stop_listeners
rm -rf "$r"

[ "$fail" = 0 ] && echo "linux probe: all checks passed" || echo "linux probe: FAILED"
exit "$fail"
