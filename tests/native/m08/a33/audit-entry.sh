#!/usr/bin/env bash
# The defaults audit's entry in the product container (M08 A33; tests/native/m08/a33/README.md).
# defaults-audit.sh starts it as the container's root in the M08 container; it refuses anywhere else.
#
# Usage: audit-entry.sh --archive /a/<archive> --index /a/SHA256SUMS --run 1|2
#   /out           this run's output directory (the observer writes /out/auditor)
#   /canaries.env  this run's canary file (a33lib.py make), read-only
# In order:
#   1. waits for the observer's ready file (it joins this container's network and processes);
#   2. waits until no interface other than loopback has sent a packet for 5 s (the interface's
#      bring-up), at most 60 s, then marks the window start;
#   3. lists /tmp, /var/tmp, /dev/shm and /run;
#   4. runs the lifecycle journey with one archive as the disposable account soaks:
#      journey.sh --build release (it refuses outside a container and with any HEIMDALL_TEST_*
#      set) --keep /out/journey --canaries <a copy only that account can read>: a default install
#      from the archive alone, setup, a login, `heimdall connect`, the fixture sessions, the
#      support bundle preview, a session held open, uninstall;
#   5. lists those directories again and copies each new regular file there for the scan, records
#      the account's home mode and the capabilities, marks the window end, and waits (at most
#      60 s) for the observer to finish.
# Exit code: the journey's (0 no step failed, 1 one did); 2 when it refused or the observer never
# started.
set -u
in_container() { [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -qE '(docker|containerd|kubepods|libpod)' /proc/1/cgroup 2>/dev/null; }
if env | grep -q '^HEIMDALL_TEST_'; then
    echo "audit-entry: refused: a HEIMDALL_TEST_* variable is set in the environment of a release run" >&2; exit 2
fi
in_container || { echo "audit-entry: refused: it runs only inside the M08 container; no container was detected" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "audit-entry: refused: it starts as the container's root (it runs the journey as soaks)" >&2; exit 2; }
archive=""; index=""; run=""
while [ $# -gt 0 ]; do
    case "$1" in
        --archive) archive=${2:-}; shift 2 ;;
        --index) index=${2:-}; shift 2 ;;
        --run) run=${2:-}; shift 2 ;;
        *) echo "audit-entry: unknown argument" >&2; exit 2 ;;
    esac
done
case "$run" in 1 | 2) ;; *) echo "audit-entry: --run 1|2 is required" >&2; exit 2 ;; esac
[ -f "$archive" ] && [ -f "$index" ] && [ -d /out ] && [ -f /canaries.env ] ||
    { echo "audit-entry: --archive, --index, /out and /canaries.env are required" >&2; exit 2; }
account=soaks
now() { python3 -I -c 'import time; print(f"{time.time():.6f}")'; }

# 1. The observer.
i=0
while [ ! -f /out/auditor/ready ] && [ "$i" -lt 240 ]; do sleep 0.5; i=$((i + 1)); done
[ -f /out/auditor/ready ] || { echo "audit-entry: refused: the observer did not start within 120 s" >&2; exit 2; }

# 2. Quiet interfaces, then the window start.
python3 -I - >/out/settle.txt <<'PY'
import time
def tx():
    out = {}
    with open("/proc/net/dev", encoding="ascii") as f:
        for line in f.read().splitlines()[2:]:
            name, _, rest = line.partition(":")
            fields = rest.split()
            if name.strip() != "lo" and len(fields) >= 10:
                out[name.strip()] = int(fields[9])
    return out
start = time.time()
last, quiet = tx(), time.time()
while time.time() - start < 60:
    time.sleep(0.5)
    cur = tx()
    if cur != last:
        last, quiet = cur, time.time()
    if time.time() - quiet >= 5:
        break
print(f"interfaces={','.join(sorted(last)) or 'none'} waited={time.time() - start:.1f}s quiet_for={time.time() - quiet:.1f}s")
PY
now >/out/window-start

# 3. The world-writable directories, before.
listing() { find /tmp /var/tmp /dev/shm /run -xdev -mindepth 1 -printf '%u\t%y\t%p\n' 2>/dev/null | LC_ALL=C sort; }
listing >/out/writable-before.txt

# 4. The journey, as the disposable account.
if ! { install -d -m 700 -o "$account" -g "$account" /var/lib/hm-a33 &&
    install -m 600 -o "$account" -g "$account" /canaries.env /var/lib/hm-a33/canaries.env; }; then
    echo "audit-entry: cannot stage the canary file for the account" >&2; exit 2
fi
# The account writes the kept files into the bind-mounted /out (the M08 container's file sharing
# takes writes from any account; the chown is best effort for engines that enforce ownership).
mkdir -m 700 /out/journey || { echo "audit-entry: cannot create the keep directory" >&2; exit 2; }
chown "$account:$account" /out/journey 2>/dev/null || true
runuser -u "$account" -- bash /src/tests/native/m08/lifecycle/journey.sh --build release --index "$index" \
    --old "$archive" --new "$archive" --keep /out/journey --canaries /var/lib/hm-a33/canaries.env >/out/journey.log 2>&1
rc=$?
echo "$rc" >/out/journey.exit

# 5. After: the new entries in those directories, and a copy of each new regular file for the
# scan (16 MiB each at most; the copies are named by their place in the listing, not their path).
listing >/out/writable-after.txt
mkdir -m 700 /out/writable-new || exit 2
LC_ALL=C comm -13 /out/writable-before.txt /out/writable-after.txt | python3 -I -c '
import os, shutil, sys
n, skipped = 0, []
for line in sys.stdin:
    owner, kind, path = line.rstrip("\n").split("\t", 2)
    if kind != "f":
        continue
    n += 1
    try:
        st = os.lstat(path)
        if st.st_size > 16 << 20:
            skipped.append(f"{n}\ttoo large")
            continue
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fin, open(f"/out/writable-new/{n:04d}", "xb") as fout:
            shutil.copyfileobj(fin, fout)
        with open("/out/writable-new/index.tsv", "a", encoding="utf-8", errors="surrogateescape") as ix:
            ix.write(f"{n:04d}\t{owner}\t{path}\n")
    except OSError as e:
        skipped.append(f"{n}\t{type(e).__name__}")
with open("/out/writable-new/skipped.tsv", "w", encoding="utf-8") as f:
    f.write("".join(s + "\n" for s in skipped))
'
echo "uid=$(id -u "$account") home=$(getent passwd "$account" | cut -d: -f6) home_mode=$(stat -c %a "$(getent passwd "$account" | cut -d: -f6)")" >/out/account.txt
{
    echo "root $(grep -E '^Cap(Prm|Eff|Bnd)' /proc/self/status | tr -s '\t ' ' ' | tr '\n' ' ')"
    echo "account $(runuser -u "$account" -- grep -E '^Cap(Prm|Eff|Bnd)' /proc/self/status | tr -s '\t ' ' ' | tr '\n' ' ')"
} >/out/caps.txt
now >/out/journey.done
i=0
while [ ! -f /out/auditor/done ] && [ "$i" -lt 120 ]; do sleep 0.5; i=$((i + 1)); done
[ -f /out/auditor/done ] || echo "audit-entry: the observer did not finish within 60 s" >&2
exit "$rc"
