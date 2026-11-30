#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR disable=SC2030,SC2031
# Self-tests of the M08 A33 harnesses (tests/native/m08/a33/README.md). Safe on any host: no
# Heimdall executable, container, network or Docker call is made; every input is synthetic and
# made in a new temporary directory, removed on exit.
#   1. a33-selftest.py: the artifact scan and the defaults audit's analysis on clean and planted
#      synthetic inputs (a canary in a backup, a key in installer output, a listening socket, a
#      packet to a non-loopback address, and the rest), and the shared library;
#   2. auditor.py --self-test: the observer's parsers on synthetic /proc text (no socket opened);
#   3. the refusals: defaults-audit.sh with a HEIMDALL_TEST_* variable set (a stub docker first
#      on PATH records any call: there must be none); audit-entry.sh with one set, and outside a
#      container; journey.sh --keep without --build release; the hooks' option checks.
# Output: `ok <case>` / `FAIL <case>` lines and `a33-selftest.sh: N passed, M failed`.
# Exit code: 0 when every case passed.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(cd "$here/../../../.." && pwd -P)
T=$(mktemp -d "${TMPDIR:-/tmp}/hm-a33-sh.XXXXXX") || exit 2
trap 'rm -rf -- "$T"' EXIT
pass=0; fail=0
check() { # check NAME STATUS
    if [ "$2" = 0 ]; then echo "ok   $1"; pass=$((pass + 1)); else echo "FAIL $1"; fail=$((fail + 1)); fi
}
in_container() { [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -qE '(docker|containerd|kubepods|libpod)' /proc/1/cgroup 2>/dev/null; }

# 1 and 2.
python3 -I "$here/a33-selftest.py" >"$T/py.out" 2>&1
rc=$?
grep -E '^(ok|FAIL) ' "$T/py.out"
tail -n 1 "$T/py.out"
check "a33-selftest.py (every case above)" "$rc"
python3 -I "$here/auditor.py" --self-test >"$T/aud.out" 2>&1
rc=$?
grep -E '^(ok|FAIL) ' "$T/aud.out"
check "auditor.py --self-test" "$rc"

# 3. Refusals. A stub docker records every call; defaults-audit.sh must refuse before any.
mkdir -m 700 "$T/bin" "$T/archives"
printf '#!/bin/sh\necho called >>"%s/docker-calls"\nexit 1\n' "$T" >"$T/bin/docker"
chmod 700 "$T/bin/docker"
: >"$T/archives/SHA256SUMS"
: >"$T/archives/a.tar.gz"
PATH="$T/bin:$PATH" HEIMDALL_TEST_SECRET_STORE=scratch \
    bash "$here/defaults-audit.sh" --dir "$T/archives" --archive a.tar.gz --out "$T/out1" >"$T/r1.out" 2>&1
rc=$?
[ "$rc" = 2 ] && [ ! -e "$T/docker-calls" ] && [ ! -e "$T/out1" ] && grep -q 'refused: a HEIMDALL_TEST_' "$T/r1.out"
check "defaults-audit.sh refuses with a HEIMDALL_TEST_* variable set, before any docker call" "$?"
PATH="$T/bin:$PATH" bash "$here/defaults-audit.sh" --dir "$T/archives" --archive ../a.tar.gz --out "$T/out2" >/dev/null 2>&1
rc=$?
ok=1
if [ "$rc" = 2 ] && [ ! -e "$T/docker-calls" ]; then ok=0; fi
check "defaults-audit.sh refuses an archive name with a path, before any docker call" "$ok"
HEIMDALL_TEST_SSH_HOME=/nonexistent bash "$here/audit-entry.sh" --archive /a/x --index /a/SHA256SUMS --run 1 >"$T/r3.out" 2>&1
rc=$?
[ "$rc" = 2 ] && grep -q 'refused: a HEIMDALL_TEST_' "$T/r3.out"
check "audit-entry.sh refuses with a HEIMDALL_TEST_* variable set" "$?"
if in_container; then
    echo "ok   audit-entry.sh outside a container (skipped: this host is a container)"
    pass=$((pass + 1))
else
    bash "$here/audit-entry.sh" --archive /a/x --index /a/SHA256SUMS --run 1 >"$T/r4.out" 2>&1
    rc=$?
    [ "$rc" = 2 ] && grep -q 'refused: it runs only inside the M08 container' "$T/r4.out"
    check "audit-entry.sh refuses outside a container" "$?"
fi
mkdir -m 700 "$T/keep"
bash "$repo/tests/native/m08/lifecycle/journey.sh" --build release --index "$T/none" --old "$T/none" --new "$T/none" \
    --keep "$T/keep" --canaries "$T/none" >/dev/null 2>&1
check "journey.sh --build release with --keep refuses outside a container or without its files" "$([ $? = 2 ] && echo 0 || echo 1)"
# The hooks' option checks (sourced the way journey.sh sources them, with its $repo; nothing else
# runs).
printf 'x\n' >"$T/keep/occupied"
python3 -I "$here/a33lib.py" make "$T/canaries.env" session_command,session_output session || exit 2
(. "$here/journey-hooks.sh"; a33_init "$T/keep" "$T/canaries.env") >/dev/null 2>&1
check "the hooks refuse a --keep directory that is not empty" "$([ $? = 2 ] && echo 0 || echo 1)"
mkdir -m 700 "$T/keep2"
printf 'plan=session\n' >"$T/not-canaries"
(. "$here/journey-hooks.sh"; a33_init "$T/keep2" "$T/not-canaries") >/dev/null 2>&1
check "the hooks refuse a --canaries file that is not a canary file" "$([ $? = 2 ] && echo 0 || echo 1)"
(. "$here/journey-hooks.sh"; a33_init "$T/keep2" "$T/canaries.env" && [ "$A33_PLAN" = session ]) >/dev/null 2>&1
check "the hooks accept an empty --keep directory and a canary file, and read its plan" "$?"
(. "$here/journey-hooks.sh"; a33_init "" "$T/canaries.env" && a33_has session_output && ! a33_has run_argv) >/dev/null 2>&1
check "the hooks see which canaries the file holds (exit status only)" "$?"

echo "a33-selftest.sh: $pass passed, $fail failed"
[ "$fail" = 0 ]
