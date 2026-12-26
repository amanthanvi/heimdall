#!/usr/bin/env bash
# Cargo test runner for check.sh's test step (CARGO_TARGET_<host>_RUNNER).
#
# Cargo runs test binaries one after another. The binaries named in HM_WAITING_TESTS spend
# most of their time in real waits (certificate windows, deadlines), so this starts them
# behind the others and returns at once. They run one at a time among themselves. Every
# other binary runs in the foreground, exactly as without a runner. Cargo still chooses the
# binaries, their directory and their environment.
#
# For a waiting binary, HM_WAITING_DIR gets <binary>.pid, <binary>.out and, last,
# <binary>.rc. check.sh waits for the .rc files and prints the output.

exe=$1
name=$(basename "$exe")
name=${name%.exe}
dir=${HM_WAITING_DIR:-}
list=" ${HM_WAITING_TESTS:-} "
# Tests see the environment they had without this runner.
unset HM_WAITING_DIR HM_WAITING_TESTS "${HM_RUNNER_VAR:-HM_RUNNER_VAR}" HM_RUNNER_VAR

case "$list" in
    *" ${name%-*} "*) [ -n "$dir" ] || exec "$@" ;;
    *) exec "$@" ;;
esac

# A kernel lock serializes just this lane and is released even if the previous worker died
# without writing its result. Restore the foreground signal defaults before starting tests.
python3 -I -c '
import fcntl, os, signal, subprocess, sys
for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGPIPE):
    signal.signal(s, signal.SIG_DFL)
directory, name = sys.argv[1:3]
result = os.path.join(directory, name + ".rc")
with open(os.path.join(directory, "lane.lock"), "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    rc = subprocess.run(sys.argv[3:]).returncode
    with open(result + ".new", "w") as f:
        print(rc, file=f)
    os.replace(result + ".new", result)
' "$dir" "$name" "$@" >"$dir/$name.out" 2>&1 </dev/null &
echo "$!" >"$dir/$name.pid"
