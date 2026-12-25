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

previous=$(cat "$dir/last" 2>/dev/null)
echo "$name" >"$dir/last"
# Bash starts a background job with SIGINT and SIGQUIT ignored, and everything the test binary
# starts would inherit that: Ctrl-C would leave its servers running. So python3 restores the
# defaults, as in a foreground run, before the job starts.
# shellcheck disable=SC2016  # the job is a single-quoted body for bash -c
python3 -I -c '
import os, signal, sys
for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGPIPE):
    signal.signal(s, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])' bash -c '
dir=$1 name=$2 previous=$3
shift 3
while [ -n "$previous" ] && [ ! -f "$dir/$previous.rc" ]; do sleep 0.2; done
"$@"
echo "$?" >"$dir/$name.rc.new" && mv "$dir/$name.rc.new" "$dir/$name.rc"
' waiting-job "$dir" "$name" "$previous" "$@" >"$dir/$name.out" 2>&1 </dev/null &
echo "$!" >"$dir/$name.pid"
