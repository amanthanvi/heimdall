#!/usr/bin/env bash
# Start a long command and wait for exactly its end, across as many tool calls as it takes.
#
#   bash tools/validation/job.sh start <name> <command> [argument...]
#   bash tools/validation/job.sh wait <name> [seconds]
#
# For a command that may outlast one tool call. `start` returns at once: the command runs in a
# process group of its own, with its output in target/jobs/<name>/<run>/log, a new <run> number
# each time. `wait` looks once a second and returns as soon as the latest run ends, with the last
# lines of its log. It gives up after <seconds> (default 540, under a 10-minute tool limit): call
# it again to go on waiting. To stop a job, signal its whole group, as `start` prints.
#
# Exit code of `wait`: the command's own; 124 when it is still running; 125 when it is gone
# without an exit code (killed, or the machine restarted), so a dead job never looks busy.
# Exit code of `start`: 0; 2 for a usage error or while a job of that name is still running.

set -u
usage() { echo "usage: job.sh start <name> <command> [argument...] | wait <name> [seconds]" >&2; exit 2; }

[ "$#" -ge 2 ] || usage
verb=$1 name=$2
shift 2
case "$name" in '' | .* | *[!A-Za-z0-9._-]*) echo "job.sh: a name is letters, digits, '.', '_' and '-'" >&2; exit 2 ;; esac
root=$(cd "$(dirname "$0")/../.." && pwd) || exit 2
jobs=$root/target/jobs/$name

latest() { ls -1 "$jobs" 2>/dev/null | grep -E '^[0-9]+$' | sort -n | tail -n 1; }
# The group leader's start time, in one time zone and locale so two calls can compare it. (Git
# Bash's ps has no -o: there the PID alone decides.)
identity() { LC_ALL=C TZ=UTC0 ps -o lstart= -p "$1" 2>/dev/null || true; }
# Whether run $1 still has a process. The group outlives a killed leader while the command runs,
# and its number is not reused until the group is empty; a leader that started at another time
# means it was.
running() {
    local d=$jobs/$1 pid now
    [ ! -s "$d/exit" ] || return 1
    pid=$(cat "$d/pid" 2>/dev/null)
    [ -n "$pid" ] && kill -0 -- "-$pid" 2>/dev/null || return 1
    now=$(identity "$pid")
    [ -z "$now" ] || [ "$now" = "$(cat "$d/identity" 2>/dev/null)" ]
}

case "$verb" in
    start)
        [ "$#" -ge 1 ] || usage
        n=$(latest)
        if [ -n "$n" ]; then
            [ -s "$jobs/$n/pid" ] || sleep 1 # another start may be between its mkdir and its pid
            if running "$n"; then echo "job.sh: $name is still running (run $n): wait for it" >&2; exit 2; fi
        fi
        n=$((${n:-0} + 1))
        dir=$jobs/$n
        # mkdir is the lock: of two starts at once, one takes the number and the other fails.
        mkdir -p "$jobs" && mkdir "$dir" 2>/dev/null || { echo "job.sh: another start of $name took run $n" >&2; exit 2; }
        date +%s >"$dir/began"
        set -m # a process group of its own: the end of the calling shell does not reach it
        # shellcheck disable=SC2016  # expanded by the inner shell
        nohup bash -c 'd=$1; shift; "$@"; echo "$?" >"$d/exit.new"; mv "$d/exit.new" "$d/exit"' \
            job "$dir" "$@" >"$dir/log" 2>&1 </dev/null &
        pid=$!
        identity "$pid" >"$dir/identity"
        echo "$pid" >"$dir/pid"
        echo "job.sh: started $name; log ${dir#"$root/"}/log; to stop it: kill -- -$pid"
        ;;
    wait)
        limit=${1:-540}
        case "$limit" in '' | *[!0-9]*) usage ;; esac
        limit=$((10#$limit)) # a leading zero is not octal
        n=$(latest)
        [ -n "$n" ] || { echo "job.sh: no job named $name" >&2; exit 2; }
        dir=$jobs/$n
        [ -s "$dir/pid" ] || sleep 1
        end=$(($(date +%s) + limit))
        while running "$n" && [ "$(date +%s)" -lt "$end" ]; do sleep 1; done
        if running "$n"; then
            echo "job.sh: $name is still running after $(($(date +%s) - $(cat "$dir/began"))) s; its log ends:"
            tail -n 5 "$dir/log"
            exit 124
        fi
        tail -n 40 "$dir/log"
        # Its exit code was its last act: read it only now that it is gone.
        if [ ! -s "$dir/exit" ]; then
            echo "job.sh: $name is gone without an exit code; log ${dir#"$root/"}/log"
            exit 125
        fi
        rc=$(cat "$dir/exit")
        echo "job.sh: $name: exit $rc; full log ${dir#"$root/"}/log"
        exit "$rc"
        ;;
    *) usage ;;
esac
