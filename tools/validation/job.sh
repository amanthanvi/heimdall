#!/usr/bin/env bash
# Start a long command and wait for exactly its end, across as many tool calls as it takes.
#
#   bash tools/validation/job.sh start <name> <command> [argument...]
#   bash tools/validation/job.sh wait <name> [seconds]
#
# For a command that may outlast one tool call. `start` returns at once: the command runs in a
# process group of its own, with its output in target/jobs/<name>/log. `wait` looks once a second
# and returns as soon as the command ends, with the last lines of its log. It gives up after
# <seconds> (default 540, under a 10-minute tool limit): call it again to go on waiting.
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
dir=$root/target/jobs/$name

# The start time beside the PID, so a reused PID is not taken for the job. (Git Bash's ps has
# no -o: there the PID alone decides.)
identity() { ps -o lstart= -p "$1" 2>/dev/null || true; }
# An empty `exit` file means the command has not ended.
running() {
    local pid
    [ ! -s "$dir/exit" ] && pid=$(cat "$dir/pid" 2>/dev/null) && [ -n "$pid" ] &&
        kill -0 "$pid" 2>/dev/null && [ "$(identity "$pid")" = "$(cat "$dir/identity" 2>/dev/null)" ]
}

case "$verb" in
    start)
        [ "$#" -ge 1 ] || usage
        if running; then echo "job.sh: $name is still running (pid $(cat "$dir/pid")): wait for it" >&2; exit 2; fi
        mkdir -p "$dir" && : >"$dir/exit" && : >"$dir/pid" && date +%s >"$dir/began" || exit 2
        set -m # a process group of its own: the end of the calling shell does not reach it
        # shellcheck disable=SC2016  # expanded by the inner shell
        nohup bash -c 'd=$1; shift; "$@"; echo "$?" >"$d/exit.new"; mv "$d/exit.new" "$d/exit"' \
            job "$dir" "$@" >"$dir/log" 2>&1 </dev/null &
        pid=$!
        identity "$pid" >"$dir/identity"
        echo "$pid" >"$dir/pid"
        echo "job.sh: started $name (pid $pid); log target/jobs/$name/log"
        ;;
    wait)
        limit=${1:-540}
        case "$limit" in '' | *[!0-9]*) usage ;; esac
        [ -s "$dir/began" ] || { echo "job.sh: no job named $name" >&2; exit 2; }
        end=$(($(date +%s) + limit))
        while running && [ "$(date +%s)" -lt "$end" ]; do sleep 1; done
        if running; then
            echo "job.sh: $name is still running after $(($(date +%s) - $(cat "$dir/began"))) s; its log ends:"
            tail -n 5 "$dir/log"
            exit 124
        fi
        tail -n 40 "$dir/log"
        # Its exit code was its last act: read it only now that it is gone.
        if [ ! -s "$dir/exit" ]; then
            echo "job.sh: $name is gone without an exit code"
            exit 125
        fi
        rc=$(cat "$dir/exit")
        echo "job.sh: $name: exit $rc; full log target/jobs/$name/log"
        exit "$rc"
        ;;
    *) usage ;;
esac
