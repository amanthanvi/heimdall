#!/usr/bin/env bash
# Run one heavy command at a time per slot, machine-wide.
#
#   bash tools/validation/heavy-gate.sh <command> [argument...]
#
# For check.sh, linux-xcheck.sh, whole-workspace cargo builds and tests, native-harness
# batch builds and release builds. Focused single-crate tests and CPU-capped containers
# don't need it. Two full gates at once each run 40-60% longer, so queueing costs less.
#
# It takes one of two slots (directories under /tmp, shared by every checkout and user
# session), waits up to 30 minutes for the 5-minute load average to fall to twice the core
# count, then runs the command with bounded test threads and build jobs, unless
# RUST_TEST_THREADS or CARGO_BUILD_JOBS is already set. It never stops another process. A
# slot whose holder is gone is cleared. Interrupt the foreground group with Ctrl-C. A signal
# to the wrapper alone during a build is deferred until the build ends so its slot stays held.
# Exit code: the command's own; 2 for a usage error.
#
#   HM_GATE_SLOTS       how many slots to use, 1 or 2 (default 2)
#   HM_GATE_LOAD_WAIT   longest wait for the load to fall, in seconds (default 1800; 0: none)

set -u

cores() { getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || nproc; }

load5() {
    if [ -r /proc/loadavg ]; then cut -d' ' -f2 /proc/loadavg; else sysctl -n vm.loadavg | awk '{ print $3 }'; fi |
        awk '{ print int($1) }'
}

older_than_a_minute() { [ -n "$(find "$1" -maxdepth 0 -mmin +1 2>/dev/null)" ]; }

# A slot is stale when its holder has exited, or when it has had no holder for a minute.
stale() {
    local pid
    pid=$(cat "$1/pid" 2>/dev/null)
    case "$pid" in
        '' | *[!0-9]*) older_than_a_minute "$1" ;;
        *) ! kill -0 "$pid" 2>/dev/null && ! ps -p "$pid" >/dev/null 2>&1 ;;
    esac
}

free_slot() { rm -f -- "$1/pid" && rmdir -- "$1" 2>/dev/null; }

# Clearing is guarded, and staleness checked again inside the guard, so two waiters never
# clear a slot that one of them has just taken. The guard is held for milliseconds, so one
# that is a minute old was left by a killed waiter and is removed.
clear_stale() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ] || return 0
    stale "$1" || return 0
    if ! mkdir "$1.clearing" 2>/dev/null; then
        older_than_a_minute "$1.clearing" && rmdir -- "$1.clearing" 2>/dev/null
        return 0
    fi
    stale "$1" && free_slot "$1"
    rmdir -- "$1.clearing" 2>/dev/null
}

# One function, called on the last line: bash has read the whole script before it waits, so
# editing this file cannot change a run that is already queued.
main() {
    [ "$#" -gt 0 ] || { echo "usage: heavy-gate.sh <command> [argument...]" >&2; exit 2; }
    local base=${HM_GATE_LOCK:-/tmp/hm-heavy-gate.lock} n limit waited=0 loaded=0 s slots
    mine=""
    trap '[ -z "$mine" ] || free_slot "$mine"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    slots=("$base")
    case "${HM_GATE_SLOTS:-2}" in
        1) ;;
        2) slots+=("${base}2") ;;
        *) echo "heavy-gate: HM_GATE_SLOTS must be 1 or 2" >&2; exit 2 ;;
    esac
    case "${HM_GATE_LOAD_WAIT:-1800}" in
        *[!0-9]*) echo "heavy-gate: HM_GATE_LOAD_WAIT must be seconds" >&2; exit 2 ;;
    esac
    [ -w "$(dirname "$base")" ] || { echo "heavy-gate: no writable lock directory" >&2; exit 2; }
    n=$(cores) || { echo "heavy-gate: cannot determine CPU count" >&2; exit 2; }
    limit=$((n * 2))

    while :; do
        for s in "${slots[@]}"; do
            if mkdir -m 700 "$s" 2>/dev/null; then
                mine=$s
                echo "$$" >"$s/pid" || exit 2
                break 2
            fi
            # Only a disappearing slot can be retried. A dangling link also fails -e.
            [ ! -L "$s" ] || { echo "heavy-gate: lock path is a symlink" >&2; exit 2; }
            [ -d "$s" ] || { [ ! -e "$s" ] && continue; exit 2; }
            clear_stale "$s"
        done
        [ $((waited % 300)) -ne 0 ] || echo "heavy-gate: every slot is busy (${waited} s so far)" >&2
        sleep 10
        waited=$((waited + 10))
    done
    while [ "$(load5)" -gt "$limit" ]; do
        if [ "$loaded" -ge "${HM_GATE_LOAD_WAIT:-1800}" ]; then
            echo "heavy-gate: 5-minute load is still over $limit after ${loaded} s; starting anyway" >&2
            break
        fi
        echo "heavy-gate: 5-minute load $(load5) is over $limit; waiting" >&2
        sleep 60
        loaded=$((loaded + 60))
    done
    [ "$waited" -eq 0 ] || echo "heavy-gate: started after ${waited} s in the queue" >&2

    export RUST_TEST_THREADS="${RUST_TEST_THREADS:-$((n / 2 > 2 ? n / 2 : 2))}"
    export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$((n / 4 > 2 ? n / 4 : 2))}"
    "$@"
    exit "$?"
}
main "$@"
