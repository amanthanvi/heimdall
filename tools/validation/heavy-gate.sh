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
# session), waits until the 5-minute load average is at most twice the core count, then
# runs the command with bounded test threads and build jobs, unless RUST_TEST_THREADS or
# CARGO_BUILD_JOBS is already set. It never stops another process. A slot whose holder is
# gone is cleared. Exit code: the command's own; 2 for a usage error.
#
#   HM_GATE_SLOTS   how many slots to use, 1 or 2 (default 2)

set -u

cores() { getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu; }

load5() {
    if [ -r /proc/loadavg ]; then cut -d' ' -f2 /proc/loadavg; else sysctl -n vm.loadavg | awk '{ print $3 }'; fi |
        awk '{ print int($1) }'
}

# A slot is stale when its holder has exited, or when it has had no holder for a minute.
stale() {
    local pid
    pid=$(cat "$1/pid" 2>/dev/null)
    if [ -n "$pid" ]; then ! kill -0 "$pid" 2>/dev/null; else [ -n "$(find "$1" -maxdepth 0 -mmin +1 2>/dev/null)" ]; fi
}

free_slot() { rm -f -- "$1/pid" && rmdir -- "$1" 2>/dev/null; }

# Clearing is guarded, and staleness checked again inside the guard, so two waiters never
# clear a slot that one of them has just taken.
clear_stale() {
    stale "$1" && mkdir "$1.clearing" 2>/dev/null || return 0
    stale "$1" && free_slot "$1"
    rmdir -- "$1.clearing"
}

# One function, called on the last line: bash has read the whole script before it waits, so
# editing this file cannot change a run that is already queued.
main() {
    [ "$#" -gt 0 ] || { echo "usage: heavy-gate.sh <command> [argument...]" >&2; exit 2; }
    local base=${HM_GATE_LOCK:-/tmp/hm-heavy-gate.lock} n limit waited=0 s slots
    mine=""
    trap '[ -z "$mine" ] || free_slot "$mine"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    slots=$base
    [ "${HM_GATE_SLOTS:-2}" = 1 ] || slots="$base ${base}2"
    n=$(cores)
    limit=$((n * 2))

    while :; do
        for s in $slots; do
            if mkdir "$s" 2>/dev/null; then mine=$s; echo "$$" >"$s/pid"; break 2; fi
            clear_stale "$s"
        done
        [ $((waited % 300)) -ne 0 ] || echo "heavy-gate: every slot is busy (${waited} s so far)" >&2
        sleep 10
        waited=$((waited + 10))
    done
    while [ "$(load5)" -gt "$limit" ]; do
        echo "heavy-gate: 5-minute load $(load5) is over $limit; waiting" >&2
        sleep 60
    done
    [ "$waited" -eq 0 ] || echo "heavy-gate: started after ${waited} s in the queue" >&2

    export RUST_TEST_THREADS="${RUST_TEST_THREADS:-$((n / 2 > 2 ? n / 2 : 2))}"
    export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$((n / 4 > 2 ? n / 4 : 2))}"
    "$@"
    exit "$?"
}
main "$@"
