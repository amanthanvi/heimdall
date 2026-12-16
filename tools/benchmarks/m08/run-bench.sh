#!/usr/bin/env bash
# Run the A34 benchmarks on a release archive in the M08 container (m08-plan W2-3; ADR-0014
# section 6.1). Blocks until the run ends, then removes the container.
#
# Usage: bash tools/benchmarks/m08/run-bench.sh --stage <staged archive dir> [--id <name>]
#            [--slow-store <completed probe directory>]
#            [--destinations N] [--samples N] [--settle S] [--idle-window S] [--idle-windows N]
#        bash tools/benchmarks/m08/run-bench.sh --host-facts   (print JSON without Docker)
#   defaults: 100 destinations, 200 samples (the floor), 600 s settle, 3 windows of 300 s.
# Exit code: 0 when the measurements satisfy the evidence checks; 1 when they fail or
# are incomplete; 2 on a usage or setup error. The analysis writes evidence.json.
#
# The container: no network, 2 CPUs, 2 GiB, 512 processes; the repository and the archive
# read-only; the only writable mount is the run's output directory. It is capped at 2 CPUs,
# so it takes no heavy-gate slot, and it is the one capped container at a time (fuzz or soak
# or this). The host's load is sampled every 30 s beside it, because the host is shared.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)
facts="$repo/tools/benchmarks/m08/host-facts.py"
if [ "$#" -eq 1 ] && [ "$1" = --host-facts ]; then
    exec python3 -I "$facts"
fi
image=hm-m08-soak:1
stage=""; id=""; probe=""; dests=100; samples=200; settle=600; window=300; windows=3
while [ $# -gt 0 ]; do
    case "$1" in
        --stage) stage=$2; shift 2 ;;
        --slow-store) probe=$2; shift 2 ;;
        --id) id=$2; shift 2 ;;
        --destinations) dests=$2; shift 2 ;;
        --samples) samples=$2; shift 2 ;;
        --settle) settle=$2; shift 2 ;;
        --idle-window) window=$2; shift 2 ;;
        --idle-windows) windows=$2; shift 2 ;;
        *) sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    esac
done
case "$dests:$samples:$settle:$window:$windows" in *[!0-9:]*|:*|*::*) echo "run-bench: numbers only" >&2; exit 2 ;; esac
[ -n "$stage" ] && [ -f "$stage/heimdall" ] || { echo "run-bench: --stage must hold a heimdall executable" >&2; exit 2; }
stage=$(cd "$stage" && pwd -P)
id=${id:-$(date -u +%Y%m%dT%H%M%SZ)}
case "$id" in *[!A-Za-z0-9_-]*) echo "run-bench: --id is letters, digits, - and _" >&2; exit 2 ;; esac
name="hm-m08-bench-$id"
out="$repo/target/m08-bench/$id"
[ ! -e "$out" ] || { echo "run-bench: $out exists" >&2; exit 2; }
mkdir -p "$out"
analysis="$repo/tools/benchmarks/m08/analyze.py"
python3 -I "$analysis" --benchmark "$out" --prepare-stage "$stage"
if [ -n "$probe" ]; then
    mkdir "$out/slow-store"
    cp "$probe/slow-store.json" "$probe/run.json" "$probe/end.json" "$out/slow-store/" || exit 2
fi
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$repo/tools/benchmarks/m08" >/dev/null
harness=$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)
[ -z "$(git -C "$repo" status --porcelain -- tools/benchmarks 2>/dev/null)" ] || harness="$harness (tools/benchmarks modified)"
python3 -I "$facts" "$name" "$image" "$harness" >"$out/host.json"
docker run -d --init --name "$name" --network none --cpus 2 --memory 2g --pids-limit 512 ${BENCH_CAPTURE:+-e BENCH_CAPTURE=1} \
    -v "$repo":/src:ro -v "$stage":/a:ro -v "$out":/out \
    "$image" bash /src/tools/benchmarks/m08/bench-entry.sh "$dests" "$samples" "$settle" "$window" "$windows" >/dev/null
echo "run-bench: started $name; output in target/m08-bench/$id"
( while [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ]; do
      printf '{"at":"%s","load":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$( (sysctl -n vm.loadavg 2>/dev/null || awk '{print $1, $2, $3}' /proc/loadavg 2>/dev/null || echo unknown) | tr -d '{}')" >>"$out/host-load.ndjson"
      sleep 30
  done ) &
sampler=$!
code=$(docker wait "$name")
wait "$sampler" 2>/dev/null || true
printf '{"host_stopped_at":"%s","container_exit":%s}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$code" >"$out/host-end.json"
analysis_exit=0
python3 -I "$analysis" --benchmark "$out" || analysis_exit=$?
docker rm "$name" >/dev/null || exit 2
exit "$analysis_exit"
