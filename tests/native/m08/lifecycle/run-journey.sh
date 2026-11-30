#!/usr/bin/env bash
# Run the lifecycle journey of journey.sh for release archives, inside the M08 container
# (m08-plan U2a). The only way this script starts a release build is in that container.
#
# Usage: bash tests/native/m08/lifecycle/run-journey.sh --dir <release-artifacts dir>
#            --old <archive name> --new <archive name> [--kill-before-update]
#            [--keep <empty dir> --canaries <file>]
#   --dir holds the archives and the external SHA256SUMS (target/release-artifacts).
#   --keep and --canaries (M08 A33, tests/native/m08/a33/README.md): the canary file (made by
#   `a33lib.py make`) is mounted read-only and the empty directory read-write, and the journey
#   keeps in it what the update-artifact scan reads.
# Exit code: the journey's (0 no step failed; 1 a step failed; 2 refused or setup error).
# The container: no network, 2 CPUs, 2 GiB; the repository and the archives read-only; one
# capped container at a time on this machine. Output is printed; nothing is kept unless --keep.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd -P)
image=hm-m08-soak:1
dir=""; old=""; new=""; extra=(); keep=""; canaries=""; mounts=()
while [ $# -gt 0 ]; do
    case "$1" in
        --dir) dir=$2; shift 2 ;;
        --old) old=$2; shift 2 ;;
        --new) new=$2; shift 2 ;;
        --kill-before-update) extra+=(--kill-before-update); shift ;;
        --keep) keep=$2; shift 2 ;;
        --canaries) canaries=$2; shift 2 ;;
        *) sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    esac
done
[ -n "$dir" ] && [ -f "$dir/SHA256SUMS" ] && [ -f "$dir/$old" ] && [ -f "$dir/$new" ] ||
    { echo "run-journey: --dir must hold SHA256SUMS and both archives" >&2; exit 2; }
dir=$(cd "$dir" && pwd -P)
if [ -n "$keep" ]; then
    [ -d "$keep" ] && [ ! -L "$keep" ] && [ -z "$(ls -A "$keep")" ] || { echo "run-journey: --keep must be an empty directory" >&2; exit 2; }
    keep=$(cd "$keep" && pwd -P); mounts+=(-v "$keep":/keep); extra+=(--keep /keep)
fi
if [ -n "$canaries" ]; then
    [ -f "$canaries" ] || { echo "run-journey: --canaries must be a file" >&2; exit 2; }
    canaries="$(cd "$(dirname "$canaries")" && pwd -P)/$(basename "$canaries")"
    mounts+=(-v "$canaries":/canaries.env:ro); extra+=(--canaries /canaries.env)
fi
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$repo/tools/benchmarks/m08" >/dev/null
exec docker run --rm --init --network none --cpus 2 --memory 2g --pids-limit 512 \
    -v "$repo":/src:ro -v "$dir":/a:ro ${mounts[@]+"${mounts[@]}"} "$image" \
    runuser -u soaks -- bash /src/tests/native/m08/lifecycle/journey.sh --build release \
    --index /a/SHA256SUMS --old "/a/$old" --new "/a/$new" ${extra[@]+"${extra[@]}"}
