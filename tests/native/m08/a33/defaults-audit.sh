#!/usr/bin/env bash
# M08 A33: the defaults audit (`defaults_audit`, m08-plan section 7.3; one check per row of
# docs/security/privacy-defaults.md; ADR-0014 section 5.2). See tests/native/m08/a33/README.md.
#
# Usage: bash tests/native/m08/a33/defaults-audit.sh --dir <dir> --archive <name> --out <new dir> [--runs 1,2]
#   --dir      holds the Linux release archive and its external SHA256SUMS
#   --archive  the archive's file name in --dir (a release archive for this machine's container
#              architecture)
#   --out      a new directory for the results (mode 0700). Remove it once the result is recorded:
#              it holds the run's canary file and its fixture keys.
#   --runs     which runs (default 1,2)
# Run 1: the M08 container (the image, caps and limits of tests/native/m08/lifecycle/run-journey.sh:
# 2 CPUs, 2 GiB, 512 processes, an init process, the repository and the archive read-only) with
# no network. Run 2: the same on a new internal-only network (`docker network create --internal`:
# no route out, no published port). In each, a default install, setup and first journey
# (audit-entry.sh, which runs journey.sh --build release with one archive), observed by a second
# container that joins the first one's network and process namespaces with only NET_RAW,
# SYS_PTRACE and DAC_READ_SEARCH (auditor.py: the packet capture, the sockets and the processes
# holding them, the processes and their mapped files; it reads /proc only).
# Then audit-analyze.py judges both runs.
#
# Release binaries run only inside those containers: the product container's entry refuses
# anywhere else, and this script refuses when any HEIMDALL_TEST_* variable is set. Canaries are
# generated per run into --out and are never on a command line or in an environment outside the
# product container. No container is privileged, none uses the host's network, no port is
# published. Containers and the network are named per run and removed by those exact names.
# Exit code: the analysis's (0 every step ok, 1 a step failed); 2 on a usage error or a refusal.
set -u
if env | grep -q '^HEIMDALL_TEST_'; then
    echo "defaults-audit: refused: a HEIMDALL_TEST_* variable is set (a release build must never see one)" >&2; exit 2
fi
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd -P)
here=$repo/tests/native/m08/a33
image=hm-m08-soak:1
dir=""; archive=""; out=""; runs="1,2"
while [ $# -gt 0 ]; do
    case "$1" in
        --dir) dir=${2:-}; shift 2 ;;
        --archive) archive=${2:-}; shift 2 ;;
        --out) out=${2:-}; shift 2 ;;
        --runs) runs=${2:-}; shift 2 ;;
        *) sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    esac
done
case "$runs" in 1 | 2 | 1,2) ;; *) echo "defaults-audit: --runs is 1, 2 or 1,2" >&2; exit 2 ;; esac
[ -n "$dir" ] && [ -f "$dir/SHA256SUMS" ] && [ -n "$archive" ] && [ -f "$dir/$archive" ] ||
    { echo "defaults-audit: --dir must hold SHA256SUMS and --archive" >&2; exit 2; }
case "$archive" in */* | .* | '') echo "defaults-audit: --archive is a file name in --dir" >&2; exit 2 ;; esac
[ -n "$out" ] && [ ! -e "$out" ] || { echo "defaults-audit: --out must be a new path" >&2; exit 2; }
command -v docker >/dev/null || { echo "defaults-audit: docker not found" >&2; exit 2; }
dir=$(cd "$dir" && pwd -P)
mkdir -m 700 -- "$out" || exit 2
out=$(cd "$out" && pwd -P)
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$repo/tools/benchmarks/m08" >/dev/null ||
    { echo "defaults-audit: the M08 image could not be built" >&2; exit 2; }
python3 -I "$here/a33lib.py" make "$out/canaries.env" \
    env_value,key_comment,config_comment,session_command,session_output,run_argv,run_output,connect_keystrokes,connect_output \
    session,run,connect,preview || exit 2

tag=hm-a33-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
created=""
net=""
# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup() {
    local c
    for c in $created; do docker rm -f "$c" >/dev/null 2>&1; done
    if [ -n "$net" ]; then docker network rm "$net" >/dev/null 2>&1; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# run_one N <network option>: one observed run into $out/runN.
run_one() {
    local n=$1 rd="$out/run$1" p="$tag-product$1" o="$tag-observer$1" rc_p rc_o
    shift
    mkdir -m 700 -- "$rd" || return 2
    docker create --name "$p" --init "$@" --cpus 2 --memory 2g --pids-limit 512 \
        -v "$repo":/src:ro -v "$dir":/a:ro -v "$rd":/out -v "$out/canaries.env":/canaries.env:ro \
        "$image" bash /src/tests/native/m08/a33/audit-entry.sh --archive "/a/$archive" --index /a/SHA256SUMS --run "$n" \
        >/dev/null || return 2
    created="$created $p"
    docker start "$p" >/dev/null || return 2
    docker run -d --name "$o" --network "container:$p" --pid "container:$p" \
        --cap-drop ALL --cap-add NET_RAW --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH \
        --security-opt no-new-privileges --read-only \
        --cpus 1 --memory 512m --pids-limit 64 -v "$repo":/src:ro -v "$rd":/out \
        "$image" python3 -I /src/tests/native/m08/a33/auditor.py --out /out/auditor --stop /out/journey.done \
        >/dev/null || return 2
    created="$created $o"
    rc_p=$(docker wait "$p")
    rc_o=$(docker wait "$o")
    echo "$rc_p" >"$rd/product.exit"
    echo "$rc_o" >"$rd/observer.exit"
    # The two containers' settings, field by field: the inspect output is read in memory and only
    # these fields are written (no environment, no mount source).
    for c in "$p" "$o"; do
        docker inspect "$c" | python3 -I -c '
import json, sys
c = json.load(sys.stdin)[0]
h = c.get("HostConfig") or {}
print(json.dumps({"name": c.get("Name"), "privileged": h.get("Privileged"), "network_mode": h.get("NetworkMode"),
                  "pid_mode": h.get("PidMode"), "cap_add": h.get("CapAdd"), "cap_drop": h.get("CapDrop"),
                  "port_bindings": h.get("PortBindings"), "publish_all": h.get("PublishAllPorts"),
                  "readonly_rootfs": h.get("ReadonlyRootfs"), "nano_cpus": h.get("NanoCpus"), "memory": h.get("Memory"),
                  "pids_limit": h.get("PidsLimit"), "init": h.get("Init"), "security_opt": h.get("SecurityOpt"),
                  "user": (c.get("Config") or {}).get("User")}, sort_keys=True))'
    done >"$rd/containers.jsonl"
    docker image inspect -f '{{.Id}}' "$image" >"$rd/image-id.txt"
    docker logs "$p" >"$rd/product-stderr.txt" 2>&1
    docker logs "$o" >"$rd/observer-stderr.txt" 2>&1
    docker rm "$p" "$o" >/dev/null
    created=""
    echo "defaults-audit: run $n: product container exit $rc_p, observer exit $rc_o"
    [ "$rc_p" != 2 ] && [ "$rc_o" = 0 ]
}

status=0
case ",$runs," in *,1,*) run_one 1 --network none || status=2 ;; esac
case ",$runs," in
    *,2,*)
        net=$tag-internal
        docker network create --internal "$net" >/dev/null || { echo "defaults-audit: the internal network could not be created" >&2; exit 2; }
        docker network inspect -f '{"name":"{{.Name}}","internal":{{.Internal}},"driver":"{{.Driver}}","ipv6":{{.EnableIPv6}}}' "$net" >"$out/network.json"
        run_one 2 --network "$net" || status=2
        docker network rm "$net" >/dev/null && net=""
        ;;
esac
python3 -I "$here/audit-analyze.py" --out "$out" --repo "$repo" --archive "$dir/$archive" --runs "$runs"
rc=$?
[ "$status" = 0 ] || rc=2
exit "$rc"
