#!/bin/sh
set -eu
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
name=${1:?exact disposable container name required}
run_dir=${2:?new lane evidence directory required}
case "$name" in hm-m09-eval-?*) ;; *) exit 2 ;; esac
case "$name" in *[!a-z0-9-]*|*-memory) exit 2 ;; esac
test -f "$here/image.id"
image=$(cat "$here/image.id")
test "$(docker image inspect hm-m09-eval-c3:e2349a2c --format '{{.Id}}')" = "$image"
if docker container inspect "$name" >/dev/null 2>&1; then exit 1; fi
# A5: the evidence directory is new and inside the evaluation workspace.
workspace=$(cd "$here/.." && pwd -P)
case "$run_dir" in /*) ;; *) run_dir="$PWD/$run_dir" ;; esac
mkdir -m 700 "$run_dir"
run_dir=$(cd "$run_dir" && pwd -P)
case "$run_dir" in "$workspace"/?*) ;; *) rmdir "$run_dir"; exit 2 ;; esac
available=$(docker run --rm --name "$name-memory" --label org.heimdall.eval.probe="$name" \
    --network none --cpus 2 --memory 2g --pids-limit 512 --pull never \
    --entrypoint /usr/bin/awk "$image" '/^MemAvailable: / { print $2; exit }' /proc/meminfo)
case "$available" in ''|*[!0-9]*) exit 1 ;; esac
printf 'Docker VM MemAvailable %s KiB\n' "$available"
if [ "$available" -lt 2097152 ]; then exit 1; fi
marker="$here/$name.cid"
collector="$here/$name.collector"
(set -C; : > "$marker")
(set -C; : > "$collector")
# A5: start the per-world event stream before `docker run`, detached from this shell's streams.
python=$(command -v python3)
nohup "$python" -I -B "$here/collector.py" "$run_dir" "$name" \
    </dev/null >>"$run_dir/collector.log" 2>&1 &
cpid=$!
trap 'kill -TERM "$cpid" 2>/dev/null || :' EXIT
i=0
until grep -q '"kind":"collector_begin"' "$run_dir/docker-events.jsonl" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -lt 50 ] || exit 1
    sleep .2
done
cstart=$(ps -p "$cpid" -o lstart=)
ccomm=$(ps -p "$cpid" -o comm=)
printf '%s\n%s\n%s\n%s\n' "$cpid" "$cstart" "$ccomm" "$run_dir" >"$collector"
docker run -d --name "$name" --init --network none --cpus 2 --memory 2g --pids-limit 512 \
    --pull never --label org.heimdall.eval.world="$name" "$image" > "$marker"
trap - EXIT
i=0
until docker exec "$name" test -f /run/m09/ready; do
    i=$((i + 1))
    [ "$i" -lt 50 ] || exit 1
    sleep .2
done
docker inspect "$name" --format 'ID={{.Id}} image={{.Image}} network={{.HostConfig.NetworkMode}} cpus={{.HostConfig.NanoCpus}} memory={{.HostConfig.Memory}} pids={{.HostConfig.PidsLimit}} privileged={{.HostConfig.Privileged}} published={{len .HostConfig.PortBindings}} mounts={{len .Mounts}}'
printf 'collector PID=%s started=%s stream=%s\n' "$cpid" "$cstart" "$run_dir/docker-events.jsonl"
