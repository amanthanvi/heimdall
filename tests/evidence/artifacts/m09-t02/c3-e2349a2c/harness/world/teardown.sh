#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd -P)
name=${1:?exact disposable container name required}
case "$name" in hm-m09-eval-?*) ;; *) exit 2 ;; esac
case "$name" in *[!a-z0-9-]*) exit 2 ;; esac
marker="$here/$name.cid"
cid=$(cat "$marker")
test -n "$cid"
test "$(docker inspect --type container "$name" --format '{{.Id}}')" = "$cid"
test "$(docker inspect --type container "$cid" --format '{{index .Config.Labels "org.heimdall.eval.world"}}')" = "$name"
docker rm -f "$cid" >/dev/null
if docker inspect --type container "$name" >/dev/null 2>&1; then exit 1; fi
rm -- "$marker"
printf '%s removed and absent\n' "$name"
# A5: the world's event collector ends on the destroy event; otherwise stop exactly that PID.
collector="$here/$name.collector"
[ -f "$collector" ] || exit 0
cpid=$(sed -n 1p "$collector")
cstart=$(sed -n 2p "$collector")
ccomm=$(sed -n 3p "$collector")
run_dir=$(sed -n 4p "$collector")
case "$cpid" in ''|*[!0-9]*) exit 1 ;; esac
alive() {
    [ "$(ps -p "$cpid" -o lstart= 2>/dev/null)" = "$cstart" ] &&
        [ "$(ps -p "$cpid" -o comm= 2>/dev/null)" = "$ccomm" ]
}
i=0
while alive && [ "$i" -lt 50 ]; do i=$((i + 1)); sleep .2; done
if alive; then
    kill -TERM "$cpid"
    i=0
    while alive && [ "$i" -lt 50 ]; do i=$((i + 1)); sleep .2; done
fi
if alive; then exit 1; fi
end=$(tail -n 1 "$run_dir/docker-events.jsonl")
case "$end" in *'"kind":"collector_end"'*) ;; *) printf 'collector %s ended without an end record\n' "$cpid"; exit 1 ;; esac
reason=$(printf '%s' "$end" | sed -n 's/.*"reason":"\([a-z_]*\)".*/\1/p')
rm -- "$collector"
printf 'collector %s ended: %s\n' "$cpid" "$reason"
