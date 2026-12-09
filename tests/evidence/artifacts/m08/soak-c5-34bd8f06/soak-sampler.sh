#!/usr/bin/env bash
# Re-creates run-soak.sh's own host-load sampler (same loop, same file, same format), detached with setsid:
# the harness's background subshell did not survive the end of the wsl.exe session that started it.
name=hm-m08-soak-c5-34bd8f06-72h; out=$HOME/hm-m08-c5/heimdall-t/target/m08-soak/c5-34bd8f06-72h
while docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null | grep -q true; do
    printf '{"at":"%s","load":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$( (sysctl -n vm.loadavg 2>/dev/null || cat /proc/loadavg) | tr -d '{}')" >>"$out/host-load.ndjson"
    sleep 30
done
