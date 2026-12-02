#!/usr/bin/env bash
# The C3 fuzz campaign (orchestrator ruling 2026-12-01): every target to the documented stopping rule
# (>= 7200 s total, a last run >= 1800 s with no coverage gained, no finding), through the patched
# harness copy, one 2-CPU container, with the guard: VM MemAvailable < 1 GiB, fuzz volume over the stop
# line, or VM disk free < 10 GB -> stop the fuzz container by exact name; a new artifact -> FINDING.
set -u
F=$HOME/.cache/hm-lead/rc/c3-e2349a2c/fuzz; S=$F/harness; D=$F/campaign
H=$S/run-campaign.sh; IMG=$(cut -d' ' -f1 "$S/image-id.txt")
BASE=debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
SOAK=hm-m08-soak-c3-e2349a2c-72h; STOPLINE_KIB=${STOPLINE_KIB:?}; LOG=$D/progress.txt
[ "$(shasum -a 256 "$H" | cut -c1-64)" = 6eb217044a7d25c2c53dc717f8455c547f3d8a60a9b7697cc98d7ac347e671ee ] || { echo "harness sha differs" >>"$LOG"; exit 2; }
note() { echo "$(date -u +%FT%TZ) $*" >>"$LOG"; }
volkib() { docker system df -v 2>/dev/null | awk '$1=="hm-m08-fuzz"{v=$3; m=1; if (v~/GB$/) m=1000000; else if (v~/MB$/) m=1000; else if (v~/kB$/) m=1; sub(/[A-Za-z]+$/,"",v); printf "%d", v*m*1000/1024}'; }
artifacts() { docker run --rm --network none -v hm-m08-fuzz:/vol:ro "$BASE" sh -c 'find /vol/work/artifacts -type f 2>/dev/null | wc -l'; }
guard() { # runs while $1 (pid) lives
  local i=0 nart0; nart0=$(artifacts)
  while kill -0 "$1" 2>/dev/null; do
    avail=$(docker run --rm --network none "$BASE" awk '/^MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null)
    names=$(docker ps --filter "ancestor=$IMG" --format '{{.Names}}' | tr '\n' ' ')
    printf '{"at":"%s","mem_available_kib":"%s","fuzz":"%s"}\n' "$(date -u +%FT%TZ)" "$avail" "$names" >>"$D/guard.ndjson"
    why=""
    case "$avail" in ''|*[!0-9]*) ;; *) [ "$avail" -ge 1048576 ] || why="MemAvailable $avail KiB < 1 GiB" ;; esac
    if [ $((i % 10)) = 0 ]; then
      vol=$(volkib); free=$(docker run --rm --network none "$BASE" df -Pk / | awk 'NR==2{print $4}')
      note "check: volume ${vol} KiB (stop line $STOPLINE_KIB), VM free ${free} KiB, soak $(docker inspect -f '{{.State.Status}}' $SOAK 2>&1)"
      [ -z "$vol" ] || [ "$vol" -le "$STOPLINE_KIB" ] || why="volume $vol KiB over the stop line"
      [ -z "$free" ] || [ "$free" -ge 9765625 ] || why="VM free $free KiB < 10 GB"
      nart=$(artifacts); [ "$nart" = "$nart0" ] || { note "FINDING: artifacts $nart0 -> $nart"; nart0=$nart; }
    fi
    if [ -n "$why" ]; then
      note "GUARD STOP: $why; stopping: $names"
      for n in $names; do docker stop "$n" >/dev/null; done
      echo stopped >"$D/guard.stop"
    fi
    i=$((i + 1)); sleep 30
  done
}
round() { # round <label> <secs> [targets...]
  local label=$1 secs=$2; shift 2
  note "round $label start: run $secs ${*:-all}"
  bash "$H" run "$secs" "$@" >"$D/round-$label.log" 2>&1 &
  local p=$!; guard "$p"; wait "$p"; local rc=$?
  note "round $label end: exit $rc"
  [ ! -e "$D/guard.stop" ] || { note "campaign stopped by the guard"; exit 7; }
  grep -q 'findings [1-9]' "$D/round-$label.log" && { note "FINDING in round $label: stop and report"; exit 1; }
  return 0
}
round r1 5400
round r2 1800
for k in 3 4 5; do
  todo=$(grep 'stopping rule:' "$D/round-r$((k-1)).log" | grep -v 'stopping rule: met' | cut -d: -f1 | tr '\n' ' ')
  [ -n "${todo// /}" ] || { note "every target meets the stopping rule"; exit 0; }
  # shellcheck disable=SC2086
  round "r$k" 1800 $todo
done
note "rounds exhausted; targets not meeting the rule: see round-r5.log"; exit 3
