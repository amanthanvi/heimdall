#!/usr/bin/env bash
# Ruling 87 correction: enforce C5's 4 GiB floor (4194304 KiB) on a runner started with
# floor=3145728. Acts only on "after batch" free lines (the runner is then between batches):
# below 4194304 KiB -> stop the runner by its exact, re-verified PID.
B=$HOME/.cache/hm-lead/c6/t2block/devbox
PID=35472 START="Wed Dec 16 10:21:01 2026"
floor=4194304
now() { date -u +%FT%TZ; }
echo "$(now) floor-watch start pid $PID floor $floor" >>"$B/floor-watch.log"
while ps -p "$PID" >/dev/null 2>&1; do
  low=$(cat "$B"/*/linux-batches.txt 2>/dev/null | sed -n 's/.*after batch \([^:]*\): \([0-9]*\) KiB free.*/\1 \2/p' | awk -v f=$floor '$2 < f { print; exit }')
  if [ -n "$low" ]; then
    id=$(ps -o lstart=,comm= -p "$PID" 2>/dev/null | sed 's/  */ /g; s/^ //')
    if [ "$id" = "$START bash" ]; then
      echo "$(now) below floor after batch: $low; stopping runner pid $PID ($id)" >>"$B/floor-watch.log"
      kill "$PID"; sleep 3
      ps -p "$PID" >/dev/null 2>&1 && echo "$(now) pid $PID still present" >>"$B/floor-watch.log" || echo "$(now) pid $PID gone" >>"$B/floor-watch.log"
    else
      echo "$(now) below floor ($low) but pid $PID identity differs ($id); not stopping" >>"$B/floor-watch.log"
    fi
    exit 3
  fi
  sleep 60
done
echo "$(now) runner ended; floor never crossed" >>"$B/floor-watch.log"
