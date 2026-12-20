#!/bin/sh
# op.sh <label> <operate.py args...>: run operate.py, keep its exit and log, and record memory free.
cd /Users/Shared/hm-a32-t89ac7ffc || exit 9
label=$1; shift
run=runs/antigravity
mem() { memory_pressure -Q | sed -n 's/^System-wide memory free percentage: \([0-9]*\)%$/\1/p'; }
m0=$(mem)
python3 -B world/operate.py "$run" "$@" >"$run/$label.log" 2>&1
rc=$?
printf '%s\n' "$rc" >"$run/$label.exit"
m1=$(mem)
printf '%s %s exit %s (memory free before %s%%, after %s%%)\n' "$(python3 -c "import datetime;print(datetime.datetime.now(datetime.UTC).isoformat(timespec=\"milliseconds\"))")" "$label" "$rc" "$m0" "$m1" | tee -a operator-ag/lane.log
cat "$run/$label.log"
exit $rc
