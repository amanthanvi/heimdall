#!/usr/bin/env bash
# The devbox C3 row: the batches of /tmp/hm-w1-gate/m08-linux-batches.txt (tests/native/m06/linux-batches.txt plus b14-b15 for the 13 targets added after it) through tests/native/m06/run-linux.sh, as
# run-linux-batches.sh runs them (same plan coverage check, same per-batch command, same commands-log lines),
# plus the orchestrator's devbox rules: a 4 GiB stop line before each batch (the tool's floor, raised), a 1.2 GiB
# stage cap, and a stop when a batch's end free space is more than 0.2 GiB below its start.
set -u
R=$HOME/.cache/hm-lead/rc/c3-e2349a2c/devbox
repo=<home>/.t3/worktrees/heimdall/m08-rc-arch
host=devbox floor=4194304 cap=1258291 leak=209715
cd "$repo" || exit 2
[ "$(git rev-parse HEAD)" = e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39 ] && [ -z "$(git status --porcelain)" ] || { echo bad-tree >"$R/run.exit"; exit 2; }
# shellcheck source=/dev/null
. tests/native/m02/lib.sh
log=$R/linux-batches.txt
# Resume (v2, 2026-12-01): a batch whose run-linux.sh line in the log is `exit 0` is not run again; the log is appended to.
plan=$(mktemp -d); trap 'rm -rf "$plan"' EXIT
export CARGO_BUILD_JOBS=4 TMPDIR=/tmp
freekb() { ssh -n -o BatchMode=yes -o ConnectTimeout=20 "$host" 'df -Pk "$HOME" | awk "NR == 2 { print \$4 }"' 2>/dev/null; }
# 1. The plan and the list's coverage (as run-linux-batches.sh step 1).
/tmp/hm-tools/heavy-gate.sh env HM_BUILD_ONLY=1 bash tests/native/m06/run-linux.sh "$plan/out" </dev/null >"$R/plan-build.log" 2>&1
rc=$?; [ "$rc" = 0 ] || [ "$rc" = 6 ] || { echo "plan-$rc" >"$R/run.exit"; exit "$rc"; }
cp -p "$plan/out/build.txt" "$R/plan-build.txt"
sed -n 's/^\([A-Za-z0-9_-]*\) sha256: [0-9a-f]\{64\}$/\1/p' "$plan/out/build.txt" | LC_ALL=C sort -u >"$plan/planned"
grep -v "^\s*#" /tmp/hm-w1-gate/m08-linux-batches.txt | grep -v '^\s*$' | sed 's/#.*//' >"$plan/batches"
cut -d' ' -f2- "$plan/batches" | tr ' ' '\n' | grep -v '^$' | LC_ALL=C sort >"$plan/listed"
[ -z "$(uniq -d "$plan/listed")" ] || { echo dup >"$R/run.exit"; exit 2; }
if [ -n "$(LC_ALL=C comm -3 "$plan/planned" "$plan/listed")" ]; then
  LC_ALL=C comm -3 "$plan/planned" "$plan/listed" >"$R/coverage-mismatch.txt"; echo coverage >"$R/run.exit"; exit 2
fi
echo "plan: $(wc -l <"$plan/planned" | tr -d ' ') targets in $(wc -l <"$plan/batches" | tr -d ' ') batches" >>"$R/run.info"
# 2. The batches.
touch "$log"; echo "resume $(date -u +%FT%TZ): list v2" >>"$R/run.info"; first_bad=0; saw6=0; ran=()
while read -r -u 3 label targets; do
  if grep -q "^exit 0: HM_ONLY=<the [0-9]* targets of batch $label> " "$log"; then ran+=("$label"); continue; fi
  free=$(freekb); case "$free" in '' | *[!0-9]*) free="" ;; esac
  if [ -z "$free" ]; then m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME before batch $label (free space unreadable)" 4; first_bad=4; break; fi
  if [ "$free" -lt "$floor" ]; then m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME before batch $label: ${free} KiB free, below the ${floor} KiB floor (blocked)" 3; first_bad=3; break; fi
  m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME before batch $label: ${free} KiB free (floor ${floor} KiB)" 0
  HM_ONLY="$targets" HM_STAGE_MAX_KB="$cap" /tmp/hm-tools/heavy-gate.sh bash tests/native/m06/run-linux.sh "$R/linux-$label" "$host" </dev/null >"$R/$label.log" 2>&1
  rc=$?
  n=$(echo "$targets" | wc -w | tr -d ' ')
  m02_record "$log" "HM_ONLY=<the $n targets of batch $label> HM_STAGE_MAX_KB=$cap tests/native/m06/run-linux.sh <artifacts_root>/linux-$label <linuxhost>" "$rc"
  ran+=("$label")
  end=$(freekb); case "$end" in '' | *[!0-9]*) end="" ;; esac
  if [ -z "$end" ] || [ $((free - end)) -gt "$leak" ]; then
    m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME after batch $label: ${end:-unreadable} KiB free, more than ${leak} KiB below its start (stop)" 8
    [ "$first_bad" != 0 ] || first_bad=8; break
  fi
  m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME after batch $label: ${end} KiB free (start ${free} KiB)" 0
  case "$rc" in 0) ;; 6) saw6=1 ;; 3 | 4 | 7) [ "$first_bad" != 0 ] || first_bad=$rc; break ;; *) [ "$first_bad" != 0 ] || first_bad=$rc ;; esac
done 3<"$plan/batches"
printf '%s\n' "${ran[@]}" >"$R/ran.txt"
if [ "$first_bad" != 0 ]; then echo "$first_bad" >"$R/run.exit"; elif [ "$saw6" = 1 ]; then echo 6 >"$R/run.exit"; else echo 0 >"$R/run.exit"; fi
