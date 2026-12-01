#!/usr/bin/env bash
# Targeted devbox rerun (M08 C4+): integration_testkit_m03 and adversarial_alias_collision at the m08/rc head
# (.rs/Cargo inputs equal ce7fa7f9's), through tests/native/m06/run-linux.sh as the C3 linux-r1 rerun, with the
# 4 GiB stop line, the 1.2 GiB stage cap and the df check after. Product digests must equal C3's linux-r1 ones.
set -u
R=$HOME/.cache/hm-lead/rc/c4/devbox-r2; C3R=$HOME/.cache/hm-lead/rc/c3-e2349a2c/devbox/linux-r1
repo=<home>/.t3/worktrees/heimdall/m08-w21; host=devbox floor=4194304 cap=1258291 leak=209715
cd "$repo" || exit 2
[ -z "$(git status --porcelain)" ] || { echo dirty >"$R/run.exit"; exit 2; }
[ -z "$(git diff --name-only ce7fa7f9 HEAD -- '*.rs' '**/Cargo.toml' Cargo.lock fuzz/Cargo.lock)" ] || { echo inputs-differ >"$R/run.exit"; exit 2; }
echo "head $(git rev-parse HEAD)" >"$R/run.info"
freekb() { ssh -n -o BatchMode=yes -o ConnectTimeout=20 "$host" 'df -Pk "$HOME" | awk "NR == 2 { print \$4 }"' 2>/dev/null; }
export CARGO_BUILD_JOBS=4 TMPDIR=/tmp
free=$(freekb); echo "ssh start $(date -u +%FT%TZ); free before ${free} KiB (floor $floor)" >>"$R/run.info"
case "$free" in ''|*[!0-9]*) echo 4 >"$R/run.exit"; exit 4 ;; esac
[ "$free" -ge "$floor" ] || { echo 3 >"$R/run.exit"; exit 3; }
HM_ONLY="integration_testkit_m03 adversarial_alias_collision" HM_STAGE_MAX_KB="$cap" /tmp/hm-tools/heavy-gate.sh bash tests/native/m06/run-linux.sh "$R/linux-r2" "$host" </dev/null >"$R/r2.log" 2>&1
rc=$?
end=$(freekb); echo "run-linux.sh exit $rc; free after ${end} KiB; ssh end $(date -u +%FT%TZ)" >>"$R/run.info"
for p in 'heimdall (CLI' 'heimdall (iroh' 'hm-fixture-hook' 'hm-pinned-ssh'; do
  a=$(grep -F "$p" "$C3R/build.txt" | grep -o '[0-9a-f]\{64\}'); b=$(grep -F "$p" "$R/linux-r2/build.txt" 2>/dev/null | grep -o '[0-9a-f]\{64\}')
  echo "digest $p: C3 ${a:0:16} r2 ${b:0:16} $([ -n "$a" ] && [ "$a" = "$b" ] && echo equal || echo DIFFERS)" >>"$R/run.info"
done
if [ -z "$end" ] || [ $((free - end)) -gt "$leak" ]; then echo 8 >"$R/run.exit"; else echo "$rc" >"$R/run.exit"; fi
