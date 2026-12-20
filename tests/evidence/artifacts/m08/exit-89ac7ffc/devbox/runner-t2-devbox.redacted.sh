#!/usr/bin/env bash
# The devbox (Linux x86-64) C6 T2 row (ruling 87; B3) at 89ac7ffc23052fd560471ab88340e43fc613a676: C5 runner (rc/c5-dabfefa3), 3 GB floor.
# Entry point: tests/native/m08/run-linux.sh (the M02 harness over the M08 case index, iroh feature),
# which tests/native/m08/README.md names for the devbox row. Batching as run-linux-batches.sh and the
# C3 runner: plan coverage check, per-batch HM_ONLY=<batch> HM_STAGE_MAX_KB=1258291, a 4 GiB stop line
# before each batch, a df after each batch (stop when the end is > 0.2 GiB below its start), resume
# (a batch whose line reads exit 0 is not run again). Plus the Mac admission rule (5-min load <= 36),
# orphan checks before and after every batch.
# Usage: runner.sh plan | c3 | batches | install | crosshost | all
set -u
A=$HOME/.cache/hm-lead/c6/t2block/devbox
repo=$HOME/.t3/worktrees/heimdall/<the lead worktree, at T2>
T=89ac7ffc23052fd560471ab88340e43fc613a676
host=devbox floor=3145728 cap=1258291 leak=209715
HG=$HOME/.cache/hm-orchestrator/tools/heavy-gate.sh
cd "$repo" || exit 2
[ "$(git rev-parse HEAD)" = "$T" ] && [ -z "$(git status --porcelain)" ] || { echo "bad-tree $(date -u +%FT%TZ)" >>"$A/run.info"; exit 2; }
# shellcheck source=/dev/null
. tests/native/m02/lib.sh
export CARGO_BUILD_JOBS=4 TMPDIR=/tmp
now() { date -u +%FT%TZ; }
rssh() { ssh -n -o BatchMode=yes -o ConnectTimeout=20 "$host" "$@"; }
freekb() { rssh 'df -Pk "$HOME" | awk "NR == 2 { print \$4 }"' 2>/dev/null; }
load5() { sysctl -n vm.loadavg | awk '{print $3}'; }

wait_gate() { echo "$(now) no gate dependency at T2 (ruling 87)" >>"$A/admission.log"; }
admit() { # admit LABEL: wait until the Mac's 5-min load <= 36
  local w=0 l
  while :; do
    l=$(load5)
    awk -v l="$l" 'BEGIN { exit !(l <= 36) }' && break
    echo "$(now) $1: 5-min load $l > 36, waiting" >>"$A/admission.log"
    sleep 60; w=$((w + 60))
  done
  echo "$(now) $1: admitted at 5-min load $l (waited ${w}s)" >>"$A/admission.log"
}

orphans() { # orphans LABEL
  {
    echo "== $(now) orphan check: $1"
    rssh 'set -u
      n=0
      ps -u "$(id -u)" -o pid=,lstart=,comm= | while read -r pid d1 d2 d3 d4 d5 comm; do
        case "$comm" in heimdall*|hm-*) ;; *) continue ;; esac
        cwd=$(readlink "/proc/$pid/cwd" 2>/dev/null || echo "?")
        m=no; case "$cwd" in "$HOME"/hm-m0[0-9]-*) m=yes ;; esac
        del=no; case "$cwd" in *" (deleted)") del=yes ;; esac
        if [ "$m" = yes ] && [ "$del" = no ]; then d=${cwd#"$HOME"/}; d=${d%%/*}; [ -d "$HOME/$d" ] || del=yes; fi
        echo "proc pid=$pid start=\"$d1 $d2 $d3 $d4 $d5\" exe=$comm cwd-in-hm-scratch=$m scratch-deleted=$del"
        if [ "$m" = yes ] && [ "$del" = yes ]; then
          kill "$pid" 2>/dev/null; sleep 2
          if kill -0 "$pid" 2>/dev/null; then echo "stopped pid=$pid: still present after TERM"; else echo "stopped pid=$pid: gone"; fi
        fi
      done
      echo "matching-processes-listed-above (none listed = 0)"
      echo "hm-m0*-scratch-dirs=$(ls -d "$HOME"/hm-m0*-* 2>/dev/null | wc -l)"' 2>&1
    echo "ssh exit $?"
  } >>"$A/orphans.log"
}

batch() { # batch DIR LABEL "TARGETS" [EXTRA_REMOTE]: one run-linux.sh batch with the floors; returns rc
  local dir=$1 label=$2 targets=$3 extra=${4:-} log=$1/linux-batches.txt free end rc n
  free=$(freekb); case "$free" in '' | *[!0-9]*) free="" ;; esac
  if [ -z "$free" ]; then m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME before batch $label (free space unreadable)" 4; return 4; fi
  if [ "$free" -lt "$floor" ]; then m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME before batch $label: ${free} KiB free, below the ${floor} KiB floor (blocked)" 3; return 3; fi
  m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME before batch $label: ${free} KiB free (floor ${floor} KiB)" 0
  admit "$label"
  echo "$(now) $label start (load5 $(load5))" >>"$A/timing.log"
  HM_EXTRA_REMOTE="$extra" HM_ONLY="$targets" HM_STAGE_MAX_KB="$cap" "$HG" bash tests/native/m08/run-linux.sh "$dir/linux-$label" "$host" </dev/null >"$dir/$label.log" 2>&1
  rc=$?
  echo "$(now) $label end exit $rc (load5 $(load5))" >>"$A/timing.log"
  n=$(echo "$targets" | wc -w | tr -d ' ')
  m02_record "$log" "HM_ONLY=<the $n targets of batch $label>${extra:+ HM_EXTRA_REMOTE=<umask 002>} HM_STAGE_MAX_KB=$cap tests/native/m08/run-linux.sh <artifacts_root>/linux-$label <linuxhost>" "$rc"
  end=$(freekb); case "$end" in '' | *[!0-9]*) end="" ;; esac
  orphans "after $label"
  if [ -z "$end" ] || [ $((free - end)) -gt "$leak" ]; then
    m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME after batch $label: ${end:-unreadable} KiB free, more than ${leak} KiB below its start ${free} (stop)" 8
    return 8
  fi
  m02_record "$log" "ssh -n <linuxhost> df -Pk \$HOME after batch $label: ${end} KiB free (start ${free} KiB)" 0
  return "$rc"
}

do_plan() {
  mkdir -p "$A/batches"; local p=$A/batches/plan
  rm -rf "$p"; mkdir -p "$p"
  admit plan
  "$HG" env HM_BUILD_ONLY=1 bash tests/native/m08/run-linux.sh "$p/out" </dev/null >"$p/plan-build.log" 2>&1
  local rc=$?; echo "plan build exit $rc" >"$p/plan.exit"
  [ "$rc" = 0 ] || [ "$rc" = 6 ] || return "$rc"
  sed -n 's/^\([A-Za-z0-9_-]*\) sha256: [0-9a-f]\{64\}$/\1/p' "$p/out/build.txt" | LC_ALL=C sort -u >"$p/planned"
  [ -f "$A/batches/m08-linux-batches.txt" ] || cp tests/native/m08/linux-batches.txt "$A/batches/m08-linux-batches.txt"
  grep -v '^\s*#' "$A/batches/m08-linux-batches.txt" | grep -v '^\s*$' | sed 's/#.*//' >"$p/batches"
  cut -d' ' -f2- "$p/batches" | tr ' ' '\n' | grep -v '^$' | LC_ALL=C sort >"$p/listed"
  uniq -d "$p/listed" >"$p/dup"
  LC_ALL=C comm -3 "$p/planned" "$p/listed" >"$p/coverage-mismatch.txt"
  echo "plan: $(wc -l <"$p/planned" | tr -d ' ') targets, $(wc -l <"$p/batches" | tr -d ' ') batches; dup $(wc -l <"$p/dup" | tr -d ' '); mismatch $(wc -l <"$p/coverage-mismatch.txt" | tr -d ' ')" | tee -a "$A/run.info"
  [ -s "$p/dup" ] || [ -s "$p/coverage-mismatch.txt" ] && return 2
  return 0
}

do_c3() {
  local d=$A/c3-failures; mkdir -p "$d"
  printf '%s\n' 'hm_extra_facts() { umask 002; echo "umask=$(umask)"; }' >"$d/umask002-remote.sh"
  local t rc
  for t in adversarial_alias_collision integration_testkit_m03; do
    if grep -q "^exit 0: HM_ONLY=<the 1 targets of batch $t>" "$d/linux-batches.txt" 2>/dev/null; then continue; fi
    batch "$d" "$t" "$t" "$d/umask002-remote.sh"; rc=$?
    echo "c3 $t exit $rc" >>"$A/run.info"
    case "$rc" in 3 | 8) return "$rc" ;; esac
  done
  return 0
}

do_batches() {
  local d=$A/batches first_bad=0 rc
  do_plan || { echo "batches: plan/coverage failed" >>"$A/run.info"; return 2; }
  while read -r -u 3 label targets; do
    if grep -q "^exit 0: HM_ONLY=<the [0-9]* targets of batch $label> " "$d/linux-batches.txt" 2>/dev/null; then continue; fi
    batch "$d" "$label" "$targets"; rc=$?
    echo "batch $label exit $rc" >>"$A/run.info"
    case "$rc" in 0) ;; 3 | 4 | 7 | 8) [ "$first_bad" != 0 ] || first_bad=$rc; break ;; *) [ "$first_bad" != 0 ] || first_bad=$rc ;; esac
  done 3<"$d/plan/batches"
  echo "batches exit $first_bad" >>"$A/run.info"
  return 0
}

do_install() {
  local d=$A/install; mkdir -p "$d"
  local name; name="hm-m08-inst-$(m02_random_hex 6)"
  {
    echo "== $(now) install self-test, scratch ~/hm-m08-inst-<random>"
    rssh "mkdir -m 700 -- \"\$HOME/$name\"" && echo "mkdir exit 0"
    tar -cf - tests/native/m08/lifecycle/install-selftest.sh tools/packaging/install.sh | ssh -o BatchMode=yes "$host" "mkdir -p \"\$HOME/$name/repo\" && tar -xf - -C \"\$HOME/$name/repo\""
    echo "copy exit $?"
  } >>"$d/install.log" 2>&1
  ssh -o BatchMode=yes -o ConnectTimeout=20 "$host" "bash -s -- \"\$HOME/$name\"" >"$d/install.raw" 2>&1 <<'REMOTE'
set -u
S=$1
cd "$S" || exit 1
echo "fact os=$(uname -sr)"
echo "fact bin-sh=$(readlink -f /bin/sh)"
echo "fact dash=$(command -v dash || echo absent)"
echo "fact getent=$(command -v getent || echo absent)"
getent group "$(id -g)" >/dev/null 2>&1; echo "fact getent-group-own-gid-rc=$?"
getent passwd 2>/dev/null | awk -F: -v u="$(id -un)" '$1 == u { f = 1 } END { exit !f }'; echo "fact getent-passwd-lists-own-account-rc=$?"
echo "fact default-TMPDIR=${TMPDIR-unset}"
echo "fact getfacl=$(command -v getfacl || echo absent) setfacl=$(command -v setfacl || echo absent)"
mkdir -p "$S/aclprobe" && : >"$S/aclprobe/f"
setfacl -m "u:$(id -un):rwx" "$S/aclprobe/f"; echo "fact setfacl-rc=$?"
echo "fact ls-mode-after-setfacl=$(ls -l "$S/aclprobe/f" | cut -d' ' -f1)"
echo "fact getfacl-has-named-user-entry=$(getfacl -p "$S/aclprobe/f" 2>/dev/null | grep -c "^user:$(id -un):")"
echo "fact scratch-fs=$(stat -f -c %T "$S")"
echo "fact tmp-fs=$(stat -f -c %T /tmp)"
mkdir "$S/dashbin" && ln -s "$(command -v dash)" "$S/dashbin/sh"
for shv in sh dash; do
  for tv in default tmp; do
    echo "=== run shell=$shv TMPDIR=$tv"
    p=$PATH; [ "$shv" = dash ] && p=$S/dashbin:$PATH
    echo "sh-resolves-to=$(PATH=$p command -v sh) -> $(readlink -f "$(PATH=$p command -v sh)")"
    if [ "$tv" = tmp ]; then
      PATH=$p TMPDIR=/tmp bash "$S/repo/tests/native/m08/lifecycle/install-selftest.sh" 2>&1
    else
      (unset TMPDIR; PATH=$p bash "$S/repo/tests/native/m08/lifecycle/install-selftest.sh") 2>&1
    fi
    echo "=== exit $?"
  done
done
REMOTE
  echo "remote exit $?" >>"$d/install.log"
  { rssh "rm -rf -- \"\$HOME/$name\" && test ! -e \"\$HOME/$name\""; echo "scratch removal exit $?"; } >>"$d/install.log" 2>&1
  # Redaction: the remote home, account and host names.
  local rh ru rn
  rh=$(rssh 'echo "$HOME"'); ru=$(rssh 'id -un'); rn=$(rssh 'hostname')
  m02_redact "$d/install.raw" "$d/install.txt" "$rh" "<home>" "$ru" "<user>" --word "$rn" "<linuxhost>" --word "$host" "<linuxhost>"
  sed -i.bak -E 's/hm-m08-inst-[0-9a-f]{12}/hm-m08-inst-<random>/g; s/hm-install-(selftest|sticky)\.[A-Za-z0-9]{6}/hm-install-\1.<rand>/g' "$d/install.txt" && rm -f "$d/install.txt.bak"
  rm -f "$d/install.raw"
  grep -E '^=== |install-selftest:|^FAIL|^skip' "$d/install.txt" >>"$d/install.log"
}

do_crosshost() {
  local d=$A/crosshost; mkdir -p "$d"
  local free; free=$(freekb)
  echo "$(now) runner free before crosshost: ${free} KiB ($(awk -v k="$free" 'BEGIN{printf "%.2f", k/1048576}') GiB; the harness needs int GiB >= 5)" >>"$d/run.info"
  admit crosshost
  "$HG" bash tests/native/m06/run-crosshost.sh "$d/out" "$host" </dev/null >"$d/run.log" 2>&1
  echo "crosshost exit $? $(now)" >>"$d/run.info"
  echo "$(now) runner free after crosshost: $(freekb) KiB" >>"$d/run.info"
}

case "${1:-}" in
  plan) wait_gate; do_plan ;;
  c3) wait_gate; orphans "before c3"; do_c3 ;;
  batches) wait_gate; do_batches ;;
  install) do_install ;;
  crosshost) wait_gate; do_crosshost ;;
  all)
    wait_gate
    orphans "before first batch"
    do_c3; r=$?
    if [ "$r" = 3 ] || [ "$r" = 8 ]; then echo "all: stopped after c3 ($r)" >>"$A/run.info"; else
      do_batches
      do_install
      orphans "before crosshost"
      do_crosshost
    fi
    orphans "end"
    echo "end $(now) head $(git rev-parse HEAD) dirty $(git status --porcelain | wc -l | tr -d ' ')" >>"$A/run.info"
    ;;
  *) echo "usage" >&2; exit 2 ;;
esac
