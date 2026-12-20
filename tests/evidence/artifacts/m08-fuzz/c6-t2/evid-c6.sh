#!/usr/bin/env bash
# C5 fuzz evidence copy-out (read-only on the volume). Orchestrator-side driver, not part of the checkout.
set -u
B=$HOME/hm-m08-c6; R=$B/heimdall-t2; L=$B/logs
W=$B/records; OUT=$B/bundles/fuzz-c6t2-c5form
IMG=sha256:45b50376c03d24119174b5e29f43a20f6823b4c9b0304f0632846992930eb951; VOL=hm-m08-fuzz-c6t2
[ ! -e "$OUT" ] || { echo "exists: $OUT"; exit 2; }
mkdir -p "$OUT"
log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$B/evid-cmd.log"; }
# The report script, taken verbatim from the h4 run-campaign.sh `report)` case, and TARGETS from the same file.
awk '/^report\)$/{r=1;next} r&&/^    in_container none '"'"'$/{p=1;next} p&&/^    '"'"'$/{exit} p' "$R/fuzz/run-campaign.sh" >"$B/report-script.sh"
eval "$(sed -n '/^TARGETS="/,/"$/p' "$R/fuzz/run-campaign.sh")"
log "report script extracted: $(wc -l <"$B/report-script.sh") lines, sha256 $(sha256sum "$B/report-script.sh" | cut -c1-64); run-campaign.sh sha256 $(sha256sum "$R/fuzz/run-campaign.sh" | cut -c1-64)"
# 1. report: the script's own report logic, in a container with the volume read-only (in_container would mount it rw).
n1=hm-m08-fuzz-c6t2-evid-report
log "start container $n1"
nice -n 10 docker run --rm --name $n1 --network none --cpus 1 --memory 1g --pids-limit 256 \
  -v "$R":/src:ro -v $VOL:/vol:ro -v "$B/report-script.sh":/report.sh:ro -e TARGETS="$TARGETS" \
  $IMG bash -euo pipefail /report.sh campaign >"$OUT/report.txt" 2>"$B/report.stderr"
c=$?; log "end container $n1 exit=$c (report stdout -> report.txt, stderr $(wc -c <"$B/report.stderr") bytes)"
# 2-6: one extraction container, volume read-only, output to a bind mount of $OUT.
n2=hm-m08-fuzz-c6t2-evid-extract
log "start container $n2"
nice -n 10 docker run --rm --name $n2 --network none --cpus 1 --memory 1g --pids-limit 256 \
  -v $VOL:/vol:ro -v "$OUT":/out -e TARGETS="$TARGETS" $IMG bash -euo pipefail -c '
  cp /vol/work/out/results.txt /vol/work/out/build-id /vol/work/out/fuzz-lock.sha256 /out/
  : >/out/artifacts-count.txt; : >/out/corpus-digests.txt; : >/out/corpus-meta.txt
  for t in $TARGETS; do n=${t%%:*}
    a=$(find /vol/work/artifacts/$n -type f 2>/dev/null | wc -l); echo "$n $a" >>/out/artifacts-count.txt
    f=/vol/work/out/$n.log
    { grep -aE "^#[0-9]+[[:space:]]+INITED" $f | tail -1
      grep -aE "^#[0-9]+.*cov: " $f | tail -3
      grep -aE "^Done [0-9]+ runs" $f | tail -1
      grep -aE "^stat::" $f | tail -5; } | sed "s#/vol#<volume>#g" >/out/$n.closing-extract.txt || true
    d=/vol/work/corpus/$n
    nf=$(find $d -maxdepth 1 -type f | wc -l); nb=$(find $d -maxdepth 1 -type f -printf "%s\n" | awk "{s+=\$1} END{print s+0}")
    sub=$(find $d -mindepth 1 -type d | wc -l)
    m=$(cd $d && find . -maxdepth 1 -type f -printf "%f\0" | xargs -0 -r sha256sum | LC_ALL=C sort | sha256sum | cut -c1-64)
    echo "$n files $nf bytes $nb manifest $m" >>/out/corpus-digests.txt
    [ "$sub" = 0 ] || echo "$n: $sub subdirectories under work/corpus/$n (not in the manifest)" >>/out/corpus-layout-notes.txt
    printf "%s %s\n" "$n" "$(cat /vol/work/corpus-meta/$n 2>/dev/null || echo MISSING)" >>/out/corpus-meta.txt
  done'
c=$?; log "end container $n2 exit=$c"
# 7. byte copies from staging
cp "$L/fuzz-campaign.log" "$OUT/fuzz-campaign-phase1.log"
cp "$L/fuzz-run1800.log" "$OUT/fuzz-campaign-phase2.log"
cp "$L/chain.log" "$OUT/chain.log"
cp "$L/guard.log" "$OUT/guard.log"
cp "$L/guard-soak.log" "$OUT/guard-soak.log"
grep -E "fuzz" "$W/objects.txt" >"$OUT/objects-fuzz-lines.txt"
log "byte copies done"
