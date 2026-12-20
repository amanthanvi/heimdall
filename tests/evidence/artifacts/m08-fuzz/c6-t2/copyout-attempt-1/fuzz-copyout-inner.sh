# C6-T2 fuzz copy-out, inside one --rm --network none container; volume at /vol (:ro), repo at /src (:ro), /out = bundles/fuzz-c6t2.
# 1) report.txt: C5's verbatim report script (report-case-text.sh, sha256 6592f04c...; byte-equal to H's run-campaign.sh lines 467-521).
# 2) extracts in C5's formats: results.txt, build-id, fuzz-lock.sha256 (copies); artifacts-count.txt (file COUNT per target, no content
#    opened); corpus-meta.txt (each work/corpus-meta/<target> stamp); corpus-digests.txt (files, bytes, and manifest = sha256 of the
#    LC_ALL=C-sorted `sha256sum` listing of the corpus directory); <target>.closing-extract.txt (from work/out/<target>.log: last INITED,
#    last 3 coverage lines, Done line, stat:: lines); history-count.txt.
set -u
cd /out
bash -euo pipefail /src/tests/evidence/artifacts/m08-fuzz/c5-h4/report-case-text.sh >report.txt 2>report.err; echo "report_exit=$?" >report.exit
cp /vol/work/out/results.txt /vol/work/out/build-id /vol/work/out/fuzz-lock.sha256 /out/
: >artifacts-count.txt; : >corpus-meta.txt; : >corpus-digests.txt
for t in $TARGETS; do n=${t%%:*}
  a=/vol/work/artifacts/$n; c=0; [ -d "$a" ] && c=$(find "$a" -type f | wc -l); echo "$n $c" >>artifacts-count.txt
  echo "$n $(cat /vol/work/corpus-meta/$n 2>/dev/null || echo no-stamp)" >>corpus-meta.txt
  d=/vol/work/corpus/$n
  if [ -d "$d" ]; then
    f=$(find "$d" -type f | wc -l); b=$(find "$d" -type f -printf '%s\n' | awk '{s+=$1} END{print s+0}')
    m=$(cd "$d" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
    echo "$n files $f bytes $b manifest $m" >>corpus-digests.txt
  else echo "$n no-corpus-dir" >>corpus-digests.txt; fi
  l=/vol/work/out/$n.log
  { grep -E '^#[0-9]+[[:space:]]+INITED' "$l" | tail -1; grep -E '^#[0-9]+.*cov: ' "$l" | tail -3; grep -E '^Done [0-9]+ runs' "$l" | tail -1; grep -E '^stat::' "$l"; } >"$n.closing-extract.txt" 2>/dev/null
done
ls /vol/work/out/history | wc -l >history-count.txt
chown -R "$HOST_UID:$HOST_GID" /out
