        bad=0
        for t in $TARGETS; do
            name=${t%%:*}
            if grep -q "^$name:" /vol/work/out/build-failures.txt 2>/dev/null; then echo "$name: NOT BUILT on this tree (its last result below is from an earlier tree)"; bad=1; fi
            # ⟨ruling 24⟩ The latest line for the target is a failed corpus reset: not run.
            case "$(grep "^$name " /vol/work/out/results.txt 2>/dev/null | tail -1)" in
                "$name corpus-reset-failed "*) echo "$name: NOT RUN: its corpus reset failed (results.txt corpus-reset-failed); not converged"; bad=1; continue ;;
            esac
            [ -f "/vol/work/out/$name.log" ] || { echo "$name: not run"; continue; }
            last=$(grep "^$name exit" /vol/work/out/results.txt | tail -1 || true)
            cov=$(grep -E "^#[0-9]+.*cov: " "/vol/work/out/$name.log" | tail -1 | sed -E "s/.*(cov: [0-9]+ ft: [0-9]+ corp: [^ ]+).*/\1/" || true)
            execs=$(grep "stat::number_of_executed_units" "/vol/work/out/$name.log" | tail -1 | awk "{print \$2}" || true)
            lastnew=$(grep -E "^#[0-9]+[[:space:]]+(NEW|REDUCE)" "/vol/work/out/$name.log" | tail -1 | awk "{print \$1}" || true)
            # Each extraction ends in "|| true": a log with no such line (a target stopped
            # before its first coverage line) must not end the report under pipefail.
            found=$(ls "/vol/work/artifacts/$name" 2>/dev/null | wc -l | tr -d " " || true)
            # Time counts per build (review M08-W1-R08(a)): runs of the current build, plus the
            # earlier runs /src/fuzz/accounting.txt declares equivalent to it (a line
            # "<build-id> <since-UTC> <reason>": unrecorded runs ending at or after that time).
            build=$(cut -d" " -f1 /vol/work/out/build-id 2>/dev/null || true)
            since=$(awk -v b="$build" "\$1 == b {print \$2}" /src/fuzz/accounting.txt 2>/dev/null | head -1)
            own=$(grep "^$name exit 0 .* build=$build\$" /vol/work/out/results.txt | sed -E "s/.*secs=([0-9]+).*/\\1/" | awk "{s+=\$1} END{print s+0}" || true)
            [ -n "$build" ] || own=0
            legacy=0
            if [ -n "$since" ]; then
                legacy=$(grep "^$name exit 0 " /vol/work/out/results.txt | grep -v " build=" | awk -v t="$since" "\$4 >= t" | sed -E "s/.*secs=([0-9]+).*/\\1/" | awk "{s+=\$1} END{print s+0}" || true)
            fi
            total=$((own + legacy))
            all=$(grep "^$name exit 0 " /vol/work/out/results.txt | sed -E "s/.*secs=([0-9]+).*/\\1/" | awk "{s+=\$1} END{print s+0}" || true)
            # Coverage (edges) when the last run had loaded its corpus, against its end: equal
            # means that run found no new coverage. The stopping rule is claimed only from a
            # last run of at least 1800 s with the two equal (ADR-0014 section 2.3).
            covinit=$(grep -E "^#[0-9]+[[:space:]]+INITED" "/vol/work/out/$name.log" | tail -1 | sed -E "s/.*cov: ([0-9]+).*/\\1/" || true)
            covend=$(grep -E "^#[0-9]+.*cov: " "/vol/work/out/$name.log" | tail -1 | sed -E "s/.*cov: ([0-9]+).*/\\1/" || true)
            # Features are recorded beside edges; the rule reads edges (ruled 2026-11-23).
            ftinit=$(grep -E "^#[0-9]+[[:space:]]+INITED" "/vol/work/out/$name.log" | tail -1 | sed -E "s/.* ft: ([0-9]+).*/\\1/" || true)
            ftend=$(grep -E "^#[0-9]+.*cov: " "/vol/work/out/$name.log" | tail -1 | sed -E "s/.* ft: ([0-9]+).*/\\1/" || true)
            newunits=$(grep "stat::new_units_added" "/vol/work/out/$name.log" | tail -1 | awk "{print \$2}" || true)
            lastsecs=$(echo "$last" | sed -E "s/.*secs=([0-9]+).*/\\1/")
            case "$lastsecs" in "" | *[!0-9]*) lastsecs=0 ;; esac
            rule="not met"
            if [ -n "$covinit" ] && [ "$covinit" = "$covend" ] && [ "${lastsecs:-0}" -ge 1800 ] && [ "${total:-0}" -ge 7200 ] && [ "$found" = 0 ]; then rule="met"; fi
            # The rule also needs the last run to be of the counted build.
            case "$last" in
                *" build=$build") ;;
                *" build="*) rule="not met" ;;
                *) echo "$last" | awk -v t="$since" "t == \"\" || \$4 < t {exit 1}" || rule="not met" ;;
            esac
            echo "$name: ${last#* } | counted ${total}s (this build ${own}s, declared earlier ${legacy}s; all runs ${all}s) | ${cov:-no coverage line} | execs ${execs:-?} | last new input at ${lastnew:-?} | last run cov ${covinit:-?} -> ${covend:-?}, ft ${ftinit:-?} -> ${ftend:-?}, new units ${newunits:-?} | findings $found | stopping rule: $rule"
            [ "$found" = 0 ] || bad=1
            case "$last" in *"exit 0 "*) ;; *) bad=1 ;; esac
        done
        [ ! -f /vol/work/out/fuzz-lock.sha256 ] || sed "s/^/fuzz lock sha256: /" /vol/work/out/fuzz-lock.sha256
        [ ! -f /vol/work/out/build-id ] || sed "s/^/build: /" /vol/work/out/build-id
        exit $bad
