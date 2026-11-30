#!/usr/bin/env bash
# M08-U8: self-test of the M08 evidence harness. Reaches no host, builds nothing and starts no
# process but python3, bash and the read-only `cargo metadata --no-deps` that --check-sources
# runs. The "M02 script" the wrapper reaches is a stub, and every log is synthetic. Everything
# lives under one mktemp directory, removed on exit, pass or fail. No record is written into
# tests/evidence/.
#
# Checks:
#   m08_generator_*   selftest_synthetic.py: reuse by reference, the index checks, linked rows,
#                     labelled exit rows and accounts over a full synthetic run, the exit
#                     record's claim audit and its gate, and the claim audit's own checks
#   m08_index_*       m08-evidence.py --check-sources over the committed case index: every
#                     reference expands, every exact test name has a `fn` in the sources, every
#                     target is a workspace test target or a scenario
#   m08_audit_*       claim_audit.py --self-test (the splitter, the ledger table) and --check over
#                     the committed audit, documents and gate ledger (structure; no build)
#   m08_steps_*       steps-to-log.py --self-test
#   m08_a33_*         tests/native/m08/a33/selftest.sh (A33H's artifact scan, defaults audit and
#                     journey hooks over synthetic inputs; no executable, container or network)
#   m08_wrapper_*     refresh-inventory.sh refuses while the M02 script has the jq filter that
#                     errors (hand-off 5), and otherwise reaches it with the M08 generator, the
#                     harness directory, HM_FEATURE=iroh and HM_FEATURE_UNIT, passing
#                     HM_SKIP_TARGETS through; run-macos.sh and run-linux.sh reach the M02
#                     harnesses with the M08 harness directory and the iroh feature
# Prints one line per check and `m08-selftest: N passed, M failed`; exit 0 only when every check
# passed.

# The checks run their predicates through `bash -c` with single-quoted bodies on purpose.
# shellcheck disable=SC2016
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
T=$(mktemp -d /tmp/hm-m08-st.XXXXXX) || exit 2
T=$(cd "$T" && pwd -P)
trap 'rm -rf "$T"' EXIT
passes=0
fails=0
check() {
    local name=$1
    shift
    if "$@"; then
        echo "ok   $name"
        passes=$((passes + 1))
    else
        echo "FAIL $name"
        fails=$((fails + 1))
    fi
}

# --- the generator over synthetic inputs --------------------------------------------------------

PYTHONDONTWRITEBYTECODE=1 python3 -I "$here/selftest_synthetic.py" >"$T/gen.out" 2>&1
gen_rc=$?
gen_n=$(sed -n 's/^Ran \([0-9]*\) tests.*/\1/p' "$T/gen.out" | tail -1)
check "m08_generator_dry_runs_over_synthetic_inputs (${gen_n:-0} tests: reuse, index checks, linked rows, labels, accounts, the audit gate, the audit's checks)" \
    bash -c '[ "$1" = 0 ] && grep -q "^OK$" "$2"' _ "$gen_rc" "$T/gen.out"
[ "$gen_rc" = 0 ] || grep -E '^(FAIL|ERROR):' "$T/gen.out" | head -20

# --- the committed index, audit and step tool ---------------------------------------------------

(cd "$root" && PYTHONDONTWRITEBYTECODE=1 python3 -I -B "$here/m08-evidence.py" --config tests/native/m08/runs.json --check-sources) >"$T/src.out" 2>&1
check "m08_index_check_sources_accepts_the_committed_case_index" \
    bash -c '[ "$1" = 0 ] && grep -q "^--check-sources: 0 problem(s)$" "$2"' _ "$?" "$T/src.out"
(cd "$root" && PYTHONDONTWRITEBYTECODE=1 python3 -I -B "$here/claim_audit.py" --self-test) >"$T/audit-st.out" 2>&1
check "m08_audit_self_test" bash -c '[ "$1" = 0 ] && ! grep -q "^FAIL" "$2"' _ "$?" "$T/audit-st.out"
(cd "$root" && PYTHONDONTWRITEBYTECODE=1 python3 -I -B "$here/claim_audit.py" --check) >"$T/audit.out" 2>&1
check "m08_audit_check_accepts_the_committed_audit_documents_and_ledger" \
    bash -c '[ "$1" = 0 ] && grep -q "; 0 problem(s)$" "$2"' _ "$?" "$T/audit.out"
[ -s "$T/audit.out" ] && grep -E '^claim audit: ' "$T/audit.out" | grep -v '; 0 problem(s)$' | head -10
(cd "$root" && PYTHONDONTWRITEBYTECODE=1 python3 -I -B "$here/steps-to-log.py" --self-test) >"$T/steps.out" 2>&1
check "m08_steps_self_test" bash -c '[ "$1" = 0 ] && ! grep -q "^FAIL" "$2"' _ "$?" "$T/steps.out"

# --- A33H's harnesses ------------------------------------------------------------------------

bash "$here/a33/selftest.sh" >"$T/a33.out" 2>&1 </dev/null
a33_rc=$?
a33_line=$(grep '^a33-selftest.sh: ' "$T/a33.out" | tail -1)
check "m08_a33_selftest (${a33_line#a33-selftest.sh: })" \
    bash -c '[ "$1" = 0 ] && grep -qE "^a33-selftest.sh: [0-9]+ passed, 0 failed$" "$2"' _ "$a33_rc" "$T/a33.out"
[ "$a33_rc" = 0 ] || grep -E '^FAIL' "$T/a33.out" | head -10

# --- the wrapper -------------------------------------------------------------------------------

W="$T/wrap"
mkdir -p "$W/m02" "$W/m08"
cp "$here/refresh-inventory.sh" "$W/m08/refresh-inventory.sh"
stub() {
    cat >"$W/m02/refresh-inventory.sh" <<EOF
#!/usr/bin/env bash
# Stub of the M02 script: prints the settings the M08 wrapper gave it.
# The filter line under test:
$1
EOF
    cat >>"$W/m02/refresh-inventory.sh" <<'EOF'
{
    echo "script=$(basename "$0")"
    echo "args=$*"
    echo "HM_HARNESS_DIR=${HM_HARNESS_DIR:-unset}"
    echo "HM_EVIDENCE=${HM_EVIDENCE:-unset}"
    echo "HM_FEATURE=${HM_FEATURE:-unset}"
    echo "HM_FEATURE_UNIT=${HM_FEATURE_UNIT:-unset}"
    echo "HM_SKIP_TARGETS=${HM_SKIP_TARGETS:-unset}"
} >"$HM_ST_OUT"
EOF
}
stub '#   and (($units | split(",")) | index(.target.name)) != null)) | not)'
HM_ST_OUT="$W/out" bash "$W/m08/refresh-inventory.sh" >"$W/log" 2>&1
check "m08_wrapper_refuses_while_the_m02_jq_filter_errors" \
    bash -c '[ "$1" = 2 ] && [ ! -e "$2/out" ] && grep -q "hand-off 5" "$2/log"' _ "$?" "$W"
stub '#   and (.target.name as $n | ($units | split(",")) | index($n)) != null)) | not)'
HM_FEATURE=other HM_ST_OUT="$W/out" bash "$W/m08/refresh-inventory.sh" a b >"$W/log" 2>&1
check "m08_wrapper_refresh_inventory_selects_the_m08_generator_with_the_iroh_feature" \
    bash -c 'W=$1; [ "$2" = 0 ] && grep -qxF "script=refresh-inventory.sh" "$W/out" && grep -qxF "args=a b" "$W/out" &&
        grep -qxF "HM_EVIDENCE=m08-evidence.py" "$W/out" && grep -qxF "HM_HARNESS_DIR=$W/m08" "$W/out" &&
        grep -qxF "HM_FEATURE=iroh" "$W/out" && grep -qxF "HM_FEATURE_UNIT=heimdall-transport-iroh" "$W/out"' _ "$W" "$?"
rm -f "$W/out"
HM_SKIP_TARGETS=a,b HM_ST_OUT="$W/out" bash "$W/m08/refresh-inventory.sh" >/dev/null 2>&1
check "m08_wrapper_refresh_inventory_passes_HM_SKIP_TARGETS_through" grep -qxF "HM_SKIP_TARGETS=a,b" "$W/out"
check "m08_wrapper_harness_directory_holds_the_generator_and_runs_json_the_m02_script_needs" \
    bash -c '[ -f "$1/m08-evidence.py" ] && [ -f "$1/runs.json" ] && grep -q "HM_EVIDENCE:-m02-evidence.py" "$2/refresh-inventory.sh"' _ "$here" "$here/../m02"

# The run wrappers reach the M02 harnesses with the M08 harness directory and the iroh feature.
for os_ in macos linux; do
    cp "$here/run-$os_.sh" "$W/m08/run-$os_.sh"
    cat >"$W/m02/run-$os_.sh" <<'EOF'
#!/usr/bin/env bash
{
    echo "args=$*"
    echo "HM_HARNESS_DIR=${HM_HARNESS_DIR:-unset}"
    echo "HM_EVIDENCE=${HM_EVIDENCE:-unset}"
    echo "HM_RUN_PREFIX=${HM_RUN_PREFIX:-unset}"
    echo "HM_FEATURE=${HM_FEATURE:-unset}"
    echo "HM_FEATURE_UNIT=${HM_FEATURE_UNIT:-unset}"
    echo "CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset}"
} >"$HM_ST_OUT"
EOF
done
rm -f "$W/out"
CARGO_TARGET_DIR=/nowhere HM_ST_OUT="$W/out" bash "$W/m08/run-macos.sh" "$T/art" >/dev/null 2>&1
check "m08_wrapper_run_macos_reaches_the_m02_harness_with_the_m08_index_and_the_iroh_feature" \
    bash -c 'W=$1; [ "$2" = 0 ] && grep -qxF "args=$3/art/macos" "$W/out" && grep -qxF "HM_HARNESS_DIR=$W/m08" "$W/out" &&
        grep -qxF "HM_FEATURE=iroh" "$W/out" && grep -qxF "CARGO_TARGET_DIR=unset" "$W/out"' _ "$W" "$?" "$T"
rm -f "$W/out"
HM_ST_OUT="$W/out" bash "$W/m08/run-linux.sh" x y >/dev/null 2>&1
check "m08_wrapper_run_linux_reaches_the_m02_harness_with_the_m08_generator_and_the_iroh_feature" \
    bash -c 'W=$1; [ "$2" = 0 ] && grep -qxF "args=x y" "$W/out" && grep -qxF "HM_HARNESS_DIR=$W/m08" "$W/out" &&
        grep -qxF "HM_EVIDENCE=m08-evidence.py" "$W/out" && grep -qxF "HM_RUN_PREFIX=hm-m08" "$W/out" &&
        grep -qxF "HM_FEATURE=iroh" "$W/out" && grep -qxF "HM_FEATURE_UNIT=heimdall-transport-iroh" "$W/out"' _ "$W" "$?"

echo "m08-selftest: $passes passed, $fails failed"
[ "$fails" = 0 ]
