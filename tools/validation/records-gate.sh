#!/usr/bin/env bash
# The gate for a commit that changes only documents and evidence records.
#
#   bash tools/validation/records-gate.sh <base>     (e.g. origin/main, or HEAD~1)
#
# check.sh compiles and tests the whole workspace, which such a commit cannot affect. This
# runs check.sh's static steps (static-steps.sh, the same file check.sh runs), the harness
# self-test and the Rust tests that read the changed documents. It compares <base>'s merge
# base with the working tree: committed, staged, unstaged and untracked files all count.
#
# It refuses (exit 3, nothing run) when any changed path is outside the list below, and
# then the commit needs check.sh. Exit 0: every step passed; 1: a step failed; 2: usage.
# Not merge evidence for a code change, and never a replacement for check.sh at a merge
# candidate (ADR-0009 §2.2).
#
# The test map covers every repository document a Rust test reads. The `document-readers`
# step fails when a Rust file names a document that is not in it.

set -u
cd "$(dirname "$0")/../.." || exit 2
unset CARGO_TARGET_DIR
export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-never}"

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <base commit>"
    exit 2
fi
base="$(git merge-base "$1" HEAD 2>/dev/null)" || { echo "records-gate: no merge base with $1"; exit 2; }

changed="$(git -c core.quotePath=false diff --name-only --no-renames "${base}" -- &&
    git -c core.quotePath=false ls-files --others --exclude-standard)" || exit 2
[ -n "${changed}" ] || { echo "records-gate: nothing changed since ${base}"; exit 2; }

decisions=0
m03_plan=0
refused=""
while IFS= read -r path; do
    case "${path}" in
        docs/decisions/*.md) decisions=1 ;;
        docs/architecture/m03-plan.md) m03_plan=1 ;;
        docs/*.md | docs/*.json | docs/*.txt) ;;
        progress.md | plan.md | spec.md | AGENTS.md | CLAUDE.md | SECURITY.md) ;;
        tests/evidence/*.json | tests/evidence/*.md | tests/evidence/*.txt) ;;
        tests/evidence/*.log | tests/evidence/*.csv | tests/evidence/*.tsv) ;;
        *) refused="${refused}  ${path}
" ;;
    esac
done <<<"${changed}"
if [ -n "${refused}" ]; then
    echo "records-gate: these paths need tools/validation/check.sh:"
    printf '%s' "${refused}"
    exit 3
fi

status=0
run_step() {
    local name="$1"; shift
    echo "== ${name}: $*"
    "$@"
    local rc=$?
    echo "== ${name}: exit ${rc}"
    if [ "${rc}" -ne 0 ]; then status=1; fi
}

# Every string literal in the Rust tree that names a document under docs/, against the map
# above. Comments do not count.
document_readers() {
    local unknown
    unknown="$(git grep -hE '"([^"]*/)?docs/[^"]*"' -- 'crates/*.rs' 'tests/*.rs' 'fuzz/*.rs' |
        grep -vE '^[[:space:]]*//' | grep -oE '"([^"]*/)?docs/[^"]*"' | tr -d '"' |
        sed 's|^.*/docs/|docs/|' | LC_ALL=C sort -u |
        grep -vE '^docs/(decisions(/.*)?|architecture/m03-plan\.md)$')"
    [ -z "${unknown}" ] && return 0
    echo "a Rust file names documents records-gate.sh does not map to a test:"
    printf '%s\n' "${unknown}"
    return 1
}
run_step document-readers document_readers

# shellcheck source=tools/validation/static-steps.sh
. tools/validation/static-steps.sh

# The harness self-test reads the plans, case indexes and claim ledger, so a document change can
# break it. Its scenario checks (S10-S23) only drive the debug binary, which such a commit does
# not change: off here, so a stale target/debug/heimdall is never tested.
run_step native-harness-selftest env HM_SELFTEST_SCENARIO=0 \
    bash tools/validation/native-harness-selftest.sh

if [ "${decisions}" = 1 ]; then
    run_step adr-claims cargo test --locked -p heimdall-domain --lib claims::
    run_step adr-contracts cargo test --locked -p heimdall-contract --test contracts
    run_step adr-projection cargo test --locked -p heimdall-localenv \
        --test model_projection_recovery --test integration_projection_recovery_rows
fi
if [ "${m03_plan}" = 1 ]; then
    run_step m03-plan cargo test --locked -p heimdall-domain --test model_managed_domain
fi

echo "== overall: exit ${status}"
exit "${status}"
