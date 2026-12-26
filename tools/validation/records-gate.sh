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
# The document-readers step checks literal docs/ paths and their Rust source files against
# the map below. Review computed paths when adding a new document reader.

set -u
cd "$(dirname "$0")/../.." || exit 2
unset CARGO_TARGET_DIR
export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-never}"

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <base commit>"
    exit 2
fi
base="$(git merge-base "$1" HEAD 2>/dev/null)" || { echo "records-gate: no merge base with $1"; exit 2; }

# Inspect each layer separately. An unstaged reversal must not hide a staged code change.
changed="$(git -c core.quotePath=false diff --name-only --no-renames "${base}" HEAD -- &&
    git -c core.quotePath=false diff --name-only --no-renames --cached HEAD -- &&
    git -c core.quotePath=false diff --name-only --no-renames -- &&
    git -c core.quotePath=false ls-files --others --exclude-standard)" || exit 2
[ -n "${changed}" ] || { echo "records-gate: nothing changed since ${base}"; exit 2; }

decisions=0
m03_plan=0
refused=""
while IFS= read -r path; do
    case "${path}" in
        docs/decisions/*.md) decisions=1; continue ;;
        docs/architecture/m03-plan.md) m03_plan=1; continue ;;
        docs/*.md | docs/*.json | docs/*.txt) continue ;;
        progress.md | plan.md | spec.md | AGENTS.md | CLAUDE.md | SECURITY.md) continue ;;
        tests/evidence/record.schema.json) ;;
        tests/evidence/*.json | tests/evidence/*.md | tests/evidence/*.txt) continue ;;
        tests/evidence/*.log | tests/evidence/*.csv | tests/evidence/*.tsv) continue ;;
    esac
    refused="${refused}  ${path}
"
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

# Check the reader, too. A new test may read an already mapped ADR without being in one
# of the test targets below. A failed source scan must never look like an empty list.
document_readers() {
    local readers source literal
    readers="$(git grep -oE '"([^"]*/)?docs/[^"]*"' -- 'crates/*.rs' 'tests/*.rs' 'fuzz/*.rs' ':!tests/evidence')" ||
        { echo "records-gate: could not find the document readers"; return 1; }
    while IFS=: read -r source literal; do
        case "$source" in
            crates/domain/src/claims.rs | tests/contracts/code_table.rs | tests/contracts/m02.rs | \
            tests/model/projection_recovery.rs | tests/integration/projection_recovery_rows.rs)
                case "$literal" in *docs/decisions\" | *docs/decisions/*) continue ;; esac ;;
            tests/model/managed_domain.rs)
                case "$literal" in *docs/architecture/m03-plan.md\") continue ;; esac ;;
        esac
        echo "records-gate: unmapped document reader in $source"
        return 1
    done <<<"$readers"
    return 0
}
run_step document-readers document_readers

# shellcheck source=tools/validation/static-steps.sh
. tools/validation/static-steps.sh || exit 2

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
