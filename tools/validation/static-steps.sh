# shellcheck shell=bash
# The gate steps that compile nothing and need no built binary. Sourced by check.sh, from
# the repository root, after it defines run_step. They run first: a stale record or a
# formatting slip shows up in the first minutes, not after the whole build and test run.

run_step fmt     cargo fmt --all --check
# M03 (m03-plan U0, section 0.6; ADR-0008 sections 13 D12 and 18): the workspace crate
# graph (no production cycle; app, ipc and registry edge rules; its mutant self-tests) and
# the claim table (every entry's record verified for its platform row, release-profile
# product-store rule for custody claims).
run_step crate-graph env PYTHONDONTWRITEBYTECODE=1 \
    python3 -I tools/validation/crate_graph.py
# M08 U1b (m08-plan U1b; for M09-T03's review): every module that allows `unsafe` is listed in
# docs/security/unsafe-inventory.md with its reason, and nothing else is. Cheap.
run_step unsafe-inventory env PYTHONDONTWRITEBYTECODE=1 \
    python3 -I tools/validation/unsafe_inventory.py --check
run_step claims-table env PYTHONDONTWRITEBYTECODE=1 \
    python3 -I tools/validation/claims_table.py
# Native-harness self-test (reviews B01, B03): the Windows harnesses' scratch
# ownership and exit reporting, against stub ssh/scp/cargo and a fake host tree in
# a mktemp directory. Reaches no host and builds nothing.
run_step native-harness-selftest bash tools/validation/native-harness-selftest.sh

# Evidence-generator self-test (reviews C02, C03): required tests come from the
# committed inventory, nonzero required exits and incomplete logs never verify.
# Writes nothing outside its own temp directories.
run_step evidence-selftest env PYTHONDONTWRITEBYTECODE=1 \
    python3 -I tests/native/m01/test_m01_evidence.py

# Every evidence record validates against record.schema.json (plan §6.6).
# minischema.validate returns its errors instead of raising, so the script checks
# the returned list and self-checks that a bad record is rejected.
run_step evidence-records env PYTHONDONTWRITEBYTECODE=1 \
    python3 -I tools/validation/validate-records.py

# M08 U7b: the generated compatibility rows cite schema-valid evidence records.
run_step matrix_rows_cite_existing_records env PYTHONDONTWRITEBYTECODE=1 \
    python3 -I -B tools/release/matrix.py --check

# ⟨rev7⟩ U0 (ADR-0013 §1.3): the replay corpus driver (tests/contracts/replay_journey.py)
# refuses a store dump that holds a home path, the account's user name, a canary or key armor.
# Self-test only: it calls the refusal on built strings and runs no binary.
run_step replay-driver-selftest env PYTHONDONTWRITEBYTECODE=1 \
    python3 -I -B -m unittest discover -s tests/contracts -p "test_replay_journey.py"

# ⟨M07 U6⟩ m07-plan U6: the user-facing adapter page claims nothing beyond the claims table
# and the compatibility matrix (self-checks against over-claiming pages first).
# ⟨W-RC1, ruling (a) on Q4⟩ The labels are compared with the evidence of the latest candidate
# whose records are committed (C6's tested commit T2 since its records commit X; C5's T and C3 before).
run_step adapter-page env PYTHONDONTWRITEBYTECODE=1 \
    python3 -I -B tools/validation/adapter_page_check.py --candidate 89ac7ffc23052fd560471ab88340e43fc613a676

# ⟨M08⟩ m08-plan U7a: every `heimdall <command> [<subcommand>]` named in the user runbooks,
# the security docs, the compatibility policy and the release notes is on the CLI's help
# goldens (its self-test first, then the default file set).
run_step docs-commands env PYTHONDONTWRITEBYTECODE=1 sh -c \
    'python3 -I -B tools/validation/docs_commands_check.py --self-test && python3 -I -B tools/validation/docs_commands_check.py'
