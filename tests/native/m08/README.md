# The M08 combined exit suite (m08-plan §2 U8, §7)

This directory holds the M08 exit suite's case index, runs template, generator and tools.
The release candidate's records (`tests/evidence/m08-*.json`) are generated from them.
Phase A (2026-11-30, on `main` `872921c2`) wrote everything that does not need the candidate.
Phase B runs at the candidate commit, version `1.0.0-rc.1`. Its order is C1 (the version bump and code freeze,
`8ea666d7`), C2 (the claims record from C1's runs, `4b1cf159`), C3 (the candidate, `e2349a2c`: the claims constants
and their module tests, the adapter page's mirror of the bounds and the adapter test's expected record names), then
C4 and later (records, harnesses and documents; no `.rs` file changes after C3).

**Phase B corrections to the index** (written at C1, after C3 in history; the index C3 carries is C1's):
- `observation_targets` holds every observation target the references pull in. `tests/native/m02/run-macos.sh`
  reads that list from the file with jq, unexpanded, and stops when it is empty; `--check-index` now refuses a
  pulled-in target the list lacks.
- A31's `heimdall_store-unit` lists `restore::tests::*` only: the restore tests' module is `restore::tests`
  (`#[path = "restore_tests.rs"] mod tests;`), so the phase A pattern `restore_tests::*` matched nothing.
- M01-A17-local reads `e2e_cli_m01::service_stop_falls_back_to_a_signal_when_the_control_endpoint_is_unusable`
  under its new name, `service_stop_refuses_an_endpoint_another_process_serves_and_signals_nothing` (M07 W10's
  `2f55a86a`), through the reference's `renamed` key (`m08-evidence.py`'s docstring). M01's index is not edited.
- WINDOWS-EXACT holds the four tests of PC job RC-3.3; A33 has a `release-container` row from A33H's harnesses
  (`a33-defaults-audit`, `a33-artifact-scan`) and the lifecycle journey's A33 hook steps.

## Files

| File | What it is |
|---|---|
| `case-index.json` | The suite. Its 68 sections are A29, A31, A33, CLAIMS-A07-A23, RESIDUALS, A34-PRE, LIMITS (the claim audit's own tests), WINDOWS-EXACT and CANDIDATE-CHECKS, plus every earlier exit group by reference (`M0x-<group>`; m08-plan rule 7). It is in the M02 format, with M08's `reuse` and `linked_records` keys (`m08-evidence.py`'s docstring) |
| `runs.json` | The runs template: the platforms with their labels, account kinds and logs; the records, with their limitations and the runs before the candidate they cite (`supplementary_pre_candidate`, which set no row); the limitations. At the candidate the native-run step fills in its identity fields |
| `m08-evidence.py` | The generator, over M07 to M02 (`--check-index` and `--check-sources` need no build) |
| `run-macos.sh`, `run-linux.sh` | The macOS and devbox rows: the M02 harnesses over the M08 index, with the iroh feature (as M06's wrappers) |
| `refresh-inventory.sh` | Regenerates `required-inventory.json` at the candidate. It refuses to run while the M02 script's `jq` filter errors (hand-off 5); the filter is fixed in `0ea5a91e` |
| `claim-audit.json`, `claim_audit.py` | The claim audit and the gate ledger (`claim_audit.py --check [--build SHA]`, `--ledger-md`, `--sentences DOC`) |
| `steps-to-log.py` | Turns a scenario's `<step>\t<exit code>\t<command>` lines into the generator's log lines |
| `selftest.sh`, `selftest_synthetic.py` | The harness's self-test: no host, no build |
| `lifecycle/` | U2's lifecycle journey and the installers' self-tests |
| `a33/` | A33H's defaults audit, update-artifact scan and journey hooks (`a33/README.md`); its self-test runs inside `selftest.sh` |

## At the candidate (the lead's jobs)

1. The M02 script's `jq` filter is fixed (`0ea5a91e`, m08/a33h).
2. Run `tests/native/m08/refresh-inventory.sh` with the phase B index, at a commit whose `.rs` files under `crates/`
   and `tests/` are the candidate's: the inventory records their digest, and `--write` refuses any other. It builds
   into `./target` and cross-builds for Linux and Windows.
3. Run the native rows.
   - **macOS, the build host:** `tests/native/m08/run-macos.sh <artifacts_root>` (`check.sh`, the observation pass and
     the iroh-feature targets: `macos/{check,observations,features,host,commands}.txt`).
   - **macOS, the packaging steps:** the `m08-packaging-macos` steps, one TSV line each, then
     `python3 -I tests/native/m08/steps-to-log.py --target m08-packaging-macos --steps <tsv> --out macos/packaging.txt --commands macos/packaging-commands.txt`.
   - **The devbox:** `tests/native/m08/run-linux.sh` (the M02 Linux harness over the M08 index), saved as `linux/tests.txt`.
   - **Windows:** a staged PC job with three parts:
     - the M02 Windows harness with `-Feature iroh`, saved as `windows/tests.txt`;
     - the `m08-packaging-windows` steps;
     - the `m08-windows-exact` steps, each as `cargo test --locked -p heimdall-app --lib -- --ignored --exact <name>`
       (PC job RC-3.3's x1 to x4). A step's exit code is 0 only when the command exited 0 and its result line
       reads exactly `1 passed; 0 failed`.
     The last two each go through `steps-to-log.py` into `windows/packaging.txt` and `windows/exact.txt`, with
     their commands in `windows/packaging-commands.txt` and `windows/exact-commands.txt`.
   - **The release container on the Mac:** `lifecycle/run-journey.sh`, with and without `--kill-before-update`, each
     with A33's `--keep` and `--canaries`; then `a33/artifact-scan.py` and `a33/defaults-audit.sh`. Where each
     output goes is in `runs.json`'s `$comment`.
4. Fill the run's identity into `runs.json`: `build_commit`, `started_at`, `environment` and the digests (as
   `tests/native/m06/fill-run-facts.py` does). Remove the `unavailable` entry of every platform that ran.
5. Run `python3 -I tests/native/m08/m08-evidence.py --config <artifacts_root>/runs.json --write`. The fuzz, release-artifacts,
   benchmark and soak records come from their own runs. The case records link to them and read them at the candidate
   build only.

6. The matrix's candidate bindings (Q9; `tools/release/README.md`) select the exit record's rows by their labels. A
   binding is `{"record": "m08-exit-claims.json", "platform": "<runs.json platform label> · <section id>"}`: it selects
   exactly one row, because no section ID is a prefix of another.
   - **A support-labelled matrix row** declares `platform` (the label's prefix, for example `windows-11-x86_64`) and
     `account` (the runs.json platform's `account`).
   - **The check:** `selftest_synthetic.py` runs `matrix.py`'s own `selected_subrow` and `support_matches_row` on a
     generated exit record.
   - **When:** the bindings are written once the candidate's records exist, then checked with
     `python3 -I -B tools/release/matrix.py --check --candidate <C3>`.

The claim audit (`claim_audit.py --check --build <the tested commit>`) and the matrix's candidate check
(`matrix.py --check --candidate <the tested commit>`) run in the gate, at the records head after `--write` and the
bindings, and their exits go into the worksheet and the go/no-go draft (the orchestrator's ruling (D) of 2026-12-01:
both read the exit records, so they left `m08-packaging-macos`, where they could only run before the records existed). The exit record stays below `verified` while any audit row is not
`mapped` or `removed`.

## Failures by construction (C1 only)

C2's claims record comes from C1's runs (`8ea666d7`).
- **Why four tests fail.** C1 compiles version `1.0.0-rc.1`, but its claims table still names `0.1.0-m01`. So four
  tests fail on every platform by construction:
  - `heimdall_domain-unit`'s `claims::tests::real_table_applies_only_within_its_ranges`;
  - three in `integration_managed_adapter`.
- **The effect.** Every command that runs them exits nonzero. A failed command keeps a row below `verified`, so
  C3's `claims_table.py` could not cite the record.
- **The ruling.** The orchestrator ruled on 2026-11-30, (A): "C1's gate red by construction; C3's gate is the gate of
  record".

C2's `runs.json` therefore carries a `failures_by_construction` declaration (the generator's docstring).
- **What it holds:**
  - C1's commit;
  - the ruling;
  - the cause;
  - the four tests;
  - for each platform, its one test-run command and that command's exit code.
- **What `BY_CONSTRUCTION` pins.** The generator pins the only command each platform may excuse, by its exact recorded
  text:
  - macOS: `check.sh`, exit 1;
  - the devbox: the remote test-binary step, exit 101;
  - the PC: the native test-binary step, exit 101.
- **What the generator checks.** It accepts the declaration only for C1, and only when the run is otherwise clean:
  - each declared platform's `run_commit` is C1;
  - the four tests and nothing else failed;
  - every other recorded command exited 0, so the canary scan, the leak scan and the owner `.ssh`/Git check are never
    excused;
  - no binary exit or `check.sh` step outside the declared failure is nonzero;
  - no section requires any of the four.
- **Any deviation** stops the run, and nothing is written. So does a `runs.json` platform that carries its own
  `_by_construction`. What is excused comes only from the checked declaration.
- **When it is accepted,** each row carries `failed_commands_by_construction`, so the failures stay on record.

Any other build is refused, so C3 and its C4 runs cannot carry the declaration. C3's own gate must pass in full.
