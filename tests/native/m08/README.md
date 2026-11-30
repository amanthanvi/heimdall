# The M08 combined exit suite (m08-plan §2 U8, §7)

This directory holds the M08 exit suite's case index, runs template, generator and tools.
The release candidate's records (`tests/evidence/m08-*.json`) are generated from them.
Phase A (2026-11-30, on `main` `872921c2`) wrote everything that does not need the candidate.
Phase B runs at the candidate commit, version `1.0.0-rc.1`.

## Files

| File | What it is |
|---|---|
| `case-index.json` | The suite. Its 68 sections are A29, A31, A33, CLAIMS-A07-A23, RESIDUALS, A34-PRE, LIMITS (the claim audit's own tests), WINDOWS-EXACT and CANDIDATE-CHECKS, plus every earlier exit group by reference (`M0x-<group>`; m08-plan rule 7). It is in the M02 format, with M08's `reuse` and `linked_records` keys (`m08-evidence.py`'s docstring) |
| `runs.json` | The runs template: the platforms with their labels, account kinds and logs; the records; the limitations. At the candidate the native-run step fills in its identity fields |
| `m08-evidence.py` | The generator, over M07 to M02 (`--check-index` and `--check-sources` need no build) |
| `run-macos.sh`, `run-linux.sh` | The macOS and devbox rows: the M02 harnesses over the M08 index, with the iroh feature (as M06's wrappers) |
| `refresh-inventory.sh` | Regenerates `required-inventory.json` at the candidate. It refuses to run while the M02 script's `jq` filter still errors (hand-off 5) |
| `claim-audit.json`, `claim_audit.py` | The claim audit and the gate ledger (`claim_audit.py --check [--build SHA]`, `--ledger-md`, `--sentences DOC`) |
| `steps-to-log.py` | Turns a scenario's `<step>\t<exit code>\t<command>` lines into the generator's log lines |
| `selftest.sh`, `selftest_synthetic.py` | The harness's self-test: no host, no build |
| `lifecycle/` | U2's lifecycle journey and the installers' self-tests |

## At the candidate (the lead's jobs)

1. Fix the M02 script's `jq` filter. The expression is in `refresh-inventory.sh`'s header.
2. Run `tests/native/m08/refresh-inventory.sh` at the candidate commit. It builds into `./target` and cross-builds for
   Linux and Windows.
3. Run the native rows.
   - **macOS, the build host:** `tests/native/m08/run-macos.sh <artifacts_root>` (`check.sh`, the observation pass and
     the iroh-feature targets: `macos/{check,observations,features,host,commands}.txt`).
   - **macOS, the packaging steps:** the `m08-packaging-macos` steps, one TSV line each, then
     `python3 -I tests/native/m08/steps-to-log.py --target m08-packaging-macos --steps <tsv> --out macos/packaging.txt --commands macos/packaging-commands.txt`.
   - **The devbox:** `tests/native/m08/run-linux.sh` (the M02 Linux harness over the M08 index), saved as `linux/tests.txt`.
   - **Windows:** a staged PC job with three parts:
     - the M02 Windows harness with `-Feature iroh`, saved as `windows/tests.txt`;
     - the `m08-packaging-windows` steps;
     - the `m08-windows-exact` steps, each as `cargo test -p heimdall-app --lib -- --ignored --exact <name>`.
     The last two each go through `steps-to-log.py` into `windows/packaging.txt` and `windows/exact.txt`, with
     their commands in `windows/packaging-commands.txt` and `windows/exact-commands.txt`.
   - **The release container on the Mac:** `lifecycle/run-journey.sh`, with and without `--kill-before-update`.
4. Fill the run's identity into `runs.json`: `build_commit`, `started_at`, `environment` and the digests (as
   `tests/native/m06/fill-run-facts.py` does). Remove the `unavailable` entry of every platform that ran.
5. Run `python3 -I tests/native/m08/m08-evidence.py --config <artifacts_root>/runs.json --write`. The fuzz, release-artifacts,
   benchmark and soak records come from their own runs. The case records link to them and read them at the candidate
   build only.

The claim audit runs as the `claim_audit` step of `m08-packaging-macos`
(`claim_audit.py --check --build <candidate>`). The exit record stays below `verified` while any audit row is not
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
