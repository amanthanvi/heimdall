# M08's exit runs at the tested commit T `34bd8f06` (C5 records, X)

T is `34bd8f061f64fccc4d158eafaee02a196c829e66` ((h7)), version `1.0.0-rc.1`. This directory is the M08 exit suite's
artifact root (`runs.json`'s `artifacts_root`).

**Every row source here ran at T** (the orchestrator's ruling 44: one commit per platform). T replaced (h3) `148bbf47`
under ruling 42. Check A (`tools/packaging/release_payload.py`) refuses any change to an executable input between the
tested commit and the release base. Two commits after (h3) touched that list:
- (h4) `9d4f5058` changed `fuzz/Cargo.lock`;
- (h5) `b26191f1` changed `crates/registry/src/keys_file.rs`'s test module.

From T, check A's list is empty. Nothing compiled into a release executable changed from (h3) to T. The Mac rebuilt the
three release targets at T (2026-12-06 07:10–07:21Z, clean worktree), and the executables equal (h3)'s:
- x86_64-unknown-linux-gnu `e18447f2…`
- aarch64-unknown-linux-gnu `30b79d7f…`
- aarch64-apple-darwin `126b8a25…`

`rebuild-compare` exited 0 for all three. The PC's job C5-T built `heimdall.exe` `ef5e2ec9…`, equal to (h3)'s.

**These earlier runs are investigation and fix records, not row sources:**
- the runs at dabfefa3 (h2);
- PC job C5 at (h3) (ruling 39);
- PC job C5-h7 at T (ruling 41: the default-prefix install and the foreign-lock test);
- the devbox reruns at (h5) and (h6) (ruling 38);
- PC job 83 (`../pc-job83-dabfefa3/`, rulings 26–31).

## How `runs.json` was made

- **From C3's** `../exit-e2349a2c/runs.json`, with the platforms' logs pointed at the files below.
- **`runner-crosshost` is a row at T.** At C3 it was `unavailable` (blocked on the devbox's free space); at T it ran 32
  of 32 (ruling 45).
- **The importers' artifact digests:**
  - `windows`: `import-windows-bundle.py --commit 34bd8f06`, 6 files, 4114 test results, `5aabc668…0fd4`;
  - `windows-controller`: d1, `53d4beb8…53a9`.
- **The Windows `windows_launch` rows** are part of job C5-T's s1 harness run itself. `windows/tests.txt` has the
  `### windows_launch` block, and it exits 0. At C3 they came from a separate job (82) through `launch-convert.py`, and
  that step is not needed at T.
- **The macOS `build.txt`** (new at T) holds the three CLI builds of the macOS run, read from the run's worktree
  (`target/debug/deps/heimdall-*`, Mach-O executables without libtest, with modification times inside the run
  07:42:26–08:36:53Z), in C3's format:
  - the check.sh `test` step's `976ec499…`;
  - a second check.sh CLI build `b4c7b823…`;
  - the iroh pass's `6434b7c2…`, which is `target/debug/heimdall` at the end.

  The unit-test binary (`heimdall-13ef9027…`, libtest) is not listed.
- **Then, on a checkout whose tracked files are clean at the records commit:**

  `python3 -I tests/native/m06/fill-run-facts.py --config tests/evidence/artifacts/m08/exit-34bd8f06/runs.json --started-at 2026-12-06T07:15:51Z --tested-commit 34bd8f061f64fccc4d158eafaee02a196c829e66`

  - `build_commit` is T and `records_commit` is the records head.
  - The drift over check A's executable-input list must be 0 files.
  - It writes `digests.txt`.
- **`started_at`** is the earliest row source's start: the devbox run, `devbox/run.info`, 2026-12-06T07:15:51Z.

## The row sources (all at T)

| Platform | Run | Files |
|---|---|---|
| macOS (build host) | `tests/native/m08/run-macos.sh` in the clean T worktree, 2026-12-06 07:42:26Z–08:36:53Z, exit 0. cargo-audit 0.22.1 (`89b56437…`) was placed in `target/tools/bin` first, so the suite's own audit step ran with it. | `macos/check.txt`, `observations.txt`, `features.txt`, `commands.txt`, `host.txt`, `canary-scan.txt`, `build.txt` |
| macOS, packaging (9 steps) | The `m08-packaging-macos` steps that don't read the records, in the clean T worktree with scratch homes (`macos/packaging-steps/mac.sh.redacted`). Attempt 1: `deny_selftest` exit 2 (cargo-deny missing). Attempt 2 of that step, with the pinned cargo-deny 0.22.0 (`1379ccac…`, `cargo-deny.sha256`): exit 0. Ruling 46 accepted it; attempt 1 is kept. | `macos/packaging-steps.tsv` → `packaging.txt` and `packaging-commands.txt` (through `steps-to-log.py`: "9 step(s) written, 0 failed"); step logs in `macos/packaging-steps/` (attempt 1 in `attempt1/`) |
| macOS, records step | `m08-packaging-macos::claims_table` at the records head | `macos/records*` (added at X; see "The records step" below) |
| macOS, Docker lane | `tests/native/m03/run-macos.sh` with `HM_DOCKER_ONLY=1` in a T worktree (ruling 51): `integration_testkit_m03` 3 passed, `integration_enroll_verify` 1 passed, `integration_enroll_registry` 181 passed, 0 failed; `down.sh` printed CLEANUP CONFIRMED; `docker-commands.txt` all exit 0 | `macos/docker.txt`, `docker-commands.txt`, `docker-host.txt`, `docker-canary-scan.txt` |
| The devbox | `run-linux-batches.sh` at T (`devbox/runner-t-devbox.redacted.sh`), 2026-12-06 07:15:51Z–08:14:03Z: 153 targets in 26 batches, each exit 0, `batches exit 0`, the head clean at start and end (`devbox/run.info`); installer `install-selftest.sh` ×4 PASS (`devbox/install-selftest.txt`; ruling 45) | `linux-b01/` … `linux-b15b/` (26 batches), `devbox/` |
| Cross-host | `tests/native/m06/run-crosshost.sh` at T, the Mac as controller and the devbox as runner: 32 passed, 0 failed, journey exit 0 (ruling 45) | `runner-crosshost/` |
| Windows | PC job C5-T (`~/.cache` job file `PC-M08-C5-T.md`, sha256 `fba89858…`), s1: the M06 Windows harness over every test binary with the iroh feature, 4046 passed, 0 failed, exit 0; imported with `import-windows-bundle.py --commit 34bd8f06` | `windows/tests.txt`, `commands.txt`, `host.txt`, `build.txt`, `skipped.txt`, `canary-scan.txt` |
| Windows, packaging and exact | C5-T's nine `m08-packaging-windows` steps and the four `m08-windows-exact` steps (x1–x4), each exit 0, each x step `1 passed; 0 failed` (rulings 53 and 55) | `windows/{packaging,exact}-steps.tsv` → `{packaging,exact}.txt` and `-commands.txt`; the PC's outputs in `windows-steps/` |
| Windows controller | C5-T d1 (`record-windows-controller.ps1`): 10 of 10, exit 0. sd d2 (`-WithoutProgramData`, run directly as at C3): 10 of 10, exit 0 (ruling 55). | `windows-controller/` (imported; digest `53d4beb8…`), `windows-controller-noprogdata/` (d2, with a commands line from its exit file) |
| Release container | On the Mac's Docker (linux/arm64), T's aarch64 archive: `lifecycle/run-journey.sh` plain and `--kill-before-update`, each exit 0; `a33/defaults-audit.sh` exit 0; `a33/artifact-scan.py` once per kept directory, each exit 0 (with C5-T's s3a and s3b installer outputs) | `release-container/` (`raw/` holds the run's own outputs) |

**Not run, by design** (each `unavailable` in `runs.json`, unchanged from the template): the WSL, Mode B, container,
login and clean-machine rows, which need the owner's PC window; and the lock procedures, which need the owner at a
lockable console.

## The records step

`m08-packaging-macos::claims_table`, `python3 -I tools/validation/claims_table.py` at the records head `0f08e43c` (X 1
of 2, a clean tree), exit 0. Its output is `macos/records-steps/claims_table.log`. `macos/records-steps.tsv` goes
through `steps-to-log.py` into `macos/records.txt` and `macos/records-commands.txt` ("1 step(s) written, 0 failed").
`matrix_check_candidate` and `claim_audit` are steps of the gate, not of this suite (the orchestrator's ruling (D) of
2026-12-01).

## Linked records at T

- the soak: `../soak-c5-34bd8f06/`, `m08-a34-soak.json` (ruling 65);
- the bench: `../bench-c5-34bd8f06/`, `m08-a34-benchmarks.json` (ruling 66);
- fuzz: `../../m08-fuzz/c5-h4/`, `m08-fuzz-campaign.json` (run_commit (h4); the drift is `crates/registry/src/keys_file.rs`, a test module);
- A32: `../../m09-t02/t-34bd8f06/`, `m09-a32-llm-harness-metrics.json` (rulings 60–64 and 67; Codex after packaging, ruling 73).

All four NucBox and A32 runs are described in their own READMEs.

## The write (X 2 of 2)

- **The required inventory (ruling 69).** T's committed `tests/native/m08/required-inventory.json` was stale at T. Its
  `sources_sha256` is `0b7333fd…`, the `.rs` sources digest at (h5) `b26191f1` and (h6) `ca8b5a1a`, where (h5) last
  refreshed it. (h7) then changed `tests/e2e/support_bundle_m08.rs` without refreshing it, so T's digest is `dde124fa…`
  (measured with the generator's own `sources_digest()` on `git archive` exports). `--write` refused it: "generated from
  other sources". It was regenerated **at T**, in a clean worktree at `34bd8f06`, with the unchanged
  `tests/native/m08/refresh-inventory.sh` through heavy-gate (2026-12-09 08:22:23Z–08:34:55Z, exit 0). The only
  difference from T's file is that one line (file sha256 `a38da50530f12d4baa932e23551c110eae35ed20fd7113c0dbc4febdb1e97ffb`,
  against T's `374a60bd…`). X adds no `.rs`.
- **Three `platform_only` entries (ruling 70).** W-RC1 (d) `8fd41edb` (ruling 12) and (h5) added three tests to the
  LIMITS group that are compiled only on Unix, without the rationale the group's note requires. So Windows LIMITS read
  `in_progress` (`excluded_without_rationale`). `tests/native/m08/case-index.json` gains each one's `platform_only`
  entry (`["macos","linux"]`), with the real reason:
  - `keys_file::tests::rewrite_keeps_mode_and_group`: `#[cfg(all(test, unix))]`, Unix mode bits and group ownership;
  - the two `paired_lines::tests::an_unmarked_copy_*`: `#[cfg(all(test, unix))]`; the runner's authorized_keys writer is
    `#[cfg(unix)]`, and Windows has no runner in V1.

  The checks after the change:
  - `--check-inventory`: the same sources;
  - `--check-index`: 0 problems;
  - the index is not on check A's list, so the drift stays 0;
  - Windows LIMITS reads `verified` (59 passed), with the three under `excluded_by_rationale`.
- **`windows-controller-noprogdata/commands.txt`.** Its d2 line, which the lead wrote from `d2-controller-noprogdata.exit`,
  first named the controller script. `check_controller` counts every line naming `run-windows-controller.ps1` as a
  journey exit (tests/native/m06/m06-evidence.py), and so refused two. It now reads "the same script as d1", C3's form.
  The exit (0) and the facts are unchanged.
- **`--write`:** exit 0. Rows: 386 verified, 215 blocked, 18 deferred_with_decision, 6 in_progress, 1
  implemented_unverified (the bench link). The in_progress rows are Windows A29, A31 and M04-A14, plus the exit claim's
  copies of them. They come from one test, `heimdall_ipc-unit::windows::tests::connect_with_owner_verified_refuses_a_foreign_server`,
  which is ignored because it needs a second account (B2), as at C3.

## The audit refresh (after X 3 of 3 and the review's note fixes)

X 3 of 3 `51640538` wrote the release notes and their claim-audit rows (ruling 71). `--write` was run again on the
clean tree at `51640538` (exit 0; `deb3889d`), and again after the orchestrator's review fixed four sentences of the
notes, so that the exit record embeds the claim audit as it stands at X's final head. Each time the only change to any
record is `m08-exit-claims.json`'s `observed_result.claim_audit` and `claim_audit_gate`: now 289 sentences (258 at X 2
of 2), 310 rows not mapped (278 then; 0 `template`), 0 check problems. The rows, statuses and every other field are
unchanged, and `validate-records.py` exits 0.
