# M08's exit runs at the candidate C3 `e2349a2c` (C4 records batch)

C3 is `e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39`, version `1.0.0-rc.1`. This directory is the M08 exit suite's artifact
root (`runs.json`'s `artifacts_root`). Every row source here ran at C3.

**State at C4 (round 3): the case records are not written yet.** `runs.json` is staged and every bundle below is in
place. Two inputs are still missing, and until they exist `m08-evidence.py --write` writes nothing (exit 1):
- `m08-packaging-macos::claims_table` (run at the records head);
- M02-A27's Windows `windows_launch` scenario, 4 steps (PC job 82; to be `windows/launch.txt`).

`matrix_check_candidate` and `claim_audit` are no longer steps of the suite: they moved to the gate (the orchestrator's
ruling (D) of 2026-12-01), after `--write` and the matrix bindings. The run's identity is filled by
`fill-run-facts.py --tested-commit` (below) on a clean tree.

`runs.json` sets `named_failures_by_row` (`m08-evidence.py`'s docstring; ruling (B)): the devbox run's failed command
counts only against the rows that require a test it reported FAILED.

## How `runs.json` was made

- From `tests/native/m08/runs.json` (the template): the platforms' logs pointed at the files below; `runner-crosshost`
  marked `unavailable` with its exact reason; `windows-controller`'s `artifact_digest` set to the importer's.
- Then, on a checkout whose tracked files are clean at the records commit,
  `python3 -I tests/native/m06/fill-run-facts.py --config tests/evidence/artifacts/m08/exit-e2349a2c/runs.json --started-at 2026-11-30T18:24:21Z --tested-commit e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39`
  (the orchestrator's ruling (A) of 2026-12-01): `build_commit` is the tested commit C3, `records_commit` is the
  records head, and the drift over `crates` (except `crates/testkit`), `Cargo.toml` and `Cargo.lock` must be 0 files.
  The platform labels are the template's (no run-commit suffix). It writes `digests.txt`.
- `started_at` is RC-3's baseline start (13:24:21 on the PC, EST), the earliest of the row sources, as M07's exit used.

## The row sources

| Platform | Run | Files |
|---|---|---|
| macOS (build host) | M08's C3 rerun, `tests/native/m08/run-macos.sh` in a clean C3 checkout (the macOS row of record; ruled 2026-11-30): `check.sh`'s 23 steps and `overall` exit 0, the observation pass, the iroh-feature pass; `commands.txt` 9 of 9 exit 0 | M07's byte-identical copy, `tests/evidence/artifacts/m07/exit-e2349a2c/macos/` (each file's sha256 equals the run's `bundle.sha256`), read from there; its `build.txt` is the run's `digests.txt` |
| macOS, packaging (9 of 12; `claims_table` to come, and `matrix_check_candidate` and `claim_audit` moved to the gate by ruling (D)) | the `m08-packaging-macos` steps that don't read the records, in the clean C3 checkout with scratch homes (`macos/packaging-steps/run.sh.redacted`). Attempt 1: 7 exit 0; `install_selftest_dash` exit 1 (it ran the bash script itself under dash, an invocation error) and `deny_selftest` exit 1 (the scratch HOME left `cargo-deny --offline` without the registry index, an invocation error). Attempt 2 of those two: each exit 0. The orchestrator accepted attempt 2 on 2026-12-01 | `macos/packaging-steps.tsv` (attempt 1's seven, attempt 2's two) → `packaging.txt` and `packaging-commands.txt`, the row sources; attempt 1 archived but not in `runs.json`: `macos/packaging-attempt1-steps.tsv` → `packaging-attempt1.txt` and `-commands.txt`, and its step logs in `macos/packaging-steps/attempt1/`. All through `steps-to-log.py` |
| The devbox | M08's C3 row: `run-linux-batches.sh`'s loop in `devbox/runner-rc-c3-devbox.redacted.sh`, 26 batches over two invocations, run exit 101 | twelve batches from M07's copy (`../../m07/exit-e2349a2c/linux-{b01,b02,b03,b04,b06a,b08a,b08b,b09a,b10a,b10b,b12a,b13b}/`), the other fourteen here (`linux-{b05a,b05b,b06b,b07a,b07b,b09b,b11a,b11b,b12b,b13a,b14a,b14b,b15a,b15b}/`), and the `linux-r1` rerun's commands log. All 162 files equal the bundle's `bundle.sha256` |
| Windows | RC-3, PC job 80: the M06 harness with iroh, imported by M07 (`import-windows-bundle.py --commit e2349a2c`; M07's importer digest `327a4347…`) | `../../m07/exit-e2349a2c/windows/` (tests, commands, host, build), read from there; `windows/packaging.txt` and `windows/exact.txt` here |
| Windows, packaging and exact | RC-3.7's nine `m08-packaging-windows` steps and RC-3.3's four `m08-windows-exact` steps (x1 to x4), each exit 0, each x step's result line `1 passed; 0 failed` | `windows/*-steps.tsv` (step, real exit, command) through `steps-to-log.py` into `windows/{packaging,exact}.txt` and `-commands.txt`; the PC's outputs in `windows-steps/` |
| Windows controller | RC-3.4 d1, `record-windows-controller.ps1`: 10 of 10, exit 0; d2 `-WithoutProgramData`: 10 of 10, exit 0 | `windows-controller/` (imported by `import-windows-controller.py --commit e2349a2c`, artifact digest `364e8244…4c26`), `windows-controller-noprogdata/` (d2's files, and a commands line from `d2-controller-noprogdata.exit`) |
| Release container | `lifecycle/run-journey.sh` plain and `--kill-before-update` (35 ok each), `a33/defaults-audit.sh` (28 of 28), `a33/artifact-scan.py` once per kept directory (10 of 10 each); all exit 0 | `release-container/` (below) |
| Cross-host | `tests/native/m06/run-crosshost.sh` at C3: exit 3, blocked | `crosshost/` |

**Not run, by design (each `unavailable` in `runs.json`, unchanged from the template):** the WSL, Mode B, container,
login and clean-machine rows (the owner's PC window), and the lock procedures (the owner at a lockable console).

### The devbox

- **The run exited 101** on two batches: b14a, `adversarial_alias_collision::setup_applies_the_plan_with_the_conflict_and_leaves_the_users_lines`
  (the fixture under the devbox's umask 0002; the product's refusal is correct; fixed in the test, `33fad997`), and
  b07b, `integration_testkit_m03::faults_each_produce_the_intended_transport_failure` (failed once, passed on the r1
  rerun; fixed in the test, `efe782c5`). The r1 rerun's log is not a row source: a rerun's log never stands beside the
  run it repeats; its commands log is listed, and its alias failure is kept. So every Linux row reads below `verified`
  at C3.
- **Batch b05 is not a row source.** It stopped at the 1.2 GiB stage cap (exit 7, nothing copied) and ran as b05a and
  b05b. Its exit stays on record in the runner log (`../../m07/exit-e2349a2c/linux-batches-run.txt`, byte-identical to
  the bundle's `linux-batches.txt`).
- **The bundle's own files** (`devbox/`): `README.md` byte-identical (sha256
  `7263e1ef1ff32b00e82272bcee371a9e4240f4ac3da367d5610a4414904c448a`; it holds the comparison of all 28 `build.txt`
  files, 112 lines across the two runner invocations, 0 differ, which `docs/architecture/m07-exit.md` cites),
  `m08-linux-batches.txt` (sha256 `3febd8f7…0c28`, byte-identical to `tests/native/m08/linux-batches.txt`),
  `bundle.sha256` (sha256 `5c1756d6d0375f19fb8727e220822fc996e820b24385301d6d5b95b62256b04f`) and `run.info`.
- **The runner, redacted:** `devbox/runner-rc-c3-devbox.redacted.sh`. Line 8's checkout path had the home directory;
  it is replaced by `<home>`, and nothing else changes. Original sha256
  `a236e158ffcf8a10bf072c1b95615af190fc58bda54ff11c36a3a5dd452f9dc7` (as in `bundle.sha256`); committed copy
  `0b80be77120fe17915410b58b7088978c2839569ce71818e52a788e3c0762e7c`.

### Blocked: the cross-host journey and the devbox rerun

- **Cross-host** (`crosshost/`): `run-crosshost.sh` built its four binaries (each exit 0; `build.txt`), then stopped
  with exit 3 before the journey: "the runner host has 4 GiB free (the floor is 4 GiB plus this run)". Line 1602
  requires at least 5 GiB; the devbox had 5,085,008 KiB at the start. Status `blocked` on the devbox's free space, the
  owner's (about 1.5 GB more).
- **The targeted devbox rerun of the two test fixes** (`devbox-r2/`, at `d89c3268`, whose `.rs` and Cargo inputs equal
  `ce7fa7f9`'s): exit 3, blocked before it ran: 4,173,980 KiB free at 2026-12-01 04:14:37Z, under the 4 GiB floor
  (4,194,304 KiB). Nothing of ours was on the devbox. Its script, redacted the same way: original sha256
  `e0f50ce0979cd0d537fbd4f8e9af8cecfa8e2533909f0e1b39e34d0f9f3a6004`, committed copy
  `e2c7a82738167bb88c3d81deb92bbc39c32f7d907737381b2961ff19bcfa5aff`. So the Linux rows for the two fixes read: failed
  at C3 (alias) and flaked once at C3 (faults); fixed in the test after C3; the Linux rerun is blocked on the devbox's
  free space.

### Windows

- `windows-steps/` holds the PC's own outputs, copied byte-identical from the job's return directory after a scan (no
  home path, account name, SID, canary prefix or key armour): x1 to x4, d1 and d2, e1 (`e2e_store_generations`'s older-store
  test, 1 passed), e3 (`e2e_platform_m04`, 13 passed, 19 ignored, 0 failed), the nine packaging steps, `step-exits.txt`
  and the baselines.
- **e2 is not here.** RC-3's `e2-cli-m07` ran `e2e_cli_m07` outside the harness without the fixture sshd, so
  `cli_standalone_access_and_stop` stopped on `SshdUnavailable` (8 passed, 1 failed). It is a job-design gap, not a
  failure, and no M08 row reads it: the same test passed in the harness bundle, the Windows source of record (M07's
  wording; `tests/evidence/artifacts/m07/exit-e2349a2c/runs.json`).
- The 16 Windows-only exact inventory entries (11 distinct tests) are all `ok` in the harness bundle (the lead's check,
  2026-12-01).
- **The d2 commands line** does not name the journey script: the generator's controller check
  (`tests/native/m06/m06-evidence.py`, `check_controller`) refuses a platform whose commands logs hold more than one line
  naming `run-windows-controller.ps1`, and the template lists d2's commands log beside d1's.

### The release container

`release-container/` holds the files the generator reads, made from the raw outputs in `release-container/raw/`
(byte-identical copies):
- `journey.txt` and `journey-kill.txt`: `raw/j1.log` and `raw/j2.log`, each with its `### <target>` header line added
  first (the journeys print their step lines without it);
- `a33-defaults-audit.txt`: the audit's stdout as it ran (`raw/defaults-audit-stdout.log`);
- `a33-artifact-scan.txt`: the two scans' stdout, journey 1's kept directory then journey 2's (identical step lines);
- `commands.txt`: one line per command with its recorded exit (`raw/j{1,2}.exit`, `raw/audit.exit`, each scan's
  `result.json` `exit_code`). The journeys' arguments are the lead's script's; the scan's and the audit's arguments
  were not recorded at C3, so their lines name the inputs, not the argv;
- `host.txt`: the image tag (its ID was not recorded at C3) and the archive digests;
- `build.txt`: the candidate executable's digest from the archive's build record.

The old archive is `3716ae1f`'s (`09336a4a…`), the new one C3's Linux arm64 (`dc81f041…`). The scans read C3's three
archives, the old one, each kept directory and RC-3.7's two `install.ps1` outputs.

## Leak checks

Every file here was scanned before commit for a home path, an account name, a canary prefix and private-key armour: 0.

**Redacted here:** `macos/packaging-steps/run.sh.redacted` (the checkout path's home directory → `<home>`): original sha256
`2bf386d71c11032b5994b2648ffa21c8a56fd2072a8f0e7f8183f92ef2cef087`, committed copy
`9257d593329f81673da34347f4f2ffb033743e67834b07dc5ef6e83b5fae15b2`. The step logs are byte-identical copies.
