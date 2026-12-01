# M08's exit runs at the candidate C3 `e2349a2c` (C4 records batch)

C3 is `e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39`, version `1.0.0-rc.1`. This directory is the M08 exit suite's artifact
root (`runs.json`'s `artifacts_root`). Every row source here ran at C3.

**State at C4 (round 6): the case records are written** (`m08-evidence.py --write`, exit 0, 2026-12-01). The two
inputs the write waited for are in:
- `m08-packaging-macos::claims_table`, run at the records head (`macos/records*`, below);
- M02-A27's Windows `windows_launch` scenario, 4 steps, from PC job 82 (`windows/launch*`, `windows-job82/`, below).

`case-summary.json` is the write's summary.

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
| Windows, `windows_launch` | PC job 82 at C3: the pseudoconsole drivers alone (`tests/native/windows-launch/Invoke-WindowsLaunch.ps1` under Windows PowerShell 5.1, exactly as `run-windows-local.ps1` runs them) against a native debug `heimdall.exe` built at C3; s0, s0t, s1 and s2 exit 0; four rows pass, none killed by the harness | `windows/launch.txt` (converted from the report, below), `windows/launch-commands.txt` (the driver command, exit 0), `windows/launch-host.txt` (facts); the bundle in `windows-job82/` |
| macOS, records step | `m08-packaging-macos::claims_table`, `python3 -I tools/validation/claims_table.py` at the records head (b52fea72 plus the round-6 records, before `--write`), exit 0 | `macos/records-steps.tsv` through `steps-to-log.py` into `macos/records.txt` and `macos/records-commands.txt`; its output in `macos/records-steps/claims_table.log` |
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

### PC job 82: `windows_launch` (C4 round 6)

- **The bundle:** `raw/bundle.b64` sha256 `ca69f5adb3c178e17c0ee3b80ec627912d03d0e1151fb43300156ebdba2456b7`, decoded
  `raw/bundle.zip` sha256 `0733dd12ddfcc9ebf9a43020808b34b616f3f1de29d3b3e76a0a658ab6714aec` (the lead's copy; cited by
  digest, not committed). Its 23 files plus `SHA256SUMS` are in `windows-job82/`, copied byte-identical after a scan
  (no home path, account name, SID, canary prefix, key armour or e-mail address). `shasum -a 256 -c SHA256SUMS` there:
  23 of 23 OK. `SHA256SUMS` itself: `74085fbb09ba749fdd067b0f6139e0bcac4691e6c5e9e611af3a2d565331e931`.
- **The run:** the job's brief is the lead's (`PC-M08-WINLAUNCH-C3.md`): argvdump.exe `8934e80c…` checked first; a
  fresh clone at C3 (0 status lines); the pinned toolchain (rustc 1.99.1); `cargo build --locked -p heimdall --bin
  heimdall` (debug, default features; `heimdall.exe` sha256 `ceccb3fb3e2c76314ef019e85fa278df7ee9fce0c195ef4e70a358830ba29ee4`,
  84,442,112 bytes); then the driver, bounded at 600 s, which ran 9 s. `heimdall.exe` was run only by the driver.
- **End checks:** no `heimdall.exe` or other process left from the job's root, no `heimdall-*` pipe (1,187 pipes
  enumerated), no scratch left in TEMP; `.ssh` and `.gitconfig` metadata digest equal at start and end; Credential
  Manager 172 entries at start and end, 0 Heimdall-like; the PC's canary-prefix and leak scans over the bundle: 0 and 0.
- **The conversion:** `python3 -I windows/launch-convert.py windows-job82/s2-windows-launch-report.json
  windows-job82/s2.exit > windows/launch.txt` (exit 0). The script (sha256 `900d01a1…`) writes run-windows-local.ps1's
  own format (`tests/native/m02/run-windows-local.ps1:1366-1376` and `Format-TargetOutput`, :197-201): `### windows_launch`,
  then per row `test <id> ... ok|FAILED` (ok when `verdict` is `pass`) and `  observed: <compact JSON>`, then
  `### windows_launch exit=<s2.exit>`. The output (sha256 `abfb6944…`) matches M02's exit-run section
  (`../../m02/exit-517160e0/windows/tests.txt:4133-4142`) line for line, the senders' tick values aside.
- **Facts:** `windows/launch-host.txt` holds `ctrl-c-inherited=processed` (the report's fact) and the job's
  `heimdall.exe` digest, size, argvdump digest, toolchain, OS, PowerShell versions and end checks. Its keys do not
  overlap M07's `host.txt`. It names no `build-commit=` line, so `fill-run-facts.py` reads nothing new from it.
- **`windows/build.txt`** (C4 round 7) holds job 82's own build, apart from RC-3's two debug `heimdall.exe` lines
  (`../../m07/exit-e2349a2c/windows/build.txt`). It is where `fill-run-facts.py` takes binary digests: a `build.txt`
  beside a platform's logs, here `windows/launch.txt`. It has three lines:
  - a comment naming its source;
  - `commit=e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39`, from `windows-job82/s0-clone.txt`'s first line, the clone's
    HEAD;
  - `heimdall.exe (PC job 82, the windows_launch drivers' CLI: debug, default features, built natively at C3; 84442112
    bytes) sha256: ceccb3fb3e2c76314ef019e85fa278df7ee9fce0c195ef4e70a358830ba29ee4`, from
    `windows-job82/s1-heimdall.txt` (`target\debug\heimdall.exe sha256=… size=…`).

  It was converted by a short Python reading those two bundle files. The script checks each file's exact form and
  that the values are C3 and `ceccb3fb…`. The file's sha256 is `cbf9dcc7…`.

  The next `fill-run-facts.py --tested-commit` adds the line `windows windows/heimdall.exe (PC job 82, …) sha256:
  ceccb3fb…` to `digests.txt`, 424 lines instead of 423, so the run's `artifact_digest` changes. This was checked
  with the tool's own `collect()`, without writing anything. The Windows platform's `artifact_digest` (`f80b59b8…`,
  the importer's) is kept, because the tool never replaces a configured value.
- **`runs.json`:** the Windows platform gains `windows/launch.txt` (logs), `windows/launch-commands.txt` (commands)
  and `windows/launch-host.txt` (facts); macOS gains `macos/records.txt` and `macos/records-commands.txt`. These edits
  came after the `--tested-commit` refill at b52fea72. `windows/build.txt` (round 7) needs a new refill, then
  `--write`.
- **`claims_table`:** the C3 macOS run's `check.sh` also ran `claims_table.py` (its `claims-table` step,
  `../../m07/exit-e2349a2c/macos/check.txt`); the scenario step `m08-packaging-macos::claims_table` is the run at
  the records head above, which supersedes that line for the step.
