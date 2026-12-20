# M08's exit runs at the tested commit T2 `89ac7ffc` (C6 records, X)

T2 is `89ac7ffc23052fd560471ab88340e43fc613a676`, version `1.0.0-rc.2` (the orchestrator's rulings 84 and 86). This
directory is the M08 exit suite's artifact root (`runs.json`'s `artifacts_root`).

**Every row source here ran at T2** (ruling 87, the T2 block; one commit per platform, ruling 44). The order was
P `4f907f80` → P+1 `58ffa1eb` (the claims record) → T2 `89ac7ffc` (the claims table cites P+1's record; ruling 84) → X
→ X+1. The harness commit H `fda98c54` (ruling 94) is T2's child and changes only
`tools/benchmarks/m08/Dockerfile.secret-service`; it is not on check A's executable-input list. The release-container
row ran T2's archive from a harness checkout at H (ruling 102); every other row here ran from a T2 checkout.

## How `runs.json` was made

- **From C5's** `../exit-34bd8f06/runs.json`: `artifacts_root`, `summary_out` and `$comment` re-pointed to this
  directory, the platforms' logs pointed at the files below, and every value `fill-run-facts.py` fills (the build and
  records commits, the digests, `started_at`, the drift) removed so that it fills them again.
- **The macOS row at T2:** `run-macos.sh`, then the T2 Mac session (ruling 103) for the nine `m08-packaging-macos` steps
  and the Docker lane.
  - The Docker lane exited 0.
  - The packaging steps passed 8 of 9 at the first attempt: `deny_selftest` exited 2 because the pinned cargo-deny was
    missing. Attempt 2, after cargo-deny was installed (sha `1379ccac`, = C5's), exited 0 (ruling 105).
  - The session's outputs are in `macos/packaging-steps/` (the 9 logs, attempt 1's `deny_selftest` log under
    `attempt1/`, `cargo-deny.sha256`, the driver as `mac.sh.redacted`), `macos/packaging-steps.tsv` (through
    `steps-to-log.py` into `packaging.txt` and `packaging-commands.txt`: "9 step(s) written, 0 failed") and
    `macos/docker*` (the lane's `docker.txt`, `docker-commands.txt`, `docker-host.txt` and `docker-canary-scan.txt`).
    `runs.json` lists them as C5's did.
  - The records step (`claims_table`) runs at the records head (ruling 103); see "The records step" below.
- **The importers:**
  - `windows`: `import-windows-bundle.py --bundle out/s1-bundle.b64 --label exit-89ac7ffc --commit 89ac7ffc…
    --config runs.json`, exit 0: 6 files, 4140 test results, artifact digest `15c4d272…7191`. The bundle file is PC job
    C6-T's `out/s1-bundle.b64` (sha256 `48db1a3c…f0`), not the job's top-level `bundle.b64` (the zip).
  - `windows/packaging.txt` and `exact.txt` (with their `-commands.txt`): `steps-to-log.py` over C6-T's
    `packaging-steps.tsv` (9 steps, 0 failed) and `exact-steps.tsv` (4 steps, 0 failed). Both outputs are
    byte-identical to C5's.
  - `windows-controller`: `import-windows-controller.py --from out/d1-out --commit 89ac7ffc…`, exit 0: journey exit 0,
    recorded exit 0, artifact digest `208e0f3f…bac`.
  - `windows-controller-noprogdata/`: d2's `tests.txt`, `host.txt` and `ssh-stderr.txt` (10 of 10, exit 0 from
    `d2-controller-noprogdata.exit`), with a `commands.txt` line in C5's form ("the same script as d1").
- **The macOS `build.txt`** holds the run's CLI builds, read from the run's worktree after the run:
  - `deps/heimdall-05638127949c139a` `177f207d…`: modified 15:07:04Z, before the run started (15:25:33Z). No log
    records which of the run's steps ran it, so the build is listed with that left as "not recorded" (ruling 103);
  - `deps/heimdall-dd61d7eceed380a5` `becc9b2c…` (16:10:59Z), the iroh-feature pass and `target/debug/heimdall` at the
    end of the run (the run's own `heimdall-debug.sha256`).
  The third CLI build in that window, `deps/heimdall-b609e18f9c67ece0` `5eba9471…` (16:08:02Z), is the cross-host
  journey's macOS controller (`runner-crosshost/build.txt`), which built in the same target directory while the macOS
  run was still going; it is not listed under macOS.
- **Then, on a checkout whose tracked files are clean at the records commit:**

  `python3 -I tests/native/m06/fill-run-facts.py --config tests/evidence/artifacts/m08/exit-89ac7ffc/runs.json --started-at 2026-12-16T15:21:01Z --tested-commit 89ac7ffc23052fd560471ab88340e43fc613a676`

  At X it ran at the records head `6f5795b8` (X 1 of 2 plus the records step, tracked tree clean): exit 0, 426
  digests (`digests.txt`), `records_commit` `6f5795b815bad5eba6d229dff09c8612a6e287ee`.
- **`started_at`** is the earliest row source's start: the devbox run, `devbox/run.info`, 2026-12-16T15:21:01Z.

## The row sources (all at T2)

| Platform | Run | Files |
|---|---|---|
| macOS (build host) | `tests/native/m08/run-macos.sh` in the clean T2 worktree under heavy-gate, 2026-12-16 15:25:33Z–16:12:04Z, exit 0, head 89ac7ffc, 0 dirty paths at the end. The embedded check.sh: every step exit 0. Owner guards unchanged (ssh 45 entries, git 1, keychain list); canary and leak scans 0. | `macos/check.txt`, `observations.txt`, `features.txt`, `commands.txt`, `host.txt`, `canary-scan.txt`, `build.txt` |
| The devbox | C5's runner at T2 (`devbox/runner-t2-devbox.redacted.sh`), 2026-12-16 15:21:01Z–16:15:05Z, runner exit 0, the head clean at start and end (`devbox/run.info`). First the umask-002 pair (`adversarial_alias_collision`, `integration_testkit_m03`, each exit 0; `devbox/umask002-pair/`); then the plan, 153 targets in 26 batches, dup 0, mismatch 0, each batch exit 0. Installer `install-selftest.sh` ×4 PASS (sh and dash × default TMPDIR and /tmp; `devbox/install-selftest.txt`). Orphan checks: 0 processes and 0 scratch directories at every check (`devbox/orphans.log`). | `linux-b01/` … `linux-b15b/` (26 batches), `linux-batches.txt`, `devbox/` |
| The devbox's free-space floor (ruling 87) | The runner enforced `floor=3145728` KiB before each batch: it was started with C5's script value before ruling 87's correction. C5's 4 GiB (4,194,304 KiB) was enforced by `devbox/floor-watch.sh` on the runner's exact PID at batch boundaries from 15:21:47Z; it was never crossed and stopped nothing ("runner ended; floor never crossed", 16:15:48Z, `devbox/floor-watch.log`). The lowest after-batch free space was 6,762,344 KiB (b15b), over 26 readings (`linux-batches.txt`). | `devbox/floor-watch.*`, `linux-batches.txt` |
| Cross-host | `tests/native/m06/run-crosshost.sh` at T2, the Mac as controller and the devbox as runner, 16:08:14Z–16:15:05Z: 32 passed, 0 failed, journey exit 0, "cleanup clean; canary 0; leaks 0"; runner free 6,762,304 KiB before, 6,761,540 after (`crosshost/run.info` of the run) | `runner-crosshost/` |
| Windows | PC job C6-T s1 (`PC-M09-C6-T.md`): the M06 Windows harness over every test binary with the iroh feature, at T2 (`build-commit=89ac7ffc…`), 4084 passed, 0 failed, 53 ignored across the libtest results, `### windows_launch exit=0`, exit 0 | `windows/tests.txt`, `commands.txt`, `host.txt`, `build.txt`, `skipped.txt`, `canary-scan.txt` |
| Windows, packaging and exact | C6-T's nine `m08-packaging-windows` steps and the four `m08-windows-exact` steps (x1–x4), each exit 0, each x step `1 passed; 0 failed` | `windows/{packaging,exact}-steps.tsv` → `{packaging,exact}.txt` and `-commands.txt`; the PC's step outputs in `windows-steps/` |
| Windows controller | C6-T d1 (`record-windows-controller.ps1`): 10 of 10, exit 0. sd d2 (`-WithoutProgramData`): 10 of 10, exit 0. | `windows-controller/`, `windows-controller-noprogdata/` |
| Release container | On the Mac's Docker (linux/arm64), T2's aarch64 archive `92545920…` (executable `2be4262a…`), from a harness checkout at H (ruling 102), 2026-12-17 13:38:28Z–13:39:29Z: `lifecycle/run-journey.sh` plain and `--kill-before-update`, each exit 0 and 35 ok; `a33/defaults-audit.sh` exit 0, 28 ok; `a33/artifact-scan.py` once per kept directory, each exit 0, 10 ok (the four T2 archives, the old one, and C6-T's s3a/s3b installer outputs). The test names equal C5's in all four files. | `release-container/` (`raw/` holds the run's own result files; no canary file, needle list or kept directory) |

**The PC job's other steps** (`windows-steps/`): s2b exit 2 is the correct candidate refusal, with nothing built. Its
first reason differs from the job's expectation because T2 is not an X+1: "the build commit 89ac7ffc… changes more than
the matrix slot (tools/packaging/compatibility-matrix.md) since its first parent" (`s2b-candidate-refusal.txt`). s5b
exit 101: 2 passed, 1 failed, 1 ignored; the one failure is `windows_console::windows_tui_standalone_access_and_stop`,
the blocked row; `windows_tui_walkthrough` passed. s5a 4/0, s5c 121/0, s5d 14/0, s5e 456/0. (Correction to the job
draft: `tui::console` and `tui::term` have no unit tests, so s5c does not include them.)

**Not run, by design** (each `unavailable` in `runs.json`, unchanged from C5): the WSL, Mode B, container, login and
clean-machine rows, which need the owner's PC window; and the lock procedures, which need the owner at a lockable
console.

## Linked records at T2

- the soak: `../soak-c6-89ac7ffc/` (S: lanes S and L pass at 72.00 h, 4320 ticks each, 0 unexpected failures, 0 unrequested
  attempts; container exit 0, 2026-12-17T07:29:29Z to 2026-12-20T07:29:32Z), `m08-a34-soak.json` (`blocked` by lane R,
  the PC cross-check and the release-managed row); its preconditions `../soak-preconditions-89ac7ffc/`;
- the bench: `../probe-c6-89ac7ffc/` (P, ruling 95: key_to_frame p95 0.67 ms under the slow store, unlock 49.1× the
  baseline) and `../bench-c6-89ac7ffc/` (B, ruling 96: 8 of 8 pass), `m08-a34-benchmarks.json` (`verified`; run commit H,
  drift T2..H `tools/benchmarks/m08/Dockerfile.secret-service` only, per each bundle's `run-commit.txt`);
- fuzz: `../../m08-fuzz/c6-t2/` (run commit H, build `c527f0ece3d2f478`; registry_hm1 and registry_script met the
  stopping rule, sshconf_eval reached the ceiling as a residual, 21 targets ran 1,800 s from seeds; 0 findings,
  0 artifacts), `m08-fuzz-campaign.json` (`verified`, ruling 115: ruling 87's no-corpus case applied);
- A32: `../../m09-t02/t2-89ac7ffc/`, `m09-a32-llm-harness-metrics.json` (rulings 89, 90, 99).

## The write

**The required inventory at T2** was regenerated with `tests/native/m08/refresh-inventory.sh` (ruling 69's procedure) at
H2 `02932064`, through heavy-gate, exit 0 (rulings 103–105). H2 fixes only the stale name at `case-index.json:221`. The
new `required-inventory.json` has sha256 `4298237a…`. The history: T2's committed `tests/native/m08/required-inventory.json` was C5's (sources
`dde124fa…`); T2's `.rs` sources digest is `9651e0b6…` (the generator's `sources_digest()`, on the scratch checkout).
`m08-evidence.py` refused it ("generated from other sources"). A diagnostic run with only that line forced (not a
record; the file was restored) printed 18 lines, for 7 distinct tests, that ran but are not in the inventory (new at T2: A29's three
`model_operations` tests, the three `native_sh` registry tests under A31 and M03-A09, `M02-A22`'s
`a_batch_reuses_parses_but_reads_each_alias_afresh`) and one inventory test absent from every log
(`heimdall_app-unit::operations::tests::remote_views_combine_whatever_the_record_order`). So the inventory is
regenerated as above, then `--write`. The X simulation at H2 (ruling 104, a scratch commit since removed) ran
`m08-evidence.py --write` with exit 0.

## Windows local-mode sections (ruling 107)

The Windows local-mode sections of A29, A31 and M04-A14 are `in_progress` because one built test is ignored there:
`heimdall_ipc-unit::windows::tests::connect_with_owner_verified_refuses_a_foreign_server`
(`crates/ipc/src/windows.rs:1622`, `#[ignore = "needs a second account (B2)"]`), which needs a second Windows account
(B2). Every other indexed test passed: 1175, 378 and 27, with 0 failed. The input it needs is recorded as `blocked` on B2
in each claim's cross-user row. This is unchanged since rc.1 (C5's records show the same three rows).

## The records step

`m08-packaging-macos::claims_table`, `python3 -I tools/validation/claims_table.py` at the records head `c04eba8e` (X 1
of 2, a clean tree), exit 0. Its output is `macos/records-steps/claims_table.log`. `macos/records-steps.tsv` goes
through `steps-to-log.py` into `macos/records.txt` and `macos/records-commands.txt` ("1 step(s) written, 0 failed").
`matrix_check_candidate` and `claim_audit` are steps of the gate, not of this suite (as at C5).

## X 2 of 2: `--write`

`python3 -I tests/native/m08/m08-evidence.py --config tests/evidence/artifacts/m08/exit-89ac7ffc/runs.json --write`
at the records head, exit 0: A29, A31, A33 and the exit record `blocked`, `m08-claims-a07-a23.json` `verified`.
`validate-records.py`: 170 records, 0 invalid. `tools/release/matrix.py --write` (no `--candidate`): the draft slot,
81 rows, which X+1 fills for T2 (ruling 103). `adapter_page_check.py --candidate` T2: OK. `claim_audit.py --check
--build` T2: 0 problems.

**The claims record moves from P to T2** (ruling 103 item 4, ruling 106). P+1 recorded it at P `4f907f80` (ruling 84).
From P to T2 the only change to an executable input is `crates/domain/src/claims.rs`: 19 `record_commit` values, 19
min/max version pairs moved from rc.1 to rc.2, and 5 `os_floor` values (65 lines changed each way). `--write` now
records A07 and A23 at T2 from T2's own runs.

## The audit refresh (after X 3 of 3)

X 3 of 3 `5af44036` wrote the rc.2 release notes and their claim-audit rows. `--write` was then run again on the clean tree at
`5af44036`, exit 0, so that the exit record embeds the claim audit as it stands at X's final head. The only change to any
record is `m08-exit-claims.json`'s `observed_result.claim_audit` and `claim_audit_gate`: 306 sentences (291 before),
327 rows not mapped (0 `template`), 0 check problems (2 before: the release-artifacts and claims records not yet at
T2). The rows, statuses and every other field are unchanged, and `validate-records.py` exits 0.
