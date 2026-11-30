# PC job 77: the M07 W10 candidate on native Windows, at `4580311e` (2026-11-30)

**FAIL, explained and fixed.** The job file is `PC-M07-W10CAND.md`. The orchestrator staged the job and checked its
outputs: they are redacted and scanned, with no user, host, SID, home path, canary or key (`canary-scan.txt`).

## The candidate run (`commands.txt`, `build.txt`, `tests.txt`, `host.txt`, `skipped.txt`, `baseline-*.txt`, `s3-*.txt`, `s3.exit`, `step-exits.txt`)

- The M06 Windows harness with iroh: 153 test binaries, 151 at exit 0 and 2 at exit 101; 4077 results; canary 0.
- The two failing binaries failed in one way, in three tests (`failures-excerpt.md`): `uninstall` exited 5 with
  `SERVICE_UNAVAILABLE`, `effect_status: unknown`, "the runtime connection was lost":
  - `e2e_platform_m04`: `windows::native::a14_no_global_agent_takeover_inventory_identical` and
    `windows::native::inherited_state_dir_then_setup_rollback_and_uninstall`;
  - `e2e_store_generations`: `uninstall_lists_backups_earlier_generations_previous_binary_and_remote_pairings`.
- Every other named W10 row passed: the W10 rows (`s3-w10-build.txt`, `s3-w10-ps-hook.txt` 7 passed,
  `s3-w10-wrapper.txt` ran 40, OK with 22 skipped, `test_control_endpoint` ok; `s3-w10-h1.txt` ran 15 and
  `s3-w10-h2.txt` ran 117, both OK) at exit 0 (`step-exits.txt`, `s3.exit`).
- `baseline-start.txt` and `baseline-end.txt` record `cm=172 heimdall_like=0` (the Credential Manager count, no
  Heimdall-like entry) at both ends, with the owner's `.ssh`/`.gitconfig` digest equal.

## Determinism (`d1-*`, `d2-*`, `d3-*`)

Five targeted reruns at the same commit, each at exit 101 and failing the same way: `d1-gen-a` and `d1-gen-b`
(the uninstall-backups test), `d2-plat-a` and `d2-plat-b` (`inherited_state_dir_then_setup_rollback_and_uninstall`)
and `d3-plat-a14`. The three diagnostic runs (`d4-*`, below) failed the same way too. Per test: uninstall-backups
failed in the harness, twice in d1 and in d4; inherited_state_dir in the harness, twice in d2 and in d4; a14 in the
harness, in d3 and in d4.

## The diagnostic run (`d4-*`)

A test-only patch, never committed (sha256 `24e342140cc9d284f920bb0f6eab3598a3ff43c3141580e6e83aa5ba47f58cb5`), applied
to this commit on the PC and reverted after. With `HM_KEEP_RUNTIME_LOG=1` it printed the CLI's requests and transport
error and the runtime's log, paths masked. All three tests showed the same sequence: the uninstall fence was taken, the
first `pages/1` page of operations was sent, and the connection ended before any reply ("connection closed mid-frame",
which the client also reports for an end of stream between frames). The runtime log has no end for that session, no
panic and no "runtime stopping": the runtime process died.

## Cause and fix

A stack overflow of the runtime's main thread. `service run` polls the whole runtime on the thread that calls it (a
current-thread executor), and that was the process main thread, which Windows sizes at 1 MiB (Linux and macOS: 8 MiB).
W10's paged read of operations (PC4b) made the chain deep enough to overflow it in a debug build. Reproduced on macOS by
lowering the main-thread stack (`ulimit -s`): 960-640 KiB gave exactly this envelope, 1024 KiB passed (the M07
integrator's run on the macOS build host; not archived here).

Fixed in `0d9017a2`: the command runs on a named `heimdall-main` thread with an explicit 8 MiB stack. The Windows check
of the fix, with its revert half, is PC job 78 (`../pc-job78-0d9017a2/`).
