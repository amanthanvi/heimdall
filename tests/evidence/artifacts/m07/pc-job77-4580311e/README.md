# PC job 77: the M07 W10 candidate on native Windows, at `4580311e` (2026-11-30)

**FAIL, explained and fixed.** The job file is `PC-M07-W10CAND.md`. The orchestrator staged the job and checked its
outputs: they are redacted and scanned, with no user, host, SID, home path, canary or key (`canary-scan.txt`).

## The candidate run (`commands.txt`, `build.txt`, `tests.txt`, `host.txt`, `skipped.txt`)

- The M06 Windows harness with iroh: 153 test binaries, 151 at exit 0 and 2 at exit 101; 4077 results; canary 0.
- The two failing binaries failed in one way, in three tests (`failures-excerpt.md`): `uninstall` exited 5 with
  `SERVICE_UNAVAILABLE`, `effect_status: unknown`, "the runtime connection was lost":
  - `e2e_platform_m04`: `windows::native::a14_no_global_agent_takeover_inventory_identical` and
    `windows::native::inherited_state_dir_then_setup_rollback_and_uninstall`;
  - `e2e_store_generations`: `uninstall_lists_backups_earlier_generations_previous_binary_and_remote_pairings`.
- Every other named W10 row passed. The owner's digest and the Credential Manager count were unchanged, with no residue.

## Determinism (`d1-*`, `d2-*`, `d3-*`)

Each of the three tests re-run alone at the same commit: 5 of 5 runs failed the same way.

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
lowering the main-thread stack (`ulimit -s`): 960-640 KiB gave exactly this envelope, 1024 KiB passed.

Fixed in `0d9017a2`: the command runs on a named `heimdall-main` thread with an explicit 8 MiB stack. The Windows check
of the fix, with its revert half, is PC job 78 (`../pc-job78-0d9017a2/`).
