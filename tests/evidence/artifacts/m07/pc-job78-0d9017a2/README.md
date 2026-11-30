# PC job 78: the job 77 fix on native Windows, with its revert proof, at `0d9017a2` (2026-11-30)

**PASS.** The job file is `PC-M07-W10FIX.md`. The orchestrator staged the job and checked its outputs: they are
redacted and scanned, with no user, host, SID, home path, canary or key. Every row recorded
`HEIMDALL_E2E_BIN set=False`, so each ran the `heimdall` that cargo had just built (`step-exits.txt`).

| Step | Result |
|---|---|
| s0 | exit 0: clone at `0d9017a237396105f383f8bf7b617f604dc0b646`, pinned toolchain; the guard found `MAIN_STACK_BYTES` in `main.rs` (`s0-guard.txt`) |
| `f1-plat` | `e2e_platform_m04`, the whole binary: 13 passed, 0 failed, 19 ignored |
| `f1-gen` | `e2e_store_generations`, the whole binary: 5 passed, 0 failed |
| `f2-a14` | `windows::native::a14_no_global_agent_takeover_inventory_identical`: 1 passed |
| `f2-inherited` | `windows::native::inherited_state_dir_then_setup_rollback_and_uninstall`: 1 passed |
| `f2-gen` | `uninstall_lists_backups_earlier_generations_previous_binary_and_remote_pairings`: 1 passed |
| s2 revert | `git checkout 0d9017a2~1 -- crates/heimdall/src/main.rs crates/heimdall/src/tui/worker.rs`: exactly those 2 files changed (`s2-revert.txt`); cargo rebuilt `heimdall` |
| `r2-a14`, `r2-inherited`, `r2-gen` | the same three tests: each **failed** (exit 101), with `uninstall` exit 5 `SERVICE_UNAVAILABLE`, job 77's failure |
| s2 restore | the two files restored, `git status --porcelain` empty (`s2-restore.txt`) |
| s3 | exit 0: the end checks |

**Baselines, start and end** (`baseline-start.txt`, `baseline-end.txt`, `host-state.txt`, `tmp-entries.txt`): the
owner's digest matched; Credential Manager 173 entries at both ends; TEMP 3,835 entries at both ends; no
`HKCU\Software\HeimdallTest`.

The new Unix regression test of the fix
(`uninstall_and_its_runtime_run_on_a_main_thread_stack_smaller_than_windows_default`) is `#[cfg(unix)]`, so it is not
in this Windows run. It runs in `tools/validation/check.sh`.
