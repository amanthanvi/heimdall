# Devbox batch for the W4 candidate at `894288fb` (Linux x86-64; 2026-11-29)

This re-runs `DEVBOX-M08-W4CAND.md`'s 15 steps without change. It adds `d15`, the Unix purge tests
in the `heimdall` bin, and `d16`, the `heimdall-localenv` lib's `fs::` and `git::` tests. They cover
RF4 and RF4b's Unix changes after the `b986c486` batch (`../devbox-w4cand/`): the purge's
`O_NOFOLLOW` anchoring, the lock-race test, and the runner store's R4 scope.

**The build:** cross-built on the Mac in the clean gate checkout at `894288fb`, through heavy-gate,
with the same zig shims, glibc 2.31 floor and `native-test` profile (`build.sh`). It had seven
selections, including `-p heimdall --bin heimdall`, whose unit-test binary was staged as
`heimdall_bintest`.
- **Staged:** 1.2 GB in all, over the 900 MB cap, so it ran as two batches, one after the other: A
  at 617 MB and B at 579 MB. Each ran in its own `mktemp -d` scratch directory (`<scratch>`), with
  `HOME` and `TMPDIR` inside it, no `SSH_AUTH_SOCK`, and `nice -n 10`. Batch B's `HEIMDALL_E2E_BIN`
  is the copied debug `heimdall`. The scripts are `run-A.sh` and `run-B.sh`, and their outputs are
  `run-894288fb-A.txt` and `run-894288fb-B.txt`.
- **Free space** (KiB, against a 3 GB floor):

  | Point | Free |
  |---|---|
  | Before | 3,990,400 |
  | Batch A staged | 3,358,376 |
  | After A | 3,989,560 |
  | Batch B staged | 3,397,248 |
  | After B | 3,980,804 |
- **The owner's ssh/git digest** (a hash of the names, sizes and mtimes of `~/.ssh/*` and
  `~/.gitconfig`; no contents were read): `485fbf3b6bb8c6dc9886cb95` before and after.
- **Cleanup:** each scratch directory was removed by its exact path and its absence checked. The
  Mac's cross-build output was removed too.

| Step | Binary and filter | Result |
|---|---|---|
| d1 | `heimdall-store` lib `restore` | 25 passed |
| d2 | `heimdall-store` lib `fence::` | 4 passed |
| d3 | `heimdall-stategen` lib | 16 passed |
| d4 | `adversarial_stategen_switch_faults` | 18 passed |
| d5 | `heimdall-runtime` lib `state_store::` | 2 passed |
| d6 | `heimdall-runtime` lib `request_fence` | 2 passed |
| d7 | `integration_request_epoch` | 29 passed |
| d8 | `integration_runner_history_m08` | 14 passed, and 1 ignored by design: `authority_history_growth`, run by `tools/benchmarks/m08/run-soak.sh` |
| d9 | `integration_controller_driver_m06` | 75 passed |
| d10a | `heimdall-credential` lib `unix_connections_beyond_the_bound_are_closed_and_stop_ends_every_one` | 1 passed |
| d10b | `heimdall-runtime` lib `the_serve_childs_message_queue_is_bounded` | 1 passed |
| d11 | `e2e_request_epoch` | 12 passed |
| d12 | `e2e_store_generations` | 4 passed |
| d13 | `e2e_support_bundle` | 16 passed |
| d14 | `e2e_tui_m07` `pty::a20`, run serially: A20, debug build | 3 passed |
| d15a | `heimdall` bin `purge_sweep::`, including `the_purge_deletes_the_state_logs_and_flat_migration_backups` | 30 passed |
| d15b | `heimdall` bin `uninstall_cmd::` | 83 passed |
| d16a | `heimdall-localenv` lib `fs::` | 9 passed |
| d16b | `heimdall-localenv` lib `git::` | 5 passed |

Every step exited 0, and none ran zero tests.
