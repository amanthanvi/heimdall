# Devbox batch for the W4 candidate (Linux x86-64; 2026-11-29), at `b986c486`

The batch file was `DEVBOX-M08-W4CAND.md`, which the orchestrator reviewed and approved.

**The build:** cross-built on the Mac in the clean gate checkout at `b986c486`, through heavy-gate.
It used the zig shims, the glibc 2.31 floor and the `native-test` profile, with five
`m02_cargo_build` selections (`build.sh`). They gave the debug `heimdall`, 4 lib test binaries and
8 test binaries. The run also staged `schemas/` as a tarball, for `HM_REPO_ROOT`.
- **Staged:** 956 MB, under the 1.5 GB cap.
- **The run:** in one `mktemp -d` scratch directory (shown as `<scratch>`), with `HOME` and `TMPDIR`
  inside it, no `SSH_AUTH_SOCK`, `nice -n 10`, and `HEIMDALL_E2E_BIN` pointing at the copied binary.
  The script is `run.sh`, and its output is `run-b986c486.txt`.
- **Free space:**
  - 3,917,176 KiB before staging, above the 3 GB floor;
  - 2,938,076 KiB with the files staged;
  - 3,917,012 KiB after cleanup.
- **Cleanup:** the scratch directory was removed by its exact path, and its absence was checked. The
  Mac's cross-build output was removed too.

| Step | Binary and filter | Result |
|---|---|---|
| d1 | `heimdall-store` lib `restore` | 25 passed |
| d2 | `heimdall-store` lib `fence::` | 4 passed |
| d3 | `heimdall-stategen` lib | 16 passed |
| d4 | `adversarial_stategen_switch_faults` | 18 passed |
| d5 | `heimdall-runtime` lib `state_store::` | 2 passed |
| d6 | `heimdall-runtime` lib `request_fence` | 2 passed |
| d7 | `integration_request_epoch` | 28 passed |
| d8 | `integration_runner_history_m08` | 12 passed, and 1 ignored by design: `authority_history_growth`, run by `tools/benchmarks/m08/run-soak.sh` |
| d9 | `integration_controller_driver_m06` (SEC-1/4/5 and RF1 to RF3b) | 75 passed |
| d10a | `heimdall-credential` lib `unix_connections_beyond_the_bound_are_closed_and_stop_ends_every_one` (S2-06) | 1 passed |
| d10b | `heimdall-runtime` lib `the_serve_childs_message_queue_is_bounded` (S2-06) | 1 passed |
| d11 | `e2e_request_epoch` | 12 passed |
| d12 | `e2e_store_generations` | 4 passed |
| d13 | `e2e_support_bundle`, including the Unix pty confirmation, the prompt lock and the on-demand lock | 16 passed |
| d14 | `e2e_tui_m07` `pty::a20`, run serially (`--test-threads=1`): A20, debug build | 3 passed |

Every step exited 0. No step ran zero tests.
