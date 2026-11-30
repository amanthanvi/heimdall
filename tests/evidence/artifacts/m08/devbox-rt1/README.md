# Devbox rows for M08 RT1 at `7be04615` (Linux x86-64; 2026-11-29)

These are RT1's runner-side rows (ruling: tests 1, 3, 4 and 5, plus Q4's file-login test), with test 2 and the
whole controller-driver suite added.

**The build:** cross-built on the Mac in the clean gate checkout at `7be04615`, through heavy-gate, with the zig
shims, glibc 2.31 floor and `native-test` profile (`build.sh`). It produced two test binaries plus the debug
`heimdall`.
- **Staged:** 361 MB, in one batch, under the 900 MB cap.
- **The run:** in one `mktemp -d` scratch directory, with `HOME` and `TMPDIR` inside it, no `SSH_AUTH_SOCK`, and
  `nice -n 10` (`run.sh`; output `run-7be04615.txt`).
- **Free space:** 3,959,428 KiB before staging, and 5,818,820 KiB after cleanup (other users' activity moved it in
  between).
- **The owner's ssh/git digest** (names, sizes and mtimes only): `485fbf3b6bb8c6dc9886cb95` before and after.
- **Cleanup:** the scratch directory was removed by exact path, and its absence checked.

| Row | Binary and filter | Result |
|---|---|---|
| r1 (test 1) | `integration_controller_driver_m06` `rt1_a_moved_authority_generation_never_reissues_a_live_grant` | 1 passed |
| r2 (test 2) | `… rt1_prepare_never_replaces_a_fully_installed_key_and_a_rekey_keeps_the_bindings` | 1 passed |
| r3 (test 3) | `… rt1_a_narrowing_still_ends_what_it_reaches_and_nothing_else` | 1 passed |
| r4 (test 4) | `… rt1_a_lifted_cutoff_and_resume_issuance_keep_a_live_grants_binding` | 1 passed |
| rq4 (Q4) | `… rt1b_after_a_rekey_a_login_through_the_bindings_files_succeeds` | 1 passed |
| r5 (test 5) | `e2e_exit_m06` `rt1_revoking_job_2_leaves_job_1_signing` | 1 passed, no `blocked` line |
| rcd | `integration_controller_driver_m06`, the whole suite | 80 passed |

Every row exited 0 and ran at least one test.
