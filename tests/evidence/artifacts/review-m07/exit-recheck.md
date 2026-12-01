# M07 exit scoped re-check

Checkout `d7379f8c` (range `e2349a2c..d7379f8c`, plus `acdc26d8` inside C3). Read only. No product source differs from C3 (`git diff --name-only e2349a2c..d7379f8c` lists no `*.rs`, `Cargo.toml`, or `Cargo.lock`). The generator was run once, without `--write`, against a scratch copy of `exit-e2349a2c/runs.json` (`summary_out` under this directory, `artifacts_root` the checkout's bundle). It exited 0. `git status --short` was empty afterwards. Reconstructed records (calling the generator's `records()` and writing only under this directory) match the eight committed `tests/evidence/m07-*.json` files byte for byte, and the scratch `case-summary.json` matches the committed one. That shows the records are what the generator emits. It does not by itself show that every prose claim around them is true.

Severity follows ADR-0009 §2.1. A wrong evidence record is a record. Nothing below has a trigger Heimdall must withstand (an ordinary crash, an I/O error, the user's own action, a remote party, or another account), so none is blocking.

## Findings

### M07X-01 — Windows `artifact_digest` is not the build.txt line digest the exit note says it is

- **Breaks:** `docs/architecture/m07-exit.md` §2, which presents one formula for the three platform digests.
- **Location:** `docs/architecture/m07-exit.md:81` (the Windows clause at :83). The value is stored on every Windows row, for example `tests/evidence/artifacts/m07/exit-e2349a2c/runs.json:132` and the Windows rows of `tests/evidence/m07-a19-structured-operations.json`.
- **What fails:** The note lists macOS `7532c36b…`, the devbox `91bceca3…`, and Windows `327a4347…`, then says the devbox figure is from each imported batch's `build.txt` and Windows is "from the bundle's `build.txt` (157 lines)." macOS and the devbox match `fill-run-facts.py`'s rule (sha256 of the `<platform> <name> sha256: <hex>` lines). Windows does not. `327a4347bd6f9cebcb42af76e097a9f33bb18e04e163f547d7374165f1660b81` is the importer's digest of the six bundle files in `FILE_SETS` order (`tests/native/m02/import-windows-bundle.py:308`). The 157 `sha256:` lines in `windows/build.txt` are real, and they are in `digests.txt`, but their line digest is `6651f9758cd526e3063b5d365067e2688d6908d7c3e56c0a52f72975ac07925d`.
- **Scenario:** Someone checks the Windows row the way the macOS and devbox rows check: hash the platform's lines in `digests.txt`. The row's `artifact_digest` does not match, so a good bundle looks substituted, or a substituted bundle can still show `327a4347…` as long as the six files hash the same.
- **Severity:** non-blocking. A wrong evidence record is a record. The binary lines and the run digest are intact (below). Nothing in this mismatch changes what a remote party, another account, or a crash can do.
- **Evidence:** reading, observed. sha256 of the six files `tests.txt`, `commands.txt`, `host.txt`, `build.txt`, `skipped.txt`, `canary-scan.txt` equals the recorded Windows digest. sha256 of the 157 formatted Windows lines does not. The same line formula equals the recorded macOS digest `7532c36be320517862694c237411083b7d0ff29c91ac86a1ddf95b0e9184a5c6` (3 lines) and the devbox digest `91bceca35d6b6e88608dca0dedf89df3f5b6e299688879c086db42c35f960de6` (136 lines). `digests.txt` is 296 lines and equals that concatenation. Its sha256 is the recorded run digest `c6fdf25f47eca92eccc8c2680d462719fc5f74cfd4d24a236d5b3a0455b22e86`. `macos/build.txt` sha256 is `7a310fe3264542c45f90d9efe151afaccd272795712914c29898c65668a5c53d`, the figure the note gives for M08's file.

### M07X-02 — Two checklist rows claim assertions the cited tests do not make

- **Breaks:** `tests/contracts/emitters.md` line 5: a row lists a test only where that test asserts the exact shape or exit.
- **Location:** `tests/contracts/emitters.md:14` (success document) and `:20` (event lines).
- **What fails:**
  - Success document. `tests/e2e/cli_m02.rs:1627` `setup_preview_apply_and_status_json_on_every_platform` calls `assert_envelope_valid` (`tests/e2e/cli_m02.rs:105`, which loads `envelope.schema.json` or `envelope.error.schema.json`). It does not assert `state` `succeeded`, `next.action`, or `warnings` as an array. `tests/e2e/cli_m01.rs:604` `every_exit_class_0_to_7_is_observed_through_the_real_binary` does assert those three fields at :620–628 and never calls a schema validator. The row attributes both the schema validation and those fields to both tests.
  - Event lines. `crates/heimdall/src/cli.rs:3734` `a_trim_is_the_last_line_and_exits_6` asserts `cursor` on the two backlog lines (:3760–3761) and `type` plus `payload` only on the `resync_required` line (:3762–3766). `tests/e2e/cli_m01.rs:1088` `until_succeeded`, used by the test at :1116, looks at `operation_id`, `type`, and `payload.state` only to decide when to stop. It does not assert `cursor` on live lines, and a live line that lacks those fields is simply not the stopping line.
- **Scenario:** A later edit drops `warnings` from a success envelope, or drops `type` from a backlog line. The cited test that the checklist treats as the proof of that field still passes. The checklist is what `m07-exit.md` §1 and m07-plan U3 name as the schema-to-emitter proof.
- **Severity:** non-blocking. A wrong evidence record is a record. The tests that do exist still pass on the three platforms (below). This does not mark a failed test `verified`, and it has no trigger Heimdall must withstand.
- **Evidence:** reading of the functions at the cited lines. Not a test run.

### M07X-03 — m07-plan §6's "no internal resolution traverses" is not an A19 member

- **Breaks:** m07-plan §6's A19 passing means (`docs/architecture/m07-plan.md:619`): "no internal resolution traverses." The case-index note (`tests/native/m07/case-index.json:174`) says `tests/contracts/emitters.md` maps each exercise item and pass-condition clause onto the group's members. `emitters.md` is the emitter checklist only. It does not mention traversal.
- **Location:** `docs/architecture/m07-plan.md:619`; `tests/native/m07/case-index.json:96` (the A19 `tests` object, which has no such member); the test itself is `crates/heimdall/src/client_resolution_tests.rs:320`.
- **What fails:** The A19 inventory is 247 tests. `no_internal_resolution_traverses` is not one of them, so the A19 record can stay `verified` if that check starts failing. Spec A19's own exercise list and pass condition (`spec.md:1109`) do not name this clause; the gap is against m07-plan §6, which is the exit mapping the records claim to satisfy.
- **Scenario:** A resolution path goes back to a whole-list read. The harness prints a failure. A19's 247 still pass, and the exit record stays at its current statuses.
- **Severity:** non-blocking. A wrong evidence record is a record: the index does not bind a clause the plan's passing means includes. The test did pass in these logs (one `ok` on macOS, the devbox, and Windows; no `FAILED`). The indexed `over_budget_whole_list_is_response_too_large` (`crates/app/src/operations/pages_m07_tests.rs:1420`) does assert `USAGE_ERROR` / `response_too_large`, so the neighbouring "none is `INTERNAL_ERROR` for size" clause is not in the same hole. `cli_exits_2_not_1` (`tests/e2e/cli_m01.rs:1595`) is also outside the index and also `ok` on all three platforms; the unit test above is the indexed proof of the refusal code. No trigger Heimdall must withstand.
- **Evidence:** the inventory has no `no_internal_resolution_traverses` or `cli_exits_2_not_1` string. Log search, observed: each name has one `test … ok` line and no `FAILED` line on each platform's imported logs.

### M07X-04 — m07-plan §6.1 still excuses a shorter G08 list than ADR-0013 §1.2

- **Breaks:** `docs/architecture/m07-plan.md:615` ("§6.1 controls the exit and ratification") together with the G08 sentence at :641.
- **Location:** `docs/architecture/m07-plan.md:641`. The amended list is `docs/decisions/0013-public-contract-freeze.md:55`. The proposal that "the condition holds" is `docs/architecture/m07-exit.md:170` and `progress.md:39`.
- **What fails:** §6.1 still says the only G08 excuses are rows blocked solely on B2, B3, or B8, and the deferred LLM metrics. Part 10 (`d7379f8c`) added two more to ADR-0013 §1.2: A32's Windows reference-wrapper journey (`159c9c23`, corrected in `dbd7c52f`) and the skew run against the M06 exit build (`cc0a3ab7`). §6's A32 table cell was amended for the skew run; §6.1's excuse list was not. `m07-exit.md` §7 cites the amended ADR list and says the condition holds. Under the plan sentence that claims to control ratification, those two `deferred_with_decision` rows are not excused.
- **Scenario:** The orchestrator ratifies from §6.1 and refuses G08, or ratifies from §1.2 and the plan still says the excuse list is the shorter one. The records themselves match the amended ADR (native A19 and A32 rows `verified` on the three platforms; the two deferrals are `deferred_with_decision`; A19's other open row is blocked solely on B3).
- **Severity:** non-blocking. A wrong evidence record is a record: two controlling texts disagree about which open rows ratification may ignore. The statuses in the JSON are not widened. No trigger Heimdall must withstand. ADR-0013's status line is still "proposed" (`docs/decisions/0013-public-contract-freeze.md:3`), so this re-check does not treat G08 as already closed.
- **Evidence:** reading of the three texts and of `git show d7379f8c` (only `m07-exit.md` and ADR-0013). The cited decisions match the rows: `159c9c23` sets the Windows journey to `deferred_with_decision`; `dbd7c52f` points it at `s3-w10-wrapper.txt`; `cc0a3ab7` adds the skew row and the §6 amendment.

### M07X-05 — The revocation note's "exit 6 only at :3463" is the `if`, not the return

- **Breaks:** the line citation in the dated note, not the conclusion.
- **Location:** `docs/decisions/0013-public-contract-freeze.md:219`. Code: `crates/heimdall/src/cli.rs:3463` is `if event.event_type == EventType::ResyncRequired`; the `return Code::ResyncRequired.exit_code()` is :3464.
- **What fails:** A reader who opens only :3463 does not see the return. The behaviour the note describes is the one in the function (below, under sound).
- **Scenario:** Someone "corrects" the note against :3463 and thinks exit 6 is not returned there.
- **Severity:** nit.
- **Evidence:** reading.

### M07X-06 — A27's case index does not declare the devbox

- **Breaks:** m07-plan §6's A27 platforms, "All" (`docs/architecture/m07-plan.md:622`), against `tests/native/m07/case-index.json:224`, whose `declared_platforms` are only `macos` and `windows`.
- **Location:** `tests/native/m07/case-index.json:224`.
- **What fails:** The generator still emitted a devbox row because the seven tests ran there and passed, and `m07-exit.md` §1 reports that row as `verified` (7). That part matches the logs. Because linux is not declared, a later devbox run that simply does not contain these tests does not open a gap row.
- **Scenario:** The devbox batch that holds `e2e_m07_powershell_hook` is dropped from `runs.json`. A27 stays `verified` on the two declared platforms with no linux `not_started` row.
- **Severity:** nit. The current record is not a false pass.
- **Evidence:** reading of the index, and the generator's linux A27 row: 7 passed, 0 failed, 0 excluded. Each of the seven names is `ok` in the devbox logs.

## What was checked and holds

**Records against the logs.** For every M07 group except A30, every test the inventory requires on macOS, the devbox, and Windows is `ok` in that platform's imported logs, and every `platform_only` exclusion is absent from that platform's logs (no `ok`, `FAILED`, or `ignored` line). The generator reported no stale exclusion and no evaluation error. Counts in the records match that pass:

| Group | macOS passed / excluded | Devbox | Windows |
|---|---|---|---|
| A19 | 247 / 0 | 247 / 0 | 229 / 20 |
| A20 | 10 / 0 | 10 / 0 | 1 / 10 |
| A27-M07 | 7 / 0 | 7 / 0 | 5 / 2 |
| A32 | 16 / 0 | 16 / 0 | 10 / 10 |
| CLI standalone | 4 / 0 | 4 / 0 | 3 / 1 |
| TUI standalone | 1 / 0 | 1 / 0 | 1 / 1 |

A19 stays `blocked` on the macOS foreign-owner row (`blocked_on` a disposable second macOS account, B3). A30 and the exit record stay `blocked` on B14 and B7. A32 stays `verified` with two `deferred_with_decision` rows, which `tests/evidence/README.md` says do not count. No row uses a status outside AGENTS.md's vocabulary. Every `blocked` row has a non-empty `blocked_on`.

Imported command logs are all `exit 0`: macOS 9 of 9 (`macos/commands.txt`), each of the twelve devbox batches, Windows 27 of 27. macOS `check.txt` has 24 step lines of the form `== <name>: exit 0`, including `overall`, and the `test result:` lines sum to 4696 passed, 0 failed, 205 ignored. Windows `test result:` lines sum to 4024 passed, 0 failed, 53 ignored, across 153 blocks. No `test … FAILED` line in the imported macOS, devbox, or Windows logs. `linux-batches-run.txt` records batch `b07b` and `b14a` at exit 101 and batch `b05` at exit 7; `run-linux-batches.sh:138` exits with the first nonzero batch code, so a run with that log exits 101. The records' limitations say the run is not green and name those batches. The twelve imported batches are the ones in `runs.json`, each at exit 0.

**Rulings.** The macOS logs are `exit-e2349a2c/macos/` only; `runs.json` has no second macOS platform and no exception path was required for the generator to accept the rerun (every macOS command in that file is exit 0). Windows logs are `windows/tests.txt` and `windows/commands.txt` only; nothing in the configuration reads an `e2-cli-m07` row. macOS digests are the three lines in `macos/build.txt`, not a hash of another checkout. B2 and B8 are cited in `m07-exit.md` §4 and are not copied in as A19 rows. The skew row is `deferred_with_decision`. `started_at` in the records is `2026-11-30T18:24:21Z`.

**Case index and cfg.** Spec A19's exercise list is in the indexed tests: success, pending approval, timeout, cancel, uncertain remote mutation (`model_operations` `a19_*`), duplicate events (`model_events` `duplicate_delivery_is_deduplicated_by_event_id`), expired cursor (`foreign_malformed_and_expired_cursors_require_a_resync`), backpressure (`a19_running_limit_gives_backpressure_and_persists_nothing`, `seventeenth_inflight_request_gets_backpressure`). The pass condition's other clauses (schemas and codes, timeout is not cancel, no blind replay, resync, bounded output) have indexed tests, apart from the traversal clause in M07X-03. The `platform_only` entries match the code's gates: `e2e_wrapper_m07` is `#![cfg(all(unix, debug_assertions))]` (`tests/e2e/wrapper_m07.rs:2`); `integration_ipc_unix` is `#![cfg(unix)]` (`tests/integration/ipc_unix.rs:15`); `e2e_tui_m07::pty` is `#[cfg(unix)]` and `windows_console` is `#[cfg(windows)]` (`tests/e2e/tui_m07.rs:184`, :2657); the two PowerShell exclusions and `enrollment_wait_explains_an_interrupted_step` are `#[cfg(unix)]` (`tests/e2e/m07_powershell_hook.rs:577`, :618; `tests/e2e/cli_m07.rs:1066`); `both_harnesses_complete_the_deterministic_tasks` is `#[cfg(unix)]` (`tests/e2e/harness_m07.rs:2025`); the two Windows-only testkit tests are `#[cfg(all(windows, feature = "fixtures"))]` (`crates/testkit/src/pinned_ssh.rs:2753`, `crates/testkit/src/lib.rs:1042`). `windows_tui_walkthrough` (`tests/e2e/tui_m07.rs:2843`) walks the views, resizes, and asserts the key after the resize is within the bar. It is `ok` only in the Windows log.

**The three `acdc26d8` tests.** `follow_without_a_cursor_starts_from_a_plain_snapshot` (`tests/e2e/cli_m07.rs:1759`), `follow_refused_prints_one_error_line` (:1809), and `follow_ends_with_one_error_line_and_exit_5_when_the_runtime_stops` (:1850) assert the shapes the checklist names: one snapshot head and exit 0; one error line with `effect_status` `none` for exit 2 and exit 5; the head, then one `SERVICE_UNAVAILABLE` line, and exit 5. They have no `cfg` of their own. Each is `ok` once on macOS, the devbox, and Windows.

**Revocation note.** `paired_frames_are_checked_and_revocation_ends_the_clients_sessions` (`tests/integration/remote_runtime_m06.rs:503`) asserts `payload.kind == "revoked"` at :583 and then a goodbye whose code is `CAPABILITY_UNAVAILABLE` at :587. `follow_stream` (`crates/heimdall/src/cli.rs:3384`) prints that event as a line, then on the goodbye prints one error envelope at :3444 via `transport_failure_envelope`, which keeps the goodbye's code (`crates/ipc/src/session.rs:2027`). `exit_code_for` (`crates/heimdall/src/output.rs:19`) returns that code's class. Exit 6 is only the `ResyncRequired` return. The note's "from code reading, not tested" matches: there is no CLI follow test of this ending. ADR-0013 §4 and §5.2 carry the dated correction. The same correction is on m07-plan RC02 and the U3 revocation bullet. I did not find a contract sentence that still states CLI exit 6 on revocation with no dated correction beside it.

**Part 10.** ADR-0013 §1.2's added rows match `159c9c23`, `dbd7c52f`, and `cc0a3ab7`, and `m07-exit.md` §7 names that list. `s3-w10-wrapper.txt` and `exit-e2349a2c/windows-extra/e4-w10-wrapper.txt` each show `test_control_endpoint … ok`, `Ran 40`, `OK`. The extra file's sibling `.exit` is `0`. The default connector is `reference_wrapper.py:320` (`connector = connector or (open_pipe if sys.platform == "win32" else open_unix)`), which calls `open_pipe` at :289. `hello_inspect_and_version_skew` is `ok` on macOS and the devbox and absent on Windows, which is what `#![cfg(all(unix, debug_assertions))]` requires. The native A19 and A32 rows meet the amended §1.2 condition; the open rows are the ones that list names. The status line was not changed.

**Prose numbers that match.** `m07-exit.md` §1's passed and excluded counts match the table above. `progress.md:39` and `docs/compatibility/matrix.md:693` leave the exit pending this re-check and do not mark a blocked row `verified`. Canary scans in the bundles say 0 occurrences. Command logs record the leak scan at 0 on macOS, Windows, and each imported devbox batch. A search of the exit bundles for `HEIMDALL_CANARY` values, private-key blocks, `/Users/…`, and `C:\Users\…` found none. The `/home/…` hits are the two fixture components that also appear in source (character sets of `.config` and `not.config`).

## What was not checked

- No `cargo` run and no `tools/validation/*` run, by the brief. "Passed" above means a `test <name> … ok` line in the archived log, not a test executed in this re-check.
- Job 80's `baseline-start.txt` is not in the checkout (the exit note says it is not one of the importer's six files). `2026-11-30T18:24:21Z` is the value in `runs.json`. It was not compared with a PC clock.
- The function names given for the two devbox failures (`adversarial_alias_collision::…`, `integration_testkit_m03::…`) are not in `linux-batches-run.txt`, and those batches' `tests.txt` files were not imported. The batch labels and exit 101 are in the log. The names were not confirmed.
- "112 digest lines compared across the two invocations, 0 differ" (`m07-exit.md:62`) is not a comparison recorded in the archive. The twelve imported `build.txt` files have 136 sha256 lines and 92 distinct names, and the same name does not carry two hashes. That is not a check of the number 112, and it is not a check of "157 binaries" on the devbox. Windows `build.txt` does have 157 sha256 lines.
- `open_pipe`'s README checks against a second Windows account were not re-derived past the case index's own limitation (fake-only refusals). The deferral says that, and this re-check did not treat it as closed.
