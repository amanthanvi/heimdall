# The schema-to-emitter checklist (m07-plan U3; A19)

Written at M07's exit (2026-11-30, at C3 `e2349a2c`) from the tests that exist, plus three `--follow` tests added for
the rows no test asserted (`acdc26d8`). A row lists a test only where that test asserts the exact output shape or exit
code. A test that only passes through the emitter is not listed. "Library level" means the test drives the emitting
function itself over a real IPC session, not the `heimdall` binary.

These are the rows m07-plan U3 promises (the success, pending and error documents; both `--follow` heads and the
error-only first line; event lines; the terminal exits). The case index's A19 group lists every test named here
(`tests/native/m07/case-index.json`).

| Row | Test that asserts it (target, file:line) | What it asserts |
|---|---|---|
| Success document | `e2e_cli_m02` `json::setup_preview_apply_and_status_json_on_every_platform` (`tests/e2e/cli_m02.rs:1627`); `e2e_cli_m01` `every_exit_class_0_to_7_is_observed_through_the_real_binary` (`tests/e2e/cli_m01.rs:604`) | Real `--json` success envelopes validate against `schemas/public-api/envelope.schema.json`, on every platform; `state` `succeeded`, `next.action`, `warnings` an array |
| Pending document | `e2e_cli_m02` `json::a11_noninteractive_errors_exit_codes` (`tests/e2e/cli_m02.rs:1739`, at 1798); `tests/e2e/cli_m01.rs:604`, at 684 | Exit 3, `INTERACTION_REQUIRED`, `next.decision_ref`, schema-valid; the accepted form is `state` `running`, `next.action` `observe`, exit 5 |
| Error document | `e2e_cli_m02` `json::a11_noninteractive_errors_exit_codes` (`tests/e2e/cli_m02.rs:1739`); `u9_usage_errors_exit_2_before_any_runtime_contact` (`tests/e2e/cli_m02.rs:1499`); at library level, `contracts` `code_table::error_envelope_golden_json_for_every_code` (`tests/contracts/code_table.rs:217`) | Exits 5, 6 and 2, each validated against `envelope.error.schema.json`; every code's error envelope matches its golden |
| `--follow` head, backlog start | `e2e_cli_m01` `operation_events_follow_resumes_from_cursor` (`tests/e2e/cli_m01.rs:1116`, at 1163) | `OK`, `running`, the boundary `cursor`, `snapshot` null, an exact `backlog`, no `resync_reason`; a resumed head with `backlog` ≥ 1 |
| `--follow` head, snapshot start | `e2e_cli_m07` `follow_without_a_cursor_starts_from_a_plain_snapshot` (`tests/e2e/cli_m07.rs:1759`); `tests/e2e/cli_m01.rs:1116`, at 1225 | With no cursor: one head line, `snapshot` an object, no `resync_reason`, no `backlog`, `next` `observe` from the cursor. After a foreign cursor: `resync_reason` `cursor_invalid` |
| Error-only first line | `e2e_cli_m07` `follow_refused_prints_one_error_line` (`tests/e2e/cli_m07.rs:1809`) | A failure before the head prints exactly one line, a `failed` error envelope with effect `none`, with its exit: a malformed `--operation` (`USAGE_ERROR`, 2) and no runtime running (`SERVICE_UNAVAILABLE`, 5). The runtime's own subscribe refusals (a snapshot over its cap, a store failure) print through the same path (`crates/heimdall/src/cli.rs:3395`) and have no e2e |
| Event lines | at library level, `heimdall` bin unit `cli::tests::follow::a_trim_is_the_last_line_and_exits_6` (`crates/heimdall/src/cli.rs:3734`); `tests/e2e/cli_m01.rs:1116` | Each line's `cursor`, `type` and `payload`; live lines' `operation_id`, `type`, `payload.state` and `cursor` through the binary |
| Exit 0 | `tests/e2e/cli_m01.rs:1116`, at 1223; `tests/e2e/cli_m07.rs:1759` | `--max-events` reached: exit 0 after the head. The Ctrl-C path is not asserted |
| Exit 6 after a gap | at library level, `crates/heimdall/src/cli.rs:3734` (trim) and `:3772` `a_lag_is_the_last_line_and_exits_6` | The one `resync_required` line is the last line; exit 6 |
| Exit 5 after a disconnect | `e2e_cli_m07` `follow_ends_with_one_error_line_and_exit_5_when_the_runtime_stops` (`tests/e2e/cli_m07.rs:1850`) | The head, then the runtime stops: the last line is the only error line, `SERVICE_UNAVAILABLE`; exit 5 |
| Revocation ending | on the wire, `integration_remote_runtime_m06` `paired_frames_are_checked_and_revocation_ends_the_clients_sessions` (`tests/integration/remote_runtime_m06.rs:503`) | The terminal `client` event with `kind: revoked`, then the goodbye with `CAPABILITY_UNAVAILABLE`. A local owner session, and so a local CLI follow, has no revocation ending. A CLI follow over a paired session would print the terminal event line, then the goodbye as its one error line, and exit 4 (`CAPABILITY_UNAVAILABLE`'s class), not 6. **That is from code reading at C1 (`follow_stream`, `crates/heimdall/src/cli.rs:3384`; the error line at :3444; exit 6 only at :3463), not tested.** The test needs the paired fixture; it is on the post-1.0 list (ADR-0013 §4 and §5.2, notes of 2026-11-30) |
