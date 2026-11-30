# W10 scoped re-check

Checkout `159c9c230779306cb0f24e57206847b0bd38e4b9` (`git rev-parse HEAD` matched the expected commit). The branch is `t3/w10-scoped-recheck`, not `m07/w10`. The stop condition was a different HEAD, so the re-check continued. Read only: no `cargo`, no tests, no `tools/validation/*`, no `heimdall`. Line numbers are this commit. Evidence is a reading of the tree and of the committed job files, unless a line says otherwise. Nothing below was executed.

Severity is ADR-0009 §2.1. A finding is blocking only when it has a lasting effect on remote trust, recovery records, or the owner's data, or it bypasses consent, and the trigger is one Heimdall must withstand.

## Findings

### W10R-01 — non-blocking — W10B-04 is not closed when the targeted process has already exited

- **Concerns:** W10B-04 (REVIEW-b) and the ruling in the brief: the re-read right before the signal tells exited, still advertised, replaced, and unreadable apart, and only the still-advertised process is signalled. ADR-0006 §13.7 item 8 (the dated note at `docs/decisions/0006-public-contract-baseline.md:929-947`) is the signal rule; this finding is the success envelope on the exited arm.
- **Where:** `crates/heimdall/src/service_cmd.rs:908-916` (`fallback` reads the advertisement only when `process_start_time` still equals the recorded start time) and `:946-947` (`recheck` returns `Exited` whenever `alive` is false, and ignores `reread`). The success envelope is `:740-746`. The unit test locks the collapse in at `:1598-1599` ("Gone: whatever the file says now") and `:1622` (`fallback` returns `Some("exited")`).
- **What happens:** Unix `service stop` has already verified that the control endpoint's peer PID is the advertised PID, and the hello or `Shutdown` then fails as `StopFailure::Unreachable` (not `endpoint_untrusted` or `runtime_unreachable`). Before the signal, process A exits and another runtime B is advertised (different PID, or the same PID with a new start time). `alive` is false, so the advertisement is not read. The command exits 0 with `running: false`, `stopped: true`, `via: "exited"`, and A's PID. No signal is sent. B keeps serving. The same success is returned when A is gone and nothing is advertised, which is the case the ruling calls exited. The two are not told apart.
- **What this does not do:** It does not signal B. A PID mismatch before the hello is `endpoint_untrusted` and is not on this path (`client.rs:908-922`, `service_cmd.rs:799-801`). An advertisement that names someone else while A is still alive is `Recheck::Replaced` and is refused with no signal (`:950-953`, `:962-978`).
- **Why non-blocking:** The command writes no record and grants nothing. B was not started by this command. The lasting effect is a success envelope while another runtime is advertised. ADR-0009 §2.1's bar is a lasting effect on remote trust, recovery records, or owner data, or a consent bypass. A wrong stop answer is not that.
- **Evidence:** code reading. Test proposed, not run: in `crates/heimdall/src/service_cmd.rs`, `service_cmd::tests`, extend `the_signal_fallback_tells_gone_replaced_and_unreadable_apart` so `fallback` is called with A's PID and a start time that is not A's, while `instance.json` in that runtime directory names a different live PID. Command: `cargo test -p heimdall --lib service_cmd::tests::the_signal_fallback_tells_gone_replaced_and_unreadable_apart`. Expected with this source: `Ok("exited")`. The ruling's four-way split would refuse that case (no `running: false` success) because the file names another process.

### W10R-02 — non-blocking — job 77's README states rerun counts and other results the saved files do not contain

- **Concerns:** commit `86f6f2cd` and the brief's records check: a record states only what was observed.
- **Where:** `tests/evidence/artifacts/m07/pc-job77-4580311e/README.md:14` (Credential Manager count unchanged) and `:18` ("5 of 5 runs failed the same way") and `:33-34` (macOS `ulimit -s` reproduction at 960–640 KiB failed and 1024 KiB passed). The commit message of `86f6f2cd` repeats "5/5 deterministic".
- **What happens:** The saved alone-reruns are one failure each, and there are not five of them. `d1-gen-a.txt:30` and `d1-gen-b.txt:29` are the generations uninstall test (2). `d2-plat-a.txt:36` and `d2-plat-b.txt:35` are the inherited-state uninstall test (2). `d3-plat-a14.txt:35` is the a14 uninstall test (1). Each line is `test result: FAILED` with `0 passed; 1 failed`. The `d4-*` files are the diagnostic run, one failure each, not a fifth repeat of a determinism loop. `host.txt` records the ssh/git digest before and after as the same value, and records leftover process and pipe counts. It does not record a Credential Manager count. No file in that directory contains `ulimit`, `960`, or `640`. The diagnostic logs (`d4-gen.txt:13-14`, and the matching `d4-plat-*` headers) do show the connection ending with no panic line in the runtime log. That is a different observation from the stack-size reproduction.
- **Why non-blocking:** The three uninstall failures and the `SERVICE_UNAVAILABLE` / "the runtime connection was lost" envelope are in `failures-excerpt.md` and in those rerun logs. The defect is the README stating counts and a reproduction the bundle does not hold. It does not change a trust decision, a recovery record, or owner data. ADR-0009 §2.1's trigger is not met.
- **Evidence:** reading the files named above. Not a test.

### W10R-03 — non-blocking — the A32 decision says the wrapper smoke test ran against the candidate on Windows; the candidate job does not contain that run

- **Concerns:** commit `159c9c23` and the brief's records check. The status `deferred_with_decision` itself is used as `tests/native/m07/m07-evidence.py:86` and `:125-126` require: a non-empty `decision`. `e2e_wrapper_m07` is `#![cfg(all(unix, debug_assertions))]` (`tests/e2e/wrapper_m07.rs:2`). The H1/H2 Windows journey lines in the same decision match job 77: `tests.txt:1662-1663` and `:1698` (`e2e_harness_m07`, 5 passed, exit 0).
- **Where:** `tests/native/m07/case-index.json:176` (the `decision` string: `test_smoke.py` `test_control_endpoint` "is exercised natively against the real binary at the candidate"). The same clause is in `tests/native/m07/runs.json` limitations (the second bullet added in this commit).
- **What happens:** Job 77 is the candidate run at `4580311e`. `commands.txt:10-20` is `cargo test`, and it does not run `python3 -m unittest`. `tests.txt:2381-2391` is `e2e_wrapper_m07` with `running 0 tests` and exit 0. A search of that `tests.txt` finds no `test_control_endpoint`, `test_smoke`, or `RealBinarySmoke`. `tools/validation/check.sh:213` does run the wrapper unittest discover; that is the validation gate, and `test_smoke.py:91` constructs `Client` with the default connector, which is `open_pipe` only when `sys.platform == "win32"` (`reference_wrapper.py:320`). The code citations in the same sentence (default connector, `test_windows_native.py` accepting-path coverage, fake refusals in `test_windows_pipe.py`) match the sources. The execution claim does not match the archived candidate job.
- **Why non-blocking:** The row is still `deferred_with_decision` with a decision, and the missing test is named. The unsupported clause is that the pipe transport was observed on the candidate. No trust, recovery, or owner-data effect follows from the sentence. ADR-0009 §2.1's trigger is not met.
- **Evidence:** reading the files named above. Not a test.

### W10R-04 — nit — the `service stop` crate doc still says a connect failure falls back to SIGTERM

- **Concerns:** the brief's rule that `service stop --help` and `docs/user/` must not promise the old fallback, and ADR-0006 §13.7 item 8 as narrowed (`:931-937`): an endpoint that cannot be opened is `runtime_unreachable` with no signal.
- **Where:** `crates/heimdall/src/service_cmd.rs:40-45`. The help text is `crates/heimdall/src/cli.rs:1487` ("Ask the runtime to drain and stop."). `docs/user/` has no sentence that `service stop` signals on a failed connect.
- **What happens:** The opening sentence says Unix falls back to SIGTERM when the control endpoint cannot be used, and the parenthesis includes a connect failure. The code does not. `open_verified` maps "not listening" to `runtime_unreachable` (`client.rs:1095-1097` on Unix, `:1124-1125` on Windows). `request_shutdown` turns that reason, and `endpoint_untrusted`, into `StopFailure::Refused` (`service_cmd.rs:799-801`), which returns before `fallback` (`:753`). A hello or `Shutdown` that fails after the peer PID matched can still reach `fallback`. The later sentences in the same comment (`:46-53`) state the narrowed refusals. A reader who stops at the first sentence gets the pre-narrowing rule.
- **Why a nit:** The behavior matches the note. `--help` and `docs/user/` do not promise the old fallback. Only the crate comment does.
- **Evidence:** code reading.

### W10R-05 — nit — the event-page doc still says `more` is true whenever the page is full

- **Concerns:** W10A-03. The behavior is closed; this is the comment above it.
- **Where:** `crates/store/src/ext.rs:1776-1777`. The query and the flag are `:1794-1819` (`LIMIT limit+1`, `more = taken < sizes.len()`).
- **What happens:** The comment says `more` is true when the read stopped at `limit`. That is the old condition: a page of exactly `limit` events at the end of the log was `more: true`. The function now sets `more` only when the `limit+1` read returned a row that was not taken. The store test at `crates/store/src/lib.rs:2456-2465` asserts the exact-`limit` case is `more: false`.
- **Why a nit:** Callers copy `page.more` (`crates/app/src/events.rs:1146`). The flag is exact. The comment describes the bug the change removed.
- **Evidence:** code reading.

## Verdicts

| Item | Verdict |
|---|---|
| W10A-01 | closed |
| W10A-02 | closed |
| W10A-03 | closed (doc nit W10R-05) |
| W10B-01 | closed |
| W10B-02 | closed |
| W10B-03 | closed |
| W10B-04 | not closed (W10R-01) |
| W10B-05 | closed |
| W10C-01 | closed |
| ADR-0006 §13.7 item 8 note | closed for the signal and the two refusals (doc nit W10R-04) |
| A33H (`5968ab20`) | closed |

### W10A-01 — closed

`inspect_page` reads the restore epoch again after `inspect_rows` and returns `page_token_invalid` when it differs (`crates/app/src/operations/pages_m07.rs:840-848`, `token_invalid` at `:428-434`). `traverse_on` drops the partial list and restarts once on that reason (`crates/heimdall/src/client.rs:286-291`, `:379-381`). The test `a_restore_between_a_pages_token_and_its_rows_refuses_the_page` (`pages_m07_tests.rs:2232-2274`) raises the epoch on the test seam after the rows and asserts `USAGE_ERROR` / `page_token_invalid`, including a page that would have been `more: false`. The seam is `#[cfg(test)]` (`pages_m07.rs:838-839`). A restore that commits after that second read can still return a page whose rows are all from the old epoch; that page is one epoch, which is the case the client already had to tolerate between requests.

### W10A-02 — closed

`POLICY_HISTORY_LISTED` is 32, with the arithmetic on the constant (`crates/contract/src/trust.rs:328-343`). `policies_view_of` keeps the newest 32, oldest first, and sets `history_total` and `history_truncated` (`crates/app/src/operations/trust_m05.rs:2301-2333`). Both fields are serde-default and omitted at 0 and false (`trust.rs:314-318`). The rendered revision is `revision`, `cause` (`decision` or `narrowing`), optional `decision_id`, and `at`. `EnvironmentRemoved` is rendered as `narrowing` with no decision id (`trust_m05.rs:2307-2309`), so it does not add the environment id to the item. One revision's JSON, counting a 20-digit revision, the longer cause together with a 128-byte decision id (larger than either real variant), a 35-character timestamp, and a separating comma, is 242 bytes. jiff 0.2.38 prints a `Timestamp` as Zulu RFC 3339 with a year in `-9999..=9999` (`print_timestamp`), at most 31 characters, under the 35 the comment uses. 242 is under the 256 the constant takes. 32 × 256 is 8,192. The rest of the item except `environments`, counted field by field at maximum IDs and timestamps, is under the comment's 1,024, so 9,216 holds. PC17 (`docs/decisions/0013-public-contract-freeze.md:501`) states the same numbers. Both `inspect-policies` schemas carry `history_total` and `history_truncated` as optional (`schemas/public-api/inspect-policies.schema.json:123-132`; required list `:167-172` is policy id, revision, profile, environments). `schemas/examples/inspect.policies.json` omits the new fields; a zero `history_total` and a false `history_truncated` encode that way, which is what PC17 says an earlier document does. The test `a_long_policy_history_pages_within_the_item_bound` asserts the newest 32, the order, `history_total: 400`, `history_truncated: true`, and that the short policy omits `history_truncated` (`pages_m07_tests.rs:2285-2388`). The TUI lists `p.history` and does not say the list is cut (`crates/heimdall/src/tui/m05.rs:581-597`). `docs/user/limitations.md:131-135` says the pane does not say the list is cut, and that older revisions are kept and not shown. The unbounded `environments` list is the exclusion the ruling left out of scope.

### W10A-03 — closed

`stored_event_page_bounded` asks for `limit + 1` rows and sets `more` when a row past the ones taken was returned (`ext.rs:1794-1819`). Exactly `limit` events at the end of the log, all inside the budget, is `more: false`. The store test asserts that (`lib.rs:2456-2465`) and asserts `more: true` when another event follows (`:2451-2454`). `events.rs:1146` keeps that flag and also sets `more` when its own byte budget stops early. The doc nit is W10R-05.

### W10B-01 — closed

`service stop` calls `connect_advertised` with `Expect::StopLegacy` (`service_cmd.rs:782-789`). A peer PID other than the advertised PID returns `endpoint_untrusted` before the hello, whether or not the advertisement has an environment id (`client.rs:908-922`). That reason becomes `StopFailure::Refused` (`service_cmd.rs:799-800`), so neither `Shutdown` nor `fallback` runs. `Shutdown` is sent only after that check and after the hello (`:805`). The Unix signal runs only from `fallback`, and only for `Recheck::Signal`: the advertised PID's current start time still matches, and a re-read names that same PID and start time (`:908-917`, `:949-951`). Windows `fallback` waits and does not signal (`:982-988`). An open that verifies no peer is `runtime_unreachable` or `endpoint_untrusted` (`client.rs:1088-1128`) and is refused (`service_cmd.rs:799-801`). Both refusal messages name the PID and the operating system's tools (`:838-862`). The e2e is `service_stop_refuses_an_endpoint_another_process_serves_and_signals_nothing` (`tests/e2e/cli_m01.rs:1791-1833`). `cli_m07.rs:1700-1727` asserts the environment-id shape: `endpoint_untrusted`, the hello count unchanged, the other process still alive. `--help` and `docs/user/` do not promise a signal on a failed connect. The crate-doc sentence that still does is W10R-04.

No path in `stop` sends `Shutdown` or a signal to a process whose PID the connection did not just read from the peer. The signal compares start time at signal time, not a start time captured from the peer credentials. A PID recycled between `read_advertised` and the connect, by a process that then completes the hello, can be sent `Shutdown`. The signal path then sees the new start time and does not signal. That window is the same-user process that bound the control socket after the advertised process died. It is not filed: the connection did verify that peer, and the signal does not go to it.

### W10B-02 — closed

`observe events` and `Subscribe` call `filter_unnegotiated` (`crates/ipc/src/session.rs:1464-1468`, `:1522-1524`), which uses `refused_unnegotiated` (`:856-870`, `:875-918`). A missing capability the role cannot hold is `CAPABILITY_UNAVAILABLE` / `role_insufficient` (or `invitation_pending` when the invitation is pending). `SCHEMA_UNSUPPORTED` is only when every missing capability is one the role holds. The test `a_filter_the_role_cannot_hold_is_refused_by_role_first` (`:3264-3303`) asserts that code, reason, and effect for a viewer's `environment` filter on both observe and subscribe, asserts the dispatcher was not called, and asserts the owner-without-the-capability case stays `SCHEMA_UNSUPPORTED`.

### W10B-03 — closed

`stop` uses `InstanceInfo::read_advertised` (`service_cmd.rs:722-734`). `NotRunning` is the only success with `running: false` and `stopped: false`. `Unreachable` and `Untrusted` return `unreachable_stop` and `untrusted_stop` and do not signal. A later open failure with `runtime_unreachable` is the same refusal (`:799-801`). `cli_m07.rs:1562-1574` asserts `runtime_unreachable`, no `running` field, the PID, and the operating-system recourse, on the sockets-refusing fixture. Windows does not probe the pipe inside `read_advertised` (`crates/runtime/src/instance.rs:369-378`); the client's `open_verified` is what returns `runtime_unreachable` for a missing or busy pipe (`client.rs:1124-1125`), and that is refused before `fallback`. That Windows branch was read, not run.

### W10B-04 — not closed (W10R-01)

The alive re-read tells the three remaining cases apart, and only `Recheck::Signal` calls `terminate` (`service_cmd.rs:915-918`, `:949-955`). The exited arm does not read the advertisement, and it is a success. See W10R-01.

### W10B-05 — closed

The environment-id mismatch says "no request was sent" (`client.rs:943-946`). The hello has already been written; the request has not. `service status` returns that error. `service stop` replaces every `endpoint_untrusted` from the connect with `untrusted_stop` (`service_cmd.rs:799-800`), which is the B-01 message (PID and operating-system tools, no signal).

### W10C-01 — closed

`docs/user/limitations.md:123-125` says the retired projection row is deleted once cleanup has finished with the file, either removed or left in place because it changed. That matches cleaner success: `delete` returns `Ok(())` for a removed file and for a file left because the bytes or the identity changed (`crates/localenv/src/projection/cleaner.rs:126-137`), and the supervisor deletes the row on that `Ok`. The old "confirms the file gone" sentence is gone.

### ADR-0006 §13.7 item 8 — closed for the behavior

The dated note (`docs/decisions/0006-public-contract-baseline.md:929-939`) matches the stop path read under W10B-01 and W10B-03: signal only after the verified peer PID is the advertised PID and the re-read still names that process's start time, and the hello or `Shutdown` failed otherwise than the two refusals; another process's endpoint is `endpoint_untrusted` with no `Shutdown` and no signal; an endpoint that cannot be opened is `runtime_unreachable` with no signal; both messages name the PID and the operating system's tools. §13.6 item 8 carries the one-line narrowing (`:855-856`). The e2e name in the note is the test in `cli_m01.rs`. The unit-level fallback sentence matches `the_signal_fallback_tells_gone_replaced_and_unreadable_apart`, with the gap in W10R-01. The crate-doc nit is W10R-04.

### A33H — closed

`Store::read_self_environment_record` (`crates/store/src/lib.rs:531-585`) opens with the same read-only flags and busy timeout as `open_read_only`. `check_version` still returns `NewerSchema` when `user_version` is above this build, `AdoptionFenced` for the fence, and `Corrupt` for version 0 with schema objects (`migrations.rs:179-196`). Version 0 with no objects is `OlderSchema` (`lib.rs:552-556`). At `SCHEMA_VERSION` the function is `read_only_from`, including `verify_schema`. Below that it runs `integrity_check`, sets `query_only`, `foreign_keys`, and `trusted_schema=OFF`, requires `meta` and `environments`, and reads `meta.self_environment_id` and `environments.record_json` (`:1820-1826`, `ext.rs:909-913`). It does not call `apply`. The read transaction is deferred because `read_only` is set (`lib.rs:856-860`). The `Store` does not leave the function. Migrations `0002`–`0018` do not name `environments` or `self_environment_id` outside a `--` comment or the word `managed_environments` (the word-boundary test is `lib.rs:3667-3693`; a search of `crates/store/migrations/` agrees: `0001` creates the table, `0007` and `0014` mention the key in comments, `0002:90-96` and `0014:34` write other meta keys). `EnvironmentRecord` and `EnvironmentPermissions` are unchanged since `f5616784` (`git log -L` on those structs). `installation_is_runner` uses this read and still maps every store error to `STATE_UNAVAILABLE` with nothing launched (`launch_flow.rs:750-777`). `connect` calls it before `connect_as` (`connect_cmd.rs:186-191`). The kind test treats a runner at schemas 14, `SCHEMA_VERSION - 1`, and `SCHEMA_VERSION` as a runner, and a newer store as `STATE_UNAVAILABLE` (`launch_flow.rs:1306-1385`). The e2e `connect_and_run_reach_the_runtime_from_a_store_an_update_left_at_an_older_schema` (`tests/e2e/store_generations_cli.rs:993-1115`) uses a native-session store for the success path and asserts the failure path leaves the database unchanged apart from an empty `-wal` and a `-shm`. Those tests were not run here. The brief's revert proof was not re-run.

### Records otherwise

Job 78's README matches the files that were read: `step-exits.txt` (13 passed / 0 failed / 19 ignored for the platform binary; 5 passed for the generations binary; the three revert runs exit 101), `f1-gen.txt` (5 passed, `HEIMDALL_E2E_BIN set=False`), `r2-gen.txt` (the same `SERVICE_UNAVAILABLE` envelope as job 77), `s2-revert.txt` (those two files), `baseline-start.txt` and `baseline-end.txt` (Credential Manager 173 and TEMP 3,835 at both ends, the same ssh/git digest). A search of both job directories found no `HEIMDALL_CANARY`, no `BEGIN OPENSSH PRIVATE`, and no home path that was not already a placeholder (`<user>`, `<winuser>`, `<R>`, `S-1-<redacted>`). `canary-scan.txt` says the canary count is 0. `commands.txt:26-27` records that scan and a leak scan of 0. Those scans were not repeated. The 153 / 4,077 figures in `failures-excerpt.md:3` were not re-counted from `tests.txt`.

`159c9c23` records the narrowed fallback as unit-level only (`tests/native/m07/runs.json`, the sentence added in that commit). That matches the code: the e2e covers the other-process refusal, and `the_signal_fallback_tells_gone_replaced_and_unreadable_apart` is the signal classification. The synthetic selftest expects the wrapper row to be `deferred_with_decision` and A32 to verify (`selftest_synthetic.py:376-379`, `:434-437`). That selftest was not run.

## Could not check

- No test, `cargo` build, or `tools/validation/check.sh` was run. The brief's focused-test pass list, the full-gate result, and the A33H revert proof were not re-observed.
- Native Windows and WSL were not run. The Windows `service stop` branch was read: it does not signal. Pipe-owner and server-process checks were not executed.
- Job 77 and job 78 were read, not re-run. The 153-binary and 4,077-result totals were not re-counted.

No `target/` directory was created. No scratch files were written outside `/tmp/hm-w3/w10-recheck/out/`.

Report: `/tmp/hm-w3/w10-recheck/out/REVIEW.md` — 0 blocking, 3 non-blocking, 2 nits.
