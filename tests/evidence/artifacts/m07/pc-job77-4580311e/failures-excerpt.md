# Job 77 (W10 candidate 4580311e) Windows failures

Harness: M06 Windows local (iroh), 153 binaries: 151 exit 0, 2 exit 101 (e2e_platform_m04, e2e_store_generations). 4077 results. Canary 0. Job 75 (894288fb, W4) had every binary exit 0.

```

---- windows::native::a14_no_global_agent_takeover_inventory_identical stdout ----

thread 'windows::native::a14_no_global_agent_takeover_inventory_identical' (40916) panicked at crates\heimdall\..\..\tests\e2e\windows_m04.rs:920:13:
assertion `left == right` failed: step `uninstall` (exit 5)
  left: "SERVICE_UNAVAILABLE"
 right: "OK"
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- windows::native::inherited_state_dir_then_setup_rollback_and_uninstall stdout ----

thread 'windows::native::inherited_state_dir_then_setup_rollback_and_uninstall' (47048) panicked at crates\heimdall\..\..\tests\e2e\windows_m04.rs:1078:9:
assertion `left == right` failed: uninstall (exit 5)
  left: "SERVICE_UNAVAILABLE"
 right: "OK"


failures:
    windows::native::a14_no_global_agent_takeover_inventory_identical
    windows::native::inherited_state_dir_then_setup_rollback_and_uninstall


failures:

---- uninstall_lists_backups_earlier_generations_previous_binary_and_remote_pairings stdout ----

thread 'uninstall_lists_backups_earlier_generations_previous_binary_and_remote_pairings' (5856) panicked at crates\heimdall\..\..\tests\e2e\store_generations_cli.rs:1062:5:
uninstall --json failed: Output { status: ExitStatus(ExitStatus(5)), stdout: "{\"schema_version\":\"1\",\"state\":\"failed\",\"code\":\"SERVICE_UNAVAILABLE\",\"data\":{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"effect_status\":\"unknown\",\"message\":\"the runtime connection was lost\",\"next\":{\"action\":\"retry_after\"},\"retryable\":true}},\"warnings\":[],\"next\":null}\n", stderr: "" }
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    uninstall_lists_backups_earlier_generations_previous_binary_and_remote_pairings

test result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.92s
```
