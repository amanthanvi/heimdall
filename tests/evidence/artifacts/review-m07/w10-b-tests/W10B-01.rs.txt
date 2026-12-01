// Proposed addition, not run.
// Place inside `service_status_reports_only_the_verified_connection` in
// `tests/e2e/cli_m07.rs`, after the block that advertises a different live pid
// with `Some(FIXTURE_ENV)` and checks `service status`.
//
// Command:
//   cargo test -p heimdall --test cli_m07 service_status_reports_only_the_verified_connection
//
// Expected with the current tree: the hello count increases (Shutdown follows the
// hello, because the PID check is skipped when environment_id is present), and the
// other process is signalled when the fixture does not answer Shutdown.
// Expected if the guarantee holds: endpoint_untrusted, the other process still
// alive, hello count unchanged.

// let mut other = std::process::Command::new("/bin/sleep")
//     .arg("30")
//     .env_clear()
//     .stdin(Stdio::null())
//     .stdout(Stdio::null())
//     .stderr(Stdio::null())
//     .spawn()
//     .unwrap();
// let other_started = heimdall_runtime::platform::process_start_time(other.id()).unwrap();
// advertise(other.id(), other_started, Some(FIXTURE_ENV));
// let before = hellos.load(Ordering::SeqCst);
// let out = cli_output(&home, cli(&home, &root, &["--json", "service", "stop"])).await;
// let env = json(&home, &out, &out.stdout);
// let still_alive = other.try_wait().unwrap().is_none();
// other.kill().unwrap();
// other.wait().unwrap();
// assert!(still_alive, "stop signalled a process that was not the verified peer: {env}");
// refused(&out, &env, "endpoint_untrusted");
// assert_eq!(hellos.load(Ordering::SeqCst), before, "no hello was sent");
