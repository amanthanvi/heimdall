# Terminal and read path verification

The product and test candidate is `0f02ec73` on top of `75bf504f`, compared
with `af88b1a4`. This report covers integration tests. Release and soak
qualification are separate. All runs used disposable data. See the [review](review.md)
and [timings](measurements.md).

## Confirmations

On macOS, `75bf504f` passed 4,710 Rust tests and failed
`roundtrip_resize_before_redraw_triggers_nothing::stop_menu_yes` on
attempt 20. A suspended process resumed with the screen back at 120×40.
The old asynchronous resize counter missed the intervening 40×5 frame.
An answer queued before resume stopped the fixture work.

The revised guard checks for signals and live size on the input thread.
The four round-trip cases exercise a stop, a settings change, operation
cancellation and a network probe. Each makes 20 attempts and then checks
that fresh input works. The tests exercise the real PTY and an isolated
runtime. All four passed on macOS and Linux.

The blocked-output test fills the PTY before the prompt can appear.
Against the intermediate build it failed with exit 101 because Enter
accepted a word typed before the redraw. It passed with stale text
discarded, including after a resize. Changing the choice from Deny to
Approve and answering in one input batch also failed before its fix
and passed afterward. The ordinary launcher test failed with exit 101
when the CLI unblocked the caller's terminal signals and passed after
signal setup was limited to the TUI.

## macOS and cross-checks

The Apple silicon build used Rust 1.99.1 and a private test job with a
soft file-descriptor limit of 8,192. The machine's persistent settings
were unchanged.

| Command or check | Result |
| --- | --- |
| `cargo build --locked -p heimdall-testkit --bin hm-fixture-hook` | Exit 0 |
| `bash tools/validation/linux-xcheck.sh --workspace` | Exit 0 |
| `bash tools/validation/check.sh` | Exit 0. All 24 reported results including the overall status were zero. |
| Rust tests within that script | 4,689 workspace and 28 optional transport tests passed. None failed and 205 were ignored. |
| Native test runner self-tests | 612 passed, none failed |

The full check includes formatting, Clippy on macOS and the Windows
target, the unsafe inventory, the dependency audit, generated schemas,
release-mode test hook refusal, the reference wrapper, the harnesses and
documentation checks. The audit ran with the repository's existing
exceptions. The serde_json update fixed the three advisories listed in
[the dependency notes](../../../../docs/architecture/dependencies.md).

In earlier runs, a low descriptor limit and file metadata attached by
the interactive launcher caused fixture failures. Running the same checks
in the isolated job avoided those conditions without relaxing any
assertions. Under umask 0002 a disposable alias-collision fixture also
created group-writable paths. The test now gives its own directory and
config file private modes. The unsafe-permission refusal still passes.

The separate umask 0002 run used `cargo test --locked --no-fail-fast`.
It passed 1,785 store, credential, runtime, testkit, issuer, remote and
transport tests, 28 tests with the transport feature enabled and 395
local environment tests. All three commands exited 0. The total was
2,208 passed, none failed and ten ignored. The OpenSSH comparison target
ran separately on Linux, where all 15 tests passed.

## Native Linux

We ran `bash tests/native/m02/run-linux.sh` with `HM_ONLY` set to the 34
targets below. The runner cross-built the binaries on macOS and ran them
on native x86-64 Linux. We reran `e2e_run_m02` and `e2e_tui_m07` after
adding two signal-mask tests. Each run recorded 12 successful steps, exit 0,
unchanged SSH and Git metadata, zero redaction findings and no leftover
test processes. The runner removed its remote scratch.

| Scope | Passed | Failed | Ignored | Filtered |
| --- | ---: | ---: | ---: | ---: |
| 34 targets before the extra assertions | 2,302 | 0 | 8 | 1 |
| Two updated suites | 69 | 0 | 2 | 0 |
| Latest result per target | 2,304 | 0 | 8 | 1 |

An ordinary child retained both blocked terminal signals. After `S` in a
foreground TUI, the TUI had both signals blocked and its detached service
had neither blocked. This assertion reads only the signal mask from each
fixture process's Linux status file.

```text
heimdall-unit heimdall_adapters-unit heimdall_app-unit heimdall_credential-unit
heimdall_issuer-unit heimdall_localenv-unit heimdall_remote-unit heimdall_runtime-unit
heimdall_sshconf-unit heimdall_store-unit heimdall_testkit-unit heimdall_transport_iroh-unit
integration_sshconf_vs_ssh_g integration_doctor integration_runtime_m03
integration_paired_scope_m06 integration_projection_managed integration_projection
integration_managed_adapter integration_connections integration_runtime integration_store
model_operations model_operations_m03 model_timegate model_lock_behavior
model_sshconf_eval model_remote_roles e2e_tui_m02 e2e_tui_m03 e2e_tui_m07
e2e_cli_m07 adversarial_alias_collision e2e_run_m02
```

An earlier staging attempt with a different case index exited 101. Five
source scanners encountered binary AppleDouble files with a Rust extension.
Another test needs the compile-time checkout. A one-file reproduction
confirmed the extra invalid UTF-8 entry. The runner now disables AppleDouble
metadata for tar. Two six-target reruns, first with the environment override
and then with the corrected script, each passed 980 tests with one ignored
and the build-host case filtered. The six executable hashes matched across
the three runs. The build-host case passed on macOS.

## Native Windows

The Windows x64 MSVC runner used a fresh public checkout matching
`0f02ec73a68ad9bd1e8c6cd1c4404110d105c1f5`. The local M02 runner
(`run-windows-local.ps1 -Commit <sha> -ScratchRoot <private>`) built
the default-feature workspace with
`cargo test --workspace --locked --no-run` and ran the native binaries.
In 38 minutes 29 seconds all
23 commands and 151 binaries exited 0. Counting the nested WSL helper
once, 4,026 tests passed, none failed, 53 were ignored and the build-host
test was filtered. The CLI suite passed 447 tests, including 112 TUI tests.

The ConPTY walkthrough checked all eight views. It queued Enter followed
by 40×5 and 120×40 window events. Against the previous CLI (`75bf504f`)
the same walkthrough binary exited 101 at the assertion that Enter
had committed before the pending resize records. Against the candidate
it reported `screen changed: not sent`. After a real resize to 40×12 the
next key drew a frame in 3.6313 ms against the 100 ms limit.

The standalone journey used the pinned client wrapper and isolated WSL
loopback servers. The confirmed stop paused the profile's policies. Both
journeys enabled window events, observed raw input, restored the exact
original input mode with window events disabled, balanced alternate-screen
transitions and quit with exit 0.

All six evidence hashes matched. Both scans returned zero findings.
The fixture servers stopped, temporary files were removed, SSH and Git
metadata was unchanged, and no test pipes or processes remained.

The optional Go argv driver and release binaries were outside this run.
The earlier Windows run at `75bf504f` reported missing local SSH server
support in the remote unit tests and the route and route-enrollment
integration tests. We make no claim about those server-dependent paths.
