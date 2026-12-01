# The umask-002 set on macOS (M08 C4+)

**Why it exists.** C1 to C3 ran no test target under umask 0002 on macOS. The devbox's C3 row runs every target
natively under the devbox account's umask 0002, and it found one test defect there (`adversarial_alias_collision`, below).
The orchestrator's ruling of 2026-12-01 added this set: the localenv crate, the two targets that create managed files,
and every test target an M08 commit added. Its definition is `tests/native/m08/umask002-targets.txt` (`d89c3268`).

**How it ran.** Each line of the definition as `sh -c 'umask 002; exec cargo test --locked <line>'`, from the repository
root, through the lead's heavy-gate wrapper with `CARGO_BUILD_JOBS=4` and `TMPDIR=/tmp` (`run.sh.redacted`). The run was
at `1ea75c306b2e0ae957191df7a71fe050f9694156`, 2026-12-01 03:23:42Z to 03:50:44Z (`run.info`). That commit is C3 plus
records and test-only changes: the alias fixture fix `33fad997` and the fault-test wait `efe782c5` are in it; the
`sshconf_vs_ssh_g` fix `39b15bbc` is not. No `crates/*/src` file differs from C3.

## Results per target

`set-1` stopped at its first failing target (cargo without `--no-fail-fast`), so `set-1b` reran the localenv crate with
`--no-fail-fast`. A first `set-1b` attempt was ended by a T3 server restart while it waited in the heavy-gate wrapper,
before cargo ran (`set-1b-terminated-in-gate.log`); it ran nothing.

| Set | Target | Passed | Failed | Ignored |
|---|---|---|---|---|
| 1b | `heimdall_localenv` unit tests | 118 | 0 | 0 |
| 1b | `alias_collision.rs` (`adversarial_alias_collision`) | 5 | 0 | 0 |
| 1b | `doctor.rs` | 25 | 0 | 0 |
| 1b | `git_observe.rs` | 17 | 0 | 0 |
| 1b | `projection.rs` | 112 | 0 | 0 |
| 1b | `projection_git.rs` | 49 | 0 | 0 |
| 1b | `projection_managed.rs` | 24 | 0 | 0 |
| 1b | `projection_recovery_rows.rs` | 1 | 0 | 0 |
| 1b | `projection_replace.rs` | 29 | 0 | 0 |
| 1b | `projection_state_dir_guard.rs` | 6 | 0 | 0 |
| 1b | `sshconf_vs_ssh_g.rs` (`integration_sshconf_vs_ssh_g`) | **7** | **8** | 0 |
| 1b | `projection_recovery.rs` | 9 | 0 | 0 |
| 1b | doc tests | 0 | 0 | 0 |
| 2 | `integration_managed_adapter` | 55 | 0 | 0 |
| 3 | `integration_runtime_m03` | 60 | 0 | 0 |
| 4 | `integration_request_epoch` | 30 | 0 | 0 |
| 4 | `integration_runner_history_m08` | 14 | 0 | 1 |
| 5 | `adversarial_issuer_reservation_replay` | 2 | 0 | 0 |
| 6 | `adversarial_m08_fuzz_seeds` | 7 | 0 | 0 |
| 7 | `adversarial_m08_fuzz_seeds_iroh` | 1 | 0 | 0 |
| 8 | `adversarial_stale_signing_handle` | 1 | 0 | 0 |
| 9 | `adversarial_stategen_switch_faults` | 18 | 0 | 0 |
| 10 | `adversarial_store_generations` | 7 | 0 | 0 |
| 11 | `adversarial_support_bundle_redaction` | 16 | 0 | 0 |
| 12 | `e2e_request_epoch` | 12 | 0 | 0 |
| 12 | `e2e_store_generations` | 6 | 0 | 0 |
| 12 | `e2e_support_bundle` | 16 | 0 | 0 |

Exits (`run.info`): set 1 exit 101, sets 2 to 12 exit 0; set 1b exit 101 (`summary-1b.txt`: 12 of its 13 targets pass).
The counts are libtest's result lines (`summary.txt`, `summary-1b.txt`, and each `set-*.log`).

## `integration_sshconf_vs_ssh_g`: 7 passed, 8 failed under umask 002

- **The cause:** upstream OpenSSH on macOS (`OpenSSH_10.5p1`) refuses a group-writable configuration file: each failing
  case's `ssh -G` exited 255 with "Bad owner or permissions on <scratch>/…" (`set-1b.log`). The test's scratch tree took
  the umask. That is OpenSSH's behaviour, not Heimdall's.
- **The fix, test only:** `39b15bbc` makes the scratch tree private (0700 directories, 0600 files) before each `ssh -G`.
  With it, 15 passed and 0 failed under umask 002 (`sshconf-fix-umask002.log.redacted`) and 15 passed under umask 022
  (`sshconf-fix-umask022.log`).
- **The devbox (inference, not verified):** the devbox's C3 row ran this target natively under umask 0002 and it passed.
  Debian's OpenSSH carries the user-group-modes patch, which accepts a group-writable file whose group is the owner's
  private group (`docs/decisions/0008-managed-credential-integration.md`, "Ubuntu's OpenSSH and group-writable files"). Nothing here checked the devbox's files' modes.

## `adversarial_alias_collision`: before and after

- **At C3, under umask 002** (`alias-c3/c3.log.redacted`, in the C3 checkout): exit 101, 4 passed and 1 failed:
  `setup_applies_the_plan_with_the_conflict_and_leaves_the_users_lines` panicked with
  `[NotApplied { item: Ssh, reason: Some(UnmanageableFile) }]`. The product's refusal is correct (ADR-0007 §5.3 step 1:
  a group-writable `~/.ssh/config` is not edited); the fixture let the umask make its scratch `.ssh` group-writable.
  This is the devbox's C3 failure (batch b14a).
- **After the fix** `33fad997` (the fixture makes its scratch `.ssh`, config and Heimdall directories owner-only):
  `alias-c3/fixed.log.redacted` exit 0, 5 passed (`alias-c3/fixed.exit`; `alias-c3/fixed.blob` shows the test file's
  blob at `33fad997` equals the run's), and set 1b above, 5 passed under umask 002.

## Files and redaction

Files copied byte-identical (scanned first: no home path, account name, canary prefix or key armour): `run.info`,
`set-*.log`, `set-1b-terminated-in-gate.log`, `summary.txt`, `summary-1b.txt`, `sshconf-fix-umask022.log`,
`alias-c3/c3.exit`, `alias-c3/fixed.exit`, `alias-c3/fixed.blob`.

Redacted copies (`.redacted`): the home directory prefix in a path is replaced by `<home>`; nothing else changes.

| File | Original sha256 | Committed copy sha256 |
|---|---|---|
| `run.sh.redacted` | `02d997cd539b59675d4dce55bf055a8193aeaf6e6f2631472ee472e5bf4ed2e8` | `5ce7ad24976f11650ed67658fcfbad42f4ede3b480891de5c59892439a2ebe84` |
| `sshconf-fix-umask002.log.redacted` | `66fc6c98582ec36b74eae5bac800b2c2dddc67828d0a81a5c85607cb17e91f85` | `6425e088d2229a598486457ab0b32417936828d5903aec15e0084cb513ebb890` |
| `alias-c3/c3.log.redacted` | `e4e11bc6daa1d6e8ef754f50ae3c27f7d8c5d13fe6fec40cf51fe29bad73fb05` | `fe457beca8559b86705266f72b0e6266d732eed1dfe25262e776f71d58f75baa` |
| `alias-c3/fixed.log.redacted` | `1fcb795bd49743f92c0b45ead730617659e96f8d0523e0a3c59fa888a463acb6` | `1c1d987bb03aec0ce4bd53feea40412ca0710814c52af6cea7bcfa4a97b5118a` |

Byte-identical copies' sha256: `run.info` `1f40d09f…e1fc`, `summary.txt` `5dbd25b8…a90b`, `summary-1b.txt` `dc1ae9a3…1c45`,
`set-1.log` `3566d6da…0edc`, `set-1b.log` `3489c9db…1b4c`, `sshconf-fix-umask022.log` `ae020057…4d5a`.
