# PC job 76: RT1's Windows controller-of-runners rows, at `7be04615` (2026-11-29)

**PASS.** The job file is `PC-M08-RT1.md` (sha256 prefix `a114c2237487ba21`). The orchestrator staged the job and
checked its outputs; they are redacted and scanned, with no user, host, SID, home path, canary or key.

| Step | Result |
|---|---|
| s0 | exit 0: clone at `7be04615e3a34502f6b434249c302d1a1aef250e`, pinned toolchain |
| `rt1-test1` | `rt1_a_moved_authority_generation_never_reissues_a_live_grant`: 1 passed, 0 failed (77 filtered out) |
| `rt1-cd-suite` | `integration_controller_driver_m06`, the whole suite: 78 passed, 0 failed, no `blocked` line |
| s-end | exit 0 |

**On 78 tests:** the job file's "at least 80" floor contradicted its own `#[cfg(unix)]` note. Exactly two tests in
`tests/integration/controller_driver_m06.rs` are `#[cfg(unix)]`, so Windows doesn't compile them:
- `a_remotely_issued_grants_binding_lists_the_runners_k_env_identity_only` (`:4110`);
- `rt1b_after_a_rekey_a_login_through_the_bindings_files_succeeds` (`:4380`).

The Linux suite runs 80 (`../devbox-rt1/`), so 78 is the full Windows count.

**Both are runner-only paths, so they don't apply to Windows, and this is not a coverage gap.** Windows is not a runner
in 1.0:
- `spec.md:152` lists the managed Windows remote runner as "Later";
- a runner's management line names POSIX paths only (`crates/remote/src/line.rs:77`, `check_abs_path`);
- `remote init` cannot render that line on Windows (`crates/heimdall/src/m06_cmd.rs:4007`);
- `crates/heimdall/src/doctor_cmd.rs:2836` records the same, from J74-4.

The re-key path runs only on a runner:
- `SignerTable::rekey_grant` is called only from `RunnerIssuance::prepare` (`crates/runtime/src/runner_issuance.rs:635`);
- `rematerialize_after_rekey` is called only from `RunnerRuntime`'s install-complete hook (`crates/runtime/src/runner.rs:370`).

The other test exercises the runner-grant materialize path. Both have native coverage on Linux (`../devbox-rt1/`);
macOS: the RT1 gate's test step at `7be04615` (log not in the repository).

**Baselines, start and end:**
- the owner's ssh/git digest: `26:39bb1c54a9bc0af2bb6f5291` at both ends;
- Credential Manager: 172 entries at both ends;
- no `HKCU\Software\HeimdallTest` and no `%LOCALAPPDATA%\Heimdall`;
- TEMP: 3,831 entries at both ends. The only change was two GUID `.tmp` files that a system process removed during
  `rt1-test1`;
- DWM: 448 MB, then 440 MB;
- free space on C:: 237.4 GB, then 229.8 GB.
