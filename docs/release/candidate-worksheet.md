# Candidate worksheet: Heimdall 1.0.0-rc.1

plan §10.3; m08-plan §2 U8 and §12. **Phase A, 2026-11-30, on `main` `872921c2`.** Fields that do not depend on the
release candidate are filled. Each field that does depend on it names where its value comes from, and what fills it at
phase B. M09-T04 audits this worksheet against all 80 requirements and 36 cases, and M09-T05 records the decision. The
decision field at the end stays empty.

**Evidence discipline.** No field below is filled from a pre-candidate run. Where an earlier run exists it is named as
supplementary, pre-candidate, and it sets nothing.

## 1. The candidate

| Field | Value | Source, and what fills it |
|---|---|---|
| Version | `1.0.0-rc.1` | The lead's bump (U8 brief; ADR-0014 §7 H8). Today `main` reads `0.1.0-m01` (`Cargo.toml:45`, `[workspace.package]`), mirrored in `Cargo.lock`, `fuzz/Cargo.lock`, `crates/domain/src/claims.rs`, `crates/support/src/screen.rs` and `docs/user/adapters.md` |
| Tested commit | pending | The candidate commit the lead names. The records' `build_commit` |
| Archive commit | pending | The tested commit's child, which changes only the matrix (`tools/release/README.md`) |
| Date | pending | The candidate's records (`started_at`) |
| Stable or a named preview | not decided here | M09-T05 (m08-plan §7.6) |

## 2. Build digests

Source: `tests/evidence/m08-release-artifacts.json`, each archive's `BUILD-RECORD.json`, `SHA256SUMS` and the SBOMs
(U3b, U4b). All pending: no candidate archive exists.

| Target | Built on | Archive sha256 | Executable sha256 | SBOM digest | Signature, as produced |
|---|---|---|---|---|---|
| `aarch64-apple-darwin` | the Mac (`build-release.sh`) | pending | pending | pending | ad-hoc, linker-signed, not notarized (B13 changes it) |
| `x86_64-unknown-linux-gnu` | the Mac (`build-release.sh`, zig) | pending | pending | pending | none |
| `aarch64-unknown-linux-gnu` | the Mac (`build-release.sh`, zig) | pending | pending | pending | none |
| `x86_64-pc-windows-msvc` | the PC (`build-release.ps1`) | pending | pending | pending | unsigned (B16 changes it) |
| `SHA256SUMS` | the release set | pending | | | unsigned; held in the repository's history (B16 changes it) |

Supplementary, pre-candidate: the release-set dry run at `76595543`
(`tests/evidence/artifacts/m08/release-dryrun/76595543/README.md`) built and verified three of the four archives. It is
not the candidate's.

## 3. Stack and dependency versions

The candidate's values come from its `BUILD-RECORD.json` and SBOMs. On `main` `872921c2` they are:
- **Toolchain:** Rust 1.99.1 (`rust-toolchain.toml`; `rust-version` in `Cargo.toml`), edition 2024.
- **Locked crates:** 553 packages in `Cargo.lock`. Among them: ratatui 0.30.2, crossterm 0.29.0, tokio 1.54.1,
  rusqlite 0.41.1 (libsqlite3-sys 0.39.1), ssh-key 0.6.7, clap 4.6.7, serde 1.0.229, and, for the iroh preview only,
  iroh 1.4.2 and rustls 0.23.46.
- **Accepted dependency residual:** RUSTSEC-2026-0620, curve25519-dalek 4.1.3's AVX-512 backend
  (`docs/architecture/dependencies.md`). The fuzz campaign runs in the Mac's Linux arm64 container, or its record names
  the host CPU (hand-off 8).

## 4. Gate ADR status

Source: the gate ledger in `docs/architecture/m08-exit.md` §3, which is generated from `tests/native/m08/claim-audit.json`.
It is re-read at phase B.

| Gate | Status at phase A | What is open |
|---|---|---|
| G01 | open (ADR-0001 proposed; ADR-0004 §4 provisional floors) | the floors' clean-machine confirmation (the owner's PC window; B15); the baseline worksheet (B7, M09) |
| G02 | recorded; Q-D open | practical distribution and signing (U3, U4 at the candidate), or `preview-only` |
| G03 | recorded; rows blocked | B2, B4, B5 |
| G04 | open (ADR-0008 proposed, revision 6) | the A03 Mode B lock row; B3, B11, B12, B13; M04-F4 |
| G05 | recorded | none |
| G06, G07 | closed at M06's exit (2026-11-24) | none for M08 (ADR-0012's header is stale) |
| G08 | open (ADR-0006 and ADR-0013 proposed) | ratification after M07's U9 |
| G09 | recorded (ruled, Q7) | none recorded |

## 5. Requirement and case results

**The 36 cases.** At the candidate, each result comes from `tests/evidence/m08-exit-claims.json`: its rows, labelled
`<platform> · <section>`. The earlier exit records are the records of their own builds, and give no candidate result.

| Case | Earlier exit record (status at its own build) | M08 section(s) at the candidate | Result at the candidate |
|---|---|---|---|
| A01 Existing access and repository-free use | `m02-a01-existing-access.json` (blocked at `e4f43f84`) | M02-A01 | pending (the exit suite at the candidate) |
| A02 A normal working week | `m05-a02-trusted-week.json` (blocked at `85e67bfe`) | M05-A02 | pending (the exit suite at the candidate); A02's M09 run is M09's |
| A03 Approve, lock, continue | `m03-a03-lock-continuity.json` (blocked at `2b79aac1`); `m04-a03-mode-b-lock.json` (blocked at `50dbc86b`) | M03-A03, M04-A03-mode-b | pending (the exit suite at the candidate) |
| A04 Access changes and snapshot isolation | `m05-a04-access-changes.json` (blocked at `85e67bfe`) | M05-A04 | pending (the exit suite at the candidate) |
| A05 Expiry, automatic reentry, and hard cutoff | `m05-a05-expiry-cutoff.json` (blocked at `85e67bfe`) | A29, M05-A05 | pending (the exit suite at the candidate) |
| A06 Idempotency and interrupted requests | `m01-a06-idempotency.json` (verified at `b89743ae`) | M01-A06 | pending (the exit suite at the candidate) |
| A07 Revoke races and disconnected enforcement | `m01-a07-revocation.json` (verified at `b89743ae`); `m03-a07-revocation.json` (verified at `2b79aac1`); `m06-a07-runner-disconnected.json` (blocked at `0a5def03`) | A29, CLAIMS-A07-A23, M01-A07, M03-A07, M06-A07 | pending (the exit suite at the candidate) |
| A08 Time and machine lifecycle | `m01-a08-time.json` (blocked at `b89743ae`); `m04-a08-login-entry.json` (blocked at `50dbc86b`) | A31, M01-A08, M04-A08-login | pending (the exit suite at the candidate) |
| A09 Enrollment, rotation, and safe rollback | `m03-a09-enrollment.json` (blocked at `2b79aac1`) | A31, M03-A09 | pending (the exit suite at the candidate) |
| A10 Certificate scope and issuer separation | `m03-a10-scope-issuer.json` (blocked at `2b79aac1`) | A29, M03-A10 | pending (the exit suite at the candidate) |
| A11 Fixed provider and interaction limits | `m02-a11-provider-interaction.json` (blocked at `e4f43f84`) | M02-A11 | pending (the exit suite at the candidate) |
| A12 WSL Mode A | `m04-a12-wsl-mode-a.json` (blocked at `50dbc86b`) | M04-A12 | pending (the exit suite at the candidate) |
| A13 WSL Mode B | `m04-a13-wsl-mode-b.json` (blocked at `50dbc86b`) | M04-A13 | pending (the exit suite at the candidate) |
| A14 Native Windows endpoint behavior | `m04-a14-windows-native.json` (blocked at `50dbc86b`) | A29, A31, M04-A14 | pending (the exit suite at the candidate) |
| A15 Containers, bastions, and forwarding | `m04-a15-containers-bastion.json` (blocked at `50dbc86b`) | A29, M04-A15 | pending (the exit suite at the candidate) |
| A16 Concurrent environments | `m05-a16-concurrent.json` (blocked at `85e67bfe`) | A29, M05-A16 | pending (the exit suite at the candidate) |
| A17 Crash and stale cleanup | `m01-a17-local-restart-recovery.json` (verified at `b89743ae`) | M01-A17-local | pending (the exit suite at the candidate) |
| A18 Export, clones, and workspace trust | `m05-a18-portable-trust.json` (blocked at `85e67bfe`) | M05-A18 | pending (the exit suite at the candidate) |
| A19 Structured operations and uncertainty | `m01-a19-operations.json` (verified at `b89743ae`) | M01-A19 | pending (the exit suite at the candidate) |
| A20 TUI and accessible operation | none yet (M07's exit is not recorded; `progress.md`: M07 W9 `in_progress`) | M07-A20 | pending (the exit suite at the candidate) |
| A21 Truly passive doctor | `m02-a21-passive-doctor.json` (verified at `e4f43f84`) | A29, M02-A21 | pending (the exit suite at the candidate) |
| A22 Configuration precedence and conflicts | `m02-a22-configuration-precedence.json` (verified at `e4f43f84`) | M02-A22 | pending (the exit suite at the candidate) |
| A23 Multiplexing and deadline effects | `m03-a23-deadline-connections.json` (verified at `2b79aac1`) | CLAIMS-A07-A23, M03-A23 | pending (the exit suite at the candidate) |
| A24 Remote work without its controller | `m06-a24-runner-without-controller.json` (blocked at `0a5def03`) | M06-A24 | pending (the exit suite at the candidate) |
| A25 Pairing and management role boundaries | `m06-a25-roles-invitations.json` (blocked at `0a5def03`) | A29, M06-A25 | pending (the exit suite at the candidate) |
| A26 Iroh, route failover, and trust | `m06-a26-iroh-routes-trust.json` (blocked at `0a5def03`) | M06-A26 | pending (the exit suite at the candidate) |
| A27 Child and protocol byte integrity | `m02-a27-child-integrity.json` (blocked at `e4f43f84`); `m04-a27-byte-integrity.json` (verified at `50dbc86b`) | M02-A27, M04-A27, M07-A27-M07 | pending (the exit suite at the candidate) |
| A28 Narrow delegation | `m05-a28-delegation.json` (blocked at `85e67bfe`) | A29, M05-A28 | pending (the exit suite at the candidate) |
| A29 Hostile input and authorization forgery | `m01-a29-local-hostile-input.json` (blocked at `b89743ae`); `m05-a29-hostile-input.json` (blocked at `85e67bfe`) | A29, M01-A29, M05-A29; the linked fuzz record | pending (the exit suite and `m08-fuzz-campaign.json`) |
| A30 User comprehension and friction | none | none | not M08's: M07's and M09's (B14, B7) |
| A31 Packaging, update, recovery, and uninstall | `m04-a31-setup-uninstall.json` (blocked at `50dbc86b`) | A31, M04-A31; the linked release-artifacts record | pending (the exit suite and `m08-release-artifacts.json`) |
| A32 Agent and developer composition | none yet (M07's exit is not recorded) | M07-A32 | pending (the exit suite at the candidate) |
| A33 Secrets and data minimization | `m03-a33-secrets.json` (verified at `2b79aac1`) | A33, M03-A33 | pending (the exit suite at the candidate) |
| A34 Performance and soak | none (M08's case) | A34-PRE (the preconditions); the linked benchmark and soak records | pending: `m08-a34-benchmarks.json` and `m08-a34-soak.json` (the soak lands last) |
| A35 Consumer/provider reference matrix | `m02-a35-reference-matrix.json` (blocked at `e4f43f84`) | M02-A35 | pending (the exit suite at the candidate) |
| A36 Release claim audit | none | none | M09's (the release claim audit; M09-T04) |

**The 80 requirements.** At the candidate, each comes from the records' `requirement_ids` and plan.md's traceability
table. On `main`, 72 of the 80 are named by at least one M08 section. The other 8 are:
- R-DI-08, R-QU-01, R-QU-07 and R-QU-08: their case is A36 (M00, M09).
- R-QU-06 and R-UX-08: their cases are A02 and A30 (M09).
- R-AP-05 (A19, A17; M07) and R-RT-07 (A08, A17; M04): their cases are rerun (M01-A19, M01-A17-local, M01-A08), but those
  groups do not name the requirement.

M09-T04 rules on these 8.

## 6. Platform coverage

Source: `tests/native/m08/runs.json` (the platforms and their accounts) and, at the candidate, the exit record's rows and
the relabelled compatibility matrix (`tools/release/matrix.py --check --candidate`).

| Platform | Account kind | At the candidate |
|---|---|---|
| macOS arm64, the build host | developer | runs (the cargo rows, the packaging steps, the candidate checks) |
| Linux x86-64, the devbox | developer | runs (the Linux harness) |
| Windows 11 x86-64, the PC | developer | runs (a staged PC job: the Windows harness, the packaging and exact-name steps) |
| Windows controller journey; cross-host journey | developer | run, if the lead stages them (the M06 regression rows) |
| Linux arm64 release archive, a capped container on the Mac | none | runs: the lifecycle journeys, benchmarks, soak, fuzz (supplementary for native arm64) |
| Linux x86-64 clean machine, a fresh WSL2 distribution | clean-machine | blocked: the owner's idle window on the PC |
| WSL distributions, Mode B, containers, the login entry (regression rows) | | blocked: the owner's idle window on the PC |
| Lock procedures (macOS, Windows, Mode B) | | blocked: the owner at a lockable console |
| Windows and macOS clean machines | clean-machine | blocked: B15 |
| Windows and macOS fresh accounts | fresh-account | blocked: B2, B3 |
| Linux arm64 native | | blocked: B9 |

## 7. Skipped tests

At the candidate these come from the exit record: every `ignored` result, every `excluded_without_rationale`, every
`platform_only` exclusion and its rationale. A36's rule applies: no planned or skipped test is labelled passed. Known on
`main`:
- The two in-box-client tests are `#[ignore]`d in the harness run and run by exact name in their own scenario
  (`m08-windows-exact`).
- The soak's growth workloads are child entries, run by `run-soak.sh`.
- Windows has no native test of `remove_flat_backups` while the flat-backups purge test is `#[cfg(unix)]` (hand-off 2).

## 8. Unresolved defects and residuals

**The claims table's residuals** (`crates/domain/src/claims.rs` `RESIDUALS`; each is carried to the release record and
reviewed in M09-T03, ADR-0009 §3). Their probes run in the exit suite's RESIDUALS section.

| Residual | Platform | Exposure | Decision | Probe |
|---|---|---|---|---|
| `windows_purge_entry_replaced_between_check_and_delete` | windows-x86_64 | None | None | `purge_sweep::tests::windows_purge_refuses_a_junction_and_names_its_residual` |
| `purge_entry_placed_in_quarantine_is_deleted` | any-any | None | None | `purge_sweep::tests::an_entry_placed_inside_a_quarantined_directory_is_deleted` |
| `purge_restore_copy_log_placed_between_check_and_rename` | any-any | None | None | `uninstall_cmd::tests::r13_review_restore_race_preserves_replacement_record` |
| `purge_recovery_copy_and_marker_forged_together` | any-any | None | None | `uninstall_cmd::tests::w5_i01_planted_marker_with_garbage_copy_keeps_database` |
| `purge_recovery_copy_overwritten_between_check_and_unlink` | any-any | None | None | `uninstall_cmd::tests::w5_j01_copy_overwritten_after_check_keeps_originals` |
| `issuer_request_hold_absent_for_leader_and_lease_work` | any-any | None | None | `issuer::residual_leader_shaped_sign_unconfirmed_stop_keeps_no_admission` |
| `holder_approval_spawns_waiting_work_with_the_holder_lease` | any-any | None | None | `code citation: crates/app/src/operations.rs` |
| `uninstall_sweep_uses_cli_runtime_dir_not_recorded_locators` | any-any | None | None | `uninstall_cmd::tests::uninstall_report_names_the_swept_roots` |
| `issuer_cleanup_cancelled_kill_on_drop_signals_unreaped_child` | any-any | None | None | `issuer::recheck4_cancelling_stop_must_not_signal_unverified_child` |
| `uninstall_fence_release_stuck_until_holder_work_ends` | any-any | None | None | `operations::uninstall_fence_m03::tests::fence_release_stuck_past_its_bound_refuses_with_the_restart` |
| `same_user_agent_with_a_terminal_can_attend` | any-any | None | None | `a29_only_an_interactive_session_may_attend` |
| `request_working_directory_is_a_same_user_claim` | any-any | None | None | `a29_hostile_working_directories_move_no_trust` |
| `first_ordinary_ssh_after_a_free_slot_fails_once` | any-any | None | None | `u5::u5_ordinary_ssh_activates_the_personal_default` |
| `workspace_identity_unavailable_is_refused` | any-any | None | None | `code citation: crates/project/src/observe.rs` |

**Stated residuals for 1.0** (in `docs/user/limitations.md`, each pinned by its test or decision; see the claim audit):
- the issuer's pre-restart reservation can be signed again within 60 s of a restart, never published and still counted
  (`adversarial_issuer_reservation_replay`);
- the Windows state-file check can be raced between the check and the open by a program with the rights to replace
  entries;
- pre-release builds against the first candidate's layout (ADR-0014 §3.2 item 8, W3-R05);
- `SystemDrive` on a share (U1b);
- the system Git file and its includes, which Git reads itself (W4-RF4b);
- the Iroh serve child has no connection cap, in a preview outside the release.

**Post-1.0 obligations:**
1. **Rollback across a state format change** (hand-off 11, the orchestrator's ruling of 2026-11-30). No test covers going
   back across a state format change. The older build refuses a newer store, and that refusal is tested (M07's RF4
   record; `older_build_on_newer_store_refuses_and_touches_nothing`). It does not block 1.0, because no earlier
   supported release exists. `docs/operations/update-and-rollback.md` names only the tested path.
2. **RT1 Q5:** an ended grant stays in the controller's delivered set, and each pass gets `CREDENTIAL_EXPIRED`. A fix
   touches about four crates and needs a contract decision (`docs/architecture/m08-w3-units.md`).
3. **RT1 N1:** nothing retries a failed binding-file rewrite. The files keep naming the replaced key, and a login through
   them fails closed.
4. **`autostart::macos` `remove()`** ignores `bootout`'s result and reports Removed while the job may still be loaded.
   It should confirm that the label left `gui/<uid>` (bounded), and say so.
5. **`cli.rs:3035`:** the event-stream loop registers Ctrl-C late. **`service_cmd.rs:452`:** the non-Unix
   `stop_on_signal`. Neither is a confirmation.
6. **The M02 inventory script's `jq` filter** (`tests/native/m02/refresh-inventory.sh:74-77`) errors and is skipped. It is
   fixed before any run that goes through it (hand-off 5; `tests/native/m08/refresh-inventory.sh` refuses until then).
7. From the limitation statement: `reauthorize_client`; `ReportedPolicy` membership in the runner's report; automatic
   removal of the management lines at uninstall; client path overrides; report paging.
8. The issuer reservation's hardening: a reservation row that names its runtime instance, so a restarted child refuses
   an earlier instance's reservation (m08-plan §7.1).
9. Not a residual: `routes_trust`'s mechanism is fixed by RT1 (`a26_iroh_routes_trust`).

**Claim-audit entries still open** (`docs/architecture/m08-exit.md` §5): LIM-062, LIM-063, LIM-109, and the 19
claims-table entries (Q1).

## 9. Known limitations

Sources: `docs/user/limitations.md`, `docs/release-notes/v1-candidate.md`, and
`docs/release-notes/m03-macos-ca-key-access.md` (kept while macOS releases are ad-hoc signed: B13). Every sentence has a
claim-audit row. At phase A, 160 rows are intended, 22 open, 3 template and 13 mapped (pointers only). The audit runs at
the candidate build (`claim_audit.py --check --build <candidate>`).

## 10. Independent-review status

- **U8's own review:** one re-check (Grok via Cursor) after phase B, of the records against their artifacts, the claim
  audit and this worksheet (ADR-0009 §2.1). Not done.
- **M09-T03,** the independent re-check of the candidate: not done (M09's).
- The M08 waves' reviews are recorded in `progress.md` and `tests/evidence/artifacts/review-m08/`. They are reviews of
  their own commits, not of the candidate.

## 11. Benchmark and soak references

- **`tests/evidence/m08-a34-benchmarks.json`:** pending. The candidate's archives are measured against spec §15.1
  (ADR-0014 §6.1). Supplementary, pre-candidate: rehearsals 1 and 2 at `76595543`
  (`tests/evidence/artifacts/m08/bench-rehearsal/README.md`).
- **`tests/evidence/m08-a34-soak.json`:** pending. The 72-hour soak on the candidate's archive lands at least 72 hours
  after it starts (ADR-0014 §6.2–§6.5). Supplementary, pre-candidate: the six-hour rehearsal
  (`tests/evidence/artifacts/m08/soak-rehearsal-6h/README.md`).

## 12. Update and rollback test

Source: `tests/evidence/m08-a31-lifecycle.json`, pending. These run at the candidate:
- The lifecycle journeys in the release container: update with active work, with and without an unclean stop before it,
  then rollback, roll forward and the refused rollback across the generation layout.
- The store-generation fault sets.
- The clean-machine first journeys (blocked on the owner's PC window and B15).

The rollback rows carry hand-off 11's limitation (§8, item 1).

## 13. Outstanding runs at the candidate

Each run is the lead's. Each record is finalized as its run's output exists:
- **The combined exit suite** (macOS, the devbox and a staged PC job): waits on the candidate commit and on the M02 `jq`
  fix (Q4).
- **U3b** (the archives, the clean-machine journeys, reproducibility): the candidate commit. The clean machines wait on
  the PC window and B15.
- **U4b** (provenance: build records, SBOMs, notices): the candidate's archives.
- **U1a** (the fuzz campaign; only the targets whose inputs changed are rerun): the candidate commit.
- **The `--features iroh` matrix run:** the candidate commit and the `jq` fix. PC job 77 is supplementary,
  pre-candidate evidence.
- **U5b** (the benchmarks, then the 72-hour soak): the candidate's archives. The soak lands last.
- **The claim audit at the candidate build:** every record above.

## 14. Rows a `go` would have to waive

Each of these rows stays blocked, or not started, without the input named.

| Row | Record | Blocking input |
|---|---|---|
| A29's and A33's cross-user rows | `m08-a29-hostile-input.json`, `m08-a33-secrets.json` | B2 |
| Every Linux arm64 native row (A29, A31, A34) | the A29, A31 and A34 records | B9 |
| Windows and macOS clean-machine first journeys | `m08-a31-lifecycle.json` | B15 |
| Linux x86-64 clean machine (M08-LINUX-X64) and the WSL rows (M08-WSL) | `m08-a31-lifecycle.json` and the regression sections | the owner's idle window on the PC |
| Windows fresh-account install, update and uninstall | `m08-a31-lifecycle.json` | B2 |
| macOS fresh-account install, update and uninstall | `m08-a31-lifecycle.json` | B3 |
| A real-account login after logout | `m08-a31-lifecycle.json` (carried from M04) | B12 |
| A34's macOS release rows | `m08-a34-benchmarks.json` | B3 |
| The macOS K_ca row across an update (the issuer's CA key after an update on an ad-hoc-signed build) | `m08-a31-lifecycle.json` | B3 |
| A34's Windows release rows and the handle cross-check | `m08-a34-benchmarks.json` | B2 |
| A34's provider row | `m08-a34-benchmarks.json` | B1 |
| Linux x86-64 benchmarks; the 6-hour soak cross-check | the A34 records | the owner's idle window on the PC |
| The release-managed soak row | `m08-a34-soak.json` | B3 or B11 |
| Signature claims beyond macOS ad-hoc | `m08-release-artifacts.json` | B13 (macOS), B16 (Windows, `SHA256SUMS`) |
| The regression sections' lock procedures (macOS, Windows, M04's Mode B lock row) | `m08-exit-claims.json` | the owner at a lockable console |
| The defaults audit | `m08-a33-secrets.json` | none: no harness exists (Q2). A unit builds it, or the orchestrator rules the row |
| The scan of the update artifacts beyond the archives | `m08-a33-secrets.json` | none: no harness exists (Q3) |

## 15. Authorizations still missing

- The owner inputs of m08-plan §12: B1, B2, B3, B9, B11, B12, B13, B15, B16, B17 (the licence, and the name and
  identifier confirmations, without which no release of any kind ships) and B18 (the vulnerability-reporting route), the
  idle PC window, and a lockable console. B8 is optional: it would allow a native x86-64 72-hour run.
- The independent review: M09-T03.
- The owner's release authorization: M09-T06. Publication is a separate authorized action (plan §10.3).

## 16. Decision

**Decision:**
