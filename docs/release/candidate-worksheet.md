# Candidate worksheet: Heimdall 1.0.0-rc.1

plan §10.3; m08-plan §2 U8 and §12. **Phase B, 2026-11-30, written on C1 `8ea666d7` (the code freeze) and rebased onto
the candidate, C3 `e2349a2c`** (phase A was on `main` `872921c2`). C3 is described in §1 (`m08-rc-order` §1). Fields that
do not depend on the candidate's runs are filled. Each field that does depend on them names where its value comes from.
M09-T04 audits this worksheet against all 80 requirements and 36 cases, and M09-T05 records the decision. The decision
field at the end stays empty.

**Reconciled 2026-12-03 against C3's committed records** (the orchestrator's W-RC1 ruled list, RC-04 and A36-04/07/08).
M09 ruled that C3 does not become 1.0.0-rc.1: six product findings and one installer finding block, and the fix wave
W-RC1 produces a new candidate, C5. Every result below is C3's, read from the records committed on `m08/rc`. Nothing
here is a C5 result; C5's records are written at C5.

**Evidence discipline.** No field below is filled from a pre-candidate run. Where an earlier run exists it is named as
supplementary, pre-candidate, and it sets nothing.

## 1. The candidate

| Field | Value | Source, and what fills it |
|---|---|---|
| Version | `1.0.0-rc.1` | C1 `8ea666d7`, the lead's bump and the code freeze (ADR-0014 §7 H8): `Cargo.toml:45` (`[workspace.package]`), mirrored in `Cargo.lock`, `fuzz/Cargo.lock`, `crates/support/src/screen.rs` and `docs/user/adapters.md`. The claims table's `signer_builds` and the adapter page's guarantee rows follow at C3 |
| Tested commit | `e2349a2c` | C3, the candidate commit (`e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39`). Its parent chain from C1: M07's tests-only commit `acdc26d8` (`tests/e2e/cli_m07.rs`); the harness-only commits (A) `87f395fa` and its review fixes `5843be82` (`tests/native/m08/`); C2 `4b1cf159` (the claims record and its artifacts). C3 itself changes the claims constants and their module tests (`crates/domain/src/claims.rs`), the adapter page's mirror of the bounds (`docs/user/adapters.md`, gate step `adapter-page`) and the four expected record names in `tests/integration/managed_adapter.rs` (the orchestrator's ruling of 2026-11-30). The records' `build_commit` |
| Archive commit | pending | The candidate flow's X+1, which changes only the matrix (`tools/packaging/README.md`). Not made for C3: C5 replaces it (W-RC1 ruled list §7 item 8) |
| Date | 2026-11-30 to 2026-12-02 (C3's runs) | The C3 records' `started_at` (`m08-exit-claims.json` 2026-11-30T18:24:21Z; `m08-release-artifacts.json` 2026-11-30T18:25:45Z) to the Docker lane's end (2026-12-02 17:09:41Z, §13). The soak on C3's archive ended early, with no 72-hour claim (§11) |
| Stable or a named preview | not decided here | M09-T05 (m08-plan §7.6) |

**C1's gate red by construction; C3's gate is the gate of record.** This is the orchestrator's ruling (A) of 2026-11-30.
- **The cause.** C1 compiles `SIGNER_BUILD` `1.0.0-rc.1`, but its claims table still names `0.1.0-m01`. So no claim
  applies, and the product correctly reports `Unknown`.
- **The four tests.** At C1, exactly these fail, and nothing else does:
  - `heimdall_domain-unit`: `claims::tests::real_table_applies_only_within_its_ranges`;
  - `integration_managed_adapter`:
    - `report_with_the_real_claim_table_reports_verified_with_record`;
    - `container_binding_reads_every_claim_field_unknown_on_a_qualifying_linux_host`;
    - `wsl_mode_b_binding_reads_every_claim_field_unknown_on_a_qualifying_windows_host`.
- **Where they failed.** In all three C1 runs (macOS `check.sh`, the devbox groups, PC RC-1), and in nothing else.
  `acdc26d8`, `87f395fa`, `5843be82` and C2 `4b1cf159` are red the same way.
- **How the claims record handles them.** The C2 claims record (`tests/evidence/m08-claims-a07-a23.json`) declares them
  (`failures_by_construction`). Its generator (`5843be82`) accepts the declaration for C1 only, and only when nothing
  else failed. Each of the record's rows carries `failed_commands_by_construction`.
- **What C3 changes for them.** It pins the claims table's entries to `1.0.0-rc.1`, with the C2 record's host facts as
  the bounds. The real-table test of `integration_managed_adapter` also needed its expected record names changed, from
  M03's records to the C2 record (`tests/integration/managed_adapter.rs`, 4 lines). The orchestrator added that file to
  the freeze check's allow-list for those lines (§11).
- **C3's own gate must pass all 24 steps.**

## 2. Build digests

Source: `tests/evidence/m08-release-artifacts.json` (`blocked`; `artifact_digest` is the Mac `SHA256SUMS`, sha256
`20daa9ea…`), with the build records, `SHA256SUMS` and `SHA256SUMS.x86_64-pc-windows-msvc` under
`tests/evidence/artifacts/m08-archives-c3/`. All four C3 archives exist. The digests are abbreviated to 8 hex digits;
the record has them in full.

| Target | Built on | Archive sha256 | Executable sha256 | SBOM sha256 (components) | Signature, as produced |
|---|---|---|---|---|---|
| `aarch64-apple-darwin` | the Mac (`build-release.sh`) | `cde191a1…` | `1b83b6c2…` | `c65302fd…` (214) | ad-hoc, linker-signed, not notarized (B13 changes it) |
| `x86_64-unknown-linux-gnu` | the Mac (`build-release.sh`, zig) | `3eac4948…` | `e89e5a68…` | `b4330617…` (261) | none |
| `aarch64-unknown-linux-gnu` | the Mac (`build-release.sh`, zig) | `dc81f041…` | `d23abc93…` | `d81b4e32…` (260) | none |
| `x86_64-pc-windows-msvc` | the PC (`build-release.ps1`, PC job 81) | `e1745ce0…` | `heimdall.exe` `fffea68c…`; the WSL helper `e89e5a68…` (the x86-64 Linux executable) | `47c97954…` (210) | unsigned (B16 changes it) |
| `SHA256SUMS` | the release set | `20daa9ea…` (Mac); `65f533f5…` (Windows) | | | unsigned; held in the repository's history (B16 changes it) |

Each archive was rebuilt byte-identical on its own host (the Mac's three across two checkout paths; the Windows zip
across two checkouts on the PC). `LICENSE` and `SECURITY.md` are not in the C3 archives (§15).

Supplementary, pre-candidate: the release-set dry run at `76595543`
(`tests/evidence/artifacts/m08/release-dryrun/76595543/README.md`) built and verified three of the four archives. It is
not the candidate's.

## 3. Stack and dependency versions

The candidate's values come from its `BUILD-RECORD.json` and SBOMs. At C1 `8ea666d7` they are (unchanged since `main`
`872921c2`):
- **Toolchain:** Rust 1.99.1 (`rust-toolchain.toml`; `rust-version` in `Cargo.toml`), edition 2024.
- **Locked crates:** 553 packages in `Cargo.lock`. Among them: ratatui 0.30.2, crossterm 0.29.0, tokio 1.54.1,
  rusqlite 0.41.1 (libsqlite3-sys 0.39.1), ssh-key 0.6.7, clap 4.6.7, serde 1.0.229, and, for the iroh preview only,
  iroh 1.4.2 and rustls 0.23.46.
- **Accepted dependency residuals:** the three advisories `tools/validation/audit-ignore.txt` accepts, each carried to
  the release record (`docs/architecture/dependencies.md`, the "Accepted residuals" row):
  - RUSTSEC-2023-0071, rsa 0.9.10 (Marvin): Heimdall performs no RSA private-key operation; RSA only verifies public
    host-key session-bind signatures (`credential::session_bind`);
  - RUSTSEC-2026-0387, crypto-bigint 0.5.5 (timing): reached only through ECDSA verification of the same public
    signatures; Heimdall's private-key operations are Ed25519 only;
  - RUSTSEC-2026-0620, curve25519-dalek 4.1.3's AVX-512 backend: compiled only on a nightly compiler, and the release
    builds use the pinned stable toolchain with no backend cfg, AVX-512 target feature or `target-cpu`.

  The fix for the first two is the `ssh-key` major bump, a post-1.0 candidate. The fuzz campaign runs in the Mac's
  Linux arm64 container, on an Apple M5 Max (aarch64), which its record names (hand-off 8).

## 4. Gate ADR status

Source: the gate ledger in `docs/architecture/m08-exit.md` §3, which is generated from `tests/native/m08/claim-audit.json`.
Re-read at phase B (C1), and again on 2026-12-03 against each ADR's status line: G08's row changed (ratified
2026-12-01), and so did the G06/G07 note on ADR-0012's header.

| Gate | Status on 2026-12-03 | What is open |
|---|---|---|
| G01 | open (ADR-0001 proposed; ADR-0004 §4 provisional floors) | the floors' clean-machine confirmation (the owner's PC window; B15); the baseline worksheet (B7, M09) |
| G02 | recorded; Q-D open | practical distribution and signing (U3, U4 at the candidate), or `preview-only` |
| G03 | recorded; rows blocked | B2, B4, B5 |
| G04 | open (ADR-0005 accepted; ADR-0008 revision 6) | the A03 Mode B lock row; B3, B11, B12, B13; M04-F4 |
| G05 | recorded | none |
| G06, G07 | closed at M06's exit (2026-11-24) | none for M08 (ADR-0012's header now says so) |
| G08 | ratified 2026-12-01 (ADR-0013 accepted, revision 7 final; ADR-0006 frozen with it) | none. M07 exited (`3db02525`, merged into `m08/rc` at `efce813a`; `docs/architecture/m07-exit.md` §7). Two excusals were added at the M07 exit, before ratification, and ADR-0013 §1.2 requires the go/no-go record to list them (below) |
| G09 | recorded (ruled, Q7) | none recorded |

**The two G08 excusals the go/no-go record lists** (ADR-0013 §1.2, added at the M07 exit by the orchestrator under the
owner's delegation; both `deferred_with_decision` rows of section M07-A32 in `m08-exit-claims.json`):
- **A32's Windows reference-wrapper journey over the named pipe.** The journey test is not written. Native coverage
  that exists: the wrapper's `test_control_endpoint` through `open_pipe` on Windows (RC-3 at C3), and H1 and H2's
  Windows journeys (`e2e_harness_m07`, A32's Windows row, `verified` at C3).
- **A32's wrapper skew run against the M06 exit build.** No released earlier runtime exists; ADR-0013 §8's skew rules
  first apply between 1.0.0 and its first successor. Coverage that exists: the wrapper's checks against its fake
  runtimes, and the negotiation on the current build (`e2e_wrapper_m07`, `verified` at C3 on macOS and the devbox).

ADR-0013 §1.2 also excuses rows blocked solely on named owner inputs (B2, B3, B8 for the foreign-owner endpoint rows)
and A32's LLM-harness metrics, which M09-T02 has since recorded (§10).

## 5. Requirement and case results

**The 36 cases.** At the candidate, each result comes from `tests/evidence/m08-exit-claims.json`: its rows, labelled
`<platform> · <section>`. The earlier exit records are the records of their own builds, and give no candidate result.
The last column counts C3's rows by status, section by section, from the committed exit record (`blocked`, 308 rows:
184 `verified`, 108 `blocked`, 9 `deferred_with_decision`, 5 `in_progress`, 1 `not_started`, 1 `implemented_unverified`),
with each blocked row's input in brackets ("PC window": the owner's idle window on the PC; "lockable console": the owner
at a lockable console). Sections A29 and A31 are counted once, at their own case.

| Case | Earlier exit record (status at its own build) | M08 section(s) at the candidate | Rows at C3 (`m08-exit-claims.json`) |
|---|---|---|---|
| A01 Existing access and repository-free use | `m02-a01-existing-access.json` (blocked at `e4f43f84`) | M02-A01 | M02-A01: 3 verified, 4 blocked (PC window, B3, B2, B9) |
| A02 A normal working week | `m05-a02-trusted-week.json` (blocked at `85e67bfe`) | M05-A02 | M05-A02: 3 verified, 4 blocked (PC window, B7, B12, B9) |
| A03 Approve, lock, continue | `m03-a03-lock-continuity.json` (blocked at `2b79aac1`); `m04-a03-mode-b-lock.json` (blocked at `50dbc86b`) | M03-A03, M04-A03-mode-b | M03-A03: 3 verified, 7 blocked (PC window, lockable console, B3, B11, B1, B4); M04-A03-mode-b: 2 blocked (PC window, B11) |
| A04 Access changes and snapshot isolation | `m05-a04-access-changes.json` (blocked at `85e67bfe`) | M05-A04 | M05-A04: 3 verified, 1 blocked (B9) |
| A05 Expiry, automatic reentry, and hard cutoff | `m05-a05-expiry-cutoff.json` (blocked at `85e67bfe`) | A29, M05-A05 | A29 (see A29); M05-A05: 3 verified, 1 blocked (B9) |
| A06 Idempotency and interrupted requests | `m01-a06-idempotency.json` (verified at `b89743ae`) | M01-A06 | M01-A06: 3 verified |
| A07 Revoke races and disconnected enforcement | `m01-a07-revocation.json` (verified at `b89743ae`); `m03-a07-revocation.json` (verified at `2b79aac1`); `m06-a07-runner-disconnected.json` (blocked at `0a5def03`); `m08-claims-a07-a23.json` as C2 `4b1cf159` committed it (verified at C1 `8ea666d7`; the claims table's record) | A29, CLAIMS-A07-A23, M01-A07, M03-A07, M06-A07 | A29 (see A29); CLAIMS-A07-A23: 3 verified; M01-A07: 3 verified; M03-A07: 3 verified, 1 deferred_with_decision, 1 blocked (PC window); M06-A07: 3 verified, 2 blocked (devbox free space, arm64 runner host); the claims record `m08-claims-a07-a23.json` `verified` |
| A08 Time and machine lifecycle | `m01-a08-time.json` (blocked at `b89743ae`); `m04-a08-login-entry.json` (blocked at `50dbc86b`) | A31, M01-A08, M04-A08-login | A31 (see A31); M01-A08: 3 verified; M04-A08-login: 3 verified, 4 blocked (PC window, B12, B3, B2) |
| A09 Enrollment, rotation, and safe rollback | `m03-a09-enrollment.json` (blocked at `2b79aac1`) | A31, M03-A09 | A31 (see A31); M03-A09: 3 verified, 4 blocked (PC window, B1, B4, B6) |
| A10 Certificate scope and issuer separation | `m03-a10-scope-issuer.json` (blocked at `2b79aac1`) | A29, M03-A10 | A29 (see A29); M03-A10: 3 verified, 2 blocked (PC window, B11) |
| A11 Fixed provider and interaction limits | `m02-a11-provider-interaction.json` (blocked at `e4f43f84`) | M02-A11 | M02-A11: 3 verified, 3 blocked (B1, B4, B6) |
| A12 WSL Mode A | `m04-a12-wsl-mode-a.json` (blocked at `50dbc86b`) | M04-A12 | M04-A12: 3 verified, 3 blocked (PC window, B5, B2) |
| A13 WSL Mode B | `m04-a13-wsl-mode-b.json` (blocked at `50dbc86b`) | M04-A13 | M04-A13: 2 verified, 2 blocked (PC window, B2) |
| A14 Native Windows endpoint behavior | `m04-a14-windows-native.json` (blocked at `50dbc86b`) | A29, A31, M04-A14 | A29 (see A29); A31 (see A31); M04-A14: 1 in_progress, 4 blocked (B2, B4, B5, B1) |
| A15 Containers, bastions, and forwarding | `m04-a15-containers-bastion.json` (blocked at `50dbc86b`) | A29, M04-A15 | A29 (see A29); M04-A15: 3 verified, 5 blocked (PC window, B11, B8, B9, B3) |
| A16 Concurrent environments | `m05-a16-concurrent.json` (blocked at `85e67bfe`) | A29, M05-A16 | A29 (see A29); M05-A16: 3 verified, 1 deferred_with_decision, 1 blocked (B9) |
| A17 Crash and stale cleanup | `m01-a17-local-restart-recovery.json` (verified at `b89743ae`) | M01-A17-local | M01-A17-local: 3 verified |
| A18 Export, clones, and workspace trust | `m05-a18-portable-trust.json` (blocked at `85e67bfe`) | M05-A18 | M05-A18: 3 verified, 1 blocked (B9) |
| A19 Structured operations and uncertainty | `m01-a19-operations.json` (verified at `b89743ae`) | M01-A19 | M01-A19: 3 verified |
| A20 TUI and accessible operation | `m07-a20-tui-keyboard-responsive.json` (verified at `88bf56cf`, C3's build) | M07-A20 | M07-A20: 3 verified |
| A21 Truly passive doctor | `m02-a21-passive-doctor.json` (verified at `e4f43f84`) | A29, M02-A21 | A29 (see A29); M02-A21: 3 verified |
| A22 Configuration precedence and conflicts | `m02-a22-configuration-precedence.json` (verified at `e4f43f84`) | M02-A22 | M02-A22: 3 verified, 1 blocked (PC window) |
| A23 Multiplexing and deadline effects | `m03-a23-deadline-connections.json` (verified at `2b79aac1`); `m08-claims-a07-a23.json` as C2 `4b1cf159` committed it (verified at C1 `8ea666d7`; the claims table's record) | CLAIMS-A07-A23, M03-A23 | CLAIMS-A07-A23: 3 verified; M03-A23: 3 verified; the claims record `m08-claims-a07-a23.json` `verified` |
| A24 Remote work without its controller | `m06-a24-runner-without-controller.json` (blocked at `0a5def03`) | M06-A24 | M06-A24: 4 verified, 3 blocked (devbox free space, arm64 runner host, Linux lifecycle host) |
| A25 Pairing and management role boundaries | `m06-a25-roles-invitations.json` (blocked at `0a5def03`) | A29, M06-A25 | A29 (see A29); M06-A25: 3 verified, 3 blocked (devbox free space, arm64 runner host, sshd drop-in) |
| A26 Iroh, route failover, and trust | `m06-a26-iroh-routes-trust.json` (blocked at `0a5def03`) | M06-A26 | M06-A26: 3 verified, 2 deferred_with_decision, 3 blocked (B3, n0-public authorization, Windows console) |
| A27 Child and protocol byte integrity | `m02-a27-child-integrity.json` (blocked at `e4f43f84`); `m04-a27-byte-integrity.json` (verified at `50dbc86b`) | M02-A27, M04-A27, M07-A27-M07 | M02-A27: 3 verified, 1 blocked (B5); M04-A27: 2 verified, 1 blocked (PC window); M07-A27-M07: 3 verified |
| A28 Narrow delegation | `m05-a28-delegation.json` (blocked at `85e67bfe`) | A29, M05-A28 | A29 (see A29); M05-A28: 3 verified, 1 deferred_with_decision, 1 blocked (B9) |
| A29 Hostile input and authorization forgery | `m01-a29-local-hostile-input.json` (blocked at `b89743ae`); `m05-a29-hostile-input.json` (blocked at `85e67bfe`) | A29, M01-A29, M05-A29; the linked fuzz record | A29: 1 verified, 3 in_progress, 2 blocked (B2, B9); M01-A29: 3 verified; M05-A29: 3 verified, 3 blocked (PC window, B2, B9); the case record `m08-a29-hostile-input.json` `blocked`; the fuzz record `m08-fuzz-campaign.json` `in_progress` (11 `verified`, 13 `in_progress`) |
| A30 User comprehension and friction | none | none | not M08's: M07's and M09's (B14, B7) |
| A31 Packaging, update, recovery, and uninstall | `m04-a31-setup-uninstall.json` (blocked at `50dbc86b`) | A31, M04-A31; the linked release-artifacts record | A31: 3 verified, 1 in_progress, 9 blocked (PC window, B15, B2, B3, B9, B12, B13, B16, B17, B18); M04-A31: 3 verified, 4 blocked (PC window, B12); the case record `m08-a31-lifecycle.json` `blocked`; `m08-release-artifacts.json` `blocked` (B13, B16, B17, B18) |
| A32 Agent and developer composition | `m07-a32-third-party-composition.json` (verified at `88bf56cf`, C3's build) | M07-A32 | M07-A32: 3 verified, 2 deferred_with_decision; M09-T02's LLM-harness metrics: `m09-a32-llm-harness-metrics.json` `verified` at C3 (§10) |
| A33 Secrets and data minimization | `m03-a33-secrets.json` (verified at `2b79aac1`) | A33, M03-A33 | A33: 4 verified, 2 blocked (B2, B13, B16, B17, B18); M03-A33: 3 verified, 2 deferred_with_decision, 1 blocked (PC window); the case record `m08-a33-secrets.json` `blocked` |
| A34 Performance and soak | none (M08's case) | A34-PRE (the preconditions); the linked benchmark and soak records | A34-PRE: 3 verified; the combined exit suite's two A34 rows: 1 implemented_unverified (the benchmarks), 1 not_started (the soak); `m08-a34-benchmarks.json` `implemented_unverified` (§11); `m08-a34-soak.json` `not_started` at C3's records (the C3 soak ended early, with no 72-hour claim, §11) |
| A35 Consumer/provider reference matrix | `m02-a35-reference-matrix.json` (blocked at `e4f43f84`) | M02-A35 | M02-A35: 3 verified, 4 blocked (PC window, B1, B4, B9) |
| A36 Release claim audit | none | none | M09's (the release claim audit, M09-T04, run against C3 on `m08/rc` at `2ed6310c`; its findings A36-01..10 are in the W-RC1 ruled list) |

**What W-RC1 changes in these counts, at C5** (the ruled list; none of it is recorded yet):
- **RC-01, the named-failure attribution:** the devbox run at C3 exited 101. With the fix, C3's devbox Linux rows read
  below `verified` until the devbox rerun. The counts above are the committed records', before that fix.
- **A36-03:** M07-A19 (revision 7) is reused into the M08 index, records and matrix rows, with its B3-blocked row.
- **A36-06:** the macOS M06-A24 and M06-A25 rows gain B3-blocked rows for the agent-forwarding steps that C3's macOS
  run skipped (its `sshd` is OpenSSH 10.1 or later; `tests/evidence/artifacts/m07/exit-e2349a2c/macos/observations.txt`).

**The 80 requirements.** At the candidate, each comes from the records' `requirement_ids` and plan.md's traceability
table. On `main`, 72 of the 80 are named by at least one M08 section. The other 8 are below, each with the cases that
cover it at the candidate or "M09" (the orchestrator's ruling on U8's Q12, 2026-11-30). No earlier milestone's case
index is edited to name them. Their requirement text, owner and cases are spec.md's and plan.md's traceability tables.

| Requirement | Owner (plan.md) | Cases (spec.md) | Covered at the candidate by | Otherwise |
|---|---|---|---|---|
| R-DI-08: freeze version floors, schema and command compatibility, license and consequential defaults through recorded gates | M00 | A36 | none | M09 (A36, the release claim audit, M09-T04) |
| R-QU-01: a versioned client, provider and environment matrix with verified, limited and untested states | M00 | A36 | none | M09 (A36) |
| R-QU-07: requirements traced to owning milestones and acceptance evidence; no planned test marked passed | M00 | A36 | none | M09 (A36) |
| R-QU-08: independent review for public security claims; residual risks and missing review documented | M09 | A36 | none | M09 (A36; the review is M09-T03) |
| R-QU-06: routine friction compared with correctly configured baseline tools | M09 | A02, A30 | A02's rerun (section M05-A02), which does not name the requirement | M09 (A02's M09 run and A30) |
| R-UX-08: users can explain automatic access and stop it without understanding leases or certificates | M09 | A30 | none | M09 (A30) |
| R-AP-05: resumable bounded event streams with snapshot and cursor semantics and deduplication | M07 | A19, A17 | A19 and A17's reruns (sections M01-A19 and M01-A17-local), which do not name the requirement | none |
| R-RT-07: recover supported unexpired state after restart without reviving pauses or resetting identities | M04 | A08, A17 | A08 and A17's reruns (sections A31, M01-A08, M04-A08-login and M01-A17-local), which do not name the requirement | none |

M09-T04 decides these 8 (the orchestrator's ruling).

## 6. Platform coverage

Source: `tests/native/m08/runs.json` (the platforms and their accounts) and, at the candidate, the exit record's rows and
the relabelled compatibility matrix (`tools/release/matrix.py --check --candidate`).

| Platform | Account kind | At the candidate |
|---|---|---|
| macOS arm64, the build host | developer | runs (the cargo rows, the packaging steps, the candidate checks) |
| Linux x86-64, the devbox | developer | runs (the Linux harness) |
| Windows 11 x86-64, the PC | developer | runs (a staged PC job: the Windows harness, the packaging and exact-name steps) |
| Windows controller journey; cross-host journey | developer | run, if the lead stages them (the M06 regression rows) |
| Linux arm64 release archive, a capped container on the Mac | none | runs: the lifecycle journeys, A33's defaults audit and artifact scan, the benchmarks, the soak and the fuzz campaign (supplementary for native arm64) |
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
- Four in-box-client tests are `#[ignore]`d in the harness run. PC job RC-3.3 runs each by exact name, one command
  each, in their own scenario (`m08-windows-exact`; the orchestrator's Q11 ruling):
  `remote_env::ssh::tests::the_windows_inbox_client_preflight_from_a_pseudoconsole`,
  `remote_env::ssh::tests::the_windows_inbox_client_accepts_the_preflight_options`,
  `routes::legs::tests::a_jump_leg_without_program_data_is_filled_or_starts_nothing` and
  `routes::verify::tests::a_route_check_without_program_data_is_filled_or_starts_nothing`.
- `prompt.rs`'s Windows `ctrl_c` arm (88247016): Windows arm compiled natively (RC-3.1's msvc build and
  `clippy-windows`), not natively exercised. The pty `\x03` cases of `e2e_cli_m03` cover the Unix arm (the
  orchestrator's ruling on RC-3.6: no new test).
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

**Residuals from the M09-T03 security review** (the orchestrator's rulings of 2026-12-03, W-RC1 ruled list §4). They
are not `RESIDUALS` entries in the claims table, so the claim audit has no row for them. Each needs a program running
as the same user, or input from the user's own environment, and gains it nothing that account cannot already do
(ADR-0009 §2.1). The reports are M09-T03B and M09-T03C, each with its adversarial verification:
- **T03B-01, a restored request retried without its epoch.** After `heimdall state restore` over a readable store, a
  completed synchronous `request_id` request (a non-widening `route.add` or `route.prefer`) sent again over raw local
  IPC with no `request_epoch` is admitted and runs against the restored state. `request_terminals` is carried forward
  without a fence and `RequestFence`'s index does not keep the entry's epoch. The CLI, TUI, reference wrapper,
  harnesses and paired clients do not reach it: their `--request-id` commands are journaled, idempotent by effect
  (`access release`) or quarantined by the restore. Such a caller breaks the documented retry contract
  (`docs/api/local-protocol.md`; ADR-0014 §3.6 step 3). Probe: static trace only, not executed. The existing test
  `integration_request_epoch::m06_request_id_kinds_complete_with_terminal_records_and_only_the_incomplete_are_fenced`
  bumps the epoch in place and does not roll back to a backup.
- **T03C-03 (the same-user part), a redirected support-bundle preview.** A program running as you can redirect
  `heimdall support bundle --out`'s standard output while standard input and standard error stay on your terminal.
  You then answer the prompt without seeing the bundle. The rest of T03C-03 is LIM-073's narrowed wording. Probe: code
  reading (`crates/heimdall/src/support_cmd.rs`, the confirmation path), not executed. The e2e PTY harness
  `e2e_support_bundle` pipes standard output by design. The class is `same_user_agent_with_a_terminal_can_attend`.
- **T03C-05 (the same-user part), a link at the Windows log file.** A program running as you can put a file link at
  `heimdall.log`, and a detached runtime appends through it: on Windows the log is opened without
  `FILE_FLAG_OPEN_REPARSE_POINT` (`crates/runtime/src/telemetry.rs`). The cross-account part needs a custom home other
  accounts can write, which the limitation statement rules out. Probe: code reading, unconfirmed natively. The C3
  Windows run passed `windows_state_dir_not_owner_only_is_refused` and `log_file_sink_redacts_every_line`.
- **T03C-08, installer fault controls.** The shipped `install.sh` and `install.ps1` read `HM_INSTALL_TEST_*` fault and
  status controls from the installing user's environment. They only stop the user's own install or stand in for
  `--assume-stopped`. Probe: `tests/native/m08/lifecycle/install-selftest.sh` and `install-selftest.ps1`, which set
  them; the C3 archive scan found the Unix marker in all three Unix archives.
- **T03C-09, the Windows issuer store follows links.** `WindowsDpapi::get` opens the sealed CA blob with
  `std::fs::File::open`, so a link put there by a same-user program is followed. Retirement checks that the path is
  gone, not that the original blob is (`crates/issuer/src/store/windows.rs`). DPAPI and the expected CA fingerprint
  still apply. Probe: `windows_dpapi_blob_dacl_owner_only`, `windows_dpapi_round_trip_across_processes` and
  `windows_issuer_init_and_retire_on_the_dpapi_store` passed natively at C3; link substitution is unconfirmed
  natively. The fix is post-1.0 obligation 18.

**Residuals from the W-RC1 reviews** (the orchestrator's rulings 25 and 26 of 2026-12-04 on the final re-check and the
narrow check). None has a consent effect:
- **R4, a Linux PTY master passes the TUI's foreground check.** `TIOCGPGRP` on a master returns the paired slave's
  foreground group, and the slave's resizes still signal that group (ADR-0007 §8; `docs/user/limitations.md`).
- **R5, a drive root chosen as the Windows install prefix is refused.** It usually carries an inheritable grant to
  other accounts, so `install.ps1` refuses it before any change (`docs/operations/install.md`).
- **N2, an echo can count as new coverage after a refused stale batch.** Handling a stale batch starts a frame that is
  not drawn, so the next real frame, which may only echo typing, is counted as showing more of the prompt, and a fresh
  `yes` drained at that flush is refused. Over-refusal only: the owner types the answer again.
- **N3, Linux: a stop signal between `sigpending` and `sigwait` can discard the pending continue**, and `sigwait` then
  blocks the TUI until the next continue. It needs an ignored stop signal generated in a sub-microsecond window;
  availability only, and another continue or closing the terminal recovers.
- **N4, the signal mask is set after argument parsing**, not at the literal start of `main`. Ruling 18's wording is
  amended: the mask and handlers are installed before any thread is spawned and before the first frame. A signal
  during argument parsing takes its default action (SIGWINCH ignored, SIGCONT continues) with no frame on screen.

**Post-1.0 obligations:**
1. **Rollback across a state format change** (hand-off 11, the orchestrator's ruling of 2026-11-30). No test covers going
   back across a state format change. The older build refuses a newer store, and that refusal is tested (M07's RF4
   record; `older_build_on_newer_store_refuses_and_touches_nothing`). It does not block 1.0, because no earlier
   supported release exists. `docs/operations/update-and-rollback.md` names only the tested path. Rolling back across
   a state format change gets a generic message from the older build (H4; the orchestrator's ruling of 2026-11-30): on
   the newer store its `connect` answers `STATE_UNAVAILABLE`, "this installation's kind cannot be read; nothing was
   launched", and doesn't say the store is newer than the executable (A33R,
   `tests/evidence/artifacts/m08/a33r-af88b1a4/README.md`). The older build cannot be changed, and the journey allows
   that outcome.
2. **RT1 Q5:** an ended grant stays in the controller's delivered set, and each pass gets `CREDENTIAL_EXPIRED`. A fix
   touches about four crates and needs a contract decision (`docs/architecture/m08-w3-units.md`).
3. **RT1 N1:** nothing retries a failed binding-file rewrite. The files keep naming the replaced key, and a login through
   them fails closed.
4. **`autostart::macos` `remove()`** ignores `bootout`'s result and reports Removed while the job may still be loaded.
   It should confirm that the label left `gui/<uid>` (bounded), and say so.
5. **`cli.rs:3035`:** the event-stream loop registers Ctrl-C late. **`service_cmd.rs:452`:** the non-Unix
   `stop_on_signal`. Neither is a confirmation.
6. **The M02 inventory script's `jq` filter** (`tests/native/m02/refresh-inventory.sh:74-77`): fixed in `0ea5a91e`
   (m08/a33h, before C1), so no longer an obligation (hand-off 5).
7. From the limitation statement: `reauthorize_client`; `ReportedPolicy` membership in the runner's report; automatic
   removal of the management lines at uninstall; client path overrides; report paging.
8. The issuer reservation's hardening: a reservation row that names its runtime instance, so a restarted child refuses
   an earlier instance's reservation (m08-plan §7.1).
9. Not a residual: `routes_trust`'s mechanism is fixed by RT1 (`a26_iroh_routes_trust`).
10. **An update retires the key files it drops** (PC4e (a)). Today a key file an update stops using keeps its record until
    a rollback, so replacing keys through updates grows the projection record's read (`docs/user/limitations.md`).
11. **`uninstall` reads the projection record in pages** before its rollback, not whole. Today, past 768 KiB, `uninstall`
    is refused with `response_too_large`, and `heimdall setup rollback` is the way out.
12. **The `response_too_large` refusal of `connect`, `run`, `delegate`, `setup status` and `uninstall` names
    `heimdall setup rollback` as its next step,** not `narrow_request`, which an owner can't act on there.
13. **Fuzzing past the candidate's campaign** (the orchestrator's ruling RC-03 / A36-02; `tests/evidence/m08-fuzz-campaign.json`):
    continued fuzzing beyond ADR-0014's ceiling, if a target still gains coverage there; and remote_join's r5 input
    (`oom-a234859c4a10a344f9972d9519d91235f1f8e0f4`) promoted to the regression corpus, as F1's (`f1-closure.txt` §4).
14. **The runner's `K_env` lifetime** (M09-T03B T03B-02, confirmed non-blocking). A local revoke, cutoff or lock narrowing
    destroys keys under its gates in `ManagedParts`' table, which holds no runner keys. The runner's own `RunnerKeys`
    are destroyed only by `RunnerManagedAdapter::revoke`, outside the gates, and the supervisor's retry never reaches
    them. `ManagedRuntime::stop` never calls `RunnerKeys::destroy_all`, and an `Arc` cycle between `Operations` and
    `RunnerRuntime` keeps the runner alive. `RunnerIssuance::prepare` can insert a fresh key for a grant revoked
    between its check and its insert, which also blocks that tombstone's pruning. SQLite checks still refuse every
    signature and installation for an ended grant. Fix: one shared vault, or runner-key destruction wired into
    `ManagedEffects::destroy` and the teardown; break the cycle; re-check issuability in `prepare` after the insert.
15. **A paired Viewer's `inspect --preview`** (M09-T03B T03B-03, confirmed for Viewer; a Requester is already allowed
    `ensure`). The preview resolves a profile's destination accounts, capabilities and policy revision for a
    non-owner, past the owner-only hiding of `inspect profiles`, `destinations` and `policies`. Fix: refuse
    `preview` for a Viewer with `role_insufficient`.
16. **`environment join`'s confirmation and the activation probe** (M09-T03B T03B-05, confirmed). `Confirmation::JoinRunner`
    shows the runner's host keys, but not the jump hop's host, port and host keys, which the route then pins. The
    `ActivationProbe` reply's `environment`, `client` and `nonce` are not compared with the bundle. Fix: show the
    jump hop (and the Iroh admission, when present), and compare the echo, failing with
    `ENVIRONMENT_IDENTITY_MISMATCH`.
17. **Three nits** (M09-T03B T03B-06, T03B-07 and T03B-08, confirmed):
    - `PairedRunner::session_end` subscribes to revocations after `bind_paired`. A revoke in that window leaves an idle
      revoked session open until its next frame. Fix: read the client's state right after subscribing.
    - `dispatch.rs` passes the raw anchor wall to `decide_local`, and `authorize.rs`'s `permit_expiry` reads
      `paired.wall`, not `comparison_wall()`. Under a tolerated rollback (at most 5 s), a local decision or a `K_verify`
      permit can run that much late.
    - `inspect operations` returns all operation counts to a non-owner; and on Windows with `--features iroh`, outside
      the release, `TransportSupervisor::launch` does not spawn through `spawn_listed`.
18. **The Windows issuer store's no-reparse open** (M09-T03C T03C-09, the residual in §8). Open the sealed CA blob with
    the management store's no-reparse pattern, check the store's parent directories and the blob's DACL, and bind
    retirement to the inspected file's identity.
19. **A distinct refusal code for a runner that will not edit its `authorized_keys`** (M09-T03A T03A-05 and T03A-01;
    the orchestrator's W-RC1 ruling §4). In 1.0 the owner's command reports a generic failure, and the manual steps stay
    in the runner's log (LIM-189 to LIM-193). Fix: a refusal code the controller can show, with the steps kept
    runner-side. T03A-05: refusal enforced and tested; delivery of manual steps to a remote owner limited as disclosed.
20. **The code table's exit for `ACCEPTED`** (the M09-T02 agent-interface finding of 2026-12-03). `schema show codes`
    lists `ACCEPTED` with exit 0, the asynchronous case; without an asynchronous choice the CLI exits 5 when its wait
    budget elapses (`crates/heimdall/src/output.rs`, `exit_code_for`). In 1.0 `docs/api/local-protocol.md` says so
    (the docs route: a code-table field for a conditional exit is a schema shape change, which ADR-0013's freeze does
    not allow). Fix: a code-table field for conditional exits, in a schema version.
21. **The TUI after an external stop and `fg`** (the W-RC1 final re-check's observation, the orchestrator's ruling of
    2026-12-04). A continue is taken like a resize (TUI-01), but the TUI does not re-enter raw mode on it, so after a
    shell's `fg` the terminal may stay in the shell's mode and the screen may need a key or a resize to redraw. Keys
    still pass the confirmation guard, so no consent effect. Fix: on a continue, re-enter raw mode and redraw in full.
22. **The test kit's owner-only directories on Windows** (the orchestrator's ruling 29 of 2026-12-05, PC job 83). The
    test kit's `set_owner_only_dir` and `write_owner_only` do nothing on Windows, so a scratch home inherits TEMP's
    access list. Where another tool widened TEMP (PC job 83: a sandbox's user group), the runtime correctly refuses
    the scratch state directory (`StateDirUnsafe`), and Windows PC jobs redirect TMP and TEMP to a protected directory
    under their root. Fix: apply a protected owner-only access list there (`testkit::win::set_owner_only`) with the
    next executable change.

Items 10 to 12 are the orchestrator's ruling of 2026-11-30 on U8's finding that `uninstall` is refused past the limit.
They don't block 1.0.

**Claim-audit rows not yet mapped** (`docs/architecture/m08-exit.md` §5; finding A36-04). No row is `open`, and the
check reports no problem, but most rows are not mapped:
- **In the committed exit record** (C3's build, C4's records): 224 rows not mapped (221 `intended`, 3 `template`;
  13 `mapped`). Its `claim_audit_gate` says so, and the exit record stays below `verified` until each is mapped,
  narrowed or removed.
- **On this tree, 2026-12-03** (after U6's limitation sentences): `python3 -I -B tests/native/m08/claim_audit.py --check`
  and `--check --build e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39` each exit 0 with "235 sentences, 19 claims-table
  entries, 14 residuals (intended 252, mapped 13, template 3); 0 problem(s)". So 255 rows are not mapped.
- **The 19 claims-table entries** are among the `intended` rows: C3's `claims.rs` cites the C2 record (Q1). The C4
  confirmation reran A07 and A23 on C3's build (`m08-claims-a07-a23.json`, `verified`), but no row was mapped then.
- **The rule from here** (the ruled list, A36-04): the rows are mapped as M08's exit closes them at C5, or the exit
  record stays below `verified`, stated as such.
- **The 3 `template` rows** are the release notes' (`docs/release-notes/v1-candidate.md`: version, commit and date; the
  archives and digests; the "not run" rows). The substantive notes are written and committed by X, the release base:
  X+1 changes only the matrix slot, and a candidate archive whose notes still hold a skeleton marker is refused.
  Packaging at X+1 adds only the generated "This build" section to the archive's copy (`tools/packaging/README.md`).

LIM-062 names its tests, and LIM-063 and LIM-109 are narrowed (Q5).

## 9. Known limitations

Sources: `docs/user/limitations.md`, `docs/release-notes/v1-candidate.md`, and
`docs/release-notes/m03-macos-ca-key-access.md` (kept while macOS releases are ad-hoc signed: B13). Every sentence has a
claim-audit row. At phase A, 160 rows were intended, 22 open, 3 template and 13 mapped (pointers only).

**Phase B (on C1):**
- Every sentence M07 wave 10 added has its row.
- LIM-062 names its tests.
- LIM-063 and LIM-109 are narrowed to what a test or a decision shows (the orchestrator's Q5 ruling). LIM-109 now says
  that no test checks that a key is never synced.
- **Four W10 sentences are narrowed,** because the code or a test contradicted them (the lead's and the orchestrator's
  acceptance of 2026-11-30):
  - **Unfinished operations:** not only `outcome_unknown`. A setup operation open at a restart without a projection
    writer stays `running`.
  - **Setup's policies offer:** it isn't made, rather than refused.
  - **The projection record's key files:** an update keeps a key file's record until a rollback. The sentences now say
    what refuses past 768 KiB, the way out (`heimdall setup rollback`) and what that undoes.
  - **The shell hook after a move:** it runs the old `heimdall` while that is still there.
- **A new sentence** says the stated counts are estimates, and the 768 KiB limit is what is tested.
- **The audit's state, rebased onto C3:** 221 rows intended, 0 open, 3 template and 13 mapped; `claim_audit.py --check`
  reports no problem.
- **On 2026-12-03, after U6's sentences:** 252 intended, 0 open, 3 template and 13 mapped; no problem (§8).

The 19 claims-table rows follow C3's `claims.rs`: each cites `tests/evidence/m08-claims-a07-a23.json` at C2 `4b1cf159`.
They are still `intended`: the C4 confirmation did not map them (§8). The audit runs at the candidate build
(`claim_audit.py --check --build <candidate>`).

## 10. Independent-review status

- **U8's own review:** one re-check (Grok via Cursor) after phase B, of the records against their artifacts, the claim
  audit and this worksheet (ADR-0009 §2.1). Not done.
- **M09-T03, the independent security review of C3:** ran (reports T03A, T03B and T03C, each with an adversarial
  verification). The orchestrator's ruled list of 2026-12-03 confirms six product findings (T03A-01..06) and one
  installer finding (T03C-01) as blocking, so C3 does not become 1.0.0-rc.1. W-RC1 is fixing them for C5; none of the
  fixes is verified yet. The non-blocking findings are residuals (§8) or post-1.0 obligations 14 to 18.
- **M09-T02, A32's LLM-harness metrics:** `tests/evidence/m09-a32-llm-harness-metrics.json`, `verified` at C3
  (artifacts under `tests/evidence/artifacts/m09-t02/c3-e2349a2c/`).
- **M09-T04, the release claim audit (A36):** ran against C3. Its findings A36-01..10 are ruled in the same list; this
  worksheet's reconciliation (2026-12-03) answers A36-04's worksheet part, A36-07 and A36-08. Its §5 numbers are not
  cited: its archive digests match no repository file (the orchestrator's ruling 7, 2026-12-03); the digests here come
  from `m08-release-artifacts.json` and the committed `SHA256SUMS`. The C5/X release audit checks every number by
  command.
- **The post-C3 stack re-check** (RC-01..07) ran; its fixes are in W-RC1.
- **W-RC1's own review:** one independent review of the wave's diff and one scoped re-check of its fixes (ADR-0009),
  started by the orchestrator. Not done.
- The M08 waves' reviews are recorded in `progress.md` and `tests/evidence/artifacts/review-m08/`. They are reviews of
  their own commits, not of the candidate.

## 11. Benchmark and soak references

- **`tests/evidence/m08-a34-benchmarks.json`:** `implemented_unverified` (C4). C3's Linux arm64 release executable
  (`d23abc93…`) in the capped container on the Mac; the rerun of 2026-12-01 04:24Z is the run of record for every row,
  and run 1 (01:26Z) is archived and cited (`tests/evidence/artifacts/m08/bench-c3-e2349a2c/README.md`).
  - **Pass:** destinations 100; `inspect_warm` p95 13.75 ms; `ensure_warm` p95 57.43 ms; `tui_first_useful_frame` p95
    319.14 ms; idle CPU 0.30, 0.27 and 0.22 % of one core; idle memory 29.5 MiB; idle polling 0 and 0, with the positive
    control moving both counters (qualified below).
  - **What C3's `idle_polling` covers** (the orchestrator's ruling, review M09 RC-02). It covers only `slow.sock`
    (the `BG_DELAY_MS` proxy in front of the `hmbslow` agent, profile `slow`). The primary provider agent,
    `agent.sock` (`hmb000`..`hmb099`, profile `bench`, the trusted project and the approved grant), was a raw
    `ssh-agent` with no request log, so unrequested polling of it during the idle windows was not observable. C3's
    positive control also did not check the control's exit status or its connection delta. Fixed in the collector for
    C5: every adopted agent is behind a request-logging proxy (0 ms for `agent.sock`). `analyze.py` passes the row only
    with both agents proxied and each positive control at exit 0 with positive request and connection deltas. The
    record's `idle_polling` check reads `unmeasured` (the orchestrator's ruling of 2026-12-03; the C3 analyzer emitted
    `pass`, and its raw output under artifacts/ is unchanged); its row text keeps the observed numbers and this
    qualification. C5's bench rerun replaces it.
  - **Unmeasured:** `key_to_frame`, "measured under fast concurrent operations; slow-provider case not measured".
  - **Host load** (1-minute mean / max; 5-minute peak): the rerun 23.2 / 67.4; 52.8. Run 1 53.2 / 135.8; 94.4.
  - The native rows (B9, B3, B2, the PC window) and the provider row (B1) are not in it (§14).
  - Supplementary, pre-candidate: rehearsals 1 and 2 at `76595543` (`tests/evidence/artifacts/m08/bench-rehearsal/README.md`).
- **`tests/evidence/m08-a34-soak.json`:** `not_started` in the committed records. The soak on C3's archive ended early
  at 69.83 h of 72, by an external stop (251,380 of 259,200 s): Docker Desktop's backend was killed during a host
  overload at 2026-12-04T00:30:23Z, and no final state was written (the orchestrator's ruling 11 of 2026-12-04). Its
  record is to say `implemented_unverified`, ended by an external stop, with no 72-hour claim. It is not citable for C5:
  the C5 72-hour soak runs regardless, and the soak half of the carry-over analysis (the ruled list, §7 item 7) is
  dropped; its A32 half stays.
  - **Lane L's previous build:** `3716ae1f`'s Linux arm64 archive, sha256
    `09336a4a6b47a75874514b9da7c9c5d1b65b989d0212be88135d0d6fc436e3df`, schema 14 (accepted 2026-11-30). A33R rebuilt it
    byte-identical (`tests/evidence/artifacts/m08/a33r-af88b1a4/README.md`).
  - **Lanes M and R:** lane M is a debug build on the scratch store; lane R is not run (blocked: M06's containers).
  - **Supplementary, pre-candidate:** the six-hour rehearsal (`tests/evidence/artifacts/m08/soak-rehearsal-6h/README.md`).
- **`tests/evidence/m08-fuzz-campaign.json`:** `in_progress` at C3 (the orchestrator's ruling RC-03 / A36-02, which
  withdraws the 2026-12-02 rulings that stopped the campaign after r5 with no extension and set the record `verified`:
  ADR-0014 §2.3's 8 CPU-hour ceiling, and "the ceiling is not a waiver"). All 24 targets ran from zero on C3's build (fuzz build `6ecb0473ed8eca49`), from the
  smoke run at 2026-12-01T03:20:49Z and round r1 at 04:54:14Z to r5's end at 2026-12-02T16:58:02Z, through the ruled
  scratch harness copy (`tests/evidence/artifacts/m08-fuzz/c3-e2349a2c/`).
  - **One container,** because MemTotal is under 12 GiB and the VM has under 35 GB free.
  - **It stops at** min(25 GiB, the VM's free disk − 10 GB) of fuzz volume, about 23.5 GB at the figures below.
  - **The result:** 11 targets met the stopping rule (`verified` rows). 12 did not: the driver stopped them after r5 at
    12,600 s counted, below the 8 CPU-hour ceiling, still gaining cov, with 0 findings; their rows are `in_progress`,
    "stopped below ADR-0014's ceiling by the orchestrator's withdrawn ruling; continued at C5". remote_join did not (a
    finding at r5 corpus load: OOM at the harness's 1024 MB RSS limit); its row is `in_progress`, "finding closed as a
    harness RSS/ASan artifact, see remote_join-c3-closure.txt; rerun after the harness fix". Findings: 0 for every other
    target in every round. The guard's MemAvailable minimum was 7,372,984 KiB.
- **Docker's figures** (2026-11-30, by A33R; Docker Desktop's settings not changed): NCPU 8; MemTotal
  10,379,169,792 bytes; the VM's disk 61,202,244 KiB in total, with 32,738,204 KiB free.

**The freeze check** (`m08-rc-order` §1), C1 `8ea666d7` to C3 `e2349a2c`. Both outputs are recorded here and in the soak
record (`observed_result.freeze_check`, with the full list) before the soak starts. They are the lead's outputs at C3,
which U8 rechecked against git.
1. **`git diff --name-only 8ea666d7 e2349a2c`:** 46 paths, every one on the allow-list.
   - `crates/domain/src/claims.rs`;
   - 39 files under `tests/evidence/`: C2's record `tests/evidence/m08-claims-a07-a23.json` and its artifacts
     (`tests/evidence/artifacts/m08/claims-c1-8ea666d7/`);
   - `tests/e2e/cli_m07.rs` (M07's tests, `acdc26d8`);
   - `tests/native/m08/m08-evidence.py`, `selftest_synthetic.py` and `README.md` ((A), `87f395fa` and `5843be82`);
   - `docs/user/adapters.md` (gate step `adapter-page`);
   - `tests/integration/managed_adapter.rs`, its four expected record names only (the orchestrator's ruling of
     2026-11-30).

   The allow-list also admitted `docs/compatibility/matrix.md` if `tools/release/matrix.py --check` required it at C3. It
   did not, and the file is unchanged.
2. **`git diff --stat 8ea666d7 e2349a2c -- crates/`:** only `crates/domain/src/claims.rs` (1 file changed, 97
   insertions, 97 deletions).

## 12. Update and rollback test

Source: `tests/evidence/m08-a31-lifecycle.json`, `blocked` at C3 (13 rows: 3 `verified`, 1 `in_progress`, 9 `blocked`;
§13). Its A31 section's rows in the exit record are counted in §5. These ran, or are blocked, at the candidate:
- The lifecycle journeys in the release container: update with active work, with and without an unclean stop before it,
  then rollback, roll forward and the refused rollback across the generation layout.
- The store-generation fault sets.
- The clean-machine first journeys (blocked on the owner's PC window and B15).

The rollback rows carry hand-off 11's limitation (§8, item 1).

**Supplementary, pre-candidate:** A33R (2026-11-30) ran both journeys from `3716ae1f`'s archive to main `af88b1a4`'s.
- **Result:** exit 0, 35 steps ok and 0 failed each.
- **Every A31 step was ok,** including `a31_connect_after_update` and `a31_a_pre_migration_backup_exists`, which A33H's
  rehearsal had failed.
- **Evidence:** `tests/evidence/artifacts/m08/a33r-af88b1a4/README.md`.

It sets no status.

## 13. Outstanding runs at the candidate

Each run is the lead's. Each record is finalized as its run's output exists. The list below is phase B's plan. "At C4"
below records what the C3 runs produced and left open; the clean-machine journeys are blocked, and the C3 soak ended
early with no 72-hour claim (§11).
- **The combined exit suite** (macOS, the devbox and a staged PC job): waits on the candidate commit.
  - The `jq` fix is in (`0ea5a91e`).
  - The case index's phase B fixes are on C3, in U8's commits after it.
  - The required inventory is generated there, at a commit whose `.rs` files are C3's (the binary guard).
- **U3b** (the archives, the clean-machine journeys, reproducibility): the candidate commit. The clean machines wait on
  the PC window and B15.
- **U4b** (provenance: build records, SBOMs, notices): the candidate's archives.
- **U1a** (the fuzz campaign: all 24 targets from zero on C3's build, one container): the candidate commit.
- **The `--features iroh` matrix run:** the candidate commit (the `jq` fix is in). PC job 77 is supplementary,
  pre-candidate evidence.
- **U5b** (the benchmarks, then the 72-hour soak): the candidate's archives. The soak lands last.
- **The claim audit at the candidate build:** every record above.

**At C4 (2026-12-01): what the C3 runs left open.** The C3 bundles are archived under
`tests/evidence/artifacts/m08/exit-e2349a2c/` (README there), T's build records and the reproducibility rows under
`tests/evidence/artifacts/m08-archives-c3/`, and the fuzz setup under `tests/evidence/artifacts/m08-fuzz/setup-c3-e2349a2c/`.
- **The case records are written** (C4 round 6, 2026-12-01: `m08-evidence.py --write`, exit 0). The two inputs it
  waited for are in:
  - M02-A27's Windows `windows_launch` scenario: PC job 82 at C3 (s0, s0t, s1 and s2 exit 0; the debug `heimdall.exe`
    `ceccb3fb…`, 84,442,112 bytes; `ctrl-c-inherited` processed). All four rows pass (`ctrlc.event`,
    `ctrlc.keystroke`, `resize`, and the non-gating `ctrlc.break`), none killed by the harness.
  - `m08-packaging-macos::claims_table`: `python3 -I tools/validation/claims_table.py` at the records head, exit 0.

  The other 9 `m08-packaging-macos` steps ran at C3 (attempt 2 of two of them, accepted 2026-12-01). Record statuses:

  | Record | Status | Rows |
  |---|---|---|
  | `m08-a29-hostile-input.json` | `blocked` | 6: 1 `verified` (macOS), 3 `in_progress` (the fuzz campaign among them), 2 `blocked` |
  | `m08-a31-lifecycle.json` | `blocked` | 13: 3 `verified`, 1 `in_progress`, 9 `blocked` |
  | `m08-a33-secrets.json` | `blocked` | 6: 4 `verified`, 2 `blocked` |
  | `m08-claims-a07-a23.json` | `verified` | 3: 3 `verified` |
  | `m08-exit-claims.json` | `blocked` | 308: 184 `verified`, 108 `blocked`, 9 `deferred_with_decision`, 5 `in_progress`, 1 `not_started`, 1 `implemented_unverified` |
  | `m08-fuzz-campaign.json` | `in_progress` | 24: 11 `verified`, 13 `in_progress` |

  The counts are after the records batch F+D (2026-12-02: the Docker lane's outputs and the fuzz record, then
  `m08-evidence.py --write`, exit 0). At round 6 they were: A29 3 `in_progress`, 2 `blocked`, 1 `not_started` (the fuzz
  campaign); A31 2 `verified`, 2 `in_progress`, 9 `blocked`; the exit record 180 `verified`, 8 `in_progress`,
  2 `not_started`. The rows that changed: A29's macOS row and its fuzz row, A31's macOS row, and in the exit record the
  same three plus M03-A09's and M03-A10's macOS rows, all to `verified`. Under the orchestrator's ruling RC-03 / A36-02
  (W-RC1) the fuzz record is `in_progress`, so its linked row in A29 and in the exit record went back from `verified` to
  `in_progress` (`--write`, exit 0); the counts above include that.
- **The records' `build_commit` is C3,** filled by `tests/native/m06/fill-run-facts.py --tested-commit` (ruling (A) of
  2026-12-01): `records_commit` is the records head, and the drift over `crates` (except `crates/testkit`),
  `Cargo.toml` and `Cargo.lock` must be 0 files.
- **Linux rows** (ruling (B)): with `named_failures_by_row`, the devbox run's failed command counts only against the
  rows that require a test it reported FAILED (`adversarial_alias_collision`'s, in A29).
- **The gate's two record checks** (ruling (D)): `python3 -I -B tools/release/matrix.py --check --candidate <C3>` and
  `python3 -I tests/native/m08/claim_audit.py --check --build <C3>` run at the records head after `--write` and the
  bindings. **Their exits at the records head (C4 round 6, 2026-12-01; tree b52fea72 plus the round-6 records):**
  - `claim_audit.py --check --build <C3>`: **exit 0** (204 sentences, 19 claims-table entries, 14 residuals; 0 problems).
  - **`matrix.py --check --candidate e2349a2c` exit 1 at the records head: the candidate matrix's placeholder, filled
    only at X+1 by the candidate flow** (`tools/packaging/README.md`: X+1 is X's child and changes only
    `tools/packaging/compatibility-matrix.md`, by `matrix.py --write --candidate <T>`). The real gate for the matrix
    is at X+1.
  - **The evidence that X+1 will pass:** a dry X+1 run on the records tree, reverted afterwards (the slot was restored
    with `git checkout`). `matrix.py --write --candidate e2349a2c` exited 0, then `matrix.py --check --candidate
    e2349a2c` exited 0, with 81 rows in candidate mode. It ran first at C4 round 6 (slot sha256 `ca9acd83…`) and again
    at round 7 with the M08-LINUX-ARM64 bindings (slot sha256 `a71ff7c8…`).
  - The bindings (`tools/release/matrix-rows.json`): 65 `candidate` bindings on 58 rows. Each selects one row of
    `m08-exit-claims.json` by `<platform label> · <section id>`.
    - M04-6 and M06-1 are bound to the rows whose labels were renamed (confirmed by the orchestrator, 2026-12-01).
    - Of the seven M08 clean-machine and fresh-account rows, only M08-LINUX-ARM64 is bound (round 7). Its evidence is
      the A33H release-archive journey in a fresh container account (A31's `linux-arm64 release archive in a capped
      container on the Mac` row). Its native row (`linux-arm64 native`, B9) keeps it `blocked`.
    - The other six stay `not-tested`, each with its missing input in `pending`: M08-MAC (B15, a clean macOS VM),
      M08-WIN (B15, a clean Windows VM or Windows Sandbox), M08-MAC-FRESH (B3, a disposable macOS standard account),
      M08-WIN-FRESH (B2, the disposable second Windows account), and M08-LINUX-X64 and M08-WSL (the owner's WSL window).
    - No `candidate_label` is set (`not-tested` until the review against spec §3.3).
- **`tests/evidence/m08-release-artifacts.json`:** `blocked` (B17, B18 until X+1 packages `LICENSE` and `SECURITY.md`,
  both resolved 2026-12-03; B13, B16 for signatures), accepted with the
  SHA256SUMS digest as `artifact_digest`. At C4: the Windows zip's static scan PASS; the macOS executable's ad-hoc
  signature verified by `codesign`; the Windows zip's notices present and in its manifest; the four SBOMs valid against
  CycloneDX 1.5 (round 4: tag 1.5 schemas, hash-pinned `jsonschema` 4.26.0, offline; 0 errors each).
- **Index gaps:**
  - **Platform exclusions without a rationale** in A29, A31, A33, LIMITS, M02-A22, M02-A27, M03-A09 and M05-A28
    (48 section entries, 46 test-platform pairs): closed at C4 round 5 by 40 `platform_only` entries in
    `tests/native/m08/case-index.json` (the orchestrator's approval, 2026-12-01). Each cites its `#[cfg]` gate at
    file:line at C3, and the earlier milestones' indexes are unchanged. All are Windows exclusions of `#[cfg(unix)]`
    tests except one: A31's Linux exclusion of `heimdall-unit::purge_sweep::tests::secure_path_full_chain_from_root_without_the_hook`,
    which is gated to macOS (`#[cfg(target_os = "macos")]`) and is excluded on both Linux and Windows. Dry evaluation
    at C3: six section rows (and their six exit-record copies) go from `in_progress` to `verified`: A31 on Linux, and
    A33, LIMITS, M02-A22, M03-A09 and M05-A28 on Windows.
  - **176 Docker tests ignored on macOS** (A29, A31, M03-A09 and M03-A10): the Docker lane at C3 ran after the fuzz
    campaign (the orchestrator's ruling, 2026-12-01), through `tests/native/m03/run-macos.sh` with the opt-in
    `HM_DOCKER_ONLY=1`, which skips the M02 harness phase (its `check.sh` runs a release `heimdall` on the host). It ran
    2026-12-02 17:06:08Z to 17:09:41Z, lane exit 0: 176 passed, 0 failed (`integration_testkit_m03` 3,
    `integration_enroll_verify` 1, `integration_enroll_registry` 172), `down.sh` printed CLEANUP CONFIRMED, the
    `heimdall-u5s-debian-acl:local` image unchanged and no `hm-u5s-*` container left (the Docker lists equal before and
    after). Its outputs are in the macOS logs (`tests/evidence/artifacts/m08/exit-e2349a2c/macos/docker*.txt`), and
    the four macOS rows are `verified`.
  - **`heimdall_ipc-unit::windows::tests::connect_with_owner_verified_refuses_a_foreign_server`** is `ignored` on
    Windows: blocked on owner input B2 (a disposable second Windows account), already on the owner checklist. A29's and
    A31's Windows rows (and M04-A14's) stay below `verified` for that reason.
  - **M09 harness item:** the Docker lane's `hm-u5s-*` containers (`tests/integration/enroll_registry.rs`, the
    docker_debian_dash rows) and the `heimdall-u5s-debian-acl:local` image have no memory or pids caps, and
    `tests/fixtures/ssh/down.sh` does not clean them up. After the lane, remove them by exact name.
- **No umask-002 set ran at C1 to C3.** C4 added one (`tests/native/m08/umask002-targets.txt`, at `1ea75c30`):
  `integration_sshconf_vs_ssh_g` failed 8 of 15 at C3's test code under umask 002 (upstream OpenSSH on macOS refuses a
  group-writable configuration; test fix `39b15bbc`, 15 of 15 under umask 002 and 022); every other target passed
  (`tests/evidence/artifacts/m08/umask002/README.md`).
- **No `linux-xcheck --workspace` ran at C1 to C3.** It runs at this C4 head's gate.
- **The devbox's two C3 failures,** both fixed in the test after C3: `adversarial_alias_collision` failed at C3 (the
  fixture under umask 0002; `33fad997`), and `integration_testkit_m03`'s fault test flaked once at C3 (`efe782c5`). The
  Linux rerun of both is blocked on the devbox's free space. On macOS, the alias test passed 5 of 5 under umask 002 after
  the fix, and failed at C3; the fault test has no post-fix run until this gate's `check.sh`.
- **The fuzz harness's two defects** (a stale `fuzz/Cargo.lock` since `aaafd1ec`, last touched at `8ea666d7`; the apt
  packages, `ca-certificates`, `build-essential` and `lld` among them, only in the toolchain step's `--rm` container,
  which also hides a stale cache after any lock change): both are fixed after X, under `fuzz/**`. The campaign runs on
  the ruled scratch copy.
- **The devbox's free space, an owner item:** the cross-host journey needs at least 5 GiB free on the runner and the
  targeted rerun 4 GiB; the devbox had 4,173,980 KiB at 04:14:37Z on 2026-12-01. About 1.5 GB more is needed.

## 14. Rows a `go` would have to waive

Each of these rows stays blocked, or not started, without the input named.

| Row | Record | Blocking input |
|---|---|---|
| A29's and A33's cross-user rows | `m08-a29-hostile-input.json`, `m08-a33-secrets.json` | B2 |
| A29's and A31's Windows rows (and M04-A14's): `connect_with_owner_verified_refuses_a_foreign_server`, ignored without a second account | `m08-a29-hostile-input.json`, `m08-a31-lifecycle.json`, `m08-exit-claims.json` | B2 |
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
| The soak's runner lane (lane R) | `m08-a34-soak.json` | M06's containers (`m08-rc-order` §3) |
| The cross-host journey (Mac controller, devbox runner); the devbox rerun of the two test fixes | `m08-exit-claims.json` (`runner-crosshost`); the Linux rows | free space on the devbox (the owner's: about 1.5 GB more) |
| The regression sections' other rows on B1, B2, B3, B9, B12 and B13 (M02 to M06; §5 names each section's inputs) | `m08-exit-claims.json` | B1, B2, B3, B9, B12, B13 |
| The Windows system agent rows (M02-A11, M02-A35, M03-A03's vault row, M03-A09, M03-fixed-provider, M04-A14's clean host) | `m08-exit-claims.json` | B4 |
| The Windows console observations (M02-A27's interactive Ctrl-C and resize; M04-A12's and M04-A14's no-UAC observations) | `m08-exit-claims.json` | B5 |
| The hardware-key touch-required rows (M02-A11, M03-A09, M03-fixed-provider) | `m08-exit-claims.json` | B6 |
| The G01 baseline walkthrough and M03's background-once walkthrough (M05-A02, M03-background-once) | `m08-exit-claims.json` | B7 (the walkthrough itself is M09's) |
| A30, user comprehension and friction | M07's `m07-a30-everyday-words.json` (`blocked`) | B14 and B7 |
| M04-A15's devbox containers and the devbox cross-user check | `m08-exit-claims.json` | B8 |
| The Linux desktop rows (Secret Service, logind lock, M04-A15's native product container host) | `m08-exit-claims.json` | B11 |
| The M06 runner lifecycle rows (no linger, `KillUserProcesses=yes`, reboot) | `m08-exit-claims.json` (M06-A24) | a disposable Linux lifecycle host (m06-plan §7) |
| The M06 arm64 runner rows (M06-A07, M06-A24, M06-A25, M06-T06) | `m08-exit-claims.json` | a native Linux arm64 runner host (m06-plan §7) |
| Limited roles on a runner whose account's default `sshd` policy fails a check | `m08-exit-claims.json` (M06-A25) | an operator-installed `sshd` drop-in on that host (root; m06-plan §7) |
| The n0-public capture row | `m08-exit-claims.json` (M06-A26) | the owner's authorization of the one bounded capture; n0-public stays outside V1 until it runs |
| The Iroh endpoint persistence journey with verified stores (the macOS Keychain dialer) | `m08-exit-claims.json` (M06-A26) | B3 |
| Windows steps that may bind a non-loopback address | `m08-exit-claims.json` (M06-A26) | the owner at the Windows console, to watch for and decline a firewall prompt |
| A second Windows controller (M06-T06) | `m08-exit-claims.json` | B2 |
| M07-A19's macOS foreign-owner endpoint row | M07's `m07-a19-structured-operations.json` (`blocked`); reused into the M08 records at C5 (A36-03) | B3 |

**Rows deferred by decision, not waivers:** the 9 `deferred_with_decision` rows of `m08-exit-claims.json` (§5):
M03-A07's disconnected-runner variant, M03-A33's support-bundle and update-artifact scans, M05-A16's WSL and container pairs,
M05-A28's forwarding and container rows, M06-A26's Iroh mechanism rows and its direct path across real NATs, and the
two G08 excusals of M07-A32 that ADR-0013 §1.2 requires this record to list (§4).

**Open items that are not owner inputs** (each keeps its record below `verified`; none is a waiver):
- **The claim audit:** 255 rows not mapped on this tree (224 in the committed exit record), §8. They are mapped as M08's
  exit closes them at C5, or the exit record stays below `verified`.
- **The soak** (`m08-a34-soak.json`, `not_started` in the records): the C3 run ended early at 69.83 h of 72, by an
  external stop, with no 72-hour claim, and is not citable for C5; the C5 72-hour soak runs regardless (§11).
- **The benchmarks** (`m08-a34-benchmarks.json`, `implemented_unverified`): `key_to_frame` is unmeasured
  ("measured under fast concurrent operations; slow-provider case not measured"), and C3's `idle_polling` covers only
  `slow.sock` (§11). The bench rerun at C5 uses the fixed collector.
- **The fuzz campaign** (`m08-fuzz-campaign.json`, `in_progress`): 12 targets stopped below ADR-0014's ceiling and
  remote_join's harness rerun, continued at C5 (the fuzz scope below).
- **A29's and the exit record's `in_progress` rows:** the devbox Linux A29 row (`adversarial_alias_collision`, fixed in
  the test after C3; the rerun waits on the devbox's free space) and the fuzz row.
- **M09-T03's blocking findings** (T03A-01..06, T03C-01): fixed in W-RC1 for C5, not yet verified (§10).
- **The release notes and the packaged matrix:** `docs/release-notes/v1-candidate.md` is still the template, and
  `tools/packaging/compatibility-matrix.md` still holds its placeholder. The notes are filled by X, the release base
  (packaging adds their "This build" section at X+1); the matrix slot is filled at X+1 of the candidate flow.
- **The Windows SBOM's licence column and the Apache-2.0 `NOTICE` check:** open
  (`docs/release/name-and-licence-check.md` §3).

**The fuzz scope (the orchestrator's ruling RC-03 / A36-02; the record is `in_progress`, not a waiver):** the C3 campaign
fuzzed all 24 targets from zero on C3's build. 11 met the stopping rule (at least 7,200 s counted, a last run of at least
1,800 s with no cov gained, no finding): registry_hm1, frame_codec, registry_line, known_hosts_match, registry_script,
route_preident, signing_request, runtime_instance, page_select, sshconf_parse and iroh_policy. 12 did not: stopped after r5
at 12,600 s each, below ADR-0014 §2.3's ceiling of 8 CPU-hours, still gaining cov, with 0 findings; continued at C5: gitedit_scan, agent_reply, control_frame,
userauth_request, project_manifest, runtime_config, sshconf_eval, issuer_protocol, issuer_backup, remote_bridge,
sshd_policy and route_ssh_g. remote_join did not: a finding at r5 corpus load, OOM at the harness's 1024 MB RSS limit;
the input alone runs in 2 ms at 56 MB, exit 0; the whole-corpus replay at the same limit OOMs at 24,892 units (live heap
42.3 MB, quarantine 240 MB, every symbolised site in libFuzzer), and with quarantine off and `-malloc_limit_mb=64` it
completes (25,569 runs, peak 115 MB, exit 0); per-input transient peaks were not measured one by one. The finding is
closed as a harness RSS/ASan artifact (`remote_join-c3-closure.txt`), and remote_join is rerun after the harness fix. No
other finding in any round. Fuzzing beyond the ceiling, where a target still gains coverage there, is post-1.0
obligation 13.

## 15. Authorizations still missing

- The owner inputs of m08-plan §12: B1, B2, B3, B9, B11, B12, B13, B15, B16, the idle PC window, and a lockable
  console. B8 blocks no M08 exit row of its own, and would allow a native x86-64 72-hour run; it does block a
  regression row, M04-A15's devbox containers and cross-user check (§14), and the devbox foreign-owner endpoint rows
  ADR-0013 §1.2 excuses.
- The earlier milestones' owner inputs that still block regression rows at C3 (§14): B4, B5, B6, B7, B8, B14, a
  disposable Linux lifecycle host, a native Linux arm64 runner host, an operator-installed `sshd` drop-in, the
  authorization of the n0-public capture, the owner at the Windows console for a firewall prompt, and free space on the
  devbox (about 1.5 GB more).
- **Resolved 2026-12-03 (the owner's decisions):**
  - **B17:** the project licence is `MIT OR Apache-2.0` (`LICENSE`, with both texts, and the root `Cargo.toml`
    `license` line). The name stays "Heimdall", and the macOS label prefix `io.github.amanthanvi.heimdall.` stays. The
    registry lookups of `docs/release/name-and-licence-check.md` §2 were dropped with the owner's confirmation of the
    name; none was made, and this release publishes nothing.
  - **B18:** the reporting route is GitHub private vulnerability reporting, enabled on the repository on 2026-12-03
    (the repository API reported `{"enabled":true}`). `SECURITY.md` names it, with what to include, the supported
    versions (the latest release only), the disclosure (a new release, its notes and a GitHub security advisory) and
    what is not promised.
  - Both land at X. `LICENSE` and `SECURITY.md` are packaged from X+1; until then `m08-release-artifacts.json` stays
    `blocked` for them.
- The independent review: M09-T03 ran against C3 (§10); W-RC1's review of the fix wave is the orchestrator's to start.
- The owner's release authorization: M09-T06. Publication is a separate authorized action (plan §10.3).

## 16. Decision

**Decision:**
