# M08 exit record — harden and package (draft, phase B)

**Status:** phase B, written on C1 `8ea666d7` (version `1.0.0-rc.1`, the code freeze) on 2026-11-30 and rebased onto
the candidate, C3 `e2349a2c`. Phase A was on `main` `872921c2`. C3 is C2 plus the claims constants and their module
tests, the adapter page's mirror of the bounds and the adapter test's expected record names (`m08-rc-order` §1; §8 Q1
and Q13).

**Not an exit decision.** At phase B no run at the candidate was recorded, and every M08 record except the C2 claims
record was a `not_started` skeleton. C4 then wrote the records from C3's own runs (§9), the claim audit ran at the
candidate build, and the gate ledger was re-read at C1 and again on 2026-12-03 (§3). **M08 does not decide `go`,
`preview-only` or `no-go`** (m08-plan §7.6); M09 does (M09-T05), from the populated worksheet
(`docs/release/candidate-worksheet.md`).

**Reconciled 2026-12-03** (the orchestrator's W-RC1 ruled list, RC-04 and A36-07): M09 ruled that C3 does not become
1.0.0-rc.1. Six product findings and one installer finding from M09-T03 block, and the fix wave W-RC1 produces a new
candidate, C5. The statuses below are C3's committed records. None is a C5 result.

## 1. The exit rule and its verdict

**The rule** (m08-plan §7.6, the M01–M07 rule): M08 exits when every record is `verified`, except rows blocked solely
on named owner inputs (m08-plan §12) and rows deferred by decision. The candidate then goes to M09 with its record.

**The verdict at C3's records:** not met. The exit record `m08-exit-claims.json` is `blocked` (308 rows: 184
`verified`, 108 `blocked`, 9 `deferred_with_decision`, 5 `in_progress`, 1 `not_started`, 1 `implemented_unverified`).
Besides the owner-input rows (§4), it holds rows that no owner input explains: the fuzz campaign (`in_progress`), the
soak (`not_started`; the C3 soak ended early with no 72-hour claim, and the C5 soak runs regardless), the benchmarks
(`implemented_unverified`), the devbox Linux A29 row,
and the claim audit's unmapped rows (§5), which keep the record below `verified` on their own. The exit is decided at
C5. A33's defaults audit and update-artifact
scan are no longer rows without a harness. A33H built them (Q2, Q3), and they run at the candidate as section A33's
release-container row.

## 2. The records

Each record is generated at the candidate by `tests/native/m08/m08-evidence.py` from the M08 case index
(`tests/native/m08/case-index.json`, 68 sections; m08-plan rule 7 reuses every earlier exit group by reference), or
by its run's own tool for a linked record.

**The skeletons.** Phases A and B wrote schema-valid skeletons:
- `status` `not_started` and `build_commit` null;
- the rows each record plans at the candidate;
- the earlier runs that exist, each marked "supplementary, pre-candidate: sets no status of this record".

**The generated records.** A runs.json record entry's `supplementary_pre_candidate` list carries these citations into
the generated record (phase B, `m08-evidence.py`). They add no row.

**The exception:** the claims record, `m08-claims-a07-a23.json`, is C2's. It holds the C1 runs.

The "At phase B" column is phase B's; the "At C3" column is the committed record's status (C4's records batch and the
2026-12-02 fuzz and Docker updates, worksheet §13).

| Record | Case | At phase B | At C3 | Filled at the candidate from | Rows blocked on owner inputs |
|---|---|---|---|---|---|
| `tests/evidence/m08-a29-hostile-input.json` | A29 | `not_started` | `blocked` (6 rows: 1 `verified`, 3 `in_progress`, 2 `blocked`) | section A29 (its reused groups with rows false) on macOS, the devbox and Windows; the fuzz record (linked) | the cross-user rows (B2); arm64 native (B9) |
| `tests/evidence/m08-fuzz-campaign.json` | A29's fuzz row | `not_started` | `in_progress` (24 rows: 11 `verified`, 13 `in_progress`) | `fuzz/run-campaign.sh` in the Mac's Linux arm64 container on an Apple M5 Max: all 24 targets from zero on C3's build, one container (Docker's figures), stop line min(25 GiB, VM free − 10 GB) (ADR-0014 §2.3) | none |
| `tests/evidence/m08-a31-lifecycle.json` | A31 | `not_started` | `blocked` (13 rows: 3 `verified`, 1 `in_progress`, 9 `blocked`) | section A31: the cargo rows, the release-container lifecycle journeys, the clean-machine journeys, the packaging self-tests; the release-artifacts record (linked). Supplementary: A33R's journeys on `af88b1a4` | clean machines (B15); fresh accounts (B2, B3); the macOS K_ca row across an update (B3); arm64 native (B9); login after logout (B12); the Linux x86-64 clean machine (the owner's PC window) |
| `tests/evidence/m08-release-artifacts.json` | A31's provenance row | `not_started` | `blocked` (B13, B16; B17 and B18, resolved 2026-12-03, until X+1 packages `LICENSE` and `SECURITY.md`) | U3b's archives; U4b's build records, SBOMs and notices; the rebuild pair | signatures beyond macOS ad-hoc (B13, B16) |
| `tests/evidence/m08-a33-secrets.json` | A33 | `not_started` | `blocked` (6 rows: 4 `verified`, 2 `blocked`) | section A33: M03's canary rows, the support bundle, and A33H's defaults audit and artifact scan in the release container (the observer's capability set in its `environment`); the archive scan (linked). Supplementary: A33R's scan and audit on `af88b1a4` | the cross-user rows (B2) |
| `tests/evidence/m08-a34-benchmarks.json` | A34, the table | `not_started` | `implemented_unverified` (`key_to_frame` unmeasured; `idle_polling` unmeasured: it covered only `slow.sock`, worksheet §11) | `tools/benchmarks/m08` on the candidate's archives | macOS (B3); Windows and the handle cross-check (B2); arm64 native (B9); the provider row (B1); Linux x86-64 (the PC window) |
| `tests/evidence/m08-a34-soak.json` | A34, the soak | `not_started` | `not_started` (the C3 soak ended early at 69.83 h of 72, by an external stop, with no 72-hour claim; not citable for C5; the orchestrator's ruling of 2026-12-04) | `run-soak.sh`, 72 hours on the candidate's archive after its preconditions (lane L from `3716ae1f`'s archive, sha256 `09336a4a…36e3df`); the freeze check before it starts; it lands last | the 6-hour cross-check (the PC window); the release-managed row (B3 or B11); lane R (M06's containers) |
| `tests/evidence/m08-claims-a07-a23.json` | the claims table's record | C2: from the C1 runs | `verified` (3 rows) | section CLAIMS-A07-A23 (M03's A07 and A23 groups) on the three claim platforms, at C1 (Q1); the C4 confirmation reruns them on C3's build | none |
| `tests/evidence/m08-exit-claims.json` | the exit claims | `not_started` | `blocked` (308 rows, §1) | every section's rows, labelled `<platform> · <section>`; the claim audit; the gate ledger | all of the above |

The exit record stays below `verified` while any claim-audit row is not `mapped` or `removed`, or while the audit's
check reports a problem (`m08-evidence.py`, `claim_audit_gate`).

## 3. The gate ledger

m08-plan §1.5. The table is generated from `tests/native/m08/claim-audit.json` (`claim_audit.py --ledger-md`), and
`claim_audit.py --check` fails when the two differ. Its sources at C1 `8ea666d7` are each ADR's status line and
`progress.md`. No ADR's status changed between phase A and C1; G08's progress note and G09's wording were re-read then.
On 2026-12-03 G08's entry was updated: G08 was ratified on 2026-12-01 (ADR-0013's status line; `m07-exit.md` §7), and
M07 exited (`3db02525`, merged into `m08/rc` at `efce813a`). The generator's column heading still says "phase B".
The same day, the G06/G07 entry's stale note on ADR-0012's header and G04's "ADR-0008 (proposed)" were corrected.

<!-- BEGIN GATE LEDGER (tests/native/m08/claim_audit.py --ledger-md) -->
| Gate | Recorded in | Status at phase B | Open |
|---|---|---|---|
| G01 | ADR-0001 (proposed); ADR-0004 §4 (provisional floors) | open | The floors' clean-machine confirmation (U3b): the Linux x86-64 and WSL clean-machine rows wait on the owner's PC window; the Windows and macOS clean-machine rows on B15. The baseline worksheet (B7, M09) |
| G02 | ADR-0002 (accepted) | recorded; Q-D open | Q-D, practical distribution and signing: closed by U3 and U4's records at the rc (m08-release-artifacts.json), or the release is preview-only; a signature beyond macOS ad-hoc needs B13 or B16 |
| G03 | ADR-0010 (accepted, with the §9 rulings); the G03 records | recorded; rows blocked | Rows blocked on B2, B4, B5 |
| G04 | ADR-0005 (accepted); ADR-0008 (revision 6; the M03 design gate closed with it on 2026-11-06, its header) | open | The M04 exit is decided (2026-11-25, 50dbc86b). Still open: the A03 Mode B lock row (an owner's physical input); B3, B11, B12, B13; M04-F4 (no lock_continuity claim entry while open; the claims table has none) |
| G05 | ADR-0011 (accepted, with the §10 rulings) | recorded | None |
| G06, G07 | ADR-0012 (accepted, revision 3); docs/architecture/m06-exit.md | closed at M06's exit (2026-11-24) | None for M08. ADR-0012's header records both closed at M06's exit (2026-11-24) |
| G08 | ADR-0013 (accepted, revision 7 final); ADR-0006 (the baseline, frozen with it); docs/architecture/m07-exit.md §7 | ratified 2026-12-01 | None. M07 exited (3db02525, merged into m08/rc at efce813a). ADR-0013 §1.2's two excusals added at the M07 exit (A32's Windows wrapper journey over the named pipe; A32's wrapper skew run against the M06 exit build) are listed in the go/no-go record (candidate worksheet §4) |
| G09 | Ruled (Q7): ADR-0008's effect table, ADR-0010 §5 and M03's A23 record (with A05, A07, A08) together are the record; ADR-0014's header states it | recorded (ruled) | A G09 question none of the three answers is recorded as open, not closed by the ruling; none is recorded at phase B |
<!-- END GATE LEDGER -->

## 4. Blocked on owner inputs

m08-plan §12. The worksheet carries the full list, with what each input unblocks (§14 there also lists the earlier
milestones' inputs that still block regression rows at C3: B4, B5, B6, B7, B8, B14 and M06's runner-host inputs).

- **B1**, a disposable 1Password account: A34's provider row.
- **B2**, the disposable second Windows account: A31's Windows fresh-account rows, A34's Windows release rows and the
  handle cross-check, and A29's and A33's cross-user rows.
- **B3**, a disposable macOS standard account: A31's macOS fresh-account rows, A34's macOS release rows, the macOS K_ca
  row across an update, and one way to run the release-managed soak row.
- **B9**, a native Linux arm64 host: every arm64 native row.
- **B11**, a Linux desktop host with a secret service: the other way to run the release-managed soak row.
- **B12**, an operator for logout and reboot: the login-after-logout row (carried).
- **B13**, Apple Developer membership: a signed and notarized macOS build.
- **B15**, a clean Windows VM or Windows Sandbox, and a clean macOS VM: A31's clean-machine rows on Windows and macOS.
- **B16**, a signing key: any signature claim beyond the macOS ad-hoc one.
- **B17** (the project licence, and the name and identifier confirmations) and **B18** (the vulnerability-reporting
  route): a release of any kind (`LICENSE`, `SECURITY.md`). **Resolved 2026-12-03:** `MIT OR Apache-2.0`; the name
  "Heimdall" and the macOS label prefix kept, the registry lookups dropped; GitHub private vulnerability reporting
  (candidate worksheet §15).
- **The owner's idle window on the PC**, about 8 hours: the Linux x86-64 and WSL clean-machine rows (M08-LINUX-X64 and
  M08-WSL, the orchestrator's ruling of 2026-11-29), the Linux x86-64 benchmarks and the 6-hour cross-check, and the
  regression sections' WSL, Mode B and container rows.
- **The owner at a lockable console:** the regression sections' lock procedures (macOS, Windows, and M04's Mode B lock
  row).

## 5. The claim audit

m08-plan §2 U8. `tests/native/m08/claim-audit.json` has one row for each of these:
- every sentence of `docs/user/limitations.md` (128 at phase A, 167 at phase B), `docs/release-notes/v1-candidate.md` (20) and
  `docs/release-notes/m03-macos-ca-key-access.md` (17);
- every claims-table entry (19);
- every residual (14).

Each row names what the sentence claims (`kind`) and its basis at the candidate. A basis is a section of the M08 case
index with the tests in it that carry the sentence, a record, or a decision.

`claim_audit.py --check` refuses:
- a sentence with no row;
- a row whose sentence is gone;
- a basis test that its section does not require, or that no source defines;
- any `lock_continuity` claims-table entry while M04-F4 is open (there is none).

**State at phase A:** 160 `intended`, 22 `open`, 3 `template` and 13 `mapped`. No row is mapped from a pre-candidate
run. The 13 `mapped` rows are pointers, which claim nothing. An `intended` row's basis is named and is confirmed at the
candidate.

**State at phase B (on C1):** 202 `intended`, 19 `open`, 3 `template` and 13 `mapped`; `claim_audit.py --check` reports
no problem. **Rebased onto C3, with the claims rows re-pointed:** 221 `intended`, 0 `open`, 3 `template` and 13
`mapped`; still no problem.
- **The sentences M07 wave 10 added:** each has a row, with:
  - its tests (in the section that already requires them, else LIMITS);
  - or a decision (ADR-0013 §13 Q-C1 and Q-C3 for the whole-read limits; the code, cited by line, where no test pins it).
- **The Q5 rulings:**
  - **LIM-062** names its tests.
  - **LIM-063** is narrowed: `heimdall state status` lists what the restore holds back.
  - **LIM-109** is narrowed: encrypted backups can hold the keys, and no Heimdall test checks that a key is never synced.
- **Four W10 sentences that the code or a test contradicted are narrowed** (the lead's and the orchestrator's acceptance
  of 2026-11-30; the documents are M08's under Q5):
  - **Unfinished operations:** not only `outcome_unknown`. A setup operation open at a restart without a projection
    writer stays `running`, `driver_unavailable`.
  - **Setup's policies offer:** past the limit it isn't made, rather than refused.
  - **The projection record's key files:** an update keeps a key file's record until a rollback (`hand_to_cleaner`).
    The sentences now say what refuses past 768 KiB, that `heimdall setup rollback` is the way out, and what it undoes.
  - **The shell hook after a move:** it runs the old `heimdall` while that is still there.
- **A new sentence** says the stated counts are estimates, and the 768 KiB limit is what is tested.
- **The finding behind the post-1.0 items:** `uninstall` itself is refused past the limit (its pre-rollback read is
  whole). The orchestrator ruled it not blocking and added three post-1.0 items (the worksheet, §8 items 10 to 12).

**The 19 claims-table entries** (open at C1): each cited M03's records at `9176fc5e57f9` with signer `0.1.0-m01`, which
cannot hold at `1.0.0-rc.1`. C3's `claims.rs` re-points each one at `tests/evidence/m08-claims-a07-a23.json` as C2
`4b1cf159` committed it, with C2 as `record_commit`, its bounds from that record's host facts and its signer
`1.0.0-rc.1` (Q1). The rows follow C3: each is `intended`. The C4 confirmation reran A07 and A23 on C3's build, but
mapped no row.

**State on 2026-12-03** (finding A36-04): `claim_audit.py --check` and `--check --build e2349a2c…` each report "235
sentences, 19 claims-table entries, 14 residuals (intended 252, mapped 13, template 3); 0 problem(s)", exit 0. The
committed exit record's `claim_audit_gate` (C3's build) has 224 rows not mapped (221 `intended`, 3 `template`). Those
rows are mapped as M08's exit closes them at C5; until then the exit record stays below `verified`. The release notes'
`template` rows are filled by X, the candidate flow's release base; packaging at X+1 adds only the "This build" section.

**Still `template`** (the release notes):
- the version, commit and date;
- the archives and their digests;
- the "not run" rows.

Each is filled from the candidate's records.

Q5: M08 owns U7's documents. It narrows a sentence that no test or decision supports, and it removes one only by the
lead's ruling.

## 6. Native rows the candidate needs

These are for the lead's jobs at the candidate commit (`m08-rc-order` §3). The M02 script's `jq` filter is fixed
(`0ea5a91e`, Q4).
- **The case index's phase B fixes are on C3,** in U8's commits after it, because they aren't on the freeze allow-list:
  - the A31 module path;
  - M01-A17-local's renamed test;
  - the observation targets.
- **So the required inventory is generated on top of C3,** by `tests/native/m08/refresh-inventory.sh` at a commit whose
  `.rs` files are C3's (the binary guard). Its `sources_sha256` is then the candidate's.
- **The C3 runs don't depend on it:** the harnesses run every test binary.
- **The macOS run at C3:** until the fixed index is in the tree, it uses an index with `observation_targets` filled in
  (`HM_HARNESS_DIR`), as the C1 run did.

- **macOS (the build host):**
  - `tools/validation/check.sh`, for the cargo rows of every section, with `--features iroh` for M06's A26 targets.
  - The `m08-packaging-macos` steps, through `tests/native/m08/steps-to-log.py`: the install, verify, provenance,
    rebuild, payload and deny self-tests; the docs command check; `matrix.py --check --candidate`; `claims_table.py`;
    the skill lint; and `claim_audit.py --check --build <candidate>`.
- **The devbox:** the M02-format Linux harness over the same sections, including the unix-only targets (`e2e_exit_m06`,
  `e2e_environment_runner_m06` and the pty tests).
- **Windows (a staged PC job):**
  - The M02 Windows harness, with `-Feature iroh`.
  - The `m08-packaging-windows` steps: the install self-tests and revert proofs under Windows PowerShell 5.1 and
    PowerShell 7, and the payload and build-feature self-tests.
  - The `m08-windows-exact` steps: the four `#[ignore]`d in-box-client tests of PC job RC-3.3, each by exact name, one
    command each, each giving exactly `1 passed; 0 failed`:
    - x1 `remote_env::ssh::tests::the_windows_inbox_client_preflight_from_a_pseudoconsole`;
    - x2 `remote_env::ssh::tests::the_windows_inbox_client_accepts_the_preflight_options`;
    - x3 `routes::legs::tests::a_jump_leg_without_program_data_is_filled_or_starts_nothing`;
    - x4 `routes::verify::tests::a_route_check_without_program_data_is_filled_or_starts_nothing`.
  - The job also shows whether the candidate has a native Windows test of `remove_flat_backups` (hand-off 2).
- **The release container on the Mac:**
  - the lifecycle journeys (`lifecycle-journey-release` and `…-kill`), with A33's hooks (`--keep`, `--canaries`);
  - A33H's artifact scan and defaults audit;
  - the benchmarks, the soak and the fuzz campaign.
- **Not available without an owner input:** the clean-machine journeys (`clean-wsl`), and the regression sections' WSL,
  Mode B, container and lock rows (§4).

## 7. Hand-offs

1. The five pre-candidate developer-machine runs (PC jobs 75 and 76, `devbox-w4cand`, `devbox-w4cand2` and
   `devbox-rt1`) appear in the records only as supplementary, pre-candidate entries. They set no status.
2. Windows' `remove_flat_backups`: the A31 record's limitations carry job 75's gap until the candidate's Windows run
   shows a native test.
3. The two `#[cfg(unix)]` controller-driver tests on macOS: the claim is checked against the candidate's macOS log (the
   `integration_controller_driver_m06` rows of M06-A24) when the claim audit runs there.
4. The M06 inventory's +48 tests bind from RT1's tip: the M08 index reuses M06's groups at the candidate commit.
5. The M02 `jq` filter: fixed in `0ea5a91e` (m08/a33h), before C1 (Q4).
6. M08-LINUX-X64 and M08-WSL are blocked on the owner's WSL window (§4).
7. The post-1.0 list from W4 and RT1 goes to the worksheet's residuals (with item 10's).
8. The fuzz campaign runs in the Mac's Linux arm64 container, on an Apple M5 Max (aarch64), which its record names.
9. PC job 77 is supplementary, pre-candidate evidence for the iroh matrix on Windows. The candidate's run is the record.
10. `cli.rs:3035` and `service_cmd.rs:452` go to the worksheet's residuals. Neither is a confirmation.
11. Rollback across a state format change is untested and is a post-1.0 obligation. It is in the A31 record's
    limitations at its rollback rows, and in the worksheet's residuals. Rolling back across one gets a generic message
    from the older build (H4): its `connect` says "this installation's kind cannot be read", and the older build can't
    be changed.
12. A33R (2026-11-30) reran the update journey and A33H's scan and audit on main `af88b1a4`'s archives. All passed.
    This is supplementary, pre-candidate evidence (`tests/evidence/artifacts/m08/a33r-af88b1a4/README.md`). The A31,
    A33 and soak records cite it; it sets no status.
13. The claim audit's W10 narrowings, and the finding that `uninstall` is refused past the projection record's limit:
    the worksheet's post-1.0 items 10 to 12.

## 8. Rulings on U8's questions

The orchestrator ruled on phase A's questions on 2026-11-30; the lead relayed the rulings to U8.
- **Q1, the claims table at the rc:** accepted. C1 bumps the version and freezes the code. C2 commits the claims record
  from the C1 runs. C3 changes only the claims constants and their test (widened by Q13: the adapter page and the
  adapter test's expected record names). C4 and later are records and harnesses.
  - **The C4 confirmation:** A07 and A23 rerun on C3's build on all three platforms, and must pass.
  - **The binary guard:** `git diff --name-only C3 HEAD -- 'crates/*/src/**' '**/build.rs' Cargo.toml Cargo.lock
    fuzz/Cargo.lock` stays empty.
- **Q2, Q3, the defaults audit and the update-artifact scan:** built by A33H (`tests/native/m08/a33/`), not waived. Run at
  the candidate in the release container.
- **Q4 (the `jq` fix) and Q8 (the shared self-test line):** granted. The fix is `0ea5a91e`. The line is in
  `tools/validation/native-harness-selftest.sh` (phase B).
- **Q5, unmappable sentences:** M08 owns U7's documents. LIM-062 names its tests; LIM-063 and LIM-109 are narrowed. The
  W10 narrowings follow the same rule (§5).
- **Q6:** the record `m08-claims-a07-a23.json` (case M08-CLAIMS) is accepted.
- **Q7:** the Windows controller journey and the cross-host journeys rerun at the rc, in one combined PC job (RC-3).
- **Q9:** the matrix's candidate bindings use the form `matrix.py --check --candidate` accepts at the rc. This is internal
  to M08.
- **Q10:** `progress.md` gains the W3, W4 and RT1 rows (phase B).
- **Q11:** `--ignored` is allowed on the PC only as `--ignored --exact <name>`, one command per test, for the four
  in-box-client tests RC-3.3 names.
- **Q12:** the worksheet lists the 8 requirements no M08 section names, each with its covering cases or "M09".
  M09-T04 decides them.
- **Q13, C1's gate red by construction, and C3's allow-list** (the orchestrator's rulings of 2026-11-30).
  - **The cause:** C1's version bump makes four tests fail on every platform. The claims table still names
    `0.1.0-m01`, so the product correctly reports `Unknown`. The four are `heimdall_domain-unit`'s
    `claims::tests::real_table_applies_only_within_its_ranges` and three in `integration_managed_adapter`
    (`report_with_the_real_claim_table_reports_verified_with_record`,
    `container_binding_reads_every_claim_field_unknown_on_a_qualifying_linux_host` and
    `wsl_mode_b_binding_reads_every_claim_field_unknown_on_a_qualifying_windows_host`).
  - **The fix in the harness, ruling (A):** harness-only commits (`87f395fa`, with its review fixes in `5843be82`) let the
    C2 claims record declare those four failures (`failures_by_construction`), bound to C1. The declaration is refused
    for any other build and whenever anything else failed.
  - **On record:** the record's rows carry `failed_commands_by_construction`.
  - **The gate of record:** C3's gate, which must pass all 24 steps.
  - **C3's allow-list** (the freeze check, worksheet §11): `crates/domain/src/claims.rs`; files under `tests/evidence/`;
    M07's `tests/e2e/cli_m07.rs` (`acdc26d8`); (A)'s `tests/native/m08/m08-evidence.py`, `selftest_synthetic.py` and
    `README.md`; `docs/user/adapters.md` (gate step `adapter-page`); and `tests/integration/managed_adapter.rs`, its four
    expected record names only. U8's check of the C3 patch found that the real-table test of
    `integration_managed_adapter` named M03's records, and the orchestrator added the file for those lines.
    `docs/compatibility/matrix.md` was allowed only if `matrix.py --check` needed it at C3. It did not.

## 9. The C4 records batch (2026-12-01)

What the C4 batch archived from C3's runs, and what it left open. The worksheet's §13 has the same list, and the exit
run's README has the detail (`tests/evidence/artifacts/m08/exit-e2349a2c/README.md`).
- **Archived:** the exit run's configuration, filled at C3 (`exit-e2349a2c/runs.json`, `digests.txt`), with the devbox
  bundle, the Windows packaging, exact and controller rows, and the release-container journeys, scan and audit. The
  macOS row of record, the Windows harness bundle and twelve devbox batches are read from M07's byte-identical archive.
  Also archived: T's build records and the reproducibility rows (`tests/evidence/artifacts/m08-archives-c3/`), the
  umask-002 set (`tests/evidence/artifacts/m08/umask002/`), the CLI wording check, the benchmark runs, and the fuzz
  campaign's setup (`tests/evidence/artifacts/m08-fuzz/setup-c3-e2349a2c/`).
- **Written:** `m08-a34-benchmarks.json`, `implemented_unverified`: every measured row passes, and `key_to_frame` is
  "measured under fast concurrent operations; slow-provider case not measured".
- **Also written:** `m08-release-artifacts.json`, `blocked` (B17 and B18: `LICENSE` and `SECURITY.md` are not packaged; both inputs resolved 2026-12-03, packaged from X+1;
  B13 and B16 for signatures), from C3's archives, build records, SBOMs, notices and rebuild comparisons, with C4's
  checks on C3's files (the Windows zip's static scan, `codesign` on the macOS executable, the Windows notices, and in
  round 4 the SBOMs' CycloneDX 1.5 schema validation: 0 errors each).
- **Written (C4 round 6):** the case records (A29, A31, A33, the claims record and the exit record), by
  `m08-evidence.py --write` (exit 0), once `m08-packaging-macos::claims_table` (run at the records head, exit 0) and
  M02-A27's 4 Windows `windows_launch` steps (PC job 82 at C3, all four pass) were in their logs. A29, A31, A33 and the
  exit record are `blocked`; the claims record is `verified` (worksheet §13 has the row counts).
  - `matrix_check_candidate` and `claim_audit` moved to the gate (ruling (D)). At the records head, `claim_audit.py --check
    --build <C3>` exits 0. `matrix.py --check --candidate e2349a2c` exits 1 at the records head: the candidate matrix's
    placeholder, filled only at X+1 by the candidate flow. A dry X+1 run (`--write --candidate`, then `--check
    --candidate`, both exit 0, reverted) is the evidence that X+1 will pass. The real gate is at X+1. There are 65
    candidate bindings on 58 rows of `tools/release/matrix-rows.json`.
  - The records' `build_commit` is C3 through `fill-run-facts.py --tested-commit` (ruling (A)).
  - A failed command counts only against the rows holding its named failures (ruling (B), `named_failures_by_row`).
- **Blocked on the devbox's free space** (the owner's, about 1.5 GB more): the cross-host journey (`runner-crosshost`) and
  the Linux rerun of the two test fixes.
- **Gaps the C3 runs leave:**
  - no umask-002 set ran at C1 to C3 (C4's found `integration_sshconf_vs_ssh_g`'s test defect, fixed in `39b15bbc`);
  - no `linux-xcheck --workspace` ran at C1 to C3 (it runs at the C4 head's gate);
  - the fuzz harness's two defects, both fixed after X under `fuzz/**`;
  - the fault test's post-fix run is the C4 head's `check.sh`.
- **Index gaps** (worksheet §13): the platform exclusions without a rationale are closed by 40 `platform_only` entries
  in the M08 case index, each citing its `#[cfg]` gate (C4 round 5; the earlier indexes are unchanged). The 176 Docker
  tests ignored on macOS ran in the Docker lane at C3 (2026-12-02 17:06:08Z to 17:09:41Z, after the fuzz campaign):
  lane exit 0, 176 passed and 0 failed, CLEANUP CONFIRMED, the u5s image unchanged and no `hm-u5s-*` container left.
  With its outputs in the macOS logs, `--write` (exit 0) moved the macOS rows of A29, A31, M03-A09 and M03-A10 from
  `in_progress` to `verified` (the exit run's README, "The Docker lane at C3").
- **The fuzz campaign at C3** (2026-12-01 03:20:49Z to 2026-12-02 16:58:02Z; `tests/evidence/artifacts/m08-fuzz/c3-e2349a2c/`):
  all 24 targets from zero on C3's build, five rounds. 11 targets met the stopping rule; 12 did not (stopped after r5 at
  12,600 s, below ADR-0014 §2.3's 8 CPU-hour ceiling, still gaining cov, 0 findings; continued at C5); remote_join did
  not (its r5 run hit the harness's 1024 MB RSS limit at corpus load, a finding closed as a harness RSS/ASan artifact,
  `remote_join-c3-closure.txt`; rerun after the harness fix). `m08-fuzz-campaign.json` is `in_progress` at C3, with the
  11 rows `verified` and those 13 `in_progress` (the orchestrator's ruling RC-03 / A36-02, which withdraws the
  2026-12-02 rulings that stopped the campaign after r5 and set the record `verified`; the ceiling is not a waiver).
  Fuzzing beyond the ceiling, where a target still gains coverage there, is worksheet post-1.0 obligation 13.
