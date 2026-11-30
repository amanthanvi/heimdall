# M08 exit record — harden and package (draft, phase A)

**Status:** phase A, written on `main` `872921c2` on 2026-11-30, before the release candidate exists. **Not an exit
decision.** No run at a candidate build has happened, so every M08 record is `not_started` and the exit rule's verdict
is pending. Phase B fills this document at the candidate commit (version `1.0.0-rc.1`, the lead's bump after W10): the
records are regenerated from the candidate's native runs, the claim audit runs at the candidate build, and the gate
ledger is re-read. **M08 does not decide `go`, `preview-only` or `no-go`** (m08-plan §7.6); M09 does (M09-T05), from
the populated worksheet (`docs/release/candidate-worksheet.md`).

## 1. The exit rule and its verdict

**The rule** (m08-plan §7.6, the M01–M07 rule): M08 exits when every record is `verified`, except rows blocked solely
on named owner inputs (m08-plan §12) and rows deferred by decision. The candidate then goes to M09 with its record.

**The verdict:** pending, decided at phase B from the records in §2. Two things are already known. The rows in §4 stay
blocked on owner inputs whatever the candidate's runs show. Two A33 rows are `not_started` for lack of a harness (§8, Q2
and Q3), and the rule does not excuse a row for that.

## 2. The records

Each record is generated at the candidate by `tests/native/m08/m08-evidence.py` from the M08 case index
(`tests/native/m08/case-index.json`, 68 sections; m08-plan rule 7 reuses every earlier exit group by reference), or
by its run's own tool for a linked record. Phase A wrote schema-valid skeletons: `status` `not_started`,
`build_commit` null, the rows each record plans at the candidate, and the earlier runs that exist, each marked
"supplementary, pre-candidate: sets no status of this record".

| Record | Case | At phase A | Filled at the candidate from | Rows blocked on owner inputs |
|---|---|---|---|---|
| `tests/evidence/m08-a29-hostile-input.json` | A29 | `not_started` | section A29 (its reused groups with rows false) on macOS, the devbox and Windows; the fuzz record (linked) | the cross-user rows (B2); arm64 native (B9) |
| `tests/evidence/m08-fuzz-campaign.json` | A29's fuzz row | `not_started` | `fuzz/run-campaign.sh` in the Mac's Linux arm64 container (24 targets on `main`; ADR-0014 §2.3) | none |
| `tests/evidence/m08-a31-lifecycle.json` | A31 | `not_started` | section A31: the cargo rows, the release-container lifecycle journeys, the clean-machine journeys, the packaging self-tests; the release-artifacts record (linked) | clean machines (B15); fresh accounts (B2, B3); the macOS K_ca row across an update (B3); arm64 native (B9); login after logout (B12); the Linux x86-64 clean machine (the owner's PC window) |
| `tests/evidence/m08-release-artifacts.json` | A31's provenance row | `not_started` | U3b's archives; U4b's build records, SBOMs and notices; the rebuild pair | signatures beyond macOS ad-hoc (B13, B16) |
| `tests/evidence/m08-a33-secrets.json` | A33 | `not_started` | section A33 (M03's canary rows, the support bundle); the archive scan (linked) | the cross-user rows (B2) |
| `tests/evidence/m08-a34-benchmarks.json` | A34, the table | `not_started` | `tools/benchmarks/m08` on the candidate's archives | macOS (B3); Windows and the handle cross-check (B2); arm64 native (B9); the provider row (B1); Linux x86-64 (the PC window) |
| `tests/evidence/m08-a34-soak.json` | A34, the soak | `not_started` | `run-soak.sh`, 72 hours on the candidate's archive, after its preconditions; it lands last | the 6-hour cross-check (the PC window); the release-managed row (B3 or B11) |
| `tests/evidence/m08-claims-a07-a23.json` | the claims table's record | `not_started` | section CLAIMS-A07-A23 (M03's A07 and A23 groups) on the three claim platforms | none; it waits on Q1 |
| `tests/evidence/m08-exit-claims.json` | the exit claims | `not_started` | every section's rows, labelled `<platform> · <section>`; the claim audit; the gate ledger | all of the above |

The exit record stays below `verified` while any claim-audit row is not `mapped` or `removed`, or while the audit's
check reports a problem (`m08-evidence.py`, `claim_audit_gate`).

## 3. The gate ledger

m08-plan §1.5. The table is generated from `tests/native/m08/claim-audit.json` (`claim_audit.py --ledger-md`), and
`claim_audit.py --check` fails when the two differ. Its sources on `main` `872921c2` are each ADR's status line and
`progress.md`.

<!-- BEGIN GATE LEDGER (tests/native/m08/claim_audit.py --ledger-md) -->
| Gate | Recorded in | Status at phase A | Open |
|---|---|---|---|
| G01 | ADR-0001 (proposed); ADR-0004 §4 (provisional floors) | open | The floors' clean-machine confirmation (U3b): the Linux x86-64 and WSL clean-machine rows wait on the owner's PC window; the Windows and macOS clean-machine rows on B15. The baseline worksheet (B7, M09) |
| G02 | ADR-0002 (accepted) | recorded; Q-D open | Q-D, practical distribution and signing: closed by U3 and U4's records at the rc (m08-release-artifacts.json), or the release is preview-only; a signature beyond macOS ad-hoc needs B13 or B16 |
| G03 | ADR-0010 (accepted, with the §9 rulings); the G03 records | recorded; rows blocked | Rows blocked on B2, B4, B5 |
| G04 | ADR-0005 (accepted); ADR-0008 (proposed, revision 6) | open | The M04 exit is decided (2026-11-25, 50dbc86b). Still open: the A03 Mode B lock row (an owner's physical input); B3, B11, B12, B13; M04-F4 (no lock_continuity claim entry while open; the claims table has none) |
| G05 | ADR-0011 (accepted, with the §10 rulings) | recorded | None |
| G06, G07 | ADR-0012 (accepted, revision 3); docs/architecture/m06-exit.md | closed at M06's exit (2026-11-24) | None for M08. ADR-0012's header still reads "both open"; the header is not U8's to edit (progress.md's M06-T00 row records the close) |
| G08 | ADR-0006 (proposed, baseline); ADR-0013 (proposed, revision 3) | open | Ratification after M07's U9 (progress.md: M07-T00 in_progress; M07 W9 in_progress) |
| G09 | Ruled (Q7): ADR-0008's effect table, ADR-0010 §5 and M03's A23 record (with A05, A07, A08) together are the record; ADR-0014's header states it | recorded (ruled) | A G09 question none of the three answers is recorded as open, not closed by the ruling; none is recorded at phase A |
<!-- END GATE LEDGER -->

## 4. Blocked on owner inputs

m08-plan §12. The worksheet carries the full list, with what each input unblocks.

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
  route): a release of any kind (`LICENSE`, `SECURITY.md`).
- **The owner's idle window on the PC**, about 8 hours: the Linux x86-64 and WSL clean-machine rows (M08-LINUX-X64 and
  M08-WSL, the orchestrator's ruling of 2026-11-29), the Linux x86-64 benchmarks and the 6-hour cross-check, and the
  regression sections' WSL, Mode B and container rows.
- **The owner at a lockable console:** the regression sections' lock procedures (macOS, Windows, and M04's Mode B lock
  row).

## 5. The claim audit

m08-plan §2 U8. `tests/native/m08/claim-audit.json` has one row for each of these:
- every sentence of `docs/user/limitations.md` (128), `docs/release-notes/v1-candidate.md` (20) and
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

**Open:**
- **LIM-062**, "Restore also ends every grant…": the restore's tests pin the later-revoked grant, the paused policies and
  the disabled exposure. The test that restore ends every grant is still to be named, or the clause is narrowed.
- **LIM-063**, "`heimdall state restore` lists each change.": it needs a test (the row names two candidates), or the
  sentence is narrowed or removed.
- **LIM-109**, "Management and transport keys are never synced…": no test pins the store items' non-synchronizable
  attribute (ADR-0012 §2.4 item 2). It needs a store test, the orchestrator's ruling to keep it on the decision, or
  removal.
- **The 19 claims-table entries:** each cites M03's records at `9176fc5e57f9` with signer `0.1.0-m01`, which cannot hold
  at `1.0.0-rc.1`. At the candidate each is re-pointed at `m08-claims-a07-a23.json`, or it claims nothing (Q1).
- **The templates** (the release notes): the version, commit and date; the archives and their digests; and the "not run"
  rows. Each is filled from the candidate's records.

Removing a sentence means editing `docs/user/limitations.md` or the release notes, which are U7's files. U8 proposes each
removal, and the owner of the file makes it (Q5).

## 6. Native rows the candidate needs

These are for the lead's jobs at the candidate commit. They run after `tests/native/m08/refresh-inventory.sh`, which
refuses to run until the M02 script's `jq` filter is fixed (Q4).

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
  - The `m08-windows-exact` steps: the two `#[ignore]`d in-box-client tests, each by exact name
    (`routes::verify::tests::a_route_check_without_program_data_is_filled_or_starts_nothing` and
    `routes::legs::tests::a_jump_leg_without_program_data_is_filled_or_starts_nothing`).
  - The job also shows whether the candidate has a native Windows test of `remove_flat_backups` (hand-off 2).
- **The release container on the Mac:** the lifecycle journeys (`lifecycle-journey-release` and `…-kill`), the
  benchmarks, the soak and the fuzz campaign.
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
5. The M02 `jq` filter: `refresh-inventory.sh` refuses to run while it is unfixed (Q4).
6. M08-LINUX-X64 and M08-WSL are blocked on the owner's WSL window (§4).
7. The post-1.0 list from W4 and RT1 goes to the worksheet's residuals (with item 10's).
8. The fuzz campaign runs in the Mac's Linux arm64 container, or its record names the host CPU.
9. PC job 77 is supplementary, pre-candidate evidence for the iroh matrix on Windows. The candidate's run is the record.
10. `cli.rs:3035` and `service_cmd.rs:452` go to the worksheet's residuals. Neither is a confirmation.
11. Rollback across a state format change is untested and is a post-1.0 obligation. It is in the A31 record's
    limitations at its rollback rows, and in the worksheet's residuals.

## 8. Open questions for the orchestrator

U8's phase A report gives each one with its evidence:
- Q1: the claims table's version, and the soak.
- Q2: there is no defaults-audit harness.
- Q3: there is no scan of the update artifacts.
- Q4: the M02 `jq` filter, which is outside U8's scope.
- Q5: who removes a sentence from a U7 document.
- Q6: the extra record `m08-claims-a07-a23.json`.
- Q7: the regression sections' scope at the candidate.
- Q8: the shared self-test line for `tests/native/m08/selftest.sh`.
- Q9: the matrix's candidate bindings and the labelled exit rows.
- Q10: `progress.md` has no W3 or W4 rows.
