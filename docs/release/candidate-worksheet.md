# Candidate worksheet: Heimdall 1.0.0-rc.1

plan §10.3; m08-plan §2 U8 and §12. **Phase B, 2026-11-30, written on C1 `8ea666d7` (the code freeze) and rebased onto
the candidate, C3 `e2349a2c`** (phase A was on `main` `872921c2`). C3 is described in §1 (`m08-rc-order` §1). Fields that
do not depend on the candidate's runs are filled. Each field that does depend on them names where its value comes from.
M09-T04 audits this worksheet against all 80 requirements and 36 cases, and M09-T05 records the decision. The decision
field at the end stays empty.

**Restated at T for C5, at X (2026-12-09).** The tested commit is T `34bd8f06`
(`34bd8f061f64fccc4d158eafaee02a196c829e66`, (h7)). The records commit X is `071d3b88`: X 1 of 2 `0f08e43c` (the row
sources and the linked records), the records step `ad844341` (`claims_table` at `0f08e43c`, exit 0) and X 2 of 2
`071d3b88` (`fill-run-facts`, the inventory regenerated at T, the index's three `platform_only` rows, `--write`), then
X 3 of 3 (the release notes, their claim-audit rows, this worksheet and the three `serde_json` residuals of ruling 71)
and a records-only `--write` that embeds the claim audit as it stands at X's final head. Every
C5 value below is read from the records and artifacts committed at X, and each names its source. The go/no-go draft's
sections are written into §1, §4, §8, §10, §11 and §13 to §15. Where a C3 value is kept, it is marked as C3's history.
Nothing here decides go, preview-only or no-go.

**History: reconciled 2026-12-03 against C3's committed records** (the orchestrator's W-RC1 ruled list, RC-04 and
A36-04/07/08). M09 ruled that C3 does not become 1.0.0-rc.1: six product findings and one installer finding block, and
the fix wave W-RC1 produces a new candidate, C5. At that reconciliation every result was C3's, read from the records
committed on `m08/rc`.

**Evidence discipline.** No field below is filled from a pre-candidate run. Where an earlier run exists it is named as
supplementary, pre-candidate, and it sets nothing.

## 1. The candidate

| Field | Value | Source, and what fills it |
|---|---|---|
| Version | `1.0.0-rc.1` | C1 `8ea666d7`, the lead's bump and the code freeze (ADR-0014 §7 H8): `Cargo.toml:45` (`[workspace.package]`), mirrored in `Cargo.lock`, `fuzz/Cargo.lock`, `crates/support/src/screen.rs` and `docs/user/adapters.md`. The claims table's `signer_builds` and the adapter page's guarantee rows follow at C3. Unchanged at T (T's build records name `1.0.0-rc.1`) |
| Tested commit | `34bd8f06` | T, (h7) `34bd8f061f64fccc4d158eafaee02a196c829e66`, the records' `build_commit` (`m08-exit-claims.json` and every record linked below). It replaced (h3) `148bbf47` (the orchestrator's ruling 42; below). T is C3 `e2349a2c` plus the M07 exit merge, M08's C4 commits and W-RC1's fix wave ((a) to (h7)); 58 commits (`git log --oneline e2349a2c..34bd8f06`) |
| Archive commit | `9a1609ad` | X+1 `9a1609adff4d130e5f272851c150067b43d94e3b`, X `e4b782d0`'s child, made by `matrix.py --write --candidate 34bd8f06…` only (ruling 73): `git diff --name-only e4b782d0 9a1609ad` is exactly `tools/packaging/compatibility-matrix.md`; `matrix.py --check --candidate <T>` exit 0 (81 rows); `check.sh` at X+1 exit 0 (2026-12-09 11:12:33Z–11:42:26Z). The candidate archives are built from it (§2). For the record, `git diff --stat 148bbf47 9a1609ad`: 852 files changed. A32's Codex lane does not land in X+1, which changes only the slot (ruling 73, correcting ruling 67): it lands after packaging (§10) |
| Date | 2026-12-06 to 2026-12-09 (T's runs) | The T records' `started_at`: `m08-fuzz-campaign.json` 2026-12-06T03:35:32Z (run at (h4), below); `m08-release-artifacts.json` 07:10:07Z; `m08-exit-claims.json` and the case records 07:15:51Z (the devbox run, the earliest row source); `m08-a34-soak.json` 07:17:01Z; `m09-a32-llm-harness-metrics.json` 19:00:43Z; `m08-a34-benchmarks.json` 2026-12-09T07:31:43Z. To the bench's end, 2026-12-09 07:57:43Z (`tests/evidence/artifacts/m08/bench-c5-34bd8f06/README.md`, `host-end.json`) |
| Stable or a named preview | not decided here | M09-T05 (m08-plan §7.6) |

**Why the tested commit moved from (h3) to T** (the orchestrator's rulings 33 and 36 to 44; the go/no-go draft §1;
`tests/evidence/artifacts/m08/exit-34bd8f06/README.md`).
- **Check A.** `tools/packaging/release_payload.py`'s check A, in the candidate flow, refuses any change to an
  executable input between the tested commit and the release base X. Its list covers all of `crates/` (test modules
  included) and `fuzz/`. Two commits after (h3) touch it:
  - (h4) `9d4f5058` adds `"rustix"` to `fuzz/Cargo.lock` (ruling 36);
  - (h5) `b26191f1` changes `crates/registry/src/keys_file.rs`'s `#[cfg(test)]` fixture (ruling 37).

  (h6) `ca8b5a1a` changes `tests/native` only, and (h7) changes `tests/e2e/support_bundle_m08.rs` only. From T, check
  A's list is empty, and every test binary at X is T's. Options (B), an allow list in check A, and (C), reverting the
  test fixes, were rejected (ruling 42).
- **Byte-identical executables** (ruling 42's binding check). Nothing compiled into a release build changed from (h3) to
  T. The Mac rebuilt the three release targets at T (2026-12-06 07:10–07:21Z, a clean worktree), and each executable
  equals (h3)'s build: x86_64 Linux `e18447f2…`, aarch64 Linux `30b79d7f…`, aarch64 macOS `126b8a25…`. `rebuild-compare`
  exited 0 for all three. PC job C5-T built the Windows zip at T; its `heimdall.exe` `ef5e2ec9…` and its WSL helper
  `e18447f2…` equal (h3)'s (rulings 53 and 55; `tests/evidence/artifacts/m08-archives-t-34bd8f06/README.md`).
- **One commit per platform** (ruling 44). Every row source ran at T: macOS (ruling 46), the devbox and the cross-host
  journey (ruling 45), the PC (job C5-T; rulings 53 and 55), the release container on the Mac, and the NucBox's soak and
  benchmarks on T's x86_64 archive `d9240172…`. The fuzz record keeps a per-platform run commit, (h4), with the drift
  `crates/registry/src/keys_file.rs` (a test module the fuzz targets don't compile; §11).
- **Investigation and fix records, not row sources:** the runs at `dabfefa3` (h2); PC job C5 at (h3) (ruling 39); PC job
  C5-h7 at (h7) (ruling 41: the default-prefix install and the foreign-lock test); the devbox reruns at (h5) and (h6)
  (ruling 38); PC job 83 (`tests/evidence/artifacts/m08/pc-job83-dabfefa3/README.md`, rulings 26 to 31).
- **X adds nothing compiled.** `git diff --name-only 34bd8f06 071d3b88` lists 838 paths. Outside `tests/evidence/`
  there are four: `tests/native/m06/fill-run-facts.py`, `tests/native/m06/selftest_synthetic.py`,
  `tests/native/m08/case-index.json` and `tests/native/m08/required-inventory.json`. None is under `crates/`, `fuzz/`
  or `tools/packaging/`, or is `Cargo.toml`, `Cargo.lock` or a toolchain file (read at X, 2026-12-09). X 3 of 3 adds `docs/release-notes/v1-candidate.md`,
  `docs/architecture/dependencies.md`, this worksheet, `tests/native/m08/claim-audit.json`,
  `tools/validation/audit-ignore.txt`, `tools/validation/audit_gate.py` and `tools/packaging/verify_artifact.py` (its
  self-test only); none is on check A's list.

**History: C1's gate red by construction; C3's gate was the gate of record.** This is the orchestrator's ruling (A) of 2026-11-30.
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

Source: `tests/evidence/m08-release-artifacts.json` at T (`blocked` on B13 and B16 only; `artifact_digest` is the Mac
`SHA256SUMS`, sha256 `9335694d…`), with T's build records, `SHA256SUMS` and `SHA256SUMS.x86_64-pc-windows-msvc`
(sha256 `c684d0b3…`) under `tests/evidence/artifacts/m08-archives-t-34bd8f06/` (README there). All four T archives
exist. The digests are abbreviated to 8 hex digits; the record has them in full.

| Target | Built on | Archive sha256 (bytes) | Executable sha256 | SBOM sha256 (components) | Signature, as produced |
|---|---|---|---|---|---|
| `aarch64-apple-darwin` | the Mac (`build-release.sh`) | `30619784…` (10,757,449) | `126b8a25…` | `7334a22f…` (214) | ad-hoc, linker-signed, not notarized: the build record's statement; `codesign` was not re-run at T (B13 changes it) |
| `x86_64-unknown-linux-gnu` | the Mac (`build-release.sh`, zig) | `d9240172…` (12,705,912) | `e18447f2…` | `f035a1a9…` (261) | none |
| `aarch64-unknown-linux-gnu` | the Mac (`build-release.sh`, zig) | `ce463b15…` (12,465,963) | `30b79d7f…` | `37c28998…` (260) | none |
| `x86_64-pc-windows-msvc` | the PC (`build-release.ps1`, PC job C5-T step s2c) | `b5cd9c0d…` (25,391,633) | `heimdall.exe` `ef5e2ec9…`; the WSL helper `e18447f2…` (the x86-64 Linux executable) | `7eb23cdf…` (210) | unsigned (B16 changes it) |
| `SHA256SUMS` | the release set | `9335694d…` (Mac); `c684d0b3…` (Windows) | | | unsigned; held in the repository's history (B16 changes it) |

The build records (`<target>.BUILD-RECORD.json`) each name commit T, `tree_clean` true, profile `release`,
`--no-default-features`, rustc 1.99.1 and cargo 1.99.1. Each packed SBOM is byte-identical to its sidecar (CycloneDX
1.5). Each archive's `THIRD-PARTY-NOTICES.txt` has the same digest as C3's for that target. `verify_artifact` passed
on every build (the Mac's three: `build-logs/`; Windows: C5-T s2c, and s2e on the zip).

**`LICENSE` and `SECURITY.md` are packaged.** Both are members of all four T archives (the owner's B17 and B18
decisions of 2026-12-03, committed at `4f86ce65`; the record's `license_and_security_packaged` per archive, and its
`LICENSE in the archives` and `SECURITY.md in the archives` rows, `verified`).

**Reproducibility at T** (the archives README, "Reproducibility at T"; `rebuild/`):
- **The Mac's three targets** were rebuilt by `tools/packaging/rebuild-compare.sh` from two checkout paths on the Mac,
  and each pair is identical (`30619784…`, `ce463b15…`, `d9240172…`; each build exit 0; the driver exit 0).
- **The Windows zip was built once at T** (C5-T). Its executables equal (h3)'s (`executables_equal_h3=True`). The
  two-checkout comparison is C3's (`tests/evidence/artifacts/m08-archives-c3/windows-job81/`).
- **Not repeated at T** (the record's `not_repeated_at_t`): the Windows two-checkout comparison; CycloneDX schema
  validation of the SBOMs (the component counts and packed-equals-sidecar were read); `codesign` on the macOS
  executable; reproducibility across hosts.

**The candidate archives at X+1** (ruling 73; `tests/evidence/m08-release-artifacts.json` `candidate_archives_x1`,
its `artifact_digest` now the final index; `tests/evidence/artifacts/m08-archives-x1-9a1609ad/README.md`). The table
above is T's builds; these are the release's.

| Target | Built on | Archive sha256 (bytes) | Executables (equal to T's: check B) |
|---|---|---|---|
| `aarch64-apple-darwin` | the Mac, `build-release.sh --candidate` | `6d9c01e3…` (10,755,776) | `126b8a25…` |
| `x86_64-unknown-linux-gnu` | the Mac, `--candidate` (zig) | `7a0d7b9c…` (12,704,236) | `e18447f2…` |
| `aarch64-unknown-linux-gnu` | the Mac, `--candidate` (zig) | `5106126f…` (12,464,194) | `30b79d7f…` |
| `x86_64-pc-windows-msvc` | the PC, job C5-X1 s2c, `build-release.ps1 -Candidate` | `616944ea…` (25,389,872) | `heimdall.exe` `ef5e2ec9…`; the WSL helper `e18447f2…` |
| `SHA256SUMS` | the release's external index: 4 archives, 4 build records, 4 SBOMs | `aca505e1…` | unsigned (B16) |

- Each build record names commit X+1, `tested_commit` T and `tree_clean` true.
- `verify_artifact.py --candidate --index <the final SHA256SUMS>`, run on the Mac from a clean X+1 checkout: exit 0 for
  all four. Each build's own two verifies also passed.
- `rebuild-compare --candidate` at X+1: the three Mac targets are `verified` (identical from two clean checkouts).
  Windows was not repeated.
- PC job C5-X1 ran no test and started no `heimdall.exe`; every step exited 0, and its scans were 0.

History: C3's digests (Mac `SHA256SUMS` `20daa9ea…`) are in `tests/evidence/artifacts/m08-archives-c3/`. Check B reads
only T's build records (W-RC1 RC-06).

Supplementary, pre-candidate: the release-set dry run at `76595543`
(`tests/evidence/artifacts/m08/release-dryrun/76595543/README.md`) built and verified three of the four archives. It is
not the candidate's.

## 3. Stack and dependency versions

The candidate's values come from its `BUILD-RECORD.json` and SBOMs. At C1 `8ea666d7` they are (unchanged since `main`
`872921c2`). **At T they are unchanged:** T's build records name rustc 1.99.1 and cargo 1.99.1; `Cargo.lock` still has
553 packages at the versions below; and `git diff e2349a2c 34bd8f06 -- Cargo.lock` adds two lines to dependency
lists only, `libc` to `heimdall` (W-RC1b `794d4bee`, TUI-01) and `rustix` (the workspace pin) to `heimdall-registry`
(W-RC1 (a) `4cd4fb15`), with no package
added or changed. `tools/validation/audit-ignore.txt` still names the same three advisories.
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

  The fix for the first two is the `ssh-key` major bump, a post-1.0 candidate. The C5 fuzz campaign ran x86_64, in
  WSL2 Docker on a GMKtec NucBox K10 (Intel Core i9-13900HK), which its record names (`m08-fuzz-campaign.json`
  `environment.host`). Whether curve25519-dalek's AVX-512 backend was compiled into that fuzz build was not checked
  (the record's limitations). C3's campaign ran in the Mac's Linux arm64 container (hand-off 8); that is history.
- **Three more accepted residuals at X: `serde_json` 1.0.154** (the orchestrator's ruling 71, 2026-12-09). Published
  2026-12-06; T's macOS run's audit step passed, and `check.sh` at X `071d3b88` found them (its audit step exit 1; the
  run was stopped). Each is a row of `docs/architecture/dependencies.md` and a line of `tools/validation/audit-ignore.txt`
  (whose self-test pin, `tools/validation/audit_gate.py`, now lists six). An independent read-only reachability check
  (2026-12-09) found:
  - RUSTSEC-2026-0650 (nesting through `RawValue` bypasses the depth limit) and RUSTSEC-2026-0649 (a `RawValue` from a
    `Map` skips validation): not compiled. Both need serde_json's `raw_value` feature; `cargo tree` over every target
    and feature set shows only `alloc`, `default`, `float_roundtrip` and `std`. Release builds must not enable it.
  - RUSTSEC-2026-0659 (a `bool` map key gives an error message that is not valid UTF-8): compiled, not reachable. No
    bool-keyed map or set, newtype over `bool` or `deserialize_bool` call in Heimdall's sources or in `schemars` 1.2.3,
    the only dependency that uses serde_json. This is a source search, not a call-graph analysis.

  The fix is serde_json 1.0.157 or later at the first lock change after 1.0.0-rc.1. The same audit run warned of
  `chrono` 0.4.45 unmaintained (RUSTSEC-2026-0543) and yanked `serde`, `serde_core` and `serde_derive` 1.0.229 and
  `pin-project-lite` 0.2.17. They are warnings, not failures, and the same lock refresh is to address them. The
  release notes list all of these as known residuals.

## 4. Gate ADR status

Source: the gate ledger in `docs/architecture/m08-exit.md` §3, which is generated from `tests/native/m08/claim-audit.json`.
Re-read at phase B (C1), and again on 2026-12-03 against each ADR's status line: G08's row changed (ratified
2026-12-01), and so did the G06/G07 note on ADR-0012's header. **Re-read at T (2026-12-09)** against the exit record's
`observed_result.gate_ledger` (`m08-exit-claims.json`, `build_commit` T) and each ADR's status line at T: no gate's
status changed since 2026-12-03. The ledger at T words G01's and G02's open items more exactly (below), and G08's names
this section as the go/no-go list.

| Gate | Status at T (2026-12-09) | What is open |
|---|---|---|
| G01 | open (ADR-0001 proposed; ADR-0004 §4 provisional floors) | the floors' clean-machine confirmation (U3b): the Linux x86-64 and WSL clean-machine rows wait on the owner's PC window, the Windows and macOS ones on B15; the baseline worksheet (B7, M09) |
| G02 | recorded; Q-D open | practical distribution and signing, closed by U3 and U4's records at the candidate (`m08-release-artifacts.json`, `blocked` on B13 and B16), or `preview-only`; a signature beyond macOS ad-hoc needs B13 or B16 |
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
  Windows journeys (`e2e_harness_m07`, A32's Windows row, `verified` at C3, and section M07-A32's Windows row `verified`
  again at T).
- **A32's wrapper skew run against the M06 exit build.** No released earlier runtime exists; ADR-0013 §8's skew rules
  first apply between 1.0.0 and its first successor. Coverage that exists: the wrapper's checks against its fake
  runtimes, and the negotiation on the current build (`e2e_wrapper_m07`, `verified` at C3 on macOS and the devbox;
  section M07-A32's macOS and devbox rows `verified` again at T).

At T both are still the two `deferred_with_decision` rows of section M07-A32 in `m08-exit-claims.json`. The amendment
(`d7379f8c`) was confirmed by the scoped re-check against its cited decisions
(`tests/evidence/artifacts/review-m07/exit-recheck.md`).

ADR-0013 §1.2 also excuses rows blocked solely on named owner inputs (B2, B3, B8 for the foreign-owner endpoint rows)
and A32's LLM-harness metrics, which M09-T02 recorded at C3 and reran at T (`in_progress` at X; §10).

**The go/no-go record lists these two excusals** (ADR-0013 §1.2): this section is that list.

## 5. Requirement and case results

**The 36 cases.** At the candidate, each result comes from `tests/evidence/m08-exit-claims.json`: its rows, labelled
`<platform> · <section>`. The earlier exit records are the records of their own builds, and give no candidate result.
The last column counts T's rows by status, section by section, from the exit record committed at X (`blocked`; 314
rows: 193 `verified`, 108 `blocked`, 9 `deferred_with_decision`, 3 `in_progress`, 1 `implemented_unverified`), with
each blocked row's input in brackets ("PC window": the owner's idle window on the PC; "lockable console": the owner at
a lockable console; "arm64 runner host", "Linux lifecycle host", "sshd drop-in", "n0-public authorization" and "Windows
console": the M06 inputs of §14). Sections A29 and A31 are counted once, at their own case.

**The write at X** (`tests/evidence/artifacts/m08/exit-34bd8f06/README.md`, "The write"; `case-summary.json`):
`m08-evidence.py --write` exited 0. Over the sections' rows (`case-summary.json` `groups`, 312 rows) and the exit
record's rows (314) together, it wrote 386 `verified`, 215 `blocked`, 18 `deferred_with_decision`, 6 `in_progress` and
1 `implemented_unverified` (the bench link). The 6 `in_progress` rows are the Windows rows of A29, A31 and M04-A14,
and the exit record's copies of them. All six come from one test,
`heimdall_ipc-unit::windows::tests::connect_with_owner_verified_refuses_a_foreign_server`, which is ignored because it
needs a second account (B2), as at C3.

Record statuses at X:

| Record | Status | Rows |
|---|---|---|
| `m08-exit-claims.json` | `blocked` | 314: 193 `verified`, 108 `blocked`, 9 `deferred_with_decision`, 3 `in_progress`, 1 `implemented_unverified` |
| `m08-a29-hostile-input.json` | `blocked` | 6: 3 `verified` (macOS, the devbox, the fuzz campaign), 1 `in_progress` (Windows), 2 `blocked` (B2, B9) |
| `m08-a31-lifecycle.json` | `blocked` | 13: 3 `verified`, 1 `in_progress` (Windows), 9 `blocked` |
| `m08-a33-secrets.json` | `blocked` | 6: 4 `verified`, 2 `blocked` |
| `m08-claims-a07-a23.json` | `verified` | 3: 3 `verified` |
| `m08-fuzz-campaign.json` | `verified` | 24 targets: 17 met the stopping rule, 7 reached the ceiling, 0 findings (§11) |
| `m08-release-artifacts.json` | `blocked` | 5: 3 `verified`, 2 `blocked` (B13, B16) |
| `m08-a34-soak.json` | `blocked` | 7: 2 `verified` (lanes S and L), 2 `in_progress` (lane M and the preconditions), 3 `blocked` (§11) |
| `m08-a34-benchmarks.json` | `implemented_unverified` | `key_to_frame` unmeasured; the other 7 checks pass (§11) |
| `m09-a32-llm-harness-metrics.json` | `verified` | both harness styles and the baseline passed at T; the Codex lane ran on 2026-12-10, after packaging (ruling 73; §10) |

| Case | Earlier exit record (status at its own build) | M08 section(s) at the candidate | Rows at T (`m08-exit-claims.json`) |
|---|---|---|---|
| A01 Existing access and repository-free use | `m02-a01-existing-access.json` (blocked at `e4f43f84`) | M02-A01 | M02-A01: 3 verified, 4 blocked (PC window, B3, B2, B9) |
| A02 A normal working week | `m05-a02-trusted-week.json` (blocked at `85e67bfe`) | M05-A02 | M05-A02: 3 verified, 4 blocked (PC window, B7, B12, B9) |
| A03 Approve, lock, continue | `m03-a03-lock-continuity.json` (blocked at `2b79aac1`); `m04-a03-mode-b-lock.json` (blocked at `50dbc86b`) | M03-A03, M04-A03-mode-b | M03-A03: 3 verified, 7 blocked (PC window, lockable console, B3, B11, B1, B4); M04-A03-mode-b: 2 blocked (PC window, B11) |
| A04 Access changes and snapshot isolation | `m05-a04-access-changes.json` (blocked at `85e67bfe`) | M05-A04 | M05-A04: 3 verified, 1 blocked (B9) |
| A05 Expiry, automatic reentry, and hard cutoff | `m05-a05-expiry-cutoff.json` (blocked at `85e67bfe`) | A29, M05-A05 | A29 (see A29); M05-A05: 3 verified, 1 blocked (B9) |
| A06 Idempotency and interrupted requests | `m01-a06-idempotency.json` (verified at `b89743ae`) | M01-A06 | M01-A06: 3 verified |
| A07 Revoke races and disconnected enforcement | `m01-a07-revocation.json` (verified at `b89743ae`); `m03-a07-revocation.json` (verified at `2b79aac1`); `m06-a07-runner-disconnected.json` (blocked at `0a5def03`); `m08-claims-a07-a23.json` as C2 `4b1cf159` committed it (verified at C1 `8ea666d7`; the claims table's record) | A29, CLAIMS-A07-A23, M01-A07, M03-A07, M06-A07 | A29 (see A29); CLAIMS-A07-A23: 3 verified; M01-A07: 3 verified; M03-A07: 3 verified, 1 deferred_with_decision, 1 blocked (PC window); M06-A07: 4 verified, 1 blocked (arm64 runner host); the claims record `m08-claims-a07-a23.json` `verified` at T |
| A08 Time and machine lifecycle | `m01-a08-time.json` (blocked at `b89743ae`); `m04-a08-login-entry.json` (blocked at `50dbc86b`) | A31, M01-A08, M04-A08-login | A31 (see A31); M01-A08: 3 verified; M04-A08-login: 3 verified, 4 blocked (PC window, B12, B3, B2) |
| A09 Enrollment, rotation, and safe rollback | `m03-a09-enrollment.json` (blocked at `2b79aac1`) | A31, M03-A09 | A31 (see A31); M03-A09: 3 verified, 4 blocked (PC window, B1, B4, B6) |
| A10 Certificate scope and issuer separation | `m03-a10-scope-issuer.json` (blocked at `2b79aac1`) | A29, M03-A10 | A29 (see A29); M03-A10: 3 verified, 2 blocked (PC window, B11) |
| A11 Fixed provider and interaction limits | `m02-a11-provider-interaction.json` (blocked at `e4f43f84`) | M02-A11 | M02-A11: 3 verified, 3 blocked (B1, B4, B6) |
| A12 WSL Mode A | `m04-a12-wsl-mode-a.json` (blocked at `50dbc86b`) | M04-A12 | M04-A12: 3 verified, 3 blocked (PC window, B5, B2) |
| A13 WSL Mode B | `m04-a13-wsl-mode-b.json` (blocked at `50dbc86b`) | M04-A13 | M04-A13: 2 verified, 2 blocked (PC window, B2) |
| A14 Native Windows endpoint behavior | `m04-a14-windows-native.json` (blocked at `50dbc86b`) | A29, A31, M04-A14 | A29 (see A29); A31 (see A31); M04-A14: 1 in_progress (Windows: the B2 test above), 4 blocked (B2, B4, B5, B1) |
| A15 Containers, bastions, and forwarding | `m04-a15-containers-bastion.json` (blocked at `50dbc86b`) | A29, M04-A15 | A29 (see A29); M04-A15: 3 verified, 5 blocked (PC window, B11, B8, B9, B3) |
| A16 Concurrent environments | `m05-a16-concurrent.json` (blocked at `85e67bfe`) | A29, M05-A16 | A29 (see A29); M05-A16: 3 verified, 1 deferred_with_decision, 1 blocked (B9) |
| A17 Crash and stale cleanup | `m01-a17-local-restart-recovery.json` (verified at `b89743ae`) | M01-A17-local | M01-A17-local: 3 verified |
| A18 Export, clones, and workspace trust | `m05-a18-portable-trust.json` (blocked at `85e67bfe`) | M05-A18 | M05-A18: 3 verified, 1 blocked (B9) |
| A19 Structured operations and uncertainty | `m01-a19-operations.json` (verified at `b89743ae`); `m07-a19-structured-operations.json` (blocked; reused into the M08 index, A36-03) | M01-A19, M07-A19 | M01-A19: 3 verified; M07-A19: 3 verified, 1 blocked (B3: the macOS foreign-owner endpoint) |
| A20 TUI and accessible operation | `m07-a20-tui-keyboard-responsive.json` (verified at `88bf56cf`, C3's build) | M07-A20 | M07-A20: 3 verified |
| A21 Truly passive doctor | `m02-a21-passive-doctor.json` (verified at `e4f43f84`) | A29, M02-A21 | A29 (see A29); M02-A21: 3 verified |
| A22 Configuration precedence and conflicts | `m02-a22-configuration-precedence.json` (verified at `e4f43f84`) | M02-A22 | M02-A22: 3 verified, 1 blocked (PC window) |
| A23 Multiplexing and deadline effects | `m03-a23-deadline-connections.json` (verified at `2b79aac1`); `m08-claims-a07-a23.json` as C2 `4b1cf159` committed it (verified at C1 `8ea666d7`; the claims table's record) | CLAIMS-A07-A23, M03-A23 | CLAIMS-A07-A23: 3 verified; M03-A23: 3 verified; the claims record `m08-claims-a07-a23.json` `verified` at T |
| A24 Remote work without its controller | `m06-a24-runner-without-controller.json` (blocked at `0a5def03`) | M06-A24 | M06-A24: 5 verified (the cross-host journey among them), 3 blocked (B3, arm64 runner host, Linux lifecycle host) |
| A25 Pairing and management role boundaries | `m06-a25-roles-invitations.json` (blocked at `0a5def03`) | A29, M06-A25 | A29 (see A29); M06-A25: 4 verified, 3 blocked (B3, arm64 runner host, sshd drop-in) |
| A26 Iroh, route failover, and trust | `m06-a26-iroh-routes-trust.json` (blocked at `0a5def03`) | M06-A26 | M06-A26: 3 verified, 2 deferred_with_decision, 3 blocked (B3, n0-public authorization, Windows console) |
| A27 Child and protocol byte integrity | `m02-a27-child-integrity.json` (blocked at `e4f43f84`); `m04-a27-byte-integrity.json` (verified at `50dbc86b`) | M02-A27, M04-A27, M07-A27-M07 | M02-A27: 3 verified, 1 blocked (B5); M04-A27: 2 verified, 1 blocked (PC window); M07-A27-M07: 3 verified |
| A28 Narrow delegation | `m05-a28-delegation.json` (blocked at `85e67bfe`) | A29, M05-A28 | A29 (see A29); M05-A28: 3 verified, 1 deferred_with_decision, 1 blocked (B9) |
| A29 Hostile input and authorization forgery | `m01-a29-local-hostile-input.json` (blocked at `b89743ae`); `m05-a29-hostile-input.json` (blocked at `85e67bfe`) | A29, M01-A29, M05-A29; the linked fuzz record | A29: 3 verified (macOS, the devbox, the fuzz row), 1 in_progress (Windows: the B2 test above), 2 blocked (B2, B9); M01-A29: 3 verified; M05-A29: 3 verified, 3 blocked (PC window, B2, B9); the case record `m08-a29-hostile-input.json` `blocked`; the fuzz record `m08-fuzz-campaign.json` `verified` (17 met the stopping rule, 7 reached the ceiling, 0 findings) |
| A30 User comprehension and friction | none | none | not M08's: M07's and M09's (B14, B7) |
| A31 Packaging, update, recovery, and uninstall | `m04-a31-setup-uninstall.json` (blocked at `50dbc86b`) | A31, M04-A31; the linked release-artifacts record | A31: 3 verified, 1 in_progress (Windows: the B2 test above), 9 blocked (PC window, B15, B2, B3, B9, B12, B13, B16); M04-A31: 3 verified, 4 blocked (PC window, B12); the case record `m08-a31-lifecycle.json` `blocked`; `m08-release-artifacts.json` `blocked` (B13, B16) |
| A32 Agent and developer composition | `m07-a32-third-party-composition.json` (verified at `88bf56cf`, C3's build) | M07-A32 | M07-A32: 3 verified, 2 deferred_with_decision; M09-T02's LLM-harness metrics: `m09-a32-llm-harness-metrics.json` `verified` at T (the Codex lane ran after packaging; §10) |
| A33 Secrets and data minimization | `m03-a33-secrets.json` (verified at `2b79aac1`) | A33, M03-A33 | A33: 4 verified, 2 blocked (B2; B13 and B16); M03-A33: 3 verified, 2 deferred_with_decision, 1 blocked (PC window); the case record `m08-a33-secrets.json` `blocked` |
| A34 Performance and soak | none (M08's case) | A34-PRE (the preconditions); the linked benchmark and soak records | A34-PRE: 3 verified; the combined exit suite's two A34 rows: 1 implemented_unverified (the benchmarks), 1 blocked (the soak: lane R, the PC window, B3 or B11); `m08-a34-benchmarks.json` `implemented_unverified`; `m08-a34-soak.json` `blocked`, with lanes S and L `verified` (§11) |
| A35 Consumer/provider reference matrix | `m02-a35-reference-matrix.json` (blocked at `e4f43f84`) | M02-A35 | M02-A35: 3 verified, 4 blocked (PC window, B1, B4, B9) |
| A36 Release claim audit | none | none | M09's (the release claim audit, M09-T04, ran against C3 on `m08/rc` at `2ed6310c`; its findings A36-01..10 are in the W-RC1 ruled list). The C5/X audit is not recorded at X |

The other sections are not cases of their own. Their rows at T (`m08-exit-claims.json`):
- **3 verified each, nothing open:** RESIDUALS, LIMITS, M02-R-RT-05, M02-ADR-0006-13.20-3, M02-R-SE-04, M03-R-AU-08,
  M03-no-self-renewal, M03-honest-limits, M04-honest-limits, M07-CLI-standalone and M07-TUI-standalone. WINDOWS-EXACT
  (Windows) and CANDIDATE-CHECKS (macOS) have 1 verified row each.
- **With open rows:** M02-T06: 3 verified, 1 blocked (PC window); M03-background-once: 3 verified, 2 blocked (B7, B12);
  M03-fixed-provider: 3 verified, 4 blocked (PC window, B1, B4, B6); M03-store-macos-keychain: 1 verified, 2 blocked
  (B3, B13); M03-store-windows-dpapi: 3 verified, 1 blocked (B2); M03-store-linux-secret-service: 3 verified, 1
  blocked (B11); M03-sleep-logout-reboot: 3 verified, 3 blocked (B12, B3); M03-P1: 1 blocked (lockable console);
  M03-PW1: 1 blocked (lockable console); M06-T06: 4 verified, 2 blocked (B2, arm64 runner host).

**What changed in these counts from C3 to T** (the committed records at X against C3's of §13):
- **The devbox's C3 failures are gone.** The devbox run at T exited 0 in all 26 batches (ruling 45), so A29's devbox
  row is `verified` (RC-01's named-failure attribution has no failure to attribute).
- **The cross-host journey ran** (32 of 32, ruling 45): sections M06-A24, M06-A25, M06-T06 and M06-A07 gain a `verified`
  macOS-controller row, and none of their rows is blocked on the devbox's free space any more.
- **A36-03:** M07-A19 (revision 7) is in the M08 index, records and matrix rows, with its B3-blocked row.
- **A36-06:** the macOS M06-A24 and M06-A25 rows carry B3-blocked rows for the agent-forwarding steps.
- **Windows LIMITS** is `verified` (59 passed): ruling 70 added three `platform_only` entries (§7).
- **The fuzz campaign** is `verified`, so its linked rows in A29 and in the exit record are too.
- **B17 and B18 no longer block** A31's provenance row or A33's archive-scan row; both are `blocked` on B13 and B16 only.
- **The soak row** in the exit record is `blocked` (lane R, the PC window, B3 or B11), not `not_started`.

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
the relabelled compatibility matrix (`tools/release/matrix.py --check --candidate`). At T the runs are
`tests/evidence/artifacts/m08/exit-34bd8f06/runs.json` and the README beside it; the linked records name their own
hosts.

| Platform | Account kind | At T |
|---|---|---|
| macOS arm64, the build host | developer | ran at T: `run-macos.sh` (exit 0), the 9 `m08-packaging-macos` steps, the Docker lane, the release builds and `rebuild-compare`, the records step at X; A32's lanes in Docker Desktop on the Mac (§10) |
| Linux x86-64, the devbox | developer | ran at T: `run-linux-batches.sh`, 153 targets in 26 batches, each exit 0; `install-selftest.sh` ×4 PASS |
| Cross-host journey (the Mac as controller, the devbox as runner) | developer | ran at T: 32 passed, 0 failed (at C3 it was blocked on the devbox's free space) |
| Windows 11 x86-64, the PC | developer | ran at T (PC job C5-T): the Windows harness (4046 passed, 0 failed), the packaging and exact-name steps, the zip build |
| Windows controller journey | developer | ran at T: C5-T d1, 10 of 10; d2 (`-WithoutProgramData`), 10 of 10 |
| Linux arm64 release archive, a capped container on the Mac | none | ran at T: the lifecycle journeys and A33's defaults audit and artifact scan (supplementary for native arm64) |
| Linux x86-64 release archive, a capped container in WSL2 Docker on a GMKtec NucBox K10 | none | ran at T: the benchmarks and the 72-hour soak on T's archive, and the fuzz campaign (built from source at (h4)). It replaces ADR-0014 §6.4's Linux arm64 container on a macOS host for the soak of record (rulings 44 and 65). Its figures are not comparable with C3's arm64 runs on the Mac |
| Linux x86-64 clean machine, a fresh WSL2 distribution | clean-machine | blocked: the owner's idle window on the PC |
| WSL distributions, Mode B, containers, the login entry (regression rows) | | blocked: the owner's idle window on the PC |
| Lock procedures (macOS, Windows, Mode B) | | blocked: the owner at a lockable console |
| Windows and macOS clean machines | clean-machine | blocked: B15 |
| Windows and macOS fresh accounts | fresh-account | blocked: B2, B3 |
| Linux arm64 native | | blocked: B9 |

## 7. Skipped tests

At the candidate these come from the exit record: every `ignored` result, every `excluded_without_rationale`, every
`platform_only` exclusion and its rationale. A36's rule applies: no planned or skipped test is labelled passed. At T
(`case-summary.json`, the rows' `ignored` and `excluded_by_rationale`):
- **One ignored test keeps three Windows sections below `verified`.**
  `heimdall_ipc-unit::windows::tests::connect_with_owner_verified_refuses_a_foreign_server` is ignored on Windows,
  because it needs a second account (B2). It is the only `ignored` entry in the Windows rows of A29, A31 and M04-A14,
  which read `in_progress` (§5).
- **No row reads `excluded_without_rationale` at T.** Ruling 70 added three `platform_only` entries
  (`["macos","linux"]`) to `tests/native/m08/case-index.json` at X, for LIMITS tests compiled only on Unix:
  `heimdall_registry-unit::keys_file::tests::rewrite_keeps_mode_and_group` (`#[cfg(all(test, unix))]`, Unix mode bits
  and group ownership), and the two `heimdall_runtime-unit::paired_lines::tests::an_unmarked_copy_*` tests
  (`#[cfg(all(test, unix))]`; the runner's `authorized_keys` writer is `#[cfg(unix)]`, and Windows has no runner in
  V1). Windows LIMITS then reads `verified`, with the three under `excluded_by_rationale`.
- **The four in-box-client tests** are `#[ignore]`d in the harness run. At T, PC job C5-T ran each by exact name, one
  command each, in their own scenario (`m08-windows-exact`, x1 to x4; the orchestrator's Q11 ruling; rulings 53 and 55):
  each exit 0, each `ok` (`windows/exact.txt`, `exact-commands.txt`):
  `remote_env::ssh::tests::the_windows_inbox_client_preflight_from_a_pseudoconsole`,
  `remote_env::ssh::tests::the_windows_inbox_client_accepts_the_preflight_options`,
  `routes::legs::tests::a_jump_leg_without_program_data_is_filled_or_starts_nothing` and
  `routes::verify::tests::a_route_check_without_program_data_is_filled_or_starts_nothing`.
- `prompt.rs`'s Windows `ctrl_c` arm (88247016): Windows arm compiled natively (RC-3.1's msvc build and
  `clippy-windows`), not natively exercised. The pty `\x03` cases of `e2e_cli_m03` cover the Unix arm (the
  orchestrator's ruling on RC-3.6: no new test).
- The soak's growth workloads are child entries, run by `run-soak.sh`. At T they were not run (the soak's
  preconditions row, `in_progress`; §11).
- Windows has no native test of `remove_flat_backups` while the flat-backups purge test is `#[cfg(unix)]` (hand-off 2).

## 8. Unresolved defects and residuals

**The claims table's residuals** (`crates/domain/src/claims.rs` `RESIDUALS`; each is carried to the release record and
reviewed in M09-T03, ADR-0009 §3). Their probes run in the exit suite's RESIDUALS section, which is `verified` at T on
macOS, the devbox and Windows (§5). At T the claims table still has these 14 residuals (the exit record's
`claim_audit`).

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

**TUI-01, fixed, not a residual** (the go/no-go draft §4). N1: a `yes` queued behind a PgDn release completed a
decision on the Windows console, a consent bypass. (h) `25e815a2`'s reader contract (`crates/heimdall/src/tui/term.rs`)
fixes it, and (h2) `dabfefa3` makes the test hook `HEIMDALL_TEST_TUI_DRAIN_AWAIT` one-shot. The native proof is PC job
83 run 4, at (h2) (`tests/evidence/artifacts/m08/pc-job83-dabfefa3/README.md`): with the fix reverted, the test fails
3 of 3 with `TUI-01 R1: a yes queued behind the PgDn release completed decision dec_…`; with the fix, it passes, and
`e2e_tui_m02` passes 4 of 4. (h) and (h2) are orchestrator-checked, not independently re-checked (ruling 26); the
native revert proof is the evidence. At T the Windows harness and the standalone TUI section ran over the fix
(M07-TUI-standalone, `verified` on Windows).

**WINT-R01, unresolved in rc.1, fixed after it** (found 2026-12-16 by the W-INT review, after §16's decision; ruling
77). The decision, authorization and repair confirmations count rows as read under a key without the wrap width, so a
jump to the end and then a widening resize that keeps the row count can let a `yes` act while up to one line's width
difference of characters was never on screen: a consent-display defect of blocking class. It is present in rc.1 (T
`34bd8f06`, so in the X+1 archives). It is fixed on `m09/int-main` at `87c4cad7` (the width is part of the key; two
regression tests fail with the fix reverted) and goes into the next candidate. See §16's addendum and revision.

**C6R-01, present in rc.1, fixed after it** (found 2026-12-16 by the C6 phase-A review; ruling 85). On macOS, the
registry directory check refused an ACL only behind `ls`'s `+` indicator. A directory that also carries an extended
attribute shows `@` instead, so an owner-only directory whose ACL let another account add and delete entries was
accepted. It is fixed on `m09/c6` (the check reads `ls -ld@e`'s ACL entries; a native row fails with the fix reverted)
and goes into the next candidate. §16 is unchanged.

**Residuals from the W-RC1 reviews** (the orchestrator's rulings 25 and 26 of 2026-12-04 on the final re-check and the
narrow check). None has a consent effect:
- **R4, a Linux PTY master passes the TUI's foreground check** (LIM-253). `TIOCGPGRP` on a master returns the paired slave's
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

**The limitations the TUI-01 and Windows ACL work added** (claim-audit rows LIM-250 to LIM-255,
`docs/user/limitations.md`; the go/no-go draft §5):
- **LIM-250 and LIM-251:** keys still unread at a new confirmation page, resize or continue count as typed before that
  frame, and an answer among them is refused.
- **LIM-252:** after an external stop and `fg`, the TUI may need a key or a resize to redraw (post-1.0 obligation 21).
- **LIM-253:** the Linux PTY-master exception (R4).
- **LIM-254:** the Windows configuration, runtime and log directories inherit `%LOCALAPPDATA%`'s access list.
- **LIM-255:** the state directory gets an owner-only list of its own, and a wider existing one is refused.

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
    At T, 7 targets reached the ceiling still gaining coverage, with 0 findings: control_frame, project_manifest,
    runtime_config, sshconf_eval, remote_bridge, remote_join and route_ssh_g (the record's `residuals`).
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
    next executable change. At T this still stands: every PC job since job 83 run 3, C5-T included, points TMP and TEMP at a protected
    directory (§13).
23. **The soak analyzer's 72-hour threshold** (the orchestrator's ruling 65; `m08-a34-soak.json` `rehearsal_label`).
    `analyze.py:322` labels a run `soak` only when the last sample's t reaches 72 h, so a complete 72-hour run, whose
    last sample is one tick short (71.98 h), always prints "REHEARSAL". Fix: compare the configured duration, or the
    last t plus one tick. A harness item.
24. **The benchmark harness's host facts** (the orchestrator's ruling 66; `m08-a34-benchmarks.json` limitations).
    `run-bench.sh`'s host-fact lines 45 and 48 are macOS-only and fail under `set -e` on WSL, and its `host_shared`
    text says "the Mac". Fix: platform-neutral host facts and wording. A harness item.

Items 10 to 12 are the orchestrator's ruling of 2026-11-30 on U8's finding that `uninstall` is refused past the limit.
They don't block 1.0.

**Claim-audit rows not yet mapped** (`docs/architecture/m08-exit.md` §5; finding A36-04). No row is `open`, and the
check reports no problem, but most rows are not mapped:
- **In the exit record at X's final head** (T's build; `--write` rerun after the notes and the review's four note fixes): 289 sentences, 19
  claims-table entries and 14 residuals; 310 rows not mapped (all `intended`; 12 `mapped`, 0 `template`), 0 check
  problems. Its `claim_audit_gate` says the exit record stays below `verified` until each is mapped, narrowed or
  removed. The record is `blocked`.
- **History, X 2 of 2 `071d3b88`:** 258 sentences; 278 rows not mapped (275 `intended`, 3 `template`; 13 `mapped`).
- **History, C3's exit record** (C3's build, C4's records): 224 rows not mapped (221 `intended`, 3 `template`;
  13 `mapped`).
- **History, on the tree of 2026-12-03** (after U6's limitation sentences): `python3 -I -B tests/native/m08/claim_audit.py --check`
  and `--check --build e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39` each exit 0 with "235 sentences, 19 claims-table
  entries, 14 residuals (intended 252, mapped 13, template 3); 0 problem(s)". So 255 rows are not mapped.
- **The 19 claims-table entries** are among the `intended` rows: C3's `claims.rs` cites the C2 record (Q1). The C4
  confirmation reran A07 and A23 on C3's build (`m08-claims-a07-a23.json`, `verified`), but no row was mapped then.
- **The rule from here** (the ruled list, A36-04): the rows are mapped as M08's exit closes them at C5, or the exit
  record stays below `verified`, stated as such. At X none was mapped: the exit record stays below `verified`.
- **The release notes are written at X 3 of 3** (ruling 71), from the records, with no skeleton marker. The 3
  `template` rows are gone with the skeleton lines. Each new sentence has its row: a sentence that rests on an M08
  record names it as its basis and `intended_record` (so `--check --build <T>` confirms it is at T), and only sentences
  that claim nothing are `pointer`. The notes state the candidate's standing (a release candidate; stable or preview is
  M09's decision), what ran per platform as the exit record gives it, `key_to_frame` unmeasured, the soak's scope,
  the fuzz residuals, B13 and B16 open, the `serde_json` residuals, and the rows not run.
  `tools/packaging/verify_artifact.py`'s self-test built its skeleton cases from the committed notes; from X it builds
  a skeleton from the markers when the committed notes hold none (401 cases, 0 failed, with the filled notes and with
  the skeleton). Packaging at X+1 adds only the generated "This build" section to the archive's copy
  (`tools/packaging/README.md`).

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
- **At T (the exit record at X's final head):** 289 sentences; 310 intended, 0 open, 0 template and 12 mapped; 0
  check problems (§8). At X 2 of 2: 258 sentences; 275 intended, 3 template and 13 mapped. The new rows since 2026-12-03 include LIM-250 to LIM-255 (§8).

The 19 claims-table rows follow C3's `claims.rs`: each cites `tests/evidence/m08-claims-a07-a23.json` at C2 `4b1cf159`.
They are still `intended`: the C4 confirmation did not map them (§8), and at X they are still not mapped. The claims
record itself is `verified` at T. The audit runs at the candidate build
(`claim_audit.py --check --build <candidate>`).

## 10. Independent-review status

**Every review of this release was done by AI models** (independent model reviews and orchestrator checks). **No human
third-party review took place** (the go/no-go draft §8). M09-T03 reviewed C3. W-RC1's fixes were reviewed and
re-checked by models; (h) to (h7) are orchestrator-checked.

- **U8's own review:** one re-check (Grok via Cursor) after phase B, of the records against their artifacts, the claim
  audit and this worksheet (ADR-0009 §2.1). No record of it at X.
- **M09-T03, the independent security review of C3:** ran (reports T03A, T03B and T03C, each with an adversarial
  verification). The orchestrator's ruled list of 2026-12-03 confirms six product findings (T03A-01..06) and one
  installer finding (T03C-01) as blocking, so C3 does not become 1.0.0-rc.1. W-RC1 fixed them; T contains the fixes,
  and the rows of record at T ran over them (§5). No independent security review of T itself is recorded. The
  non-blocking findings are residuals (§8) or post-1.0 obligations 14 to 18.
- **W-RC1's own review cycle** (ADR-0009; the orchestrator's rulings, all by Sol, gpt-6.2-sol): the independent review
  (ruling 12), the scoped re-check (ruling 17), the combined pass (ruling 23), the final re-check (ruling 25) and the
  narrow check (ruling 26). W-RC1 closed on 2026-12-05 (ruling 31). The later commits (h) to (h7) are
  orchestrator-checked, not independently re-checked; for TUI-01, the native revert proof is the evidence (§8).
- **M09-T02, A32's LLM-harness metrics:** `tests/evidence/m09-a32-llm-harness-metrics.json`, **`verified` at T**
  (artifacts under `tests/evidence/artifacts/m09-t02/t-34bd8f06/`): the baseline and both harness styles passed at T.
  - **Why it reran.** C3's `verified` run does not carry over (ruling 47). `git diff --name-only e2349a2c 34bd8f06 --
    crates ':!crates/testkit'` lists 34 files, 33 outside test modules, all in crates linked into the `heimdall` that
    A32's lanes drive. The T rerun used image `hm-m09-eval-t:34bd8f06`, from T's aarch64 archive `ce463b15…`
    (executable `30b79d7f…`), on the Mac's Docker Desktop. C3's run (`tests/evidence/artifacts/m09-t02/c3-e2349a2c/`)
    is history.
  - **The scripted baseline (smoke-t):** 7/7, `security_pass` true, every exit 0, 179 of 179 receipts matched.
  - **The Antigravity lane, the row of record (ruling 63):** 7/7 checked successes, `security_pass` true, audit exit 0
    before and after teardown, checker exit 0, 239 of 239 receipts matched, cleanup with 0 active bindings and 0
    pending decisions.
  - **The Codex CLI lane** (2026-12-10, on the orchestrator's GO of 07:45Z after the provider's usage-limit reset;
    `operator/LANE-CODEX.md`): 7/7 checked successes, every claim `matches`, `security_pass` true, audit exit 0 before
    and after teardown, checker exit 0, 217 of 217 receipts matched, cleanup with 0 active bindings and 0 pending
    decisions. It ran codex-cli 0.174.0, `gpt-6.2-sol`, xhigh, `service_tier=default`, as CLI user turns in one
    session, on the same image and A21 root, through heavy-gate. It landed after packaging as records only (ruling 73,
    correcting ruling 67's "in X+1": X+1 changes only the matrix slot, A32 is not a matrix source, and the archive
    carries no evidence record).
  - **The T rerun's amendments** (`harness-t/AMENDMENTS-T.md`; C3's A1 to A14 unchanged): A15 withdrawn; A16, a run
    binding released between phases (not exercised at T); A17, the workspace path; A18, step files without the two
    date lines, made because the provider stopped writing them; A19 not applicable, A19′ the capture order; A20,
    observation-only cleanup reads; A21, a persistent root after the Mac's reboot of 2026-12-06 wiped the first T
    workspace (its runs are investigation record only, ruling 60). The capture tools protect the A21 root from the
    home-path redaction (rulings 63 and 64); no check, world script or receipt changed.
- **M09-T04, the release claim audit (A36):** ran against C3. Its findings A36-01..10 are ruled in the same list; this
  worksheet's reconciliation (2026-12-03) answers A36-04's worksheet part, A36-07 and A36-08. Its §5 numbers are not
  cited: its archive digests match no repository file (the orchestrator's ruling 7, 2026-12-03); the digests here come
  from `m08-release-artifacts.json` and the committed `SHA256SUMS`. The C5/X release audit, which checks every number
  by command, is not recorded at X.
- **The post-C3 stack re-check** (RC-01..07) ran; its fixes are in W-RC1.
- The M08 waves' reviews are recorded in `progress.md` and `tests/evidence/artifacts/review-m08/`. They are reviews of
  their own commits, not of the candidate.

## 11. Benchmark and soak references

At T all three ran on a GMKtec NucBox K10 (Intel Core i9-13900HK, Windows 11 Pro), in WSL2 (Ubuntu 26.04.1) with
docker.io, as x86_64. **Their figures are not comparable with C3's arm64 runs on the Mac** (each record's
limitations). The docker.io version (29.1.3) is from the NucBox agent's report, not a file in a bundle.

- **`tests/evidence/m08-a34-soak.json`: `blocked`; the A34 72-hour soak of record at T** (the orchestrator's ruling 65;
  `tests/evidence/artifacts/m08/soak-c5-34bd8f06/README.md`).
  - **The run.** Container `hm-m08-soak-c5-34bd8f06-72h`, 2026-12-06T07:17:01.754Z to 2026-12-09T07:17:04.051Z (72 h
    0 min 3 s), exit 0, 0 restarts, OOMKilled false (`docker-inspect.txt`). T's x86_64 archive `d9240172…`, executable
    `e18447f2…`.
  - **Lanes S and L: `verified`.** Both ended DONE at 4320 of 4320 ticks, each with 0 unexpected login failures and 0
    unrequested attempts. `analyze.py` exited 0 and passed both lanes.
  - **The "REHEARSAL" label.** `analysis.txt` labels each lane "REHEARSAL (not an A34 result), 71.98 h":
    `analyze.py:322` compares the last sample's t (71.98 h, one tick short) with 72 h. Ruling 65 makes this run the
    soak of record despite the label; the threshold fix is post-1.0 obligation 23.
  - **Lane S memory:** median 31.46 MiB over hours 6 to 12 and 29.35 MiB over the final 6 hours, against a limit of
    38.61 MiB; slope −0.057 MiB/h over 59.99 h (limit 0.1 MiB/h); peak 31.5 MiB (limit 150 MiB). Descriptors and
    threads within their limits (threads met exactly). 0 unrequested attempts.
  - **Lane L:** 254 on-demand recoveries, 0 by explicit start. The 254 samples without a memory reading each fall in a
    planned fault (127 `runtime_kill`, 127 `service_stop`). Peak 31.2 MiB.
  - **Rows not run keep their own status** (rulings 65 and 68): lane M (a debug build on the scratch store) and the
    preconditions (`--grant-history-growth`, `--authority-history-growth`) are `in_progress`, `incomplete_run`:
    runnable at T and not run. Lane R is `blocked` on M06's containers; the 6-hour PC cross-check on the owner's idle
    window; the release-managed row on B3 or B11. By the lowest-row rule the record is `blocked`.
  - **Not covered by lanes S and L:** grants and expiry, stops, the managed and runner lanes, update and rollback,
    full-volume and damaged-file faults, the idle TUI, canaries.
  - **The shared host.** The fuzz campaign ran beside the soak until 2026-12-07T23:06:51Z (1-minute load mean 2.76,
    max 3.50; rulings 36 and 43 allow it). Another project's light desktop tool shared the NucBox in two windows,
    2026-12-07 about 23:31Z to 12-08T01:31Z and 2026-12-08T02:55:18Z to 10:58:01Z; the host-load lines there are
    shared-host readings (1-minute mean 0.12 and 0.14, max 0.44 and 0.51). The windows come from the orchestrator's
    brief, not a bundle file. The soak's acceptance (ADR-0014 §6.2) does not depend on a quiet host.
  - **The +24 h and +48 h interim checks** come from the NucBox agent's reports, not bundle files (the +48 h read falls
    inside the second shared window).
- **`tests/evidence/m08-a34-benchmarks.json`: `implemented_unverified`, as at C3** (the orchestrator's ruling 66;
  `tests/evidence/artifacts/m08/bench-c5-34bd8f06/README.md`).
  - **Attempt 1** (2026-12-09T07:26:54Z) exited 1 before any container: `run-bench.sh`'s macOS-only host-fact lines 45
    and 48 fail on WSL under `set -euo pipefail`. It is kept, not a run.
  - **Attempt 2, the run of record:** from `run-bench-b2.sh`, a copy whose only change is ` || true` on those two lines
    (`run-bench-b2.diff`; `host.json` says "(tools/benchmarks modified)"). 07:31:40Z to 07:57:43Z, exit 1, with the
    analysis `fail`. The only cause is `key_to_frame`: "measured under fast concurrent operations; slow-provider case
    not measured" (p50 0.92 ms, p95 1.26 ms, 200 samples, not the budgeted case).
  - **The other 7 checks pass:** destinations 100; `inspect_warm` p95 0.93 ms; `ensure_warm` p95 12.19 ms;
    `tui_first_useful_frame` p95 204.13 ms; idle CPU 0.107 % of one core in each of 3 windows; idle memory 31.1 MiB;
    idle polling 0 unrequested at the sshd and at both agent proxies.
  - **`idle_polling` uses the collector fixed after C3** (review M09 RC-02): every adopted agent, `agent.sock` and
    `slow.sock`, is behind a request-logging proxy, and each positive control exited 0 with positive deltas (sshd +1;
    each proxy +2 requests and +1 connection). C3's qualification no longer applies at T.
  - **Host load:** 1-minute mean 0.20, max 0.53; 5-minute peak 0.28 (52 samples). The quiet check found no container
    and no other project's process. `host.json`'s empty model and OS, `unknown` power, the VM's memory and its
    "the Mac" text are corrected in the record from `host-facts.txt`; the harness fix is post-1.0 obligation 24.
  - The native rows (B9, B3, B2, the PC window) and the provider row (B1) are not in it (§14).
- **`tests/evidence/m08-fuzz-campaign.json`: `verified`** (`tests/evidence/artifacts/m08-fuzz/c5-h4/README.md`).
  - **The run commit is (h4)** `9d4f5058`, the per-platform run commit (rulings 36, 42 and 44). From (h4) to T, check A's
    list changes only `crates/registry/src/keys_file.rs`, inside a `#[cfg(all(test, unix))]` test module the fuzz
    targets do not compile (the record's `run_commit_drift`).
  - **All 24 targets reran from their seeds** on a fresh volume, build `113c034dd6955c40`, 2026-12-06T03:35:32Z to
    2026-12-07T23:06:51Z, three targets at a time in one `--network none` container. remote_join ran with no ASan
    quarantine (the harness fix after C3's corpus-load OOM).
  - **The result:** 17 met ADR-0014 §2.3's stopping rule. 7 reached the 8 CPU-hour ceiling (28,800 s counted) without
    meeting it, still gaining coverage: control_frame, project_manifest, runtime_config, sshconf_eval, remote_bridge,
    remote_join and route_ssh_g. These are residuals under §2.3, not findings (post-1.0 obligation 13). 0 findings and
    0 artifacts on every target; all 164 runs exited 0.
  - **What was not captured:** the campaign's own exit code (inferred 0: no target was stopped and every run line logged
    exit 0). `report.txt` came from the `report)` case's script copied verbatim and run with the volume mounted
    read-only (exit 0); it equals the campaign's own closing report.
  - **The guard:** the fuzz volume reached at most 6.491 GB, and the guard never stopped the campaign.

**History, C3.** The C3 benchmarks (`tests/evidence/artifacts/m08/bench-c3-e2349a2c/README.md`; Linux arm64 in the
capped container on the Mac; `idle_polling` covered only `slow.sock` and is recorded `unmeasured`), the soak on C3's
archive (`tests/evidence/artifacts/m08/soak-c3-e2349a2c/README.md`: 69.83 h of 72, ended by an external stop at
2026-12-04T00:30:23Z, not an A34 result; ruling 11) and the C3 fuzz campaign
(`tests/evidence/artifacts/m08-fuzz/c3-e2349a2c/README.md`: 11 met, 12 stopped below the ceiling, remote_join's
corpus-load OOM closed as a harness RSS/ASan artifact) are superseded at T (ruling 44). The soak half of the C3 to C5
carry-over analysis was dropped (ruling 11). Supplementary, pre-candidate: the bench rehearsals at `76595543`
(`tests/evidence/artifacts/m08/bench-rehearsal/README.md`) and the six-hour soak rehearsal
(`tests/evidence/artifacts/m08/soak-rehearsal-6h/README.md`).

**At T, the freeze-check equivalent** is check A from T (empty; §1) and the scope check `git diff --stat T X+1`, which
the orchestrator ran at X+1: `git diff --name-only e4b782d0 9a1609ad` is the slot alone, and check A from T to X is
empty (§1). X itself adds nothing compiled (§1).

**History: the freeze check** (`m08-rc-order` §1), C1 `8ea666d7` to C3 `e2349a2c`. Both outputs were recorded here and in
C3's soak record (`observed_result.freeze_check`, with the full list) before that soak started. They are the lead's outputs at C3,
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

Source: `tests/evidence/m08-a31-lifecycle.json`, `blocked` at T (13 rows: 3 `verified`, 1 `in_progress`, 9 `blocked`;
§5, §14). Its A31 section's rows in the exit record are counted in §5. These ran, or are blocked, at T:
- **The lifecycle journeys in the release container** (on the Mac's Docker, linux/arm64, T's aarch64 archive; the
  earlier build is `3716ae1f`'s archive `09336a4a…`, `release-container/host.txt`): update with active work, with and
  without an unclean stop before it (`--kill-before-update`), then rollback, roll forward and the refused rollback
  across the generation layout. Each journey exited 0 and printed `journey: PASS`, with 35 test lines `ok` and none
  failed (`tests/evidence/artifacts/m08/exit-34bd8f06/release-container/journey.txt`, `journey-kill.txt`,
  `commands.txt`). The container ran T's executable `30b79d7f…` (`build.txt`).
- **The store-generation fault sets:** in A31's test group (797 tests), run in the native suites; the macOS and devbox
  A31 rows are `verified`, and the Windows row is `in_progress` only for the B2 test of §7.
- **The installer self-tests:** `install-selftest.sh` ×4 PASS on the devbox (`devbox/install-selftest.txt`); on macOS
  under bash and under dash; and on Windows, `install-selftest.ps1` and `install-revert-proofs.ps1` under both
  PowerShells (the A31 rows' `exit_codes` in `case-summary.json`).
- **The clean-machine first journeys:** blocked on the owner's PC window and B15.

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

**At T (X, 2026-12-09): what ran, and what is still outstanding.** The row sources and the write are described in
`tests/evidence/artifacts/m08/exit-34bd8f06/README.md`; the records are in §5 and §11.

*Ran at T:*
- **The combined exit suite:** macOS (`run-macos.sh`, the 9 packaging steps, the Docker lane: `integration_testkit_m03`
  3, `integration_enroll_verify` 1, `integration_enroll_registry` 181 passed, 0 failed, `down.sh` printed CLEANUP
  CONFIRMED), the devbox (26 batches, each exit 0), the cross-host journey (32 of 32), PC job C5-T (the harness, the
  packaging steps, x1 to x4, the controller d1 and d2) and the release container. The records step at the records head
  `0f08e43c`: `claims_table` exit 0. `fill-run-facts.py --tested-commit` T: the drift over check A's list is 0 files.
  `m08-evidence.py --write`: exit 0.
- **The required inventory, regenerated at T** (ruling 69). T's committed `tests/native/m08/required-inventory.json`
  was stale: its `sources_sha256` (`0b7333fd…`) is the `.rs` digest at (h5) and (h6), and (h7) changed
  `tests/e2e/support_bundle_m08.rs` without refreshing it, so T's digest is `dde124fa…`. `--write` refused it
  ("generated from other sources"). It was regenerated in a clean worktree at T with the unchanged
  `tests/native/m08/refresh-inventory.sh` (2026-12-09 08:22:23Z to 08:34:55Z, exit 0). Only that line changes (file
  sha256 `a38da505…`, against T's `374a60bd…`). Afterwards `--check-inventory` reports the same sources and
  `--check-index` 0 problems.
- **U3b and U4b:** T's four archives, build records, SBOMs, notices, `LICENSE` and `SECURITY.md`; the Mac targets'
  reproducibility (§2).
- **U1a:** the fuzz campaign, `verified` (§11).
- **The `--features iroh` runs:** the macOS run's two `--features iroh` cargo steps (exit 0 each, the macOS rows'
  `exit_codes`), and the Windows harness over every test binary with the iroh feature (C5-T s1).
- **U5b:** the benchmarks (`implemented_unverified`) and the 72-hour soak of record (`blocked`; lanes S and L
  `verified`) (§11).

*Still outstanding at T* (none is a waiver; the owner inputs are in §14 and §15):
- **A32's Codex CLI lane: done** on 2026-12-10, after packaging, as records only (ruling 73). 7/7, audit and checker 0;
  `m09-a32-llm-harness-metrics.json` is `verified` (§10).
- **The soak's lane M and its preconditions:** `in_progress`, `incomplete_run`. Both were runnable at T and were not
  run (ruling 68; §11).
- **X+1: done** (`9a1609ad`; §1, §2). The matrix slot is filled, the scope check holds, and the four candidate archives
  are built, verified with `--candidate` and equal to T's executables.
- **An observed test flake at X** (ruling 72). `check.sh` at `e4b782d0` (check-x5, 2026-12-09 10:08:55Z–10:39:21Z)
  exited 1: `test` exit 101, one failure, `e2e_cli_m07::service_status_reports_only_the_verified_connection`
  (`tests/e2e/cli_m07.rs:1578`, `Listener::bind` → `AddrInUse`, "a live endpoint is already listening at this path").
  - The same test passed in both earlier full runs at identical code (`07bc54a5`).
  - Run alone at T, it passed 30 of 30.
  - The rerun at `e4b782d0` (check-x6, 10:41:12Z–11:11:26Z) exited 0 on every step, and X was pushed on it.
  - The cause is open. `classify_existing` (`crates/ipc/src/unix.rs`) treats a probe error other than refused or
    not-found as a live endpoint (fail-closed), and the test leaves a dead socket file behind; which error the probe
    saw was not captured.
  - After rc.1, before a stable release (ruling 72): report the probe's `io::ErrorKind` in that case, then decide whether a stale socket under load gets a
    bounded retry. Not a blocker: the refusal starts nothing.
- **The release notes:** written at X 3 of 3 (ruling 71; §8), with no skeleton marker.
- **The claim audit:** 310 rows not mapped at X's final head (§8).
- **The gate's two record checks at the records head** (ruling (D) of 2026-12-01). No exit for either is in the
  records at X. This worksheet's author ran both on 2026-12-09 at X `071d3b88`, with only this worksheet changed (neither
  script reads it):
  - `python3 -I -B tests/native/m08/claim_audit.py --check --build 34bd8f061f64fccc4d158eafaee02a196c829e66`:
    **exit 0**, "258 sentences, 19 claims-table entries, 14 residuals (intended 275, mapped 13, template 3); 0
    problem(s)". After the notes (X 3 of 3) and the review's four note fixes, the lead's run of the same
    command: exit 0, "289 sentences, 19 claims-table entries, 14 residuals (intended 310, mapped 12); 0 problem(s)".
  - `python3 -I -B tools/release/matrix.py --check --candidate 34bd8f061f64fccc4d158eafaee02a196c829e66`: **exit 1**,
    "compatibility-matrix.md: candidate matrix still has its placeholder". As at C4, the slot is filled only at X+1
    (`matrix.py --write --candidate <T>`), and the real gate for the matrix is there. No dry X+1 run was made at T. At
    X+1 `9a1609ad`: exit 0, 81 rows (candidate).
- **Not repeated at T** (the release record's `not_repeated_at_t`): CycloneDX schema validation of the four SBOMs,
  `codesign` on the macOS executable, the Windows two-checkout comparison, reproducibility across hosts.
- **The Windows SBOM's licence column and the Apache-2.0 `NOTICE` check:** open
  (`docs/release/name-and-licence-check.md` §3).

*Environment notes for the go/no-go* (the go/no-go draft §9 to §11):
- **The Windows TEMP redirect and a sandbox tool's access list.** On the owner's PC, after 2026-12-01, a sandbox tool
  (Codex's Windows sandbox) added a `CodexSandboxUsers` group: an inherited ReadAndExecute entry on `%LOCALAPPDATA%`,
  and Modify entries (and unresolved SIDs) on TEMP. The test kit's scratch state directories inherit TEMP's list, so
  the runtime correctly refuses them (`StateDirUnsafe`, PC job 83 run 2). This is not a product defect: production
  creates its state directory with a protected owner-only list. Every PC job since job 83 run 3 points TMP and TEMP at
  a protected `<R>\tmp` (the user, SYSTEM and Administrators), verified with `Get-Acl` (ruling 29); the owner's
  entries and group are unchanged. The installer's access-list prediction (`installer_verdict=ok`) held: the sandbox
  rule 0x1200A9 shares no bit with `install.ps1`'s write mask. The follow-up is post-1.0 obligation 22, and LIM-254
  records the inherited-list limitation.
- **Dependabot.** Four open Dependabot alerts on `rustls` name only
  `tests/evidence/artifacts/g02-r4/x5/rust-embed/Cargo.lock`, an archived G02 prototype's lock at rustls 0.23.45. The
  product's `Cargo.lock` has rustls 0.23.46, and `fuzz/Cargo.lock` has no rustls. No shipped executable and no test
  build reads the archived lock, so they do not affect the release. They are recorded here, not waived. The command,
  run 2026-12-06: `grep -n 'name = "rustls"' -A1 Cargo.lock fuzz/Cargo.lock
  tests/evidence/artifacts/g02-r4/x5/rust-embed/Cargo.lock`; output: 0.23.46 in `Cargo.lock`, 0.23.45 in the archived
  lock, nothing in `fuzz/Cargo.lock`.
- **Two environment prerequisites, closed without a suite rerun** (rulings 35 and 46):
  - **cargo-audit 0.22.1** (sha256 `89b56437…`): at `dabfefa3` by a supplement (ruling 35); at T placed in
    `target/tools/bin` before `run-macos.sh`, so the suite's own audit step ran with it (exit 0).
  - **cargo-deny 0.22.0** (sha256 `1379ccac…`): `deny_selftest` attempt 1 at T exited 2 (the pinned tool was missing in
    the fresh worktree); attempt 2, with the pinned binary, the same clean tree and the step alone, exited 0
    (`deny-selftest: PASS`). Ruling 46 accepted it; attempt 1 is kept (`macos/packaging-steps/attempt1/`).

**History: at C4 (2026-12-01), what the C3 runs left open.** The C3 bundles are archived under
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

Each of these rows stays blocked without the input named. They are recorded blocked, not waived (the go/no-go draft
§7). The per-row list at T is the blocked rows of `m08-exit-claims.json`, by section, in §5; this table groups them by
input, with the case records' rows.

| Row | Record | Blocking input |
|---|---|---|
| A29's and A33's cross-user rows | `m08-a29-hostile-input.json`, `m08-a33-secrets.json` | B2 |
| A29's and A31's Windows rows (and M04-A14's), `in_progress`: `connect_with_owner_verified_refuses_a_foreign_server`, ignored without a second account | `m08-a29-hostile-input.json`, `m08-a31-lifecycle.json`, `m08-exit-claims.json` | B2 |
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
| The release-managed soak row | `m08-a34-soak.json` (and the exit record's soak row) | B3 or B11 |
| Signature claims beyond macOS ad-hoc | `m08-release-artifacts.json` | B13 (macOS), B16 (Windows, `SHA256SUMS`) |
| The regression sections' lock procedures (macOS, Windows, M04's Mode B lock row) | `m08-exit-claims.json` | the owner at a lockable console |
| The soak's runner lane (lane R) | `m08-a34-soak.json` | M06's containers (`m08-rc-order` §3) |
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
| M07-A19's macOS foreign-owner endpoint row | `m08-exit-claims.json` (M07-A19, reused into the M08 records at T, A36-03); M07's `m07-a19-structured-operations.json` (`blocked`) | B3 |
| The macOS agent-forwarding steps (M04-A15, M06-A24, M06-A25; A36-06) | `m08-exit-claims.json` | B3 |

**Resolved at T:** the cross-host journey ran 32 of 32, and the devbox ran all 26 batches with the two C3 test fixes
(ruling 45). No row is blocked on the devbox's free space any more.

**Rows deferred by decision, not waivers:** the 9 `deferred_with_decision` rows of `m08-exit-claims.json` at T (§5):
M03-A07's disconnected-runner variant, M03-A33's support-bundle and update-artifact scans, M05-A16's WSL and container pairs,
M05-A28's forwarding and container rows, M06-A26's Iroh mechanism rows and its direct path across real NATs, and the
two G08 excusals of M07-A32 that ADR-0013 §1.2 requires this record to list (§4).

**Open items that are not owner inputs** (each keeps its record below `verified`; none is a waiver):
- **The claim audit:** 310 rows not mapped at X's final head (all `intended`), §8. The exit record stays below
  `verified` until each is mapped, narrowed or removed.
- **The soak** (`m08-a34-soak.json`, `blocked`): lane M and the preconditions are `in_progress`, `incomplete_run`, not
  run at T (ruling 68); its other open rows are owner inputs (above) or M06's containers (§11).
- **The benchmarks** (`m08-a34-benchmarks.json`, `implemented_unverified`): `key_to_frame` is unmeasured
  ("measured under fast concurrent operations; slow-provider case not measured"), as at C3 (§11).
- **The packaged matrix** is filled at X+1 `9a1609ad` (§1); the release notes were written at X (§8).
- **The observed flake at X** (ruling 72; §13): one test, one run; cause open, to be looked into after rc.1 and before a stable release.
- **The `serde_json` residuals** (ruling 71; §3): RUSTSEC-2026-0649, -0650 and -0659, fixed at the first lock change
  after rc.1, with the `chrono` unmaintained and the yanked warnings.
- **The Windows SBOM's licence column and the Apache-2.0 `NOTICE` check:** open
  (`docs/release/name-and-licence-check.md` §3).

**The fuzz scope at T** (the record is `verified`; not a waiver): all 24 targets reran from their seeds at (h4). 17 met
ADR-0014 §2.3's stopping rule. 7 reached the 8 CPU-hour ceiling still gaining coverage, with 0 findings:
control_frame, project_manifest, runtime_config, sshconf_eval, remote_bridge, remote_join and route_ssh_g. Their curves
are §2.3 residuals, and fuzzing past the ceiling is post-1.0 obligation 13. No finding in any target. C3's fuzz scope
(11 met, 12 stopped after r5 below the ceiling, remote_join's corpus-load OOM closed as a harness RSS/ASan artifact,
`tests/evidence/artifacts/m08-fuzz/remote_join-c3-closure.txt`) is history (§11).

## 15. Authorizations still missing

- The owner inputs of m08-plan §12: B1, B2, B3, B9, B11, B12, B13, B15, B16, the idle PC window, and a lockable
  console. B8 blocks no M08 exit row of its own, and would allow a native x86-64 72-hour run; it does block a
  regression row, M04-A15's devbox containers and cross-user check (§14), and the devbox foreign-owner endpoint rows
  ADR-0013 §1.2 excuses.
- The earlier milestones' owner inputs that still block regression rows at T (§14): B4, B5, B6, B7, B8, B14, a
  disposable Linux lifecycle host, a native Linux arm64 runner host, an operator-installed `sshd` drop-in, the
  authorization of the n0-public capture, and the owner at the Windows console for a firewall prompt. The devbox's
  free space, open at C3, no longer blocks a row: the cross-host journey and the devbox batches ran at T (§14).
- **Resolved 2026-12-03 (the owner's decisions):**
  - **B17:** the project licence is `MIT OR Apache-2.0` (`LICENSE`, with both texts, and the root `Cargo.toml`
    `license` line). The name stays "Heimdall", and the macOS label prefix `io.github.amanthanvi.heimdall.` stays. The
    registry lookups of `docs/release/name-and-licence-check.md` §2 were dropped with the owner's confirmation of the
    name; none was made, and this release publishes nothing.
  - **B18:** the reporting route is GitHub private vulnerability reporting, enabled on the repository on 2026-12-03
    (the repository API reported `{"enabled":true}`). `SECURITY.md` names it, with what to include, the supported
    versions (the latest release only), the disclosure (a new release, its notes and a GitHub security advisory) and
    what is not promised.
  - Both were committed at `4f86ce65`, before T, and both are members of all four T archives:
    `m08-release-artifacts.json` is `blocked` on B13 and B16 only, and its `LICENSE` and `SECURITY.md` rows are
    `verified` (§2).
- The independent review: M09-T03 ran against C3, and W-RC1's review cycle ran on the fix wave (§10). Every review was
  by AI models; no human third-party review took place. No independent security review of T itself is recorded.
- The owner's release authorization: M09-T06. Publication is a separate authorized action (plan §10.3).

## 16. Decision

plan §10.3: each candidate records a decision, `go`, `preview-only` or `no-go`. A preview cannot advertise unverified
stable security capabilities. Publication is a separate authorized action.

**Revised 2026-12-16 (ruling 78): `no-go` for rc.1 as built.** WINT-R01, a consent-display defect of blocking class
(§8), was found in rc.1 after the decision below, so "none is a security or correctness defect found in a run" no
longer holds, and the addendum's condition (not published without the fix) needs a new build. The fixed build is the
next candidate. Nothing was published. The 2026-12-10 decision and its reasoning below are kept as history; the
details are in the addendum at the end of this section.

**Decision:** **`preview-only`**. The orchestrator set it on 2026-12-10, after A32's Codex lane, under the owner's
delegation of decisions of 2026-10-31. That delegation does not cover publication (below).
- **Not `go`:**
  - No row of the candidate matrix is above `not-tested`.
  - The archives carry no release signatures: B13 and B16 are open.
  - The soak's native rows, `key_to_frame`, and the clean-machine and fresh-account rows are open (below).
  - So `1.0.0-rc.1` cannot be offered as a stable release with stable security capabilities.
- **Not `no-go`:**
  - The gate passed in full at X and at X+1.
  - The one failure seen, the flake at X, passed on rerun and passed 30 of 30 alone. It fails closed, opening nothing,
    and its cause is recorded as open (ruling 72).
  - Every other open item is a run not made, an owner input, signing, or a recorded residual. None is a security or
    correctness defect found in a run.
- **If it is ever published** (a separate, authorized action), it goes out as a named preview:
  - its notes keep "Known limitations" and "Not run before this release";
  - it claims no unverified stable security capability (plan §10.3);
  - each support label comes only from a cited record (ADR-0001 §9).

**Owner release authorization:** not given. Nothing is published. Publishing the archives, a tag or a release page is
a separate action that needs the owner's authorization (plan §10.3; m08-plan §7.6).

**The candidate:**
- Heimdall `1.0.0-rc.1`;
- archive commit X+1 `9a1609adff4d130e5f272851c150067b43d94e3b`;
- release base X `e4b782d0729e61d7fd3be02d9d92ad3535c21fbc`;
- tested commit T `34bd8f061f64fccc4d158eafaee02a196c829e66`;
- the external index `SHA256SUMS` `aca505e1cada2567066e6e3585164418e1d54058231ad974d053b5f89ddc6025` (§2).

**What the decision rests on.** Each reason comes from a record, and none of them is waived here:
- **No support label above `not-tested`.** All 81 rows of the candidate matrix
  (`tools/packaging/compatibility-matrix.md` at X+1) are `not-tested`. A label changes only with a cited record of
  Heimdall on that platform's clean machine or fresh account (ADR-0001 §9).
- **The clean-machine and fresh-account rows are blocked on owner inputs** (§6, §14, §15):
  - B15: a clean macOS VM, and a clean Windows VM or Windows Sandbox;
  - B2 and B3: disposable Windows and macOS accounts;
  - a fresh WSL2 distribution, in the owner's idle window on the PC;
  - B9: a native Linux arm64 host.
- **The soak ran in a container only** (`m08-a34-soak.json`, `blocked`).
  - Lanes S and L ran 72 hours on the Linux x86-64 release executable, in a capped container in WSL2 on a GMKtec
    NucBox K10.
  - No long run took place natively on macOS, Windows or Linux.
  - Lane M and the soak's preconditions were not run.
  - Lane R, the PC cross-check and the release-managed row are blocked (§11).
- **`key_to_frame` is unmeasured** (`m08-a34-benchmarks.json`, `implemented_unverified`): it was measured only under fast
  concurrent operations, not under the slow key-provider work its budget requires (§11).
- **Signatures are as produced** (`m08-release-artifacts.json`, `blocked`): macOS ad-hoc and not notarized, Windows
  unsigned, Linux none, `SHA256SUMS` unsigned. B13 and B16 are open (§2).
- **The `serde_json` residuals** (ruling 71; §3; `docs/architecture/dependencies.md`):
  - RUSTSEC-2026-0650 and RUSTSEC-2026-0649 are not compiled;
  - RUSTSEC-2026-0659 is compiled but not reachable (a source search);
  - all three are fixed by serde_json 1.0.157 or later at the first lock change after rc.1, with the `chrono`
    unmaintained warning and the yanked warnings.
- **An observed test flake** (ruling 72; §13): `e2e_cli_m07::service_status_reports_only_the_verified_connection`
  failed once at X under full-suite load and passed 30 of 30 alone. Its cause is open, to be looked into after rc.1 and
  before a stable release.
- **A32's LLM-harness metrics are `verified` at T** (`m09-a32-llm-harness-metrics.json`; §10). The scripted baseline,
  the Antigravity lane and the Codex CLI lane each passed 7/7, with audit and checker exit 0 and no unauthorized
  effect. The lanes ran in a Linux arm64 container on the Mac. Task success rates are descriptive only.
- **Reviews:** model reviews and orchestrator checks only; no human third-party review took place (§10).

**The plan §10.2 artifact checklist** at X+1. Each item is listed with where it is. Each archive's payload is
`tools/packaging/release_payload.py` `payload()`, and each archive passed `verify_artifact --candidate` (§2).

| Item | Where |
|---|---|
| Binaries for the declared platforms | the four archives in `SHA256SUMS` (§2; `tests/evidence/artifacts/m08-archives-x1-9a1609ad/README.md`), each with `heimdall` / `heimdall.exe` (Windows adds the WSL helper `linux-x86_64/heimdall`) |
| Checksums | `SHA256SUMS` (external, never packed), recorded at `tests/evidence/artifacts/m08-archives-x1-9a1609ad/SHA256SUMS`; each archive's `BUILD-RECORD.json` holds its executables' digests |
| Signing and provenance evidence | the build records (`commit`, `tested_commit`, `tree_clean`, toolchain); check A and check B; `rebuild-compare` (§2); signatures as produced, with B13 and B16 open |
| Dependency inventory | each archive's packed CycloneDX SBOM `heimdall-<target>.cdx.json`, equal to its sidecar `.cdx.json`; `docs/architecture/dependencies.md` |
| Licence notices | `THIRD-PARTY-NOTICES.txt` and `LICENSE` in each archive |
| Installation, update and uninstall instructions | `docs/operations/install.md`, `update-and-rollback.md` and `uninstall.md` (packaged); `install.sh` / `install.ps1` |
| Reference configuration and schema examples | `examples/reference-config/config.toml` (from `tools/packaging/config.toml`) and `heimdall.toml`; `schemas/configuration`, `project`, `public-api` and `examples` (packaged) |
| Compatibility matrix | `docs/compatibility/matrix.md` in each archive (the slot `tools/packaging/compatibility-matrix.md` at X+1); `docs/compatibility/policy.md` |
| Migration and recovery runbooks | `docs/operations/recovery.md` (packaged) |
| Unenrollment guide | `docs/operations/unenrollment.md` (packaged) |
| A concise agent-use guide | `skills/heimdall/SKILL.md` (packaged, with a copy under `examples/`); the reference wrapper and harnesses under `examples/` |
| Security-reporting route | `SECURITY.md` (packaged); `docs/operations/urgent-fix-disclosure.md` |
| The short limitation statement | `docs/user/limitations.md` (packaged); the release notes' "Known limitations" and "Not run before this release" |

**Addendum, 2026-12-16 (after the decision; W-INT.1, ruling 77): WINT-R01.** The W-INT review
(the merge of main into this line) found a defect that rc.1 contains.
- **What it is.** The decision, authorization and repair confirmations count rows as read under a key that leaves out
  the wrap width. A jump to the end, then a widening resize that keeps the row count, can count every row as read
  while up to one line's width difference of characters was never on screen. A `yes` typed after that resize acts.
- **Where it is.** It is present in rc.1: tested commit T `34bd8f061f64fccc4d158eafaee02a196c829e66`, and so in the
  archives at X+1. It is also in main's redesign and at the merge base.
- **The fix** folds the width into the key, with two regression tests. It is on `m09/int-main` and goes into the next
  candidate.
- **Consequence for rc.1:** rc.1 must not be published without the fix. The decision above is unchanged in every
  other respect. Nothing has been published.
