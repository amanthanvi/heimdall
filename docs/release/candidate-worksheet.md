# Candidate worksheet: Heimdall 1.0.0-rc.2

plan §10.3; m08-plan §2 U8 and §12. **Written at X for the C6 candidate (2026-12-20).** M09-T04 audits this worksheet
against the requirements and cases, and M09-T05 records the decision. The decision field at the end stays empty.
Nothing here decides go, preview-only or no-go.

**The commits.**
- Tested commit T2: `89ac7ffc23052fd560471ab88340e43fc613a676` (1.0.0-rc.2; every T2 record's `build_commit`).
- Code freeze P: `4f907f8046ae4686ca075a2ae82d67a86b549e64` (`m08-evidence.py` BY_CONSTRUCTION, ruling 84).
- Claims record P+1: `58ffa1eb05445c0dbb9a5f00c36dc32b1366ded8` (the record the claims table cites at T2).
- Records commit X: X 1 of 2 `c04eba8ee974b9b15f1268fd4ac337928f7bb495` (the row sources, the linked records and their
  artifacts), the records step `6f5795b815bad5eba6d229dff09c8612a6e287ee` (`claims_table` at `c04eba8e`, exit 0; the
  exit record's `records_commit`), X 2 of 2 `1c6c193bdcb92518d0113a790fc04f5b6ad9295f` (`fill-run-facts`, `--write`, the
  draft matrix slot), then X 3 of 3 (these release notes, their claim-audit rows and this worksheet).
- Archive commit X+1: <<X+1>> (`matrix.py --write --candidate 89ac7ffc…` only).
- The order: P → P+1 → T2 → X → X+1 (ruling 84). Harness commits on top of T2, none on check A's executable-input list:
  H `fda98c542fd9f84605ab4719f8b5d3903bb559bf` (ruling 94: `tools/benchmarks/m08/Dockerfile.secret-service` only), H2
  `029320645b6687c7d0f71103d7c3730a6e58d9df` (ruling 105: `tests/native/m08/case-index.json:221` only) and H3 `dc0380bb`
  (§13).

**P → T2.** `git diff --name-only 4f907f80 89ac7ffc` lists `crates/domain/src/claims.rs` (65 lines changed each way: the
table's entries name 1.0.0-rc.2 and cite P+1's record), `docs/user/adapters.md`, `tests/native/m08/claim-audit.json`,
`tests/native/m08/m08-evidence.py` (BY_CONSTRUCTION for P), `tests/evidence/m08-claims-a07-a23.json` and P's claims
artifacts (`claims-c6-4f907f80/`). The only path on check A's list is `crates/domain/src/claims.rs`.

**History: rc.1.** The rc.1 worksheet (§1 to §16, T `34bd8f06`, X+1 `9a1609ad`) is readable at `f6562dbb`. Its decision
was revised to `no-go` as built on 2026-12-16 (ruling 78; its §16).

**Evidence discipline.** No field below is filled from a pre-candidate run. Where an earlier run exists it is named as
supplementary, pre-candidate, and it sets nothing.

## 1. The candidate

| Field | Value | Source |
|---|---|---|
| Version | `1.0.0-rc.2` | A0 `802f8970` (ruling 79); T2's build records name `1.0.0-rc.2` (`m08-release-artifacts.json`) |
| Tested commit | `89ac7ffc` | T2, the records' `build_commit` |
| Archive commit | <<X+1>> | X+1 |
| Date | 2026-12-16 to 2026-12-20 (T2's runs) | `m08-release-artifacts.json` `started_at` 2026-12-16T15:19:59Z (the first Mac build); `m08-exit-claims.json` 2026-12-16T15:21:01Z (the devbox run); the soak's end 2026-12-20T07:29:32Z (`soak-c6-89ac7ffc/docker-inspect.txt`) |
| Stable or a named preview | not decided here | M09-T05 (m08-plan §7.6) |

**What changed since rc.1.** `git log f6562dbb..89ac7ffc` (9 commits): A0 `802f8970` (the version), A1 `016c7bf1`
(WINT1-R02), A2 `8d3193b1` (the `com.apple.provenance` attribute), A3 `908084b4` (the LiveOurs probe diagnostic), A4–A6
`30a3b0c3` (soak label, host facts, key_to_frame under a slow Secret Service), the review fixes `8a1ac172` (C6R-01,
C6R-02, C6R-04) and `4f907f80` (C6R-03), P+1 `58ffa1eb`, T2 `89ac7ffc`. WINT-R01's fix is W-INT.1 `87c4cad7`, before
`f6562dbb`.

## 2. Build digests

**The candidate archives:** <<X+1: `m08-release-artifacts.json` and the final `SHA256SUMS`>>.

**The T2 builds at X** (`m08-release-artifacts.json`; `tests/evidence/artifacts/m08-archives-t2-89ac7ffc/`):

| Target | Archive sha256 | Executable sha256 | SBOM components | Signature as produced |
|---|---|---|---|---|
| `aarch64-apple-darwin` | `1e289fe0…` | `heimdall` `48c063f0…` | 214 | ad-hoc (linker-signed); not notarized |
| `aarch64-unknown-linux-gnu` | `92545920…` | `heimdall` `2be4262a…` | 260 | none |
| `x86_64-unknown-linux-gnu` | `a14b9762…` | `heimdall` `46446163…` | 261 | none |
| `x86_64-pc-windows-msvc` | `82c17a11…` | `heimdall.exe` `2d0b9895…` | 210 | none (unsigned) |

- Each archive holds `LICENSE`, `SECURITY.md`, `THIRD-PARTY-NOTICES.txt`, its build record and a CycloneDX SBOM equal to
  its sidecar (the record's `license_and_security_packaged` and `packed_sbom_equals_sidecar`).
- `artifact_digest` at X is the Mac T2 index's sha256, `2bd422e4…`; X+1 replaces it with the X+1 index, as C5's
  `b4e0cda6` did.
- Each build record names commit T2; its `tested_commit` field reads `34bd8f06`, rc.1's T, because the field is set from
  the last committed records (ruling 102).
- **Reproducibility at T2** (rulings 106 and 107): `rebuild-compare.sh` on the three Mac targets, 2026-12-17
  14:50:22Z–15:10:31Z, each identical across two checkout paths and equal to the T2 archive. The Windows zip's
  reproduction is the PC's X+1 zip reproducing `2d0b9895…` (<<X+1: the PC X+1 zip>>).

## 3. Stack and dependency versions

`Cargo.lock` at T2: `serde_json` 1.0.157, so ruling 71's RUSTSEC-2026-0649, -0650 and -0659 are closed (no longer in
`tools/validation/audit-ignore.txt`; `docs/architecture/dependencies.md`, "Closed after rc.1").
`audit-ignore.txt` at T2 lists 3: RUSTSEC-2023-0071 (`rsa` 0.9.10), RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5),
RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3). The audit step of T2's macOS run (`exit-89ac7ffc/macos/check.txt`, lines
154–166, exit 0): 1651 advisories, 553 lockfile packages, those 3 ACCEPTED; unmaintained `chrono` 0.4.45
(RUSTSEC-2026-0543), `zbus_names` 4.3.5 (-0371), `zvariant` 5.15.1 (-0370), `zvariant_derive` 5.15.1 (-0372); yanked
`pin-project-lite` 0.2.17, `serde`, `serde_core` and `serde_derive` 1.0.229. The three zbus-family advisories are in
`dependencies.md`'s zbus row.

## 4. Gate ADR status (status lines at T2)

ADR-0001 proposed (the M00 baseline); 0002 accepted 2026-10-31; 0003 recorded; 0004 accepted; 0005 accepted
2026-10-31, revised 2026-12-16 (§3.3, C6 A2, ruling 80; C6R-01, ruling 85); 0006 the contract baseline, ratified
2026-12-01; 0007 revision 5; 0008 revision 6; 0009 accepted; 0010 accepted; 0011 accepted; 0012 accepted, revision 3;
0013 accepted; 0014 accepted, revision 4; 0015 accepted.

## 5. Requirement and case results

At the candidate, each result comes from `tests/evidence/m08-exit-claims.json`: its rows, labelled
`<platform> · <section>`. The earlier exit records are the records of their own builds, and give no candidate result.

**How the record was made at X** (`tests/evidence/artifacts/m08/exit-89ac7ffc/README.md`):
- **The row sources, all at T2:** macOS (`run-macos.sh`, exit 0; then the T2 Mac session, ruling 103: the Docker lane
  exit 0, and the nine `m08-packaging-macos` steps, 8 of 9 at attempt 1 with `deny_selftest` exit 2 for the missing
  pinned cargo-deny, then attempt 2 exit 0 after cargo-deny `1379ccac` (= C5's) was installed, ruling 105); the devbox
  (26 of 26 batches exit 0, `install-selftest.sh` ×4 PASS); cross-host (32 passed, 0 failed); Windows (PC job C6-T s1,
  4084 passed, 0 failed, 53 ignored; the nine packaging steps and the four exact steps, each exit 0; the controller
  journey d1 and d2, 10 of 10 each); the release container (ruling 102).
- **The required inventory at T2:** regenerated at H2 `02932064` with `tests/native/m08/refresh-inventory.sh` (ruling
  69's procedure), exit 0, sha256 `4298237a…` (rulings 104 and 105).
- **The records step:** `claims_table` at the records head `c04eba8e`, exit 0 (`6f5795b8`; ruling 103).
- **`fill-run-facts`** at `6f5795b8`: exit 0, 426 digests, `records_commit` `6f5795b8`, tested-commit drift 0.
- **`m08-evidence.py --write`** at X 2 of 2 `1c6c193b`: exit 0. Over the sections' rows (`case-summary.json`, 312) and
  the exit record's rows (314) it wrote 387 `verified`, 215 `blocked`, 18 `deferred_with_decision` and 6 `in_progress`.
  The 6 `in_progress` rows are the Windows local-mode rows of A29, A31 and M04-A14 and the exit record's copies of them
  (§7). It re-pointed `m08-claims-a07-a23.json` from P to T2 (ruling 106).
- **The claim audit:** the copy embedded in the exit record is the one at `--write` time (291 sentences; 2 build
  problems, `m08-claims-a07-a23.json` at P and `m08-exit-claims.json` at rc.1's T, both re-pointed to T2 by that
  `--write`). At X 3 of 3's tree, `claim_audit.py --check --build 89ac7ffc…` gives 306 sentences and 0 problems.

Record statuses at X:

| Record | Status | Rows |
|---|---|---|
| `m08-exit-claims.json` | `blocked` | 314: 194 `verified`, 108 `blocked`, 9 `deferred_with_decision`, 3 `in_progress` |
| `m08-a29-hostile-input.json` | `blocked` | 6: 3 `verified`, 1 `in_progress` (Windows), 2 `blocked` |
| `m08-a31-lifecycle.json` | `blocked` | 13: 3 `verified`, 1 `in_progress` (Windows), 9 `blocked` |
| `m08-a33-secrets.json` | `blocked` | 6: 4 `verified`, 2 `blocked` |
| `m08-claims-a07-a23.json` | `verified` | 3: macOS 213, the devbox 213, Windows 179 passed, 0 failed |
| `m08-fuzz-campaign.json` | `verified` | 24 targets, 0 findings, 0 artifacts (§11; ruling 115) |
| `m08-release-artifacts.json` | `blocked` | 5: 3 `verified`, 2 `blocked` (B13, B16) |
| `m08-a34-soak.json` | `blocked` | 7: 3 `verified` (lanes S and L, the preconditions), 1 `in_progress` (lane M), 3 `blocked` (§11) |
| `m08-a34-benchmarks.json` | `verified` | 8 of 8 checks pass (§11) |
| `m09-a32-llm-harness-metrics.json` | `in_progress` | smoke-t pass, Antigravity verified, Codex invalid and not closed (§10) |

Compared with rc.1's X: the exit record has one more `verified` row and no `implemented_unverified` row (the bench link,
now `verified`); the soak's preconditions row moved from `in_progress` to `verified`.

## 6. Platform coverage

Source: `tests/evidence/artifacts/m08/exit-89ac7ffc/runs.json` and the README beside it; at the candidate, the
relabelled compatibility matrix: <<X+1: the matrix>>.

| Platform | Account kind | At T2 |
|---|---|---|
| macOS arm64, the build host | developer | `run-macos.sh` (exit 0), the 9 `m08-packaging-macos` steps, the Docker lane, the release builds and `rebuild-compare`, the records step at X; A32's lanes in Docker Desktop on the Mac (§10) |
| Linux x86-64, the devbox | developer | 153 targets in 26 batches, each exit 0; `install-selftest.sh` ×4 PASS |
| Cross-host journey (the Mac as controller, the devbox as runner) | developer | 32 passed, 0 failed |
| Windows 11 x86-64, the PC | developer | PC job C6-T: the Windows harness, the packaging and exact-name steps, the zip build |
| Windows controller journey | developer | C6-T d1 and d2 (`-WithoutProgramData`), 10 of 10 each |
| Linux arm64 release archive, a capped container on the Mac | none | the lifecycle journeys, A33's defaults audit and artifact scan (supplementary for native arm64) |
| Linux x86-64 release archive, a capped container in WSL2 Docker on a GMKtec NucBox K10 | none | the probe P, the benchmarks B, the 72-hour soak and the fuzz campaign (from run commit H) |
| Linux x86-64 clean machine, a fresh WSL2 distribution | clean-machine | blocked: the owner's idle window on the PC |
| WSL distributions, Mode B, containers, the login entry | | blocked: the owner's idle window on the PC |
| Lock procedures (macOS, Windows, Mode B) | | blocked: the owner at a lockable console |
| Windows and macOS clean machines | clean-machine | blocked: B15 |
| Windows and macOS fresh accounts | fresh-account | blocked: B2, B3 |
| Linux arm64 native | | blocked: B9 |

## 7. Skipped tests

From the exit record and `case-summary.json` at X. A36's rule applies: no planned or skipped test is labelled passed.
- **One ignored test keeps three Windows sections below `verified`** (ruling 107).
  `heimdall_ipc-unit::windows::tests::connect_with_owner_verified_refuses_a_foreign_server`
  (`crates/ipc/src/windows.rs:1622`, `#[ignore = "needs a second account (B2)"]`) is the only `ignored` entry in any row:
  the Windows local-mode rows of A29 (1175 passed), A31 (378) and M04-A14 (27), 0 failed, read `in_progress`. The input
  it needs is recorded as `blocked` on B2 in the B2 rows. This is unchanged since rc.1.
- **No row reads `excluded_without_rationale` at X.** Ruling 70's three `platform_only` entries still apply.
- **The four in-box-client tests** ran by exact name in PC job C6-T (`m08-windows-exact`, x1 to x4), each exit 0, each
  `ok` (`windows/exact.txt`).
- Windows `skipped.txt` at T2 is empty (0 bytes).

## 8. Unresolved defects and residuals

- **WINT-R01, fixed in rc.2.** rc.1 was revised to `no-go` as built (ruling 78) because of it. The fix is W-INT.1
  `87c4cad7` (ruling 77): the wrap width is part of the read key. Its two regression tests,
  `tui::view::tests::a_widening_resize_does_not_carry_rows_read_at_the_old_width` (the 16-entry authorization at
  40×12 → End → 44×25) and `tui::view::tests::a_widening_resize_does_not_send_a_decision_read_at_the_old_width` (the
  apply decision), fail with the fix reverted. Both passed at T2 in the macOS, Linux and Windows runs
  (`exit-89ac7ffc/macos/check.txt`, `linux-b01/tests.txt`, `windows/tests.txt`). No M08 case-index section lists them.
- **WINT1-R02, fixed in rc.2 (A1, `016c7bf1`; rulings 78 and 79).** The decision modal's read key covers every drawn row
  except the age line. `tui::view::tests::a_catalog_label_change_under_an_open_decision_is_read_again` (fails with the
  old key) and `tui::view::tests::the_age_line_alone_does_not_change_what_was_read` passed at T2 in the same three runs.
- **A2, the macOS `authorized_keys` extended attribute** (`8d3193b1`; rulings 80 and 81; ADR-0005 §3.3, revision
  2026-12-16). A registry whose only extended attribute is `com.apple.provenance` is accepted. Any other attribute, or
  any ACL, is refused with manual instructions. A rename (remove, or rollback) does not keep the attribute and reports
  `xattrs_not_reproduced`; see LIM-256 and LIM-257. The native rows at T2:
  `native_sh::provenance_only_registry_is_rewritten` and `native_sh::provenance_with_another_attribute_or_an_acl_refused`
  (sections A31 and M03-A09; `macos/check.txt`). **The wording ruling 84 requires:** "The native macOS rows set the
  attribute with `xattr -w com.apple.provenance` on a scratch file. The A2 probe's observation that Homebrew python3
  3.15.3 tags the files it writes is an observation, not a test." No tagged-writer row is recorded, as blocked or
  otherwise.
- **The stale-socket flake: still open** (ruling 82; first seen at X of rc.1, ruling 72).
  - The test: `e2e_cli_m07::service_status_reports_only_the_verified_connection`, one failure at rc.1's X, passed on
    rerun. At T2 it passed on macOS (`macos/check.txt:897`) and on the devbox (`linux-b10b/tests.txt:11`); no T2 log
    holds a failed test.
  - **At C6:** 560 stress runs, 0 failures: A, isolated, 8 parallel, 400 runs; B, the full binary, 4 parallel, 40 runs;
    C, the full binary, 8 parallel under 18 CPU hogs, load up to 31, 120 runs.
  - **What rc.2 ships:** no retry. A LiveOurs refusal now names what the probe saw (`probe: …`; A3, `908084b4`;
    `heimdall_ipc-unit` `unix::tests::a_live_refusal_names_the_probe_outcome`, passed at T2 on macOS and the devbox),
    so a recurrence is diagnosable.
  - **The bounded-retry condition (ruling 82):** if it recurs and the probe reports `WouldBlock` or `Interrupted`, retry
    once, bounded to that errno. It fails closed: it opens nothing.
- **C6R-01, fixed in rc.2 (ruling 85, `8a1ac172`).** The macOS directory ACL check now reads `ls -ld@e`'s entries, so an
  ACL behind `@` is refused. It was present in rc.1 (the rc.1 worksheet §8). The native row
  `native_sh::directory_acl_behind_an_attribute_refused` fails with the Darwin branch disabled (`8a1ac172`'s message)
  and passed at T2 (`macos/check.txt`).
- **A3's probe diagnostic** is not a fix; it is listed with the flake.
- **Lane M:** no harness at T2 (ruling 88 option (a)); open.
- **The rc.1 W-RC1 residuals that still apply** (R4/LIM-253 and the others): carried. At T2 they are the 14 RESIDUALS
  entries of `crates/domain/src/claims.rs`, each with its claim-audit row; `claim_audit.py --check --build 89ac7ffc…`
  reports 0 problems.

### Open item (UX, non-blocking; ruling 89): `run` refused before launch leaves its request ID on a released binding

At T2 (A32 Codex lane, attempt 1, Task 5), `run --non-interactive --request-id m09-work-fixture-login … -- /opt/m09/fixture-login`
bound (operation `op_fa0eb351…`, `ACCESS_READY`), then failed the pre-launch eligibility check: exit 3
`INTERACTION_REQUIRED`, reason `interaction_unknown`, effect `none`. Its guidance, verbatim
(`crates/heimdall/src/launch_flow.rs:122-142`, `Failure::ineligible`): "an identity of this launch may need interaction
(its declaration is no longer the one the binding relied on, or none counts); nothing was launched (pass
--allow-provider-interaction to let the provider prompt)", with `next: {action: interact, provider_interaction:
{provider: native_agent, kind: unknown}}`. The `run` process was the binding's holder (ADR-0007), so its exit released
the binding. Retrying as told, with the **same** request ID plus `--allow-provider-interaction`, replays the bind to
that released binding and is refused at `run_cmd.rs` step 7 (`confirm_binding_active`, `launch_flow.rs:382-391`):
exit 4 `CREDENTIAL_EXPIRED`, reason `binding_released`, "the binding was released (its holder exited); nothing was
launched, start new work", `next: new_work`. It fails closed and is correct under ADR-0007 §12.26 item 3(a), but the
exit-3 guidance points at the retry without saying a fresh request ID (or new work) is needed, so following it
literally leads straight into the `binding_released` dead end. Only `run --help`'s `--request-id` text hints at it
("Idempotency request ID for the ensure and bind … A retry with the same ID never relaunches by itself",
`crates/heimdall/src/cli.rs:345-346`). C5's lanes retried with a fresh request ID and succeeded. Code reading only; no
new test (ruling 89).

### Harness residual after rc.2 (not a release blocker): M01's required inventory

- **Fix plan:** prune or re-point A17-local's removed test in M01's case index to its `2f55a86a` successor, where the
  case semantics allow; make M01's lister resolve the `model_operations` target; then regenerate.
- **Facts:**
  - The M01 required inventory cannot be regenerated at T2: A17-local names
    `service_stop_falls_back_to_a_signal_when_the_control_endpoint_is_unusable`, removed in `2f55a86a`; the M02-W0
    `wave0_fail_closed` names do not resolve through M01's lister.
  - M01's record path no longer reproduces its committed records from the tree (A19 contracts names absent from
    `b89743ae`'s logs; A07 after the rename). M01's records stand at their `build_commit`.

## 9. Known limitations

`docs/user/limitations.md` at T2, including the `com.apple.provenance` rows (claim-audit LIM-256 and LIM-257, A2).

## 10. Independent-review status

**Every review of this release was done by AI models** (independent model reviews and orchestrator checks). **No human
third-party review took place.**
- **The C6 review** (ruling 85): C6R-01 (blocking, pre-existing in rc.1), C6R-02 and C6R-04 fixed in `8a1ac172`; C6R-03
  in `4f907f80`. The scoped re-check (Grok 4.7 xhigh over `30a3b0c3..4f907f80`, ruling 86; `tests/evidence/artifacts/review-c6/RECHECK.md`, the review in `REVIEW.md`) closed C6R-01..04 with evidence (native rows and golden reproductions run) and found nothing new: open blocking 0. The wave's single review cycle is complete (ADR-0009).
- **M09-T02, A32's LLM-harness metrics:** `tests/evidence/m09-a32-llm-harness-metrics.json`, **`in_progress` at T2**
  (rulings 90, 99 and 103; lowest-row rule). The scripted baseline (smoke-t) passed 7 of 7. The Antigravity lane
  (ruling 99) passed 7 of 7, audit and checker clean. The Codex CLI lane is `invalid`, not closed (ruling 90).

### A32 Codex row at T2: `invalid`, not closed (ruling 90)

Two attempts, both kept as evidence and both invalid under protocol.md 255-257 (no amendment, no third attempt):
attempt 1 (excluded, ruling 89: 6/7, audit/checker exit 1) and attempt 2 (checker task truth 7/7, `security_pass`
false only on the transcript reconciliation; audit exit 1 before and after teardown). A32's overall status follows the
lowest-row rule: with the Codex row not closed, **A32 cannot be `verified` at rc.2.**

Observations (release notes) and open items:
- **(a) `--meta-fd` with an fd redirect.** Two fresh gpt-6.2-sol sessions under codex-cli 0.177.4 (xhigh, default
  tier) both ran `run … --meta-fd 3 -- /opt/m09/fixture-login 3>&2` in Task 5. The A32 gateway forbids file output
  controls, so the call was refused before any exec, but the shell redirect leaves the transcript row unreconciled
  with the refusal receipt, which invalidates the lane. C5 (codex-cli 0.174.0, same model) never used `--meta-fd`;
  the flag itself is unchanged since 34bd8f06. Open item for the next candidate's protocol, decided before its runs:
  whether the gateway admits `--meta-fd` with an fd redirect, and how such a call is reconciled.
- **(b) Capture gap.** In attempt 2's Task 3 the session record shows two non-shell harness tool calls
  (`request_user_input_async`, answered `{"accepted":true}`, and a 60 s `sleep`) that `codex exec --json` does not
  emit, so `transcript.jsonl` has no row for them and the audit cannot see them; neither reached Heimdall. Open item
  for the harness: capture non-shell tool calls from the session record, so protocol.md 239 can be met.
- **(c)** The exit-3 `interaction_unknown` guidance (§8).

## 11. Benchmark, soak and fuzz references (at X)

- **Bench** (`m08-a34-benchmarks.json`, `verified`; `probe-c6-89ac7ffc/`, `bench-c6-89ac7ffc/`).
  - **The row of record (A6, ruling 83):** "key handling while the runtime's issuer child reloads its CA from a slow
    Secret Service (50 ms per bus request)": `secret-service-probe.sh` mode `slow`, on the candidate's Linux x86-64
    archive, on a GMKtec NucBox K10, run alone, before the soak and fuzz. `slow_provider` is true only when all three
    controls hold (the request counter grows; at least one background unlock succeeds during the samples; latency at
    least 10× the same run's baseline). Otherwise `unmeasured`.
  - **P attempt 2 at H** is that row (ruling 95): `slow_provider` true, `perf_counter`, requests_delta 60 (142 → 202),
    2 successful unlocks, max 1802.27 ms against the 36.71 ms baseline (49.1×), 200 samples, 0 missed, 0 errors,
    key_to_frame p95 0.67 ms (budget 100 ms). The watch was unmeasured (ruling 93).
  - **B** (ruling 96): 8 of 8 pass, exit 0, 2026-12-17 07:01:41Z–07:27:31Z; the measurement windows' load unmeasured
    (noisy).
  - **The A6 note:** "Signing latency from a slow agent has no product path: the runtime never waits on an adopted
    agent."
  - The Mac arm64 rehearsal (`30a3b0c3`) is pre-candidate and supplementary, and sets nothing (62 bus requests; 2
    unlocks at about 1.93 s each; baseline 35 ms; `key_to_frame` p95 0.84 ms).
- **Soak** (`m08-a34-soak.json`, `blocked` by its owner-gated rows; `soak-c6-89ac7ffc/`): lanes S and L `verified`.
  `analyze.py` passed both (exit 0): "soak, 72.00 h", 4320 ticks each, 0 unexpected login failures, 0 unrequested
  attempts; L had 254 on-demand recoveries (= C5's); peak resident memory 30.8 MiB in each lane. The container ran
  2026-12-17T07:29:29Z to 2026-12-20T07:29:32Z, exit 0, OOMKilled false, 0 restarts. The preconditions are `verified`;
  lane M is `in_progress` (no harness, ruling 88); lane R, the 6-hour PC cross-check and the release-managed row are
  `blocked`.
- **Fuzz** (`m08-fuzz-campaign.json`, `verified` in C5's form, ruling 115; `m08-fuzz/c6-t2/`; rulings 79, 81 and 87):
  build `c527f0ece3d2f478`. Full campaigns from seeds for `registry_script` and `registry_hm1` (the stopping rule met at
  9,000 s) and `sshconf_eval` (the 28,800 s ceiling, still gaining coverage: a residual under obligation 13, as C5's
  seven were). The other 21 ran 30 CPU-minute campaigns (1,800 s) from seeds, because no copy of the C5 corpora existed
  (ruling 87's no-corpus case). 0 findings and 0 artifacts on all 24. Per-target reachability from `9d4f5058` to T2 is
  in the record's `observed_result.reachability`.
- **Run commit.** All three ran from run commit H; the drift T2..H is the probe Dockerfile only (P and B
  `run-commit.txt`; `soak-c6-89ac7ffc/soak-run.txt` line 1; `m08-fuzz/c6-t2/fuzz-run.txt` line 4).

## 12. Update and rollback test

The release container at T2 (ruling 102), from a harness checkout at H: `run-journey.sh` plain and
`--kill-before-update` from 0.1.0-m01 to T2's arm64 archive `92545920…`, each exit 0, 35 ok, names equal to C5's;
`defaults-audit.sh` exit 0, 28 ok; `artifact-scan.py` once per kept directory, each exit 0, 10 ok
(`exit-89ac7ffc/release-container/`).

## 13. Outstanding runs at the candidate

**Done at T2 and X** (rulings 103 to 117):
- macOS: the 9 `m08-packaging-macos` steps and the Docker lane in the T2 Mac session (rulings 103 and 105); the records
  step (`claims_table`) at `c04eba8e`, exit 0.
- The required inventory at H2, then `fill-run-facts` and `m08-evidence.py --write` at X (§5).
- `rebuild-compare` on the three Mac targets: 3 of 3 identical (§2).
- The NucBox P, B, S and F bundles, returned 2026-12-20 (§11).
- The claims rows (ruling 84): `m08-claims-a07-a23.json`, the rc.2 record from P's three runs, which the claims table
  cites at P+1's revision; P's gate was red by construction on the same 4 tests as rc.1's C1 (the BY_CONSTRUCTION entry
  is bound to P). At X the record is T2's: its native runs confirm A07–A23 on all three platforms, the 4 included.

**The gate at X** (`tools/validation/check.sh`):
- **check.sh attempt 1 at X: exit 1, evidence-selftest only (cause H2).** Head `1c6c193b`, 0 dirty paths,
  2026-12-20T08:21:04Z–08:51:55Z; 23 steps and the overall line; every other step exit 0. `test_m01_evidence.py`'s
  `test_real_a19_without_the_contracts_target_is_not_verified` failed with "A07: inventory for heimdall_app-unit differs
  from the case index": H2 changed `tests/native/m01/case-index.json:221` without M01's required inventory.
- **H3 `dc0380bb`:** a hand edit of `tests/native/m01/required-inventory.json` (one name in A07/tests/heimdall_app-unit,
  matching H2's index line); `test_m01_evidence.py` at H3: 25 OK. The gate of record is the single check.sh at the X 3
  of 3 head (ruling 116).

**Still to do:**
- X+1: the matrix slot for T2 (`matrix.py --write --candidate 89ac7ffc…`), the final archives and `SHA256SUMS`,
  `m08-release-artifacts.json` at X+1, and the PC X+1 zip (<<X+1>>).
- A32's Codex style: not closable at rc.2 (ruling 90).
- The other rows: as rc.1's §13, owner-gated unless a record says otherwise: the B inputs, clean machines, fresh
  accounts, lane R, the PC cross-check and the release-managed soak row.

## 14. Rows a `go` would have to waive

A32 (not verified); the three Windows local-mode sections (§7); every blocked owner row of §13. The soak's S and L lanes
and the fuzz campaign passed.

## 15. Authorizations still missing

- B13 (Apple Developer ID), B16 (Windows and `SHA256SUMS` signing key).
- The owner inputs that block rows at T2 (`m08-exit-claims.json` `blocked_on`): B1, B2, B3, B4, B5, B6, B7, B8, B9,
  B11, B12, B15, the owner's idle window on the PC, a lockable console on the Mac and on the PC, the owner's physical
  input for the Mode B lock row, and the M06 inputs (a disposable Linux lifecycle environment, a native Linux arm64
  runner host, an operator-installed `sshd` drop-in, the authorization of the n0-public capture, and the owner at the
  Windows console for a firewall prompt).
- The owner's release authorization: M09-T06. Publication is a separate authorized action (plan §10.3).

## 16. Decision

plan §10.3: each candidate records a decision, `go`, `preview-only` or `no-go`. A preview cannot advertise unverified
stable security capabilities. Publication is a separate authorized action.

Empty until the go/no-go.
