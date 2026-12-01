# M07 exit record: the everyday experience, and the final public contract (revision 7)

**Date:** 2026-11-30 · **Build:** C3, `e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39` (the release candidate 1.0.0-rc.1).
Every native run cited here ran at C3. The records' build commit is `88bf56cf208a544147edf721cc513bd58aaa422e`,
`m07/exit`'s HEAD at the first `--write` (rewritten at part 11, `bc179ed3`, for A19's two added tests; same
configuration and build commit), which changes only records, docs, the case index and evidence tooling on top of C3
(product drift 0 files, §2) · **Decided by:** the orchestrator, under the owner's
delegation (ADR-0004).

**Decision (the orchestrator, 2026-12-01):** M07 exits; **G08 is ratified**, ADR-0013 is accepted and revision 7 is
final (§7). M07's records stay `blocked` exactly where they are: A19 on its macOS foreign-owner endpoint row (B3), A30 on
B14 and B7, and the exit claim on both.

The generator (`--write` at `88bf56cf`) puts every row at `verified`, `blocked` on a named owner input, or
`deferred_with_decision` with its decision cited. Every native row of every M07 case is `verified` on macOS arm64, the
devbox and Windows 11. The records that are not `verified` are `blocked` on owner inputs only: A19 (its macOS
foreign-owner endpoint row, B3), A30 (B14, B7) and the exit record, which carries both. The rule is m07-plan §6.1's:

> M07 exits when every record is `verified`, except rows blocked solely on named owner inputs and rows deferred by
> decision.

- every row is `verified`, `blocked` on a named owner input, or `deferred_with_decision` with its decision cited;
- blocked rows stay `blocked` with `blocked_on`, and no claim is widened to cover them;
- a `deferred_with_decision` row is not part of the claim and does not count (`tests/evidence/README.md`);
- the lowest-row rule applies, so a record with any owner-input row is `blocked`;
- A30 stays `blocked` on owner inputs B14 and B7 (§6.1's ruled exception), so the exit record reads `blocked`, never
  `verified`.

## 1. Exit evidence (m07-plan §6)

Record and row statuses are the generator's (`tests/native/m07/m07-evidence.py --write`;
`tests/evidence/artifacts/m07/exit-e2349a2c/case-summary.json`). The case index
(`tests/native/m07/case-index.json`) and its inventory regenerated at C3
(`tests/native/m07/required-inventory.json`) are authoritative for what each row requires.

| m07-plan §6 row | Record | macOS arm64 | Devbox | Windows 11 | Rows not verified (owner input or decision) |
|---|---|---|---|---|---|
| **A19** (R-AP-01, R-AP-02, R-AP-04, R-AP-05, R-RT-05, R-RT-06, R-UX-07): 249 required tests | `m07-a19-structured-operations.json` (`blocked`) | `verified` (249) | `verified` (249) | `verified` (231; 20 excluded on this platform) | blocked: the macOS foreign-owner endpoint (B3) |
| **A20** (R-UX-05, R-UX-07): 10 | `m07-a20-tui-keyboard-responsive.json` (`verified`) | `verified` (10) | `verified` (10) | `verified` (1; 10 excluded on this platform) | — |
| **A27**, M07 rows (R-SS-04): 7 | `m07-a27-powershell-hook.json` (`verified`) | `verified` (7) | `verified` (7; batch b12a) | `verified` (5; 2 excluded on this platform) | carried: A27's Windows console row (B5), in `m02-a27-child-integrity.json` |
| **A32** (R-AP-07, R-AP-08, R-UX-04, R-QU-05): 16 | `m07-a32-third-party-composition.json` (`verified`) | `verified` (16) | `verified` (16) | `verified` (10; 10 excluded on this platform) | deferred: the Windows wrapper journey over the named pipe; the skew run against the M06 exit build (§6) |
| **A30** (R-UX-03, R-UX-08, R-QU-06) | `m07-a30-everyday-words.json` (`blocked`; its owner row added by the generator) | — | — | — | blocked: B14, B7 (m07-plan §6.1) |
| **CLI standalone**: 4 | `m07-cli-standalone.json` (`verified`) | `verified` (4) | `verified` (4) | `verified` (3; 1 excluded on this platform) | — |
| **TUI standalone**: 1 | `m07-tui-standalone.json` (`verified`) | `verified` (1) | `verified` (1) | `verified` (1, the ConPTY variant; 1 excluded on this platform) | — |
| **All of the above** | `m07-exit-claims.json` (`blocked`) | | | | the union of the rows above, and A30 |

**What proves each claim** (the case index is authoritative):
- **A19:** M01's A19 group by reference, with the members mapped to the spec's exercise items re-run at C3; U3's
  revision-7 tests (pages, point lookups, typed views, item bounds, snapshots, gap endings, capability refusals); the
  CLI emitters, through `tests/contracts/emitters.md`, the schema-to-emitter checklist written at exit (three
  `--follow` tests added for its uncovered rows in `acdc26d8`); the wrapper journey; H1 and H2 as independent non-Rust
  callers.
- **A20:** `e2e_tui_m07` (the pty rows on macOS and the devbox; `windows_tui_walkthrough` on a pseudoconsole). The M02,
  M03 and M05 TUI tests are their own records.
- **A27's M07 rows:** `e2e_m07_powershell_hook`, in Windows PowerShell 5.1 and PowerShell 7.
- **A32:** `e2e_harness_m07` (H1 and H2, tasks 1–7, the Windows journeys through the in-box client's isolation),
  `e2e_wrapper_m07` (Unix), the testkit's pinned-client pipe rows. The wrapper's pipe transport ran natively on Windows
  in RC-3 (`exit-e2349a2c/windows-extra/e4-w10-wrapper.txt`: 40 run, OK, `test_control_endpoint` ok).
- **CLI and TUI standalone:** `cli_standalone_access_and_stop`; `tui_standalone_access_and_stop` and its ConPTY
  variant.

## 2. Native runs at C3

| Platform | Source of record | Commands | Result |
|---|---|---|---|
| macOS arm64 (build host) | M08's C3 rerun, `tests/native/m08/run-macos.sh` in a clean checkout at `e2349a2c` (`exit-e2349a2c/macos/`) | 9 of 9 at exit 0 | check.sh 24 of 24 steps at exit 0; 4696 passed, 0 failed, 205 ignored; canary 0, leak 0 |
| Linux x86-64 (the devbox) | M08's C3 run, `tests/native/m06/run-linux-batches.sh`, 26 batches over two runner invocations (`exit-e2349a2c/linux-*`: the twelve batches holding M07 targets; the run's batch log `linux-batches-run.txt`) | each imported batch: its commands at exit 0 | the run as a whole exited 101, on two non-M07 targets (below); one build: per M08's devbox bundle README (sha256 `7263e1ef…`; its comparison over all 28 `build.txt` files, 112 lines across the two runner invocations, 0 differ; archived with M08's C4 records); this archive's 12 batches: 136 lines over 92 names, no name with two hashes; canary 0, leak 0 in every batch |
| Windows 11 x64 | RC-3, PC job 80: the full M06 harness with iroh (`exit-e2349a2c/windows/`, imported with `--commit e2349a2c`; the importer's digest of the bundle's six files `327a4347…`) | the harness's | 153 binaries at exit 0; 4024 passed, 0 failed, 53 ignored; canary 0, leak 0 |

- **The devbox run is not recorded as green.** It exited 101 as a whole. Two batches exited 101, neither on an M07
  target: b14a, `adversarial_alias_collision::setup_applies_the_plan_with_the_conflict_and_leaves_the_users_lines`
  (M08's test, deterministic on Linux under the devbox umask 0002; the product refusal is correct per ADR-0007 §5.3
  step 1), and b07b, `integration_testkit_m03::faults_each_produce_the_intended_transport_failure` (M03's testkit test;
  failed once, passed on the r1 rerun). M08 fixes both tests at C4+. Batch b05 stopped at the stage cap (exit 7,
  nothing copied) and ran as b05a and b05b. The records import only the twelve batches that hold M07 targets, each at
  exit 0. The cross-host journey did not run at C3 (`blocked`: the devbox had 4.86 GiB free and `run-crosshost.sh`
  needs 5 GiB); no M07 row cites it.
- **The first C3 macOS bundle** (M08's `run-macos.sh` before the rerun) is C3's gate of record, as the gate plus a
  quiet rerun of its one failing step (the m03 harness self-test, 22 of 23, then 23 of 23). It is not a row source:
  the generator leaves no `verified` row on a platform with a failed required command, and no exception path was
  added (ruled 2026-11-30). The rerun above is the macOS row of record for M07's and M08's C3 records.
- **RC-3's row `e2-cli-m07`** ran `e2e_cli_m07` outside the harness without the fixture sshd, so
  `cli_standalone_access_and_stop` stopped on `SshdUnavailable`. It is a job-design gap (the orchestrator's), not a
  failure: the same test passed in the harness bundle, which is the Windows source of record. The generator does not
  read that row.
- **Binary digests** (`exit-e2349a2c/digests.txt`, 296 lines; the run's `artifact_digest` `c6fdf25f47eca92e…`; per
  platform: macOS `7532c36b…`, the devbox `91bceca3…`, Windows `327a4347…`): macOS's and the devbox's are the sha256 of
  the platform's lines in `digests.txt`, the devbox's from each imported batch's `build.txt`, recorded during the run.
  Windows's `327a4347…` is not: it is `import-windows-bundle.py`'s digest of the bundle's six files (`:308`), which
  `fill-run-facts.py` keeps because the configuration already held it; the bundle's `build.txt` gives `digests.txt` its
  157 Windows lines, whose sha256 is `6651f9758cd526e3…`. macOS's lines come from `exit-e2349a2c/macos/build.txt`,
  which is M08's `macos-r2run/digests.txt` verbatim (sha256 `7a310fe3264542c4…`): the check.sh `test` step's CLI
  `a438fb6c…`, a second CLI build during check.sh `c8724112…` (its step not identified, as M08 wrote it), and the
  iroh-feature pass `4b7a98d4…`. `fill-run-facts.py` reads a platform's digests from that file name; nothing in M08's
  checkout was hashed for these records. The macOS digests were read after the run from its checkout's build output and fingerprints, because
  `run-macos.sh` does not record them during the run (unlike the Windows `build.txt`). Recording them during the run is
  a post-1.0 harness item.
- **`started_at`:** `2026-11-30T18:24:21Z`, the earliest C3 run's start: job 80 (RC-3) baseline start, PC-local
  13:24:21, its zone (UTC−5) from the PC thread's UTC turn times (job 80's `baseline-start.txt`, an output of that job,
  not among the importer's six files). The macOS rerun started at about 20:23Z.
- **Product drift between C3 and the records' build commit:** none. `m07/exit` changes records, docs, the case index,
  its inventory and evidence tooling only (the post-C3 binary guard: no `crates/*/src/**`, `build.rs`, `Cargo.toml`,
  `Cargo.lock` or `fuzz/Cargo.lock`).

## 3. Independent review

One review and one scoped re-check per wave (ADR-0009 §2), archived in `tests/evidence/artifacts/review-m07/`:

| Wave | Review (reviewer): verdict | Blocking findings and where they were fixed | Re-check |
|---|---|---|---|
| Design | `review-m07-design/round1-codex.md` (Codex) | 14 findings, design revision 2 | `round2-recheck-codex.md` (Codex) |
| W0 | `w0.md` (Codex): FIX FIRST | M07-W0-R01 (a Settings change without informed confirmation), R02; fixed in W1 | in `w1.md` |
| W1 | `w1.md` (Codex): FIX FIRST | M07-W1-R01 (a resize could invalidate the visible confirmation); W1.1 | in `w2.md` |
| W1.1, W2 | `w2.md` (Gemini): FIX FIRST | M07-W2-R01 (a round-trip resize before redraw); W2.1 | `w2-recheck.md` (Gemini): CLOSED |
| W3 | `w3.md` (Codex): MERGE | none | — |
| W4 | `w4.md` (Codex): MERGE | none | — |
| W5 | `w5.md` (Codex): MERGE | none; four non-blocking findings fixed in W6 | `w6-recheck.md` (Opus): CLOSED |
| W7 | `w7.md` (Opus): MERGE | none | — |
| W8 | `w8.md` (Opus): MERGE | none | — |
| W9 | `w9.md` (Opus): MERGE WITH FIXES | none | — |
| W10 | `w10-a.md`, `w10-b.md`, `w10-c.md` (Cursor grok-4.7, three scopes): 0 blocking | A33H finding 1 (M08's container rehearsal) was blocking, fixed in `5968ab20` with a revert proof; the job 77 overflow, fixed in `0d9017a2` with Windows revert proof (job 78) | `w10-recheck.md` (grok-4.7): 0 blocking; W10R-01, R04, R05 fixed in `523e6478`, R02 and R03 in `dbd7c52f` (`w10-README.md`) |
| The exit (`m07/exit`, `acdc26d8`) | none (the exit adds records, docs and three tests; ADR-0009 §2's one re-check covers it) | — | `exit-recheck.md` (Cursor grok-4.7, xhigh), at `d7379f8c`: 0 blocking, 4 non-blocking, 2 nits; it reproduced the eight records byte for byte and confirmed part 10 against its cited decisions. All six fixed in `bc179ed3` (part 11), as the orchestrator ruled: M07X-01 the Windows digest's description; M07X-02 two `emitters.md` rows narrowed to what each test asserts; M07X-03 A19 gains `no_internal_resolution_traverses` and `cli_exits_2_not_1` (249/249/231, statuses unchanged); M07X-04 m07-plan §6.1's dated note; M07X-05 `:3463-3464`; M07X-06 A27 declares linux. No second re-check (ADR-0009 §2) |

## 4. Blocked on owner inputs

Each row names its input:
- **B14 and B7** (one person unfamiliar with Heimdall; the baseline worksheet): A30's participant session. It runs
  inside M09-T01's normal-week study (m07-plan §6.1).
- **B3, a disposable second macOS account:** A19's macOS foreign-owner endpoint row (another account's control socket
  refused by the client's owner check; ADR-0013 §1.2). No earlier record held it, so it is A19's own row. What exists
  is non-native: `integration_ipc_unix` `foreign_owned_socket_is_never_probed_or_unlinked` runs the client's socket and
  directory rules with injected foreign owners. That is information, not closure.
- **Carried rows, cited, not duplicated** (m07-plan §6.1; open in their own records):
  - **B5,** an operator at the Windows console: A27's Windows console row, `m02-a27-child-integrity.json`.
  - **B2,** the disposable second Windows account: the Windows foreign-owner endpoint rows,
    `m01-a29-local-hostile-input.json`, `m05-a29-hostile-input.json` and `m08-a29-hostile-input.json`.
  - **B8,** owner authorization for Docker or a disposable local user on the devbox: the devbox cross-user row,
    `m04-a15-containers-bastion.json`.

## 5. Limitations and residuals

- **The revocation ending** is the wire's: the terminal `client` event with `kind: revoked`, then the goodbye with
  `CAPABILITY_UNAVAILABLE`, tested over the paired session. A CLI follow over a paired session exiting 4 is from code
  reading at C1, not tested (ADR-0013 §4 and §5.2 notes of 2026-11-30); a local CLI follow has no revocation ending.
- **The runtime's own subscribe refusals** (a snapshot over its cap, a store failure) print through the same error path
  as the tested ones but have no e2e (`emitters.md`).
- **The narrowed `service stop` fallback** (ADR-0006 §13.7 item 8, 2026-11-30) is covered at unit level only.
- **Unix-only rows:** `integration_ipc_unix` and `e2e_wrapper_m07` run on macOS and the devbox only. On Windows the
  same A19 items are reached through the model and unit targets, the CLI e2e suites and `e2e_harness_m07`'s journeys.
- **Policy history:** inspect and the TUI list a policy's newest 32 revisions; the TUI pane does not say the list is cut
  (`docs/user/limitations.md`).
- **The devbox run as a whole is not green** (§2): two non-M07 tests failed there, and M08 fixes them at C4+.

## 6. Deferred and handed on

- **A32's Windows wrapper journey over the named pipe:** `deferred_with_decision` (the orchestrator, 2026-11-30). The
  test is not written; its D12 prerequisite landed in W10. The pipe transport runs natively through the wrapper's
  `test_control_endpoint` (job 77 at `4580311e`; RC-3 at C3).
- **A32's skew run against the M06 exit build:** `deferred_with_decision` (the orchestrator as contract owner,
  2026-11-30; m07-plan §6 A32 amended). No released earlier runtime exists, and ADR-0013 §8's skew rules first apply
  between 1.0.0 and its first successor, which is the first real skew run (post-1.0 list).
- **A32's LLM-harness metrics:** deferred to M09-T02 (plan §5).
- **Post-1.0 list** (the orchestrator's): the CLI revocation-ending test over a paired session; a Linux e2e for the
  narrowed `service stop` fallback; a bound on a policy view's `environments` list; the TUI saying a policy history is
  cut; recording the macOS binary digests during the run.

## 7. G08: the ratification proposal

ADR-0013 §1.2 ratifies revision 7, closes G08 and marks ADR-0013 accepted only if every **A19 and A32 native row**
is `verified` on macOS, the devbox and Windows. Its excused list, as amended at the M07 exit (2026-11-30, the
orchestrator under the owner's delegation, before ratification), names exactly these rows:
- rows blocked **solely** on B2, B3 or B8, the foreign-owner endpoint rows: A19's macOS row (B3, this index); the
  Windows rows (B2) and the devbox row (B8) cited in §4;
- A32's LLM-harness metrics (M09-T02);
- A32's Windows reference-wrapper journey over the named pipe (`deferred_with_decision`; `159c9c23`, `dbd7c52f`);
- A32's wrapper skew run against the M06 exit build (`deferred_with_decision`; `cc0a3ab7`).

**The proposal (the M07 integrator, to the orchestrator as contract owner): the condition holds, so ratify revision 7,
close G08 and mark ADR-0013 accepted.** From the written records:
- **A19:** `verified` on macOS (249 of 249), the devbox (249 of 249) and Windows (231; 20 excluded on that platform by
  the case index). Its only other row is the macOS foreign-owner endpoint, `blocked` solely on B3: excused.
- **A32:** `verified` on all three platforms (16, 16 and 10). Its other two rows, the Windows wrapper journey and the skew
  run, are `deferred_with_decision` and are the two rows the amended list names; the LLM metrics are M09-T02's:
  excused.
- **Each open row is on the amended list by name:** the blocked rows wait only on owner inputs (B2, B3, B8); the two
  deferred rows rest on the decisions the list cites. None is widened into a claim.
- **What ratification does not claim:** the rows in §4 and §6, which stay open in their records; the residuals in §5.

**Decision (the orchestrator as contract owner, under the owner's delegation, 2026-12-01): G08 is RATIFIED.** ADR-0013
is accepted, G08 is closed and revision 7 is final; ADR-0006's additive rule (§3.2) binds from here on. Grounds: the
condition above holds at C3 `e2349a2c`; the only open rows are the amended list's; the scoped re-check found 0 blocking.
The ratification does not change any record's status.

## 8. Next

- The orchestrator's verification and merge of `m07/exit` into `m08/rc` before the go/no-go.
- **The 1.0 go/no-go record** lists ADR-0013 §1.2's two added excusals (A32's Windows wrapper journey and its skew run).
- **Owner inputs** (§4): B3 (the macOS foreign-owner endpoint row), B14 and B7 (A30, inside M09-T01), and the carried
  B2, B5 and B8 rows.
- **The post-1.0 list** (§6).
