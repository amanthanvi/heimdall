# Progress

**Current milestone:** M08's release candidate 1.0.0-rc.2 is recorded (C6, 2026-12-20): tested commit T2 89ac7ffc, archives built from X+1 3d1f3426, the external index SHA256SUMS fe4341a5; the go/no-go decision is `preview-only` (ruling 125; docs/release/candidate-worksheet.md §16), and publication is not authorized; nothing is published and no tag exists. rc.1 (T 34bd8f06, X+1 9a1609ad) stays `no-go` as built (2026-12-16, ruling 78: WINT-R01), superseded by rc.2. The contract is at revision 7, final (G08 ratified 2026-12-01; ADR-0013 accepted). Exited, each decided by the orchestrator under the owner's delegation (ADR-0004): M01 2026-11-01 at b89743ae (docs/architecture/m01-exit.md); M02 2026-11-10 at e4f43f84 (docs/architecture/m02-exit.md); M03 2026-11-20 at E9 2b79aac1 (docs/architecture/m03-exit.md; its A03/P1 macOS lock row verified since by the E8 lock run of 2026-11-20/21; the claim update M03-F1 verified at 80304f12 and merged); M05 2026-11-20 at 85e67bfe (docs/architecture/m05-exit.md); M06 2026-11-24 at 0a5def03 (docs/architecture/m06-exit.md); M07 2026-12-01 at C3 e2349a2c (docs/architecture/m07-exit.md; A19's macOS row blocked on B3, A30 on B14 and B7); M04 decided 2026-11-25 at 50dbc86b (docs/architecture/m04-exit-draft.md, the path its records cite), with the A03 Mode B lock row blocked on its physical input. Every exited record is verified except rows blocked only on named owner inputs.
**Owner decisions:** delegated to the orchestrator on 2026-10-31 ("I trust your judgement on all of these and the rest of the decisions. Continue until all open items are done and the product is ready for release"). Recorded in ADR-0004: **G02 D1 = Rust + Ratatui**; G04 recipe B1 (ADR-0005); all other open items decided or blocked on a named physical input (below).

| Task | Status | Notes |
|---|---|---|
| M00-T01 current-state note | verified | `docs/current-state.md` |
| M00-T02 source pins + support matrix | verified | d096a64; recheck 5b2c0a3; fix2 + recheck2 3622c56; fix3 + fix4 with recheck3/recheck4 (2026-10-31, Codex: verified): every recheck2 minor closed, drift ledger `docs/sources/drift-2026-10-31.md` (26 claims unchanged, 4 qualifications: S17, S18, S29, S34; S34 reopens a G07 authority-boundary point). Owner items E6 and E8 |
| M00-T03 disposable SSH fixtures | verified | Committed in 2272e74. Rows 1–5 verified; native-platform rows blocked |
| M00-T04 G03 Windows/WSL | implemented_unverified | Committed in 8418dc9. Native Windows 11 and WSL2 runs since 2026-10-06 (36a8751): most records verified; the rest blocked or in progress on a second Windows/Linux account, a disposable distribution or host, or a console operator (`docs/research/g03-windows-wsl.md` §0) |
| M00-T04 G04 managed credentials | implemented_unverified | Committed in b44c312. Experiments verified (mechanism level). Recipe B1 pending. Lock probes blocked on owner |
| M00-T05 G02 language/TUI + ADR | verified | ADR-0002 revision 3 (re-scored, reviewed twice) and its 2026-10-31 recorded decision: Rust + Ratatui (ADR-0004 §1) |
| M00-T06 release contract etc. | implemented_unverified | Committed in 18bb8df |
| M01-T01..T06 deterministic core | verified (M01 exit 2026-11-01, b89743ae) | `docs/architecture/m01-exit.md`; records A06, A07, A17-local and A19 are verified. A08 and A29-local are blocked only on M04 native sleep/logout/reboot and the second Windows account. 8 independent code-review rounds; the last one says ship |
| M02-T00 design | verified (design gate closed 2026-11-01, 9c458501) | m02-plan.md and ADR-0007 rev 5; 4 independent design reviews, all findings ruled and applied |
| M02-T01..T06 existing-access vertical slice | verified (M02 exit 2026-11-10, e4f43f84) | `docs/architecture/m02-exit.md`; every record verified except rows blocked only on named owner inputs |
| M03-T01..T06 managed-certificate vertical slice | verified (M03 exit 2026-11-20, E9 2b79aac1) | `docs/architecture/m03-exit.md`; the A03/P1 macOS lock row verified by the E8 lock run of 2026-11-20/21 (9e8705e4; P1 verified, A03 blocked only on B1, B2, B3, B4, B11); the claim update M03-F1 verified at 80304f12 and merged into main |
| M04-T01..T06 platform realization | verified (M04 exit decided 2026-11-25, build 50dbc86b) | Design accepted (ADR-0010, m04-plan); joint wave 0 with M05 merged (1f72bb09). Waves 1 and 2 (U1 login entry, U2 Windows handle hygiene and the native endpoint, U3 WSL Mode A, U4 WSL Mode B with the bridge supervisor, U5 containers, U6 bastion routes and forwarding) merged into main 2026-11-20 as fb86fc97 (m04/w2 at MC5 f0186396) after the W1 and W2 Codex reviews and fix rounds and the MC3 scoped review (M04-MC3-R01 fixed at MC4 e0b2f0d0 with a revert proof; R02-R04 fixed). U7 (m04/u7): the remaining native rows and their harness (U7a), the M04 evidence harness (U7b), the exit commit 50dbc86b (main ce5b0dc2 merged; M04-F2, the fd-number race in heimdall-localenv's adopt_inherited_fd test, fixed there) and the exit records `tests/evidence/m04-*.json` (U7d; artifacts `tests/evidence/artifacts/m04/exit-50dbc86b/`; the exit record `docs/architecture/m04-exit-draft.md`, which keeps its draft name because the records cite that path): every platform row verified on macOS, the devbox, Windows and the PC's WSL rows (Mode B at 06784973, harness-only after 50dbc86b), each record blocked only on owner inputs (B1-B5, B8, B9, B11, B12); A27 and the honest-limits record verified. The orchestrator decided the exit on 2026-11-25 under the rule M01 to M03 used: the A03 Mode B lock row stays `blocked` on its physical input (the owner away so the PC idles 15 minutes, then the owner unlocks; a later records commit adds it), as M03 exited with its macOS lock row blocked. The claims update (ruling I-28, m04/claims): verified at 22365562 (`tests/evidence/m04-claims-i28.json`; the claim-reading reruns on macOS, the devbox and Windows at 22365562, artifacts `tests/evidence/artifacts/m04/claims-22365562/`, the superseded 212f290a runs beside them; the Codex review archived as `tests/evidence/artifacts/review-m04/claims.md`; the fix round checked by the orchestrator). No new claim entries; it fixes an over-claim, so the claim table's entries hold only for bindings with a native endpoint and a WSL Mode B, container or unclassified binding reads every claim-table field `unknown` with a reason entry (`withheld_reason: endpoint_kind_not_covered`), replayed and observed results included (ADR-0008 D12 item 2). Codex review of 212f290a: FIX FIRST; M04-CL-R01 (replay, with a revert proof), R02 (fail-closed classification) and R04 (an M03 reader decodes the reason) fixed, R03 a recorded Mode A limitation (ADR-0010 §2), R05 the follow-up M04-F4. M05's Q9 rows are closed by M04's A13 and A15 records (mapping in both exit records and the matrix) |
| M05-T01..T06 trusted work | verified (M05 exit 2026-11-20, build 85e67bfe) | `docs/architecture/m05-exit.md`; records `tests/evidence/m05-*.json` (A02, A04, A05, A16, A18, A28, A29 and the exit claims): every platform row verified on macOS, the devbox, Windows and, for A02 and A29, the WSL hook row; each record blocked only on B2, B7, B9 or B12, with M04's exit rows deferred_with_decision (Q9). Waves W1–W4 each had one Codex review and one scoped re-check (ADR-0009); the final candidate's review (959936c4) and re-check (056a1692) were FIX FIRST, fixed under ruling I-27 and checked by the orchestrator (84d7c44e). Follow-ups: M05-F1 (M07), M04-F2 |
| M06-T00 design (G06, G07) | verified (closed at the M06 exit, 2026-11-24) | ADR-0012 and m06-plan accepted at revision 3 (2026-11-20). Codex design review FIX FIRST → revision 2; Codex scoped re-check FIX FIRST → revision 3 under the orchestrator's rulings, checked by the orchestrator (ADR-0009: no third independent review); reviews archived in `tests/evidence/artifacts/review-m06-design/`. G06: Linux container mechanism rows verified; Windows W1 sampled loopback-only, record `blocked` (no event trace); W2–W4 need the owner at the console. G07: mechanism probes only, gate open on A24/A25/A07 runner rows. rustls 0.23.46 (iroh 1.4.2) has no advisory. Implementation starts after the M03 exit and the M04/M05 merges. ⟨2026-11-24⟩ Closed at the M06 exit: G06 closes as a recorded transport-specific preview, source build only (ADR-0015, accepted 2026-11-23), not as support; G07 closes on the exit records (A24, A25 and the A07 runner rows, g07 §1.1), with the rows that wait blocked on named owner inputs (`docs/architecture/m06-exit.md` §1, §4) |
| M06 W5 (source (b); the U7 exit journeys and native harness; the Windows controller of runners; local widening decisions; routes in the product; contract revision 6.5) | verified (closed at the M06 exit, 2026-11-24) | Branch `m06/w5`, merged into main as `f0ee5c87` (no-ff; tree equal to `932b153c`, which is `bc1a6414` merged with main `b157352e`). Commits: `25229f74` the wave; `cde5766b` W5.1, the independent review's fixes M06-W5-R01 to R05 (MERGE, one moderate and four lows; `tests/evidence/artifacts/review-m06/w5.md`), the management-key agent's short owner-only socket directory and its typed `mgmt_agent_*` reasons, and the cross-host harness fixes; `b15b67ec` W5.2, the six typed `ssh_*` reasons for an unreached runner and the bootstrap ssh stderr capture; `9946cd33` W5.3, the Windows `ProgramData` guard (Win32-OpenSSH exits 255 with empty stderr when it is missing); `7605623b` W5.4, the WSL helper's child environment carries `ProgramData`, and the audit of every Windows child environment; `5bd0bdbe` W5.5, the scoped re-check's findings RC01 to RC05 (NOT CLOSED on RC01: a paired owner's `policy remove` cleared another controller's delivered cutoff; fixed by ruling option (b), a delivered pause or cutoff stays in force until an approved lift names it; the orchestrator read the RC01 diff, which is not an independent check; `tests/evidence/artifacts/review-m06/w5-recheck.md`); `2305a46c` and `bc1a6414` the inventory digest at each candidate. Windows PC jobs: 37 at `25229f74` PASS (3436 passed, 0 failed; reparse points 6 of 6 refused; pipe-agent markers; `e2e_exit_m05` 8 of 8); 38 at `25229f74` exit 1 and not a clean run (the clone checked out CRLF files, a defect in the PC steps, fixed before job 42); 39 at `25229f74` both revert recipes bite; 42 at `25229f74` FAIL, a real Windows defect (the Windows controller's bootstrap ssh failed before the prompt with `DESTINATION_UNREACHABLE` and no reason), which blocked the merge; 44 at `b15b67ec` (diagnosis) the preflight ssh exited 255 with empty stderr, traced to the missing `ProgramData`; 45 at `2305a46c` PASS (the Windows controller journey 10 of 10 natively; pipe agent 7 of 7; reparse 6 of 6 refused; the interop probe showed the WSL fill closes a defect a real user would hit; both revert recipes bite); 48 at `bc1a6414` PASS (journey self-test 32 passed, 0 failed; journey 10 of 10; the stderr capture redacted). macOS gates at `bc1a6414` through `heavy-gate.sh`: `check.sh` every step 0 (4106 passed, 0 failed, 203 ignored), `linux-xcheck --workspace` 0, umask-002 targets 1536 and 370 passed, 0 failed; cross-host Mac to devbox 31 of 31; targeted devbox batches 226 and 352 passed, 0 failed. Devbox at `2305a46c`: all 14 batches exit 0 (4063 passed, 0 failed). The merge with main, `932b153c`: `check.sh` alone every step 0 (4132 passed, 0 failed, 203 ignored: the 26 more are main's `stategen`); nothing else rerun, by ruling. Process diagnostics lapse: one worker listed processes with `pgrep -fl`, which prints raw command lines. It was local to this Mac and no secret was seen; the rule (PID, PPID, start time and executable name only) is repeated in every brief since. Open for the M06 exit, exit-blocking: the M06 launches (preflight, bootstrap, management session) fill `ProgramData` and related variables from the OS (ADR-0006 §18.9 item 13). Also open: `tests/native/m06/runs.json` and the A24, A25, A26, A07 runner and T06 records, and the Iroh release-scope decision. T06 on Windows `blocked` on B2 (a second Windows account). ⟨2026-11-24⟩ Closed at the M06 exit: the exit-blocking fill landed in `ca881f30` (the M06 launches fill `ProgramData` and related variables from the OS; the guard stays as the backstop) and C7 `978c2be4` (without the caller's `SystemDrive`; PC jobs 55 and 58); `tests/native/m06/runs.json` became the exit configuration `tests/evidence/artifacts/m06/exit-runs.json` and the A24, A25, A26, T06 and A07 runner records were written at `0a5def0357548cad7f5dbf55427607153a551722`; the Iroh release-scope decision is ADR-0015. See the M06-T01..T06 row |
| M06-T01..T06 environments and transport | verified (M06 exit 2026-11-24, build 0a5def0357548cad7f5dbf55427607153a551722) | `docs/architecture/m06-exit.md`; records `tests/evidence/m06-*.json` (A24, A25, A26, T06, the A07 runner rows and the exit claims): every platform row verified on macOS (`aa87c34c`), the devbox (`a10eec63`, the C9 targets at `842044c7`), the cross-host journey (`a10eec63`, 32 of 32 steps) and, where the claim has one, Windows (PC job 58 at `842044c7`: 140 binaries, 3494 passed, 0 failed, 44 ignored; the controller journey 10 of 10); each record blocked only on named owner inputs (B2, B3, B9, the lifecycle environment, an operator sshd drop-in, the n0-public authorization, the owner at the Windows console), with A26's container and NAT rows deferred_with_decision (ADR-0015; m06-plan §5). Per-platform run commits and their product drift are in the exit configuration (`run_commit`). Waves W0–W5 each had one independent review and one scoped re-check (ADR-0009); RC01's fix in W5 was read by the orchestrator only (E7). The exit series (C2, C4, C7/C8, C9) had one independent review, MERGE with five nonblocking findings (`tests/evidence/artifacts/review-m06/exit.md`): R05 fixed in C11, R01–R04 follow-ups M06-F5 to M06-F8. The macOS `~/.ssh` metadata change of three earlier runs was bisected to the two tests that forwarded an agent through the account's own sshd (OpenSSH ≥ 10.1 places its socket under the account's real `~/.ssh/agent`; transient) and fixed by C11's guard (tests only); the paused run of record left the digest unchanged. Open owner question: whether sshd cleans stale sockets in `~/.ssh/agent`. Follow-ups: M06-F3 (test configuration never wires a debug runtime to the account's `~/.ssh`), M06-F5 to M06-F8 (exit review; F7, the add-time Iroh route refusal, is a revision-7 change for U3). A07's disconnected-runner variant, deferred from M03, is closed by `m06-a07-runner-disconnected.json`; A17 beyond A17-local is M08 U1b's (ruling E3). Contract revision 6.x closed at 6.6; U0 takes `docs/architecture/m06-u0-handoff.md` |
| M07-T00 design (G08 final freeze plan) | verified (G08 ratified 2026-12-01 by the orchestrator under the owner's delegation; ADR-0013 accepted, revision 7 final) | m07-plan and ADR-0013 (proposed) at revision 3 (2026-11-21). Codex design review FIX FIRST (14 findings) → revision 2; Codex scoped re-check FIX FIRST (RC01–RC11) → revision 3 under the orchestrator's simplification rulings S1–S4 (whole-or-refused snapshots, no stubs, point lookups for internal resolution, an independent goal-directed H2), checked by the orchestrator (ADR-0009: no third independent review); reviews archived in `tests/evidence/artifacts/review-m07-design/`. Revision 7 stays provisional until the native A19/A32 rows pass; A30 blocked on B14 and B7. Debug probe record `m07-probe-tui-and-lists` (the first probe runs read the owner's SSH configuration read-only without `HEIMDALL_TEST_SSH_HOME`; discarded, recorded, and AGENTS.md amended). W0 (parallel-safe units) starts now; contract units wait for M06's contract |
| M07 W0 (U1 TUI, U2a wording and CLI journey, U4a skill, U5a wrapper core, U8a PowerShell hook) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w0`. macOS gates at the candidate: `check.sh` every step 0 (3503 passed, 0 failed, 200 ignored), `linux-xcheck --workspace` 0, umask-002 targets 1600 passed, 0 failed. Devbox and Windows runs, the independent review and the re-check are pending. No contract change (revision 7 waits for M06) |
| M07 W1 (W0 review fixes R01-R11, `status` answers, explained waits, harness H1 draft, adapter page, stop-menu guard, Windows test fixes) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w1`. The W0 independent review (FIX FIRST; `tests/evidence/artifacts/review-m07/w0.md`) is fixed here: R01 and R02 with revert proofs. macOS gates at the candidate: `check.sh` every step 0 (3522 passed, 0 failed, 200 ignored), `linux-xcheck --workspace` 0, umask-002 targets 1600 passed, 0 failed. Windows at W0 `e2e95c5a` failed two M07 test binaries (PowerShell 5.1 hook cases, the CLI journey); fixed in tests here, unverified on Windows. Devbox, Windows, the review and re-check pending. No contract change |
| M07 W1.1 (W1 review blocker M07-W1-R01, and R07) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w1`. The W1 review (FIX FIRST on one blocker; `tests/evidence/artifacts/review-m07/w1.md`): R01, a resize could bypass the current-frame guard, is fixed by comparing the terminal's size with the drawn frame's before a key batch acts, with a PTY regression and revert proof (0, 101, 0); R07 Windows test isolation and redaction. macOS gates: `check.sh` every step 0 (3526 passed, 0 failed, 200 ignored), `linux-xcheck --workspace` 0, umask-002 targets 1600 passed. Devbox, Windows and the narrow re-check pending. R02–R06 and R08 go to W2 |
| M07 W2 (U1c cancel and network probe behind the guard; the wrapper's Windows pipe transport; W1 review R02–R06, R08) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w2`, on W1.1. macOS gates: `check.sh` every step 0 (3533 passed, 0 failed, 200 ignored), `linux-xcheck --workspace` 0, umask-002 targets 1600 passed. Nothing of it has run on Windows (the pipe transport, PowerShell 5.1). Devbox, Windows, review and re-check pending. No contract change; ADR-0013 §8 gains the two pipe-name MUSTs at revision 7 |
| M07 W2.1 (W2 review blocker M07-W2-R01, and R02; the TUI PTY harness's unbounded read) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w2`. The W2 review (FIX FIRST on one blocker; `tests/evidence/artifacts/review-m07/w2.md`): R01, a resize that returns to the drawn size before the next frame bypassed the size comparison, is fixed by a resize generation (counted on SIGWINCH and on the Windows resize input, recorded before each draw), a bounded settle with the worker before a key batch acts, and a full repaint after any resize or refused batch; PTY regression for stop, Settings pause, operation cancel and the network probe with revert proof on the final code (0, 101, 0). R02: the skill lint truncates only `inspect <subject>` and `schema show <name>`. The TUI PTY harnesses' master is non-blocking (a drain thread could block in `read` and hang teardown; reproduced under load, with a stack sample). On a loaded machine a key batch at a drawn frame can be refused once more; tests retype only after a fresh refusal. macOS gates: `check.sh` every step 0 on the third run (3537 passed, 0 failed, 200 ignored); the first two runs each failed one unrelated timing test under load (`a29_cli_names_claiming_approval_change_nothing`, then `issuer::recheck4_cancelling_stop_must_not_signal_unverified_child`), not investigated further; `linux-xcheck --workspace` 0, umask-002 targets 1600 passed. Devbox, Windows and the narrow re-check pending. No contract change Closure (2026-11-22): the Gemini narrow re-check of W2-R01/R02 CLOSED (archived with W3 as `review-m07/w2-recheck.md`); native Windows job 25 at `8e5bb1d6` passed (114 binaries all exit 0, 2959 passed, 0 failed, 39 ignored; the PowerShell hook on 5.1 and 7; `e2e_cli_m07` 4/4; the Windows TUI walkthrough; the wrapper's three named-pipe tests ran and passed; canary 0, leak 0); devbox 6/6 targets; merged into main with W0–W2. |
| M07 W3 (the parts of U5b and U5h that today's build serves; refusal wording; the settle limit; W2.1 re-check archived) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w3`, on W2.1 and main. `tests/e2e/wrapper_m07.rs` (9 tests) drives the Python reference wrapper against the real runtime with an explicit endpoint; `examples/harnesses/goal-loop/` is harness H2 (a goal, typed states, one transition table); `tests/e2e/harness_m07.rs` runs H1 and H2 through the seven §5a tasks on two fixture worlds. Both journeys are Unix-only: native Windows is `blocked` on fixture plumbing (a Python on the PC, Windows launch environments, the sshd fixture; the wrapper also on D12 in U3), planned for W4. Not covered through the real binary: a live trim or lag gap, an oversized event, paired-client revocation, `OUTCOME_UNKNOWN` in a harness. Held for U0/U3/U4b: pages, `schema show primitives`, verified-hello discovery, the M06-exit-build skew run. Open for U0: ADR-0013 §13 U0-Q1 and U0-Q2. Follow-up M07-F1 filed for M08. The refusal now reads "screen changed: not sent; answer again". The W2.1 re-check (CLOSED) is archived as `tests/evidence/artifacts/review-m07/w2-recheck.md`. macOS gates: `check.sh` every step 0 (3549 passed, 0 failed, 200 ignored), `linux-xcheck --workspace` 0 and umask-002 targets 1600 passed (both before the last, Python-only H2 change). Devbox, Windows and the review pending. No contract change |
| M07 W4 (W3 review fixes M07-W3-R01 to R03; Windows cases for the harness journey; fixture key stores in every M07 launcher) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w4`, on W3 and main with M06 wave 4. The W3 review (MERGE, three nonblocking findings; `tests/evidence/artifacts/review-m07/w3.md`) is fixed here: R01, both harnesses release every binding they hold and each journey ends with zero active bindings; R02, each journey proves a login through the binding's own signing endpoint, with revert proofs (0, 101, 0); R03, H2 checks the exit class with the envelope. `failed(OUTCOME_UNKNOWN)` carries the operation ID. `tests/e2e/harness_m07.rs` gains Windows cases for tasks 1–4 and 7 (the approval typed through ConPTY), `implemented_unverified` until a native run; tasks 5 and 6 and the wrapper journey stay Unix-only (a Windows child-login fixture, H2's `spawned` record, D12 in U3). Every M07 launcher sets `HEIMDALL_TEST_MGMT_STORE` and `HEIMDALL_TEST_IROH_KEY_STORE` to scratch paths. macOS gates through `heavy-gate.sh`: `check.sh` 3958 passed, 0 failed, 200 ignored, every step 0 except `audit` (exit 3: cargo-audit 0.22.1 was not installed in this worktree), which exited 0 run on its own with the pinned tool; `linux-xcheck --workspace` 0; umask-002 targets 1774 passed, 0 failed. Two earlier runs before the merge of main failed only the two tests M06 wave 4 fixes (`recheck4`, `a29`). Devbox at `aca66152`: all eight M07 targets exit 0. The W4 review (Codex) is MERGE with W3-R01 to R03 closed. Windows: PC job 28 at `aca66152` failed both Windows cases of `e2e_harness_m07` (H2 read `SystemRoot` by exact key from an upper-cased environment); fixed in W4.1 `62433469`, where PC job 29 passed (132 binaries, 3303 passed, 0 failed, 39 ignored; `e2e_harness_m07` 4 of 4; the ten A32 records of tasks 1–4 and 7 for H1 and H2 all succeeded; canary 0, leak 0). Job 28 is the Windows revert proof. The harness journey's Windows cases for tasks 1–4 and 7 are observed passing natively; tasks 5 and 6 and the wrapper journey stay `blocked` on Windows as stated. Merged into main as `2785d6ea`. No contract change |
| M07 W5 (the U0 handoff list; W4 review finding M07-W4-R01; H2 continues past a refused release) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w5`, on W4.1 (`62433469`). `docs/architecture/m07-u0-handoff.md` lists ADR-0013's deltas by unit, M08's deltas that touch M07's consumers and seven questions for U0. The W4 review (MERGE; W3-R01 to R03 closed; `tests/evidence/artifacts/review-m07/w4.md`): its finding M07-W4-R01 is fixed, the design probe sets `HEIMDALL_TEST_SECRET_STORE=scratch` and checks all three store overrides before every launch. H2 records a release Heimdall refuses, releases the rest and still exits 1 (covered by its stub only: no real-binary run refuses a release). By four further rulings: a release answered `OUTCOME_UNKNOWN` is recorded apart and never sent again while unknown (a later stop or the close observes it first); a release in the wrong exit class is recorded with `inconsistent: true` and the stop goes on; the summary's `release_attempts` is keyed by binding; all stub-covered only. W5.2, by further ruling: an `active` binding alone is not evidence that a release never ran (H2 sends nothing, reports `still_unknown`, exits 1; a new release follows only an observed operation that says the first did not happen), and a binding missing from the list is `not_listed`, never `released`. The handoff list gains U0-Q7 (`access release` takes no request ID). W4.1 itself (`62433469`): H2 reads its environment without regard to case on Windows, the defect PC job 28 found (`SystemRoot`), with a revert proof on macOS; native Windows verification is PC job 29. macOS gate through `heavy-gate.sh`: `check.sh` every step 0 (3958 passed, 0 failed, 200 ignored). `linux-xcheck` and the umask-002 targets not rerun (Python and docs only since W4). Devbox at `606517d2`: `e2e_harness_m07`, `e2e_wrapper_m07` and `e2e_cli_m07` exit 0. At the W5.2 tree: `check.sh` through `heavy-gate.sh` every step 0 (3958 passed, 0 failed, 200 ignored), and the same three targets exit 0 on the devbox. Nothing of W5 itself has run on Windows. The independent review (Codex) of `2785d6ea..5c9ebb95` is MERGE with four nonblocking findings, M07-W5-R01 to R04, carried to W6 (`tests/evidence/artifacts/review-m07/w5.md`). Windows: PC job 30 at `5c9ebb95` passed (132 binaries, 3303 passed, 0 failed, 39 ignored; `e2e_harness_m07` 4 of 4 with all ten A32 records succeeding; goal-loop 73 run, 68 passed, 5 skipped; wrapper 29 and cli 13 exit 0; canary 0, leak 0). On Windows the three goal-loop tests that start H2 as a whole process against the stub are skipped (the stub is started through its interpreter line), two of them new in W5: the release rules ran there at the planner and table level only, and the whole-process checks (the exit code and summary after a refused or an uncertain release) ran on macOS and the devbox. Every release path added in W5 is covered by H2's stub only. Merged into main as `fae3c753`. No contract change |
| M07 W6 (W5 review findings M07-W5-R01 to R04) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w6`, on main `fae3c753`. R01: a release that times out or comes back unreadable is remembered as uncertain and observed before any other release of that binding, and every held binding gets its bounded attempt; R02: an operation view is read by its typed state, so a running operation is never recorded as a release; both with revert proofs (0, 1, 0) from the reviewer's reproductions. R03: every published code has its exit class checked. R04: two sentences of the U0 handoff list corrected. Covered by H2's stub only: no real-binary run produces these answers. Five goal-loop tests are POSIX-only, because the stub is started through its interpreter line, so they do not run on Windows: `test_main_prints_one_summary_and_reports_failure_by_exit_code`, `test_main_exits_1_when_a_release_was_refused_and_names_it`, `test_main_exits_1_after_an_uncertain_release_and_lists_its_attempts_by_binding`, and, new here, `test_main_exits_1_when_no_call_about_a_release_was_answered_and_names_every_binding` and `test_main_exits_1_after_a_request_with_no_answer_and_names_it` (five in all). By ruling in the same wave: an `access ensure` or `run` that got no answer is remembered, never resent, observed by a later stop or the close, and any binding it shows is released (revert proof 0, 1, 0; stub only). W6.3, by ruling: those two neighbouring cases (an answered `OUTCOME_UNKNOWN` that ends `unresolved`, an `ACCEPTED` whose later observation times out) are remembered the same way (one revert proof for the pair, 0, 1, 0); H2 releases a binding found for a request only when it can attribute it (work, profile, created after the request; none or several: nothing released, exit 1); a binding named in the wrong exit class is held and released. Still open, outside the ruling: an `OUTCOME_UNKNOWN` whose `next` names no operation, a wait with no answer while reconciling or pending approval, an observation inside a goal in the wrong exit class, and an operation whose own code is `OUTCOME_UNKNOWN`. macOS gate (through `heavy-gate.sh`, detached, on W6 merged with main `ec985922`): `check.sh` every step 0 (3983 passed, 0 failed, 200 ignored). The run before it failed only M04's `macos::login_entry_install_remove_round_trip` at its "booted out" assertion right after `launchctl bootout`, under load (0.55 s against 0.09 s; eight reruns of that target passed; no launchd job left). At W6.3: `check.sh` through `heavy-gate.sh`, detached, every step 0 (3983 passed, 0 failed, 200 ignored). Devbox at `e924b244` (after a first attempt failed on a full disk, before any test ran): `e2e_harness_m07`, `e2e_wrapper_m07` and `e2e_cli_m07` exit 0, leak scan 0. The scoped re-check (Opus) of `6416aeb4..e924b244` is CLOSED (merge): W5-R01 to R04, the no-answer request ruling, `OUTCOME_UNKNOWN` ending `unresolved` and attribution closed; `ACCEPTED` whose wait times out partly closed (closed when the CLI wait gives no answer, not when Heimdall's own wait times out); new nonblocking findings M07-W6-R01 to R03 carried to W7 with the four known-open cases (`tests/evidence/artifacts/review-m07/w6-recheck.md`). Windows: PC job 41 at `e924b244` passed (134 binaries, 3328 passed, 0 failed, 39 ignored; `e2e_harness_m07` 4 of 4 with all ten A32 records succeeding; goal-loop 94 run, 7 skipped, five of them the POSIX-only tests above; wrapper 29, cli 13 exit 0; canary 0, leak 0). Merged into main as `7fe1d308`. No contract change |
| M07 W7 (W6 re-check findings M07-W6-R01 to R03 and the open no-answer cases in H2; A32 tasks 5 and 6 on Windows; the Windows pseudoconsole rows M02 deferred; the debug pinned-client redirect) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w7`, on main `7fe1d308`. **W7a:** nothing uncertain is a success (R03: the run exits 1 while any request or release is uncertain; an expected `OUTCOME_UNKNOWN` is never a success), an answered request whose operation is still open when its goal stops is remembered for the close (R01, the `ACCEPTED` remainder and the four known-open cases), several remembered requests for one work and profile are observed together and each binding credited once (R02); revert proofs for R03 and R01 (0, 1, 0 each); stub-covered only. H1 and H2 run A32 tasks 5 and 6 on Windows with the in-box `ssh.exe` as the `run` child (`-F <scratch>` and the isolated options on its own command line); the login through the binding's signing endpoint stays proven on Unix only (accepted by ruling, 2026-11-23, as a held row, not a gap closed): on Windows nothing between `run` and `ssh.exe` can check that `SSH_AUTH_SOCK` names the disposable agent, so the isolated set uses `IdentityAgent=none` there. The Windows journey records this in its A32 composition record as a held item (`WINDOWS_HELD`), and the M07 case index (`tests/native/m07/case-index.json`, A32's blocked rows) carries it. The abandoned approval handoff is remembered too (accepted). The five whole-run goal-loop tests run on Windows through H2's internal `run()`; the only goal-loop test still POSIX-only is `test_a_redirected_home_prevents_every_launch_and_spelling_is_kept` (fixture symlinks). Run on Windows in PC jobs 46 and 49 (below). W7a gate (macOS, through `heavy-gate.sh`, detached): `check.sh` 3983 passed, 0 failed, 200 ignored, every step 0 except `native-harness-selftest`, which failed one M03 lock-harness timing case under load (`lock_harness_refuses_without_idle_15_min`); M03's self-test passed eight times running alone, and W7a touches no harness or tool file. **W7b:** the four Windows pseudoconsole rows M02 deferred to M04 (ADR-0007 §12.47 item 3, §12.49 items 2 and 4) get Windows ConPTY tests on `TerminalCommand`: `e2e_tui_m02::console::search_never_probes` and `e2e_tui_m02::console::config_commands_authorization_requires_typed_yes` (A21; a probe is detected by a `Match exec` hook log, and a forced probe turns both red), `e2e_cli_m02::json::console::uninstall_with_incomplete_rollback_typed_yes_purge_is_refused` (T06, exit 6), and, through the new debug-only pinned-client redirect `HEIMDALL_TEST_PINNED_CLIENT` (only the program path changes; release builds refuse it with exit 2, probed by `release-gate.sh` including through `connect`; the testkit wrapper `hm-pinned-ssh` adds `-F` and the known-hosts and control options and starts the real in-box `ssh.exe`, and refuses without the scratch configuration), `e2e_cli_m02::ssh::console::a01_personal_profile_without_repository` (A01) and `e2e_run_m02::a11::console::a11_interactive_connect_succeeds_after_provider_approval` (A11). ADR-0007 §12.52 records the variable. These are the pseudoconsole rows only: A01's and A35's ordinary-ssh rows on a real `%USERPROFILE%\.ssh\config` stay blocked on B2. All five passed natively in PC job 46 (`b2b3960a`) and again in job 49 (`e3f6858b`); the deferred rows stay in the M02 case index until the post-merge records remove them, citing job 49. **W7.1 (safety, by ruling):** before starting the in-box client, `hm-pinned-ssh` runs it with `-G` (same `-F`, options and destination) and refuses unless the effective configuration has `identitiesonly yes`, an `identityagent` that is `none`, inside the scratch root or a fixture pipe `\\.\pipe\heimdall-hmtest-<name>`, and every identity and known-hosts file inside the scratch root; it then passes the checked `IdentityAgent` explicitly, so the client never falls back to the system agent pipe or the account's default keys. A passed check prints `hm-pinned-ssh: checked: identity agent <kind>`, which the A01 and A11 Windows tests now assert; nine new selftests (a stub stands in for `-G`). The in-box client's `-G` output (`OpenSSH_for_Windows_9.5p2`) was observed in jobs 46 and 49: A01 and A11 asserted `checked: identity agent fixture pipe`, all `pinned_ssh` tests passed, and job 49 showed 0 other keys offered. **W7.2 (from PC job 46):** the goal-loop test `test_a_windows_launch_is_read_by_its_spawned_record` no longer depends on the host's own System32 (it failed on the PC, where the in-box client is a file; its refusal case now uses a system directory that exists on no host, shown failing before and passing after on a host where the client exists, emulated on macOS); the Windows A01 and A11 tests also assert that no key other than the fixture's was offered (the fixture sshd's `Failed publickey` lines during the connect, printed as `other keys offered: 0`); the wrapper's selftest prints `hm-pinned-ssh.exe sha256: <hex>` for the build facts. The `a32 note: H2 held 2 binding(s) for one piece of work when task 6 began` (macOS and Windows alike) is expected: task 5 is a request of its own, so the build makes a second binding for the same work on the one grant (ADR-0011 §10 item 12, I-1), and task 6 releases both. **W7.3 (the W7 review, MERGE with six nonblocking findings; `tests/evidence/artifacts/review-m07/w7.md` at the post-merge records):** R01, the wrapper's guard also refuses a hop (an effective `proxyjump` or `proxycommand` other than `none`, and `-J` or a `ProxyJump`/`ProxyCommand` option in the caller's arguments, the sidecar's options or its trailing words) and a `localcommand` unless `permitlocalcommand` is `no` (the integrator's addition, same hazard class), revert check 0, 101, 0; it also refuses an option-like trailing word and a caller's own `-F` (the integrator's addition: ssh reads options after the destination and uses the last `-F`). R02, `e2e_harness_m07` asserts as data, on every platform, that every Windows goal starting the in-box `ssh.exe` carries `-F` inside the scratch root, `IdentityAgent=none`, `IdentitiesOnly=yes` and scratch known-hosts files; both harness READMEs say the caller's goal decides a `run` child's ssh profile. R06, forbidden option names are trimmed, unquoted and lowercased before the check; the release-gate marker probe is dropped (it could not reach a launch without a release runtime that would read the account's SSH configuration; the exit-2 refusal is the oracle). **Stated limits, carried to the next wave:** R03, on Windows H2 ends `heimdall.exe`, not the `run` child, so a child that ignores end-of-input outlives H2 (also in `WINDOWS_HELD`); R04, newest-first crediting can settle the wrong one of two silent requests for one work and profile, and the run still exits 1. W7.3 gate on W7 merged with main `f0ee5c87` (macOS, through `heavy-gate.sh`, detached): `check.sh` every step 0 (4153 passed, 0 failed, 203 ignored), `e2e_harness_m07` 4 passed and `e2e_wrapper_m07` 9 passed on the merged tree; `release-gate.sh` 45 probes, 0 failed. W7b gates (macOS, through `heavy-gate.sh`, detached, on W7a and W7b together): `check.sh` every step 0 (3987 passed, 0 failed, 200 ignored), `linux-xcheck --workspace` 0, umask-002 targets 1777 passed, 0 failed; devbox: `e2e_harness_m07`, `e2e_wrapper_m07`, `e2e_cli_m07`, `e2e_cli_m02`, `e2e_run_m02` and `e2e_tui_m02` exit 0. **Windows:** PC job 46 (`b2b3960a`) ran every named row (all ok) and one goal-loop test failed (fixed in W7.2); job 49 (`e3f6858b`) passed (3345 passed, 0 failed; goal-loop 101; A01 and A11 0 other keys offered); job 50 (`eb393d9b`) passed but for one wrapper selftest whose accepted case had no `SystemRoot` (fixed in W7.4); job 51 (`975780eb`) ran `pinned_ssh` 17 of 17. The five pseudoconsole rows M02 deferred are closed and removed from the M02 case index (ADR-0007 §12.52). The independent review (Opus) of `dd0c58fa..e3f6858b` is MERGE (`tests/evidence/artifacts/review-m07/w7.md`). Merged into main as `3739b0e0`. No contract change |
| M07 W8 (the W7 review's carried findings R03 and R04 in H2; a wait refused for now; harness observation lines; the routed-row design note; the M07 case index groundwork) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w8`, on main `88443a95`. **W8a:** on Windows H2 ends the `run` child Heimdall spawned, not only `heimdall.exe`: it opens the PID the `spawned` record names as a handle of its own when it reads the record and holds it only if its parent is the `heimdall.exe` H2 started, it was created no earlier than that process and it runs the goal's program; a job object was not used because `heimdall run` may start the runtime on demand without breakaway, and a kill-on-close job would end it; PID, handle and identity (parent, creation time, image) is the ruling's primary option, so no job object is needed (R03; revert check 0, 1, 0 through a POSIX stand-in; the Windows checks `PlannerTests.test_windows_the_child_heimdall_spawned_is_ended_by_its_own_handle` and the A32 task-6 assertion passed in PC job 52). A binding an older remembered request could also have made is released and credited to neither, both stay `still_unknown` and the run exits 1 (R04; revert check 0, 1, 0). A wait refused for now with a retryable class-5 code ends the goal by a row that names the request (revert check 0, 1, 0). Stub-covered except as stated. **Harness:** `run-windows-local.ps1` records two observation lines (the `hm-pinned-ssh.exe` digest in `build.txt`; `other-keys-offered-a01`/`-a11` facts in `host.txt`); no pass/fail rule reads them; its selftest passed on macOS (52). **Design note:** a routed Windows row through the pinned-client redirect (m07-plan U7); built only if a release claim needs it, a stated limit until then. W8a gate (macOS, through `heavy-gate.sh`, detached): `check.sh` every step 0 (4153 passed, 0 failed, 203 ignored). **W8c (two rulings):** R04 fails closed (when one read of the binding list cannot tell which remembered request made a binding, it credits no request: the shared binding is released, every request of that read stays `still_unknown`, and a held shared binding stays counted in later reads so a later stop or the close never credits it); an answer to `access ensure` or `run` whose code has no row in its state (an unknown code, `UNSUPPORTED_CLIENT`, fields no row takes) now leaves the request remembered and observed by the close, as well as failing the goal with one call and exit 1 as before. Revert checks 0, 1, 0 for both; W8c gate: `check.sh` every step 0 (4153 passed, 0 failed, 203 ignored). Windows: PC job 52 at `44da298d` (W8a, W8b) passed: 3484 passed, 0 failed, 45 ignored; goal-loop 107 with `test_windows_the_child_heimdall_spawned_is_ended_by_its_own_handle` ok; Python 64-bit; `e2e_harness_m07` 5 of 5; `pinned_ssh` 17 of 17; A01 and A11 ok; the observation lines in `build.txt` and `host.txt`. W8c has not run on Windows. **W8d (ruling):** a candidate binding no request was credited with is left active (it may not be H2's) but never silent: the run summary's `left_active` names it, `unattributed binding left active: <binding_id> (candidates: <request ids>)`, and the run exits 1; asserted in the A15 case. **W8e (the W8 review, MERGE with six nonblocking findings; `tests/evidence/artifacts/review-m07/w8.md` at the post-merge records):** R01, a binding a read found a remembered request could have made stays that request's in every later read whether or not the list still names it active, so a request an earlier read could not credit is never credited later and the binding is named in `left_active` (revert check: the new test fails against the previous harness); R02, a still-uncertain request of the same work and profile that named an operation counts in the list read, so it can make the read ambiguous, and is never credited from the list; R03, an `ACCEPTED`, `APPROVAL_REQUIRED` or `ACCESS_READY` answer with a typed field present but invalid fails closed (the request remembered, observed at the close, exit 1), which closes the carried invalid-`binding_id` item; R04, three regression tests, each turning the suite red under the reviewer's matching mutation (`no-not-ended-exit`, `no-refused-require`, `no-launch-end`); R05, the Windows child test is recorded as passed in job 52; R06, the case index's two rows held by ruling are `deferred_with_decision`, and a misplaced comment in `run-windows-local.ps1` is moved back. **W8f (ruling, "once ambiguous, never credited"):** a binding any read found two or more requests could have made stays ambiguous for good (`disputed`), even after one of those requests settles through its operation: a later read that lists it again credits no request, holds and releases it (it is one of H2's own requests' either way), and the request stays `still_unknown` (revert check: the new test fails against the previous harness; goal-loop 114 tests on Python 3.15 and 3.9; `e2e_harness_m07` 4 passed). W8e gate on W8 merged with main `b14c210b` (macOS, through `heavy-gate.sh`, detached): `check.sh` every step 0 (4157 passed, 0 failed, 203 ignored); goal-loop 113 tests on Python 3.15 and 3.9; `e2e_harness_m07` 4 passed. **Carried to the next wave:** the TUI standalone ConPTY variant. **W8b (groundwork):** `tests/native/m07/case-index.json` maps the M07 rows that exist today (A20, A27's M07 rows, A32, CLI and TUI standalone) to their targets and tests per platform, in the M02 format, with the held items as blocked rows (the wrapper's Windows journey on D12; task 5's endpoint login on Windows by ruling; the TUI standalone ConPTY variant, not written yet). No generator reads it yet: U9 adds `m07-evidence.py` and the records. **Windows:** PC job 52 (`44da298d`, W8a and W8b) passed: 3484 passed, 0 failed; the Windows child test and the A32 task-6 child assertion ok; Python 64-bit; the observation lines recorded. PC job 54 (`1b54b8bc`, the candidate, W8a to W8f) passed: 3488 passed, 0 failed, 45 ignored; goal-loop 114 with the Windows child test ok; `e2e_harness_m07` 5 of 5; `pinned_ssh` 17 of 17; A01 and A11 0 other keys offered; canary 0, leak 0. The independent review (Opus) is MERGE (`tests/evidence/artifacts/review-m07/w8.md`); W8e fixed its six findings and W8f applied the ruling that followed. Merged into main as `e9bdb96c`. **Carried:** the TUI standalone ConPTY variant. No contract change |
| M07 W9 (the TUI standalone ConPTY variant; U9 groundwork; U7 without D11 at M06's exit) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w9`, on main `e9bdb96c`. **W9a:** `e2e_tui_m07` `windows_console::windows_tui_standalone_access_and_stop`, the TUI standalone row on a Windows pseudoconsole through `TerminalCommand`: the destination opened from Destinations, profile `dev` stopped from the stop menu (`stop profile dev: OK`, every `dev` policy paused), the terminal restored. Its connect step (`c`) is left out: the TUI's connect starts the pinned in-box `ssh.exe` and does not read the debug redirect `HEIMDALL_TEST_PINNED_CLIENT` (only `heimdall connect` does), so on a host it would read the account's real SSH configuration and agent; that step was `blocked` until W9d. Run on Windows in PC job 56. **W9b (a live TUI reader defect from U0's D1 survey):** the TUI read an identity's `noninteractive` as a boolean, but the runtime sends the eligibility object (`{"eligible": false, "reason": "interaction_unknown"}`, observed from the real binary's `inspect identities` in a scratch home with a per-run fixture key), so the TUI always showed it as unknown; the reader now takes `noninteractive.eligible` (the emitter is unchanged), with a test built from the contract type that fails on the old reader (exit 101) and passes on the fix. Gate for W9a and W9b together (macOS, through `heavy-gate.sh`, detached): `check.sh` every step 0 (4158 passed, 0 failed, 203 ignored). **W9d (ruling, the TUI redirect follow-up):** the TUI's connect honours the debug pinned-client redirect `HEIMDALL_TEST_PINNED_CLIENT` exactly as `heimdall connect` does (only the program path changes; debug builds only). The TUI now reads the launch variables before any other check, so a release `heimdall tui` with no terminal refuses each with exit 2 and the refusal text and never starts; `release-gate.sh` gains a `tui (no terminal)` probe for every launch variable (52 probes, 0 failed). `hm-pinned-ssh` records its caller's words and the options it adds, one JSON line per start, to a scratch file a test names (never keys or environment values). The Windows TUI standalone test gains its connect step: `c` on the drawn frame, the handoff ends `exited with status 0`, the record shows only the alias, the wrapper's `checked: identity agent fixture pipe` with no refusal, one login with the per-run key and `other keys offered: 0`; the case index's connect-step row is removed. Run on Windows in PC job 56. W9d gate (macOS, through `heavy-gate.sh`, detached): `check.sh` every step 0 (4160 passed, 0 failed, 203 ignored). **W9c (U9 groundwork, no records):** `tests/native/m07/m07-evidence.py` (M06's generator with the M07 constants, so every M02 rule applies; a row the case index carries itself must name its reason or decision, and A30 is always blocked on B14 and B7, also in any exit claim), `refresh-inventory.sh` and `required-inventory.json` from today's sources, an empty `runs.json`, and a self-test over synthetic logs (6 passed) counted in `native-harness-selftest.sh`. The case index's gaps it found are closed (A27-M07's Windows list no longer names a Unix-only hook test; three Unix-only tests have platform-only rationales; A20's and the TUI standalone row's Windows tests are named by pattern so the Windows scan resolves them). Nothing is written to `tests/evidence/`. W9c gate (macOS, through `heavy-gate.sh`, detached): `check.sh` every step 0 (4160 passed, 0 failed, 203 ignored), `native-harness-selftest` included. **W9e (ruling, task 5's endpoint login proven, not excused):** `hm-pinned-ssh` uses an `SSH_AUTH_SOCK` only when the sidecar declares that exact `\\.\pipe\heimdall-<token>-<kind>` name (never `-control` or `-issuer`) with the runtime's PID and start time, the variable equals it byte for byte, and the pipe's server (`GetNamedPipeServerProcessId`, new test-only `unsafe` in the inventoried `testkit/src/win.rs`) is that process with that creation time; it then passes the pipe as `IdentityAgent` and `ssh -G` must report it. Every other spelling, the system pipe included, stays refused. On Windows, A32 task 5's `run` child is now a scratch wrapper logging in through the binding's own endpoint (`a32 endpoint login <harness>-child: logins 1, other keys offered: 0`), and the driver makes the isolated in-box login itself after each harness (`a32 isolated login <harness>-child: logins 1`); the endpoint item leaves `WINDOWS_HELD`. Negative cases on real pipes (Windows): a decoy server, a start-time mismatch, an undeclared `heimdall-` pipe and the system pipe, each refused with nothing started. A32's task-5 row was `deferred_with_decision` until the PC run passed; after job 56 the case index no longer carries it. W9e gate (macOS, through `heavy-gate.sh`, judged from `check.sh`'s own step lines because the script was rewritten during the run): every step 0 (4164 passed, 0 failed, 203 ignored); inventory regenerated; M07 self-test 6 passed; no `Operation not permitted` or known-hosts warning in the logs. Run on Windows in PC job 56. **PC job 56 (`d3d7afde`, W9a to W9e) passed:** 139 binaries, every exit 0, 3497 passed, 0 failed, 45 ignored (skipped only `windows_launch`, which needs argvdump); `e2e_tui_m07` 3 passed, 1 ignored, with `windows_console::windows_tui_standalone_access_and_stop` ok and `tui standalone console: other keys offered: 0`; `pinned_ssh` 23 of 23 with `w9e wrapper: declared pipe accepted from its runtime; refused: 6 cases`; `e2e_harness_m07` 5 of 5 with `a32 endpoint login h1-child` and `h2-child: logins 1, other keys offered: 0` and both isolated logins `logins 1`; A01 and A11 0 other keys offered; goal-loop 114 (3 skipped), reference wrapper 29 (12 skipped), CLI harness 14 (4 skipped); canary 0, leak 0, no Heimdall item in Credential Manager, both fixture sshds stopped, 0 Heimdall processes left. The TUI standalone console test asserts the wrapper's `checked:` line and no `refused:` line on the ConPTY capture, and ssh's exit status 0 on the drawn frame; job 56's log does not echo them, as the test printed only its other-keys line. So the A32 task-5 endpoint login and the TUI standalone Windows row are proven on Windows; the generator records them `verified` at U9 (`runs.json` is still empty). **W9 independent review** (Opus, `tests/evidence/artifacts/review-m07/w9.md`): MERGE WITH FIXES, four findings, none blocking. Fixed: R01 (`runs.json`'s TUI-standalone limitation no longer says the Windows connect step is blocked), R02 (the observation-limit wording above, and the test now prints the `checked:` verdict it found), R04 (`release-gate.sh` probes `HEIMDALL_TEST_TUI_SCREEN` and `HEIMDALL_TEST_TUI_PANIC` through the no-terminal `tui` and checks the screen file is never written), and the reviewer's note on the wrapper (`hm-pinned-ssh` states that a declared runtime must be the test's own: the wrapper trusts the declaration). Follow-up for the next Windows-touching change: R03 (`open_pipe` waits once more after its last try). **The W9 candidate `939c65e4`** (merge of main `2162a879`: M06's exit, M08 W2 and C11's agent-forwarding guard; the M07 inventory regenerated; the M07 self-test fills the run identity M06's generator now requires, with a case that an unfilled one writes nothing). Gate (macOS): `check.sh` every step 0 (4179 passed, 0 failed, 203 ignored), release gate 55 probes, 0 failed. **Devbox at `939c65e4`:** `e2e_harness_m07` 4, `e2e_wrapper_m07` 9, `e2e_cli_m07` 5, `e2e_tui_m07` 12 (1 ignored), `e2e_cli_m02` 42 (1 ignored), `e2e_run_m02` 54 (1 ignored), every binary exit 0; the owner's `~/.ssh` and Git metadata unchanged, leftover processes 0, canary 0, leak 0. **PC job 61 (`939c65e4`) passed:** 139 binaries, every exit 0, 3510 passed, 0 failed, 45 ignored (skipped only `windows_launch`); `e2e_tui_m07` 3 passed, 1 ignored, printing `tui standalone console: hm-pinned-ssh: checked: identity agent fixture pipe; refused: none` and `other keys offered: 0`; `heimdall_testkit` unit 82 passed, 1 ignored (`pinned_ssh` 23 of 23 with the `w9e wrapper` line; `win::tests::a_pipes_server_and_a_processes_creation_time` ok); `e2e_harness_m07` 5 of 5 with the four A32 login lines and every `a32 record:` line `success:true`; A01 and A11 0 other keys offered; goal-loop 114 (3 skipped), reference wrapper 29 (12 skipped), CLI harness 14 (4 skipped); canary 0, leak 0, Credential Manager unchanged, both fixture sshds stopped, 0 test pipes left. (A first launch on the PC that ran another job's command for 23 s was stopped by exact PID before it reached WSL; nothing from it counts.) **M07-F-PINSTAGE (found by U0's devbox batches; a gap since W7b):** the Linux batch harness (`tests/native/m02/lib.sh` `m02_artifacts`, `m02_hashes`, `m02_stage`; `run-linux.sh`) now stages testkit's `hm-pinned-ssh` next to the test binaries, where `pinned_ssh::locate()` finds it, and records its digest in `build.txt`; before, `heimdall_testkit-unit`'s two built-wrapper tests panicked at `locate()` on the devbox. M02 harness self-test 246 passed, 0 failed; devbox `heimdall_testkit-unit` 76 passed, 0 failed, 1 ignored, with `the_built_wrapper_refuses_the_reviewers_proxy_jump` and `the_built_wrapper_refuses_to_run_without_the_scratch_config` ok, the owner's `~/.ssh` and Git metadata unchanged. **Merges of main:** U0 (`eda7d35d`; a docs-only conflict in this file) and M08-W3-F1 (`836fc3e3`, the issuer-init fix), each with the M07 inventory regenerated; gates `check.sh` every step 0 (4234 and 4238 passed, 0 failed, 203 ignored), release gate 55 probes, 0 failed. Neither touches M07's TUI, testkit `pinned_ssh`/`win.rs` or M07 e2e paths, and both had their own native runs, so job 61 and the devbox batch stand (ruled). **Observed, F-PORTFLAKE:** in the records commit's first `check.sh`, `integration_testkit_m03 faults_each_produce_the_intended_transport_failure` got `Connection reset` where `ClosePortBetweenAttempts` expects `Connection refused`; it passed 5 of 5 alone and the rerun was green (4179 passed, 0 failed); a load-timing flake, fixed by M08 at `7f337da0` (`ClosePortBetweenAttempts` accepts a reset as well as a refusal; on `m08/w3`, reaching main when M08 merges). Merged into main as `81fe2842` (tree equal to `m07/w9` `1d9ca581`). No contract change |
| M07 W10 (U7b; U3 by correction, non-brokered units first; U7a, U7c, U7d; U4b, U5b, U5h remainders) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `m07/w10`, on main `81fe2842`. **U7b (m07-plan U7, the W1 audit's ruling):** the decision, authorization and repair modals accept a typed `yes` only when the latest frame drew the modal and the frames have drawn every row of its content, the rule Settings and the stop menu follow (`model::Seen`): each prompt holds a `Seen`, `render_confirm` reports each frame (`Drawn`, or `TooSmall` when the modal does not fit), and a refused yes is discarded with Settings' texts and the status line; `refuse_unread` is gone. A jump to the end with End no longer counts the rows between as read. New unit tests on all three modals (a jump to the end refused unread; a later frame that did not draw the modal refused; every row read on the latest frame accepted), each failing on the old rule (the decision modal's failure observed; the old code sent the decision); `tui_m02`'s End test now shows the yes refused after End and accepted after reading page by page; 11 snapshots changed in their footer and help wording only. Gate (macOS, through `heavy-gate.sh`, detached): `check.sh` every step 0 (4241 passed, 0 failed, 203 ignored). **U3-1a (D2's server part; ruled 2026-11-25, the first of U3-1's two commits):** `pages/1` offered on every read role's session (`server_capabilities()`, the role sets, the `inspect capabilities` list); `inspect` gains `select` (1–64 entries, `missing`) and `page` (default 200, max 1000, 768 KiB; `more`, `next_page_token`); `selector_invalid`, `page_token_invalid`; `select` or `page` without `pages/1` is `SCHEMA_UNSUPPORTED`, never dropped, and a paged revision-5 subject needs `trusted-work/1` too (`Request::required_capabilities`, the session gate checks each; found in review, test `a_paged_revision5_subject_needs_both_capabilities`). Page tokens: HMAC-SHA256 (`hmac` 0.12.1, its `digest` the workspace `sha2`'s, in `crates/app` only) over the reader, environment, query, sort, the store's restore epoch and the position, checked with `verify_slice`; the 32-byte key from the OS RNG in the store's `meta` as `page_token_hmac_key` (no migration; classified never-in-snapshot; listed as stored, not read, in the replay corpus). `heimdall::client` gains point lookups and the traversal; no caller migrated yet (U3-1b). A whole read is byte-identical: no list or inspect output golden changed; the goldens that changed are the request, IPC client-message and remote-widening schemas (the new optional fields), two new request examples and `rev7.rs` (replaces U0's "declared, not offered" test). The 72 `InspectRequest` literals gain `select: None, page: None` only (two in `tui/worker.rs`, granted). Open: nine of the twelve list subjects page from their whole visible list cut in memory (order and visibility exact; the `limit + 1` store read holds for destinations, profiles and identities): to the bounds work. Gate (macOS): `check.sh` every step 0 (4254 passed, 0 failed, 203 ignored) after one fix (the replay test's `META_NOT_READ`); release gate 55 probes, 0 failed. **U3-1b (S3, D21; the second of U3-1's commits):** every CLI step that picks a record reads exactly that record by `select` (`client::lookup`): connect's alias and hop, the binding re-check before launch, decisions, profiles, destinations by alias or ID, enrollments, environments by ID; list commands and searches by content keep whole reads, and `no_internal_resolution_traverses` holds the allow-list with a reason for each (`projection_record` until U3-3's typed `projections` view, ruled). An absent, malformed or unreadable hop is `CAPABILITY_UNAVAILABLE`/`route_undetermined` (exit 4) in `connect` (looked up before `ensure`), in the runtime's `pair_route` and in the route helper's planning, only for a jump naming no catalog destination (`RouteRefusal::UnknownJump`); every other refusal keeps `route_dependency_out_of_scope`, and M06's same-grant check is unchanged (`a_managed_jump_hop_needs_the_final_pairs_own_binding` passes). `select`/`page` in the primitive index (`primitives.json`); the page key read first, created once under the write lock (`two_first_pages_create_one_key`); ADR-0006 §19.10 records the readings ruled 2026-11-25, including a non-owner's point lookup of an invisible item answering `NOT_FOUND` (the CLI: "not found, or not visible to this session"). TUI untouched. Gate (macOS): `check.sh` every step 0 (4262 passed, 0 failed, 203 ignored) after two fixes (a test module moved to the end of `operations.rs`, where U0b's adapter-call scan expects production code to end; the source check reads the repository through `repo_path`). **U3-2 (PC11, D20, S2; rulings R-A, Z, G of 2026-11-25):** every ingress (catalog, import on both paths, setup adoption through the catalog, enrollment, `route add`, `transport enable`/`adopt_roost`, the CLI's `--address`/`--relay`) refuses an item over a D20 bound with `USAGE_ERROR`/`item_too_large`, next `fix_request`, before any write; the typed `ItemTooLarge` detail is attached (`ErrorDetail.field`, `bound`, `unit`, the item in `resource`; four schemas regenerated, every other error byte-identical) and the CLI words it. Addresses: a direct address in `SocketAddr`'s spelling (a numeric zone only on a link-local IPv6 address; std already refuses interface-name zones); a bind address is a bare IP and takes no zone in 1.0 (the bind planner binds none; a stated limitation). Legacy over-limit rows stay readable in full and are never rewritten (§19.10). S2: pages read `limit + 1` store rows for every list subject but `grants` and `bindings` (a merged keyset after U3-3, on M08's GRANT-LIVE column: their store read materializes every grant ever issued); `pair_route` and the route helper's planning read by key (the destination, each hop, at most two dependants), never a cut scan. Maximal records measured: profile 58,380, destination with 8 routes 40,609, identity 5,078 bytes. The store's damaged-row test hook is behind a `test-support` feature only dev-dependencies enable, and `release-gate.sh` checks the release graph enables none. Gate (macOS): `check.sh` every step 0 (4280 passed, 0 failed, 203 ignored), release gate 56 probes, 0 failed, after one fmt fix. **U3-3a (D1, PC2; the views whose output does not change):** `inspect capabilities`, `decisions`, `enrollments`, `connections`, `issuer`, `policies` and `workspace` (the `.full` views), and the CLI's `status`, are built from U0's typed views and serialized; their bytes are unchanged (whole-document tests against the previous hand-built JSON in `crates/app/src/operations/views_m07_tests.rs` and `cli.rs`, and `rev7_views.rs` over every published example of those subjects); no golden or reader changed. `preview` stays untyped (its PC3 rows come with bindings). Left for later commits: every view with PC3 rows, `environment-status`, `grant-residual`, `stream-line`, `service-status` (D12). Not yet done: the schema promotion from `declared/` (it changes `inspect capabilities`' `schemas` list; ruling asked). Gate (macOS): `check.sh` every step 0 (4287 passed, 0 failed, 203 ignored), release gate 56 probes, 0 failed. **U3-3b (D1, D9; PC2, PC3):** `inspect profiles` and `inspect destinations` (whole, `select`, `page`) are built from U0's typed views; the only output change is their PC3 rows: an unset `label`, and an unset `port` on a managed destination, are omitted instead of `null`. D11's `route_health` and `host_pin_defeated` are unchanged (added by the runtime's dispatch). Readers: `tui/data.rs` and the CLI's `stored_profile` already read an absent key as `null` (a test each); no wrapper, harness or skill reads these keys; no golden exists for these subjects; `rev7_views.rs` checks exactly these drops. No client-side typed parse of runtime output is added (the class check: `status` is the only one, its rows' `OperationState` is exhaustive). Gate (macOS): `check.sh` every step 0 (4291 passed, 0 failed, 203 ignored). **Merge of main `e7fdb6d5` (M08 W3)** as `bca56ddf`: `pages/1` and `request-epoch/1` both offered (owner 18, requester both, viewer `pages/1`; nothing left declared and not offered), the session gate keeps M08's epoch refusal and checks every required capability, M07's duplicate `restore_epoch` accessor gave way to M08's typed one; `check.sh` every step 0 (4354 passed, 0 failed, 203 ignored), release gate 57 probes (M08's and M07's both run). **S (ruled 2026-11-26):** `status` answers a runtime whose operation `counts` do not parse under the agreed major with `SCHEMA_UNSUPPORTED` and its default next action (never `INTERNAL_ERROR`, never empty counts): the handshake refuses only a protocol or schema-major mismatch, and `OperationState` is exhaustive (ADR-0006 §19.10); `check.sh` every step 0 (4354 passed, 0 failed, 203 ignored). **S1-03 (M09 early review; spec §7.3, A33):** a command-line parse failure never repeats what the user typed: `parse_failure` no longer prints clap's text; without `--json` the human diagnostic is built from the error's kind and the names this command line defines (a token is named only if it is a known argument, command or declared value), with the usage line and `--help` hint from the command definition; with `--json` the value-free envelope on stdout is the whole answer and stderr stays empty. Exit codes, envelopes, `--help` and `--version` unchanged. Test `e2e_cli_m01::usage_errors_never_repeat_an_argument_value` (a run-time canary as an unexpected positional, an invalid flag value, an unknown flag, a value after a flag that takes none and an unknown command, in both modes): failed on the old code (all 10 runs leaked to stderr), passes on the fix, failed again on a revert of the render line. ADR-0006's C01–C03 row has a dated note. Gate (macOS): `check.sh` every step 0 (4355 passed, 0 failed, 203 ignored). **S4-02 (M09 early review; spec §5.3, §14.2, ADR-0011 §3.2):** `shell init` embeds the canonical absolute path of the `heimdall` that prints it (zsh and Bash: one single-quoted word, `'` as `'\''`; PowerShell: an ASCII-only expression, every non-ASCII character as `[char]0xXXXX`, since a smart quote closes a PowerShell string), and no hook looks `heimdall` up on `PATH` when it runs; a path with a control character, not UTF-8 or not absolute is refused at `shell init` (`CAPABILITY_UNAVAILABLE`, the path never repeated). A hook whose program is gone, not a regular file or not executable does nothing and prints nothing (ruled: no doctor check for 1.0, post-1.0; `limitations.md` and the `shell init` help say to run `heimdall shell init` again after moving `heimdall`). Tests: a decoy `heimdall` in a hostile checkout with `.` and an empty element first in `PATH` never runs, in zsh, Bash and PowerShell 7 (macOS), under a directory named with a space, `'`, `’` and `$(…)`; the stale and newline cases. Revert proof: a `PATH` lookup put back failed all four new or extended tests. The PowerShell hook test also asserts no generation and no pointer (`pointed_generation` is `None`). Goldens: `shell-init/{zsh,bash}.txt` (the templates) and `cli-help-m05/shell-init.txt` (the help). Not yet run: Windows PowerShell 5.1 and native PowerShell 7 (the Windows candidate row). Gate (macOS): `check.sh` every step 0 (4363 passed, 0 failed, 203 ignored), after updating the help golden. **S4-02 follow-up (ruled 2026-11-26):** `shell init --help` ends with the startup-file lines for zsh, Bash and PowerShell, each naming the running `heimdall` by its full path (absent when that path cannot be written safely); the scripts' header points to them; `limitations.md` says a bare `heimdall` in the startup line is found through `PATH` once at shell start, and that moving, reinstalling or upgrading `heimdall` leaves open shells' hooks silent. Goldens: `cli-help-m05/shell-init.txt` (the path as `@HEIMDALL_PROGRAM@`) and `shell-init/{zsh,bash}.txt` (the header). Gate (macOS): `check.sh` every step 0 (4364 passed, 0 failed, 203 ignored). **S2-08 (M09 early review; ADR-0006 §2.4; ruled 2026-11-26):** `owner-policy/1` gates exactly pause, resume, cutoff and clear-cutoff (their targeted revision-5 forms also keep `trusted-work/1`), `events/1` gates `observe events` and `Subscribe`, `schema-discovery/1` gates `inspect capabilities` (its own form in the primitive index). The session gate checks authorization first: a capability the session's role or pending invitation cannot hold is `CAPABILITY_UNAVAILABLE` / `role_insufficient` or `invitation_pending` (ADR-0012 §3.8, §3.9), with the request ID and epoch on a mutating request as the dispatcher answers; `SCHEMA_UNSUPPORTED` only for a capability the role holds but the session did not negotiate (ADR-0006 §19.10; local sessions unchanged). Table test `rev7.rs::every_request_form_declares_its_required_capabilities` over all 114 request forms from the generated schema. Four limited-session assertions moved from `SCHEMA_UNSUPPORTED` to `role_insufficient` (a viewer's invite, a joined client's `join`, a viewer's runner policy recheck, a requester's runner time challenge); A25's evidence and the three ruled tests unchanged. Every in-tree client already offered what it now needs. Gate (macOS): `check.sh` every step 0 (4367 passed, 0 failed, 203 ignored). **S2-07 + D12 + H14 (M09 early review; ADR-0013 §8; ruled 2026-11-26):** the client verifies the server before any byte is sent, on every connect path: on Windows the pipe's server process (`GetNamedPipeServerProcessId`, then its token's user SID) must run as the caller's SID (5 new `unsafe` blocks in `ipc/windows.rs`, in docs/security/unsafe-inventory.md); the verified peer PID is read from the connection on every platform (Linux `SO_PEERCRED`, macOS `LOCAL_PEEREPID` through tokio, Windows the server PID) and an unknown one refuses; the Windows advertisement names exactly `\\.\pipe\heimdall-<token>-control`; `instance.json` carries `environment_id` (an internal change) and the hello must name it, a missing or mismatched one is `SERVICE_UNAVAILABLE`/`endpoint_untrusted` with restart guidance. `service status` reports only what the verified connection gives (pid equal to the advertisement's, version and protocol from the hello, the endpoint connected to) and three states: `runtime_not_running`, verified, `runtime_unreachable`. The reference wrapper's discovery and smoke read `data.control_endpoint` on every platform (the Windows smoke is no longer skipped). Not run yet: native Windows and the devbox (targeted runs next). Gate (macOS): `check.sh` every step 0 (4373 passed, 0 failed, 203 ignored). **S2-07 follow-ups:** `service stop` accepts an advertisement without `environment_id` only when the verified server PID is the advertised one (ruled); **a defect the Q1 test found:** after a verified mismatch (`endpoint_untrusted`), `stop` fell back to SIGTERM to the PID the file names; it is now refused with no signal (ruled 2026-11-26), naming the advertisement file and saying nothing was stopped (`cli_m07::service_status_reports_only_the_verified_connection` step 3e: the named process survives); the signal fallback remains only for an unusable endpoint (`cli_m01::service_stop_falls_back_to_a_signal_when_the_control_endpoint_is_unusable` passes). Known limits: only `service status` tells not running from unreachable (the launcher keeps the two-state read); the remote-serve bridge checks the endpoint and the PID, not the environment ID (it sends no hello of its own; the paired session's checks apply after it). **Devbox at `8be6c69b`:** ipc, runtime and heimdall units, `integration_runtime`, `integration_ipc_unix`, `e2e_cli_m01`, `m05`, `m07`, `e2e_wrapper_m07`, `e2e_harness_m07`, `e2e_tui_m07`, the PowerShell hook target (no PowerShell there): every binary exit 0, the owner's `~/.ssh` and Git metadata unchanged, canary 0, leak 0. **PC job 73 at `8be6c69b` passed** (`bundle.json` sha256 `c207373b…5896509`): 149 binaries, 3695 passed, 0 failed, 51 ignored; S2-07 (a) positive and read-failure refusals ok, the foreign-owner test ignored and `blocked` on B2 (no second account); (c) `control_pipe_name_is_exact` ok; D12/H14 readers `e2e_cli_m01` and `e2e_platform_m04` (its `windows` module) ok; the wrapper's Windows journey `RealBinarySmoke.test_control_endpoint` ran and passed (against a debug binary the PC built from its own clone at the same commit, the harness having deleted its build; the smoke's isolation checked first); S4-02: every PowerShell hook case passed on Windows PowerShell 5.1 and PowerShell 7, `activate_cmd` tests and the shell goldens ok; S1-03 ok; canary 0, leak 0, Credential Manager unchanged, `%LOCALAPPDATA%\\Heimdall` absent. A20's gate test stays a regression guard (its in-binary write lock already isolates it; a load-only failure is rerun and recorded); the candidate runs record its P95. Gate (macOS): `check.sh` every step 0 (4373 passed, 0 failed, 203 ignored). **PC1 (D4; ADR-0013 §5.5):** the snapshot is the typed `event-snapshot`, read in one store transaction, its sections following the filter (`operation` alone with `filter.operation_id`; `operations` only if the filter admits `operation_state_changed`; `pending_decisions` only for the owner and only if it admits `decision`); each section is read with `LIMIT cap + 1` and its lengths summed in SQL before any row is decoded, then the document is measured against 768 KiB; over a cap (1000 operations, 256 decisions, 768 KiB) the subscribe and the cursorless `observe events` are refused `USAGE_ERROR`/`response_too_large` naming `section` and `narrow`, nothing partial sent; `boundary_seq` is off the wire. Items stay the operation and decision summaries (ruled; §19.10). A paired reader's snapshot holds no other client's items (`paired_scope_m06`). Readers moved: the reference wrapper and H1 (the CLI head, the TUI worker and H2 needed none); `local-protocol.md`'s snapshot paragraph rewritten. `event-snapshot` stays declared until the single promotion commit (P). Gate (macOS): `check.sh` every step 0 (4379 passed, 0 failed, 203 ignored). **PC6 + PC9 (D6; ADR-0013 §5.3, §5.4):** every gap ends the stream: a lagging subscriber and a trimmed history each get one `resync_required` with `subscription_ended: true`, carrying the last delivered cursor, and nothing after it (unsubscribing an ended subscription is `NOT_FOUND`); lag and trim are distinct on the wire (`force_resync`, which forced a trim through a lag, is gone; a trim sends `reason: history_trimmed`, a lag `subscriber_lagged` with `dropped`). `Subscribed` gains `backlog` (the exact number of event frames that follow, at most 500; each backlog event checked to fit one frame) and `resync_reason` (`cursor_invalid`, `history_trimmed`, `backlog_too_long`, `event_too_large`). Readers moved: the CLI's `--follow` (a `resync_required` line is the last, exit 6), the reference wrapper (records the gap's reason), H1 (fails the task naming it); the TUI worker and H2 read no stream. Tests: the ruled visible trim through a real session with the runtime's dispatcher and relay; lag and exact backlog at the wire. Limit: the 500-event cut-off counts the filter's events before the visibility check, so a limited reader may get a snapshot restart (`backlog_too_long`) instead of a backlog; the read stays bounded and the count exact. Goldens: `ipc.server-message.schema.json`, `event-emission-sites.json`. Gate (macOS): `check.sh` every step 0 (4387 passed, 0 failed, 203 ignored). **PC10 + PC5 (D6; ADR-0013 §5.6; ruled 2026-11-27):** a page (`operation events --cursor`) that cannot continue answers `RESYNC_REQUIRED` with `data.error.reason` (`cursor_invalid`, `history_trimmed`, `event_too_large`) and no cursor (`Operations::resync`, which set `next.cursor`, is gone); the TUI worker recovers from a fresh snapshot and the reference wrapper refuses a page resync that carries a cursor or no reason. A page holds 1 to 500 events (a `limit` of 0 or over 500 is `USAGE_ERROR`, `fix_request`, never clamped, as inspect pages; the clamp test replaced by refusal tests at 0, 501 and 10,000) within 768 KiB, stopping before the event that would pass it; a first event over the budget but within a frame comes alone; one over a frame is `event_too_large`; the store reads row lengths in SQL before loading (`stored_event_page_bounded`); a page keeps a 4 KiB margin under the frame for its envelope (an event a stream still carries can be `event_too_large` in a page). `NextAction.cursor` stays (a frozen field; ruled). `local-protocol.md` states the landed stream and page rules and the 500-before-visibility limit; ADR-0006 §19.10 the page `limit` reading. Gate (macOS): `check.sh` every step 0 (4392 passed, 0 failed, 203 ignored) on its second run; the first failed only `m05_wrapper_windows_runner_selftest_passes_through_the_m05_wrapper` in the native-harness self-test (untouched code; it passed alone, 38 of 38). **PC4 (D19; ADR-0013 §4, §6.1, §6.4; rulings of 2026-11-28 and 2026-11-29), commit `e656396a`:** `ErrorDetail` gains `limit_bytes`; a whole `inspect` over 768 KiB, or a page or `select` meeting an item over 64 KiB, is `USAGE_ERROR`/`response_too_large` sized before sending (a legacy item named in `resource` with its fix); a reply over one frame after dispatch is never `INTERNAL_ERROR` and keeps its true effect (`applied`, or `unknown` with an operation), its operation, request ID and epoch, next `observe` only with an operation (a debug assertion and a test that `unknown` never comes without one); PC1's snapshot refusal carries `limit_bytes`; the reference wrapper reads this reason's effect and next from the envelope; H2 reads a release answer by its effect (an error whose effect is `applied` or `unknown` is uncertain, never refused from the code alone). Every in-tree whole read of a list subject pages through `client::traverse_on` (500 per page, assembled in the whole read's key and order, a refused token restarted once): the TUI refresh, the CLI list commands, `status`, the content searches, setup, uninstall, and the wrapper's new `inspect_all`; `docs/user/lists.md` states the traversal's meaning. Its first gate (`checkAC`) was cut short by an external kill; `checkAD` every step 0 (4400 passed, 0 failed, 203 ignored). One occurrence noted: `e2e_exit_m06` `a25_roles_invitations_decisions` answered "names no grant" in the cut-off run (load 30-66), passed alone and in `checkAD` (a possible ordering race, M08's code; to be reported if it recurs). **PC4c (the reads PC4 kept; ruled 2026-11-29):** setup's own environment ID now comes from the hello (`Session::environment_id()`); `runner_view` (M08's) is bounded (one record under 2 KiB for a limited role). Four reads can exceed 768 KiB and cannot move without a contract or CLI-table change; ruled 2026-11-29: no page-shape or CLI change for 1.0 (server-side aggregates and CLI page flags `--limit`/`--page-token` are post-1.0), and each is a known 1.0 limit in `limitations.md` with its threshold and remedy (the projection record's growth is pruned in the next unit): `status`'s operation `counts` (only unfinished operations grow it, about 2,177 at the limit; a settled history of 3,000 operations, about 2.35 MB stored, still answers in 44 ms with exact counts: `e2e_cli_m07::status_answers_over_a_settled_history_past_the_answer_budget`), the projection `record` (retired-key resource rows are never deleted), `default_profiles` (rides on the uncapped `inspect policies`), and H2's `inspect bindings` (no binding cap); stated in `limitations.md` and `lists.md`. `skill_lint.py` allows `destination list` and `profile list`. **PC4d (the projection record bounded; ruled 2026-11-29):** a read of every projection-record reader (reconcile planning, the supervisor's guard, setup's hand-off and commit, uninstall, launch, `setup status`, the TUI, the support bundle; `doctor`, edit detection, re-adoption and the replay corpus read no rows) found none that needs a converged `(desired: absent, observed: absent)` row, so the cleanup pass deletes a retired projection row in the transaction that records its file gone: `Txn::delete_projection_resource` (no migration), a CAS on kind, owner, `desired: absent`, generation and file identity, refused `GenerationConflict` otherwise; endpoint and process rows unchanged. A re-added file gets a newer generation (the record only grows). New tests: the store CAS refusals and a re-commit after delete; 400 add-and-retire cycles leave the row count and `inspect projections` size at the baseline; a re-added file reconciles, stale writers are refused, and a replacement created mid-cleanup survives; `setup_dispatch` now requires an empty projection list after cleanup. `limitations.md`: only records whose removal keeps failing remain (about 360 beside a full live set refuse the read), remedy `service stop` and any command (the retry map is in memory; inferred from the code, not tested). **Q2 (U0-Q2; ruled 2026-11-29, mechanism A):** a request ID names one request per kind, plus the marked launch pairing. `ensure` and `delegate` gain an optional `launch_step` (omitted when false; added to the hash's `extra` only when true, `idempotency::with_launch_step`, so every unmarked request hashes byte for byte as before and stored rows replay); `run`, `run --parent-binding` and the managed `connect` set it (run by context through `run`'s request); standalone `access ensure`/`delegate` and `activate` do not. A standalone `ensure X` or `delegate X` then a launch under X is `REQUEST_CONFLICT`, `next: new_request_id`, before any write (the new `run_m02` test failed on the old code: the run adopted the binding); a retried launch replays its first step and binds (the two U8 tests, with and without a restart). Forwarded requests carry the field unchanged (a runner-side replay and conflict test). Schemas regenerated (3 public files). ADR-0006 §19.5 Q2 states the rule, the explicit-reference `bind` and the residual (other cross-kind reuse is undetected, caller error with no authority effect); ADR-0013 §12 row PC14; `local-protocol.md`. **Q7 (U0-Q7; ruled 2026-11-29):** `inspect request <REQUEST_ID>` is served under `operations/1` (the stub is gone): one exact lookup per journaled kind, scoped to the caller's exact identity (role included); a launch answers its `bind`'s record, else its marked first step's; otherwise the most recently created record, ties by operation ID; a fenced key `completed` / `REQUEST_STALE`; a forwarded, another caller's or expired ID `not_found`; `request_epoch` from the new `Txn::idempotency_request_epoch`. `access release --request-id` is a selector by the same rule (not the release's key, no `--request-epoch`); every refusal `NOT_FOUND`, effect `none`: no reason for no record or another caller's, `request_in_progress` (next `observe` with its operation) while it runs, `request_made_no_binding` (next `fix_request`) when it made none (a raw `bind` included). A repeated managed release runs no cleanup again (the test failed first: 3 adapter calls against 2). Bindings carry an optional `request_id` set at creation, shown to their own caller only (no migration); `limitations.md`'s bindings figure is now about 1,200 (786,432 // 638). ADR-0006 §19.5 Q7, ADR-0013 §12 PC15, `local-protocol.md`, the skill's resume-with-the-same-ID sentence; 5 schemas regenerated, the command-tree golden. 8 model tests, a managed-adapter test, a CLI JSON test. **Q3 (U0-Q3; ruled 2026-11-29):** `mechanism_minimum_unmet`, `decision_denied` and `probes_unavailable` are emitted under `CAPABILITY_UNAVAILABLE`, effect `none`, each with the reason table's next action (`OpError::with_table_reason`; `decision_denied` next `none`, the others `narrow_request`): `mechanism_minimum_unmet` at the three sites where the request's minimum is compared and unmet (the authority denial, `no_mechanism`'s fallthrough, the prepared credential's check), not on the adapter port's `CapabilityUnavailable` (it also carries issuer, managed-driver and unattended refusals, which keep no reason and the code's defaults in 1.0; a unit test pins it); `decision_denied` on every denied local decision an operation waited on and the runner's own remote-widening deny; `probes_unavailable` on the join's and the recheck's refusal. Each emitter test failed first (reason none). Stored denials replay as stored. H2 gains a row (`CAPABILITY_UNAVAILABLE`, next `none` → failed, never asked again) with a test; `local-protocol.md`'s reasons table; ADR-0006 §19.5 Q3. **Q4 (U0-Q4; ruled 2026-11-29):** the `launching` and `prelaunch_failed` run records carry `launch_provenance` (`{source, provenance, passed}`, omitted when empty, so older records read and encode to the same bytes), reporting only: `plan_launch` returns the agents it assessed with its unattended refusal (`runner_launch::LaunchRefused`), each `passed: false` on a refusal; the refusal itself (code, reason, next, effect, message) and the passed set are unchanged (runtime tests for `controller_dependency` and `dependency_provenance_unknown`). Sources name the variable or the binding, never a value or path: `SSH_AUTH_SOCK`, `binding:<identity_id>`, `binding:signing_endpoint`, `identity_agent:<profile>` with `<profile>` exactly one of the built-in `shell`, `exec`, `subsystem:sftp` (never a command or user label); the A24 e2e records them for two runs and two connects, asserts every source is in that grammar, and finds no fixture socket path in any record or CLI output. A record whose refusal precedes planning (an undetermined `IdentityAgent`) has no entries in 1.0; `passed` is always `false` in `prelaunch_failed`. Schemas: `run-record` and `launch-provenance` regenerated. ADR-0006 §19.5 Q4, ADR-0013 §12 PC16, `local-protocol.md`. `independently_managed` is mapped but no launch produces it yet. **Docs (2026-11-29):** ADR-0013 §13 records the W10 rulings (U0-Q1, U0-Q2, Q-C1 to Q-C3); `local-protocol.md`, the skill and the reference wrapper's README say to keep the pair (`request_id` with `request_epoch`) on a retry; the skill names `inspect request` and `access release --request-id`, which `skill_lint.py` now allows; ADR-0011's shell-hook wording gains a dated correction (S4-02: fixed text naming the printing `heimdall` by absolute path, never `PATH`); `m07-plan.md`'s adoption and release sentences gain dated W10 notes. **PC4e (ADR-0009 §2.1 blocking; ruled 2026-11-29):** a `setup apply` that reported OK could leave its live projection files matched by rows the cleaner deletes. Two triggers, both reproduced: a same-setup retry after an apply refused for a concurrent edit of the user file (the retry's plan skipped the byte-identical leftover file, its record named none, and one cleanup pass deleted P and the key while the user file still included P; the variant with an alias added first ended `OUTCOME_UNKNOWN` on a generation conflict), and a re-apply after a committed rollback, before cleanup. Fixed: `ProjectionSpec` gains `generation_floor` (the projection's highest resource-row generation) and `retired_paths` (its `desired: absent` paths, matched on the rows' own key), both filled by `load_spec`, omitted when empty, never stored; the intent generation is above every row, and a byte-identical file whose path is retired is re-staged (written fresh with a new identity and committed at the new generation, never adopted: the cleaner deletes by identity and digest). Tests: the three repros, an invariant test (after each scenario every kept file has a live `present` row, and after a cleanup pass too), a stale writer still refused, and an interleaving where the retry commits between the cleaner's guard and its delete (the identity check leaves the file); revert proofs for the whole fix, (A) alone and (B) alone each fail. A retry after a failed update only refuses (`managed_file_edited`, naming the rollback, which then works): a `limitations.md` line. `u0b_revoke_timeout_counts_as_unconfirmed_in_rounds_and_bounded_cleanup` (failed once under load): its uncovered-grant section runs on a paused tokio clock, assertions unchanged. **Merge of main (954a1512, M08 W4) and the Q7 correction (ruling R1 on the W10 merge, 2026-11-29):** W4 made release's `request_id` its own idempotency key (U2b-3a), W10's Q7 had made it a selector; R1 keeps `request_id` as the release's own key with `request_epoch` (H13 with no exception; Q7's exception withdrawn) and moves the selector to `request_ref` (CLI `--request-ref`). Exactly one of `binding_id` and `request_ref`, else `USAGE_ERROR`, effect `none`; the selector's refusals and record rule unchanged. A release by `request_ref` with its own `request_id` is fenced like any release: at an older epoch `REQUEST_STALE`, nothing released; its retry changes nothing and answers `already_released` (a release is not journaled). W10's ADR-0013 §12 rows are PC14-PC16 after main's PC12/PC13. **WSL helper release check (PC4e (b), blocking):** the controller refuses a helper of another release (`helper_version` against its own `CARGO_PKG_VERSION`), as an interrupted update or a failed repair can leave the pair mixed and an older helper would ignore `retired_paths`; the refusal names the repair ("run the install script again"); release version, not build ID (post-1.0); revert proof. **Runbooks (RF4 and U7b-B's R-*/UR-* rows; 2026-11-30):** `recovery.md` and `update-and-rollback.md` checked against W4's code and tests: `planned` removed from `state status`, `state restore --backup`, `state reset` and `support bundle` (each checked against `--help`; `docs_commands_check`: 13 files, 0 unknown, 0 planned, run by hand as check.sh has no such step yet); a restore quarantines paired management clients, revoked and invited again in 1.0; `state repair`, the bundle's inverse-map file and `--include-identifiers`, `environment revoke-client`, `state_newer_than_build`; a stop closes Heimdall's own SSH multiplexing masters and the sessions over them; `./install.sh --rollback`; the untested "going back after a format change means a restore" claim removed (A31 residual, post-1.0). `limitations.md`: a key file an update no longer uses stays until a rollback or uninstall; `hand_to_cleaner`'s doc comment says so. Contract revision 7 (D2, S3, D21, D20, D1, D9, D12, D4, D6, D19) |
| M07 U0 (contract revision 7, preparatory, and the M08 contract skeleton; ADR-0013 §1.3, ADR-0014) | verified (closed at the M07 exit, 2026-12-01: merged, and its tests ran natively at C3 `e2349a2c` in the M07 records; the open rows are the exit's, below) | Branch `u0/rev7`, candidate `85319da7` (main `2162a879` merged in: M06's exit and M08 W2). Plan and rulings `docs/architecture/u0-plan.md`; ADR-0006 §19 (revision 7 provisional, layered on 6.6); handoff `docs/architecture/m07-u0-handoff.md` (U3, U2b, U1b). Declared, not served: the D1 views, pages and `select`, D4/D6 snapshot and gap types, typed event payloads (D5), `schema show primitives|reasons` (D7, D8), the reason table with its next actions, the D20 bounds (`MAX_ADDRESS_BYTES` included; the maximal destination 58,569 bytes, `route_health` cut to its 32 most recent attempts), the H1 to H3 and `inspect request` skeletons ("not available in this build"), `REQUEST_STALE` and `request-epoch/1` declared only, `local_widening_needs_attended_owner`. Live: migration 0014 (H9, the restore epoch, canonical decimal only, a lost row is `state_corrupt`), case-insensitive catalog aliases at write (Q9; U0-R01's import fix and the driver's defence), the command-tree golden and the help lint with no exemption. The replay corpus: dumps of the M02, M03, M04/M05 and M06 exit builds (each build's crate graph compiled in full; distinct digests), every table read back through its reader (727 rows across 12 stores). Reviews: one independent review (MERGE WITH FIXES, R01 blocking, fixed with revert proofs) and one scoped re-check (MERGE WITH FIXES, nothing blocking; RC01 to RC07 fixed), ADR-0009. macOS: `check.sh` through `heavy-gate.sh`, unguarded, at `85319da7`: every step 0 (140 test targets, 4,388 tests; 4,227 passed, 0 failed, 203 ignored). Devbox at `85319da7` (13 batches, list `79ac4e7f…`: the tree's plus `adversarial_sshconf_block_scan`, corrected in the records commit): 4,185 passed, 2 failed, 208 ignored, b03 exit 101, every other batch 0; the two failures (`heimdall_testkit-unit` `pinned_ssh::tests::the_built_wrapper_refuses_the_reviewers_proxy_jump` and `..._refuses_to_run_without_the_scratch_config`) are `blocked`: the Linux batch harness does not stage `hm-pinned-ssh` (a gap from M07 W7b `ff6745a1`, after M06's list base), follow-up **M07-F-PINSTAGE** (M07's); every U0 target passed. Windows: PC job 60 at `85319da7` passed (142 binaries, 3,581 passed, 0 failed, 45 ignored; canary 0, leak 0). Records: `tests/evidence/artifacts/m07/u0-85319da7/`. Every live wire-shape change is U3's or U2b's |
| M07-T01..T06 everyday experience and the final contract (U9: the exit at C3) | blocked (M07 exit decided 2026-12-01, build 88bf56cf208a544147edf721cc513bd58aaa422e at C3 `e2349a2c`: the exit claim is `blocked`, as its record is, on A30 (B14, B7) and A19's macOS foreign-owner row (B3); every other M07 record `verified`) | Branch `m07/exit` from C3 `e2349a2c`. `docs/architecture/m07-exit.md`; records `tests/evidence/m07-*.json` (A19, A20, A27's M07 rows, A32, CLI and TUI standalone, A30, the exit claims), written by `m07-evidence.py --write` from the C3 bundles under `tests/evidence/artifacts/m07/exit-e2349a2c/` (macOS: M08's C3 rerun; the devbox: the twelve batches holding M07 targets; Windows: RC-3, PC job 80). Every native row of every M07 case is `verified` on macOS, the devbox and Windows; A20, A27-M07, A32 and both standalone records are `verified`; A19 is `blocked` only on its macOS foreign-owner endpoint row (B3), A30 on B14 and B7, and the exit record on both. A32's Windows wrapper journey and skew run are `deferred_with_decision`. The schema-to-emitter checklist is `tests/contracts/emitters.md` (three `--follow` tests added in `acdc26d8`); ADR-0013 §4 and §5.2 carry the revocation-ending correction. G08: ratified 2026-12-01 (m07-exit.md §7; ADR-0013 §1.2 amended at the exit in `d7379f8c`). The scoped re-check (`review-m07/exit-recheck.md`, grok-4.7): 0 blocking; its six findings fixed in `bc179ed3` (A19 249/249/231, statuses unchanged). |
| M08-T00 design (harden and package) | verified | m08-plan and ADR-0014 accepted at revision 4 (2026-11-22). Codex design review REVISE (M08-D-R01–R10) → revision 2; Codex scoped re-check NOT CLOSED (R01, R02, RC-N01, R10) → revision 3; a second narrow Codex re-check NOT CLOSED (N01, N02, N03) → revision 4 under the orchestrator's rulings (restore epoch stamped on every mutating request, one durable generation switch, adoption fenced before publication, ledger digest over the full idempotency key), checked by the orchestrator (not independent); the independent check of the restore protocol is U2b's implementation review. Reviews archived in `tests/evidence/artifacts/review-m08/`. Probe record `m08-probe-inventory-and-release-binary`. Contract and storage deltas H1–H13 wait for the contract owner's handoff after M06/M07. G09's record: ADR-0008, ADR-0010 §5 and M03's A23 (ADR-0014 header). Owner inputs B15–B18 added. |
| M08 W0 (hardening and release tooling: U1a fuzz crate, U2a install scripts and lifecycle journey, U3a release builds, verifier, provenance and deny policy, U5a soak harness, U6a support-bundle collector, U7a docs drafts and reference configuration) | implemented_unverified | Merged to `main` at `ec985922`. Branch `m08/w0`: W0 in four commits (`e8c320f7`, `c1a398cd`, `8f1295f4`, `d73bdd92`), merge candidate `064134a3`, W0.1 `b7c3ab1a`, W0.2 `a1bb1a69`, W0.3 `153bf6af`. **Reviews:** the independent review (MERGE-AFTER-FIXES, W0-R01 to R10; `tests/evidence/artifacts/review-m08/w0.md`) fixed as W0.1 with a revert proof for R01; the scoped re-check (NOT CLOSED, W01-R01 to R05; `review-m08/w0-recheck.md`) fixed as W0.2; the orchestrator's read of `install.ps1` (two lows and `Kind`) fixed as W0.3. No further review round (ADR-0009). **Gate:** `tools/validation/check.sh` on the merged tree: 3983 passed, 0 failed, 200 ignored (run by the orchestrator). **Windows PC:** job 31 at `a1bb1a69`: 134 test binaries, 3328 passed, 0 failed, 39 ignored; `install-selftest.ps1` 43 of 43 and `install-revert-proofs.ps1` PASS under Windows PowerShell 5.1 and PowerShell 7, with real junctions; the six Python self-tests pass; bundle `bundle.json` sha256 `4c922a9e…`, `bundle.b64` sha256 `ca503b7a…`. Job 32 at `153bf6af` (the installer files only): `install-selftest.ps1` 53 of 53 under both; with the W01-R01 fix taken out 11 checks fail, with W01-R02 taken out 3 fail; logs only, no bundle. `build-release.ps1` has never been run. **Devbox (Linux x86_64) at `153bf6af`,** a targeted batch: `heimdall-support` 11 unit and 14 adversarial tests pass (cross-built on the Mac, glibc 2.31 floor); `install-selftest.sh` 41 ok; `verify_artifact.py` self-test 46 cases; `analyze.py` self-test 9 cases; `docs_commands_check.py` and the reference-configuration check pass. `provenance.py self-test` exited 2 there: it calls `rustc`, which the devbox does not have (fixed in W1). `deny-selftest.sh` is not runnable on a host with no cargo, and was not run there. **Container journeys (Linux arm64, release archives, no network):** `run-journey.sh` 31 of 31 twice: two archives of one commit, and a real two-version update from the archive built at `c1a398cd` on main `de097dac` (store migration 0008) to the newer one (migration 0012), crossing 0009 to 0012, then rollback. The debug-build journey was not rerun after the recorded-PID change. **Soak:** rehearsals only (the WAL fills to 4,120,032 bytes and stays flat; the migration backup is `VACUUM INTO`); no soak of record. **Fuzz:** 17 targets, 0 findings; cumulative 3,600 to 6,900 s a target (corrected in W2 from `results.txt`, review M08-W1-R09) against the 7,200 s stopping rule, so the rule is **not yet met**. **Open:** the arm64 Linux archive has run only in a container on the Mac, never on native arm64 Linux (B9); the x86_64 Linux archive is built and statically checked, not run; no macOS release binary run outside one `--version` on the host (disclosed; release binaries now run only in a container or disposable account); the rustup pin path in `fuzz/run-campaign.sh setup` is unexercised. |
| M08 W1 (post-merge records; three small fixes; the U2b core as a provisional crate, `crates/stategen`) | implemented_unverified | **Merged to `main` at `b157352e`** (tree = `7b9c7533`; gate on `7b9c7533`: `check.sh` exit 0, 4009 passed, 0 failed, 200 ignored). **Independent review (Opus): MERGE,** nine findings, none blocking (`tests/evidence/artifacts/review-m08/w1.md`); M08-W1-R01 (moderate) to R09 carried to W2. Branch `m08/w1`, on main `ec985922`. `503e6a0c` records, `c3abefbf` fixes (`provenance.py` refuses by name without `rustc` or `cargo` and its self-test uses a stub toolchain; `fuzz/run-campaign.sh report` no longer ends early; `-NoProfile` on the PowerShell command lines). **Gate on `c3abefbf`:** `check.sh` overall exit 0, 3983 passed, 0 failed, 200 ignored. Disclosure: for a few minutes during the test step the worktree also held the uncommitted `crates/stategen` files and three shared lines; fmt, clippy, crate-graph, iroh-check, audit and claims-table had finished before, and test-discovery and every later step ran after the tree was restored; the test count equals main's, so the files were not in the compiled set. **`crates/stategen`** (ADR-0014 §3.6, the part that needs no store, runtime or contract edit; approved by the orchestrator as provisional): generation directories and the `CURRENT` pointer switch, the per-generation operation record, a staging intent, the adoption order (intent, fence, copy, publication, completion), pointer-only start-up recovery, and the request ledger with ADR-0006 §7.4's retention rule, all behind a file-system trait that can fail, stop or park the process at any step. The store copy is a caller-supplied function. Six decisions the ADR does not spell out are listed in the crate's documentation for the contract owner. Tests: 10 unit and 16 fault-set (`tests/adversarial/stategen_switch_faults.rs`): an I/O error and an in-process stop before and after each of 14 steps for restore and reset (112 cases); a real kill of a child process at the ADR's six steps, before and after (24 cases); twelve kinds of unreadable or dangling pointer; adoption stopped at each of its five steps with a model older build started in between; ledger torn tail, damage, trim and retention. The automated commit review found one defect before the commit was sent: the ledger synced the state directory only when the file was empty, so after a failed first sync a later append could succeed with the file's entry never made durable; fixed (the directory is synced until one sync has succeeded) with a test that fails when the fix is reverted. On the contract owner's ruling, the staging intent records `switching` durably before the pointer's rename, so a missing pointer after a written one is `state_corrupt` and never a discard (three cases added; without the mark four cases fail). Mac and devbox (cross-built, glibc 2.31 floor): all pass. Clippy clean for the host and `x86_64-pc-windows-gnu`. Four mutants (no removal of a staged leftover, cleanup after a failed rename, fence after the copy, no intent) each fail the fault set. On Windows: PC job 35 (at `3c08bc38`, 10 unit and 13 fault-set) and job 40 (at `5348551b`, 10 and 16) pass. **No test cuts power.** **Waits for the contract handoff (U0, after M06's exit):** everything in U2b that touches the store, the runtime, the CLI or the contract (sanitization, quarantine, the epoch on requests, fence records, identity binding, the real older and newer builds), U6b and U3b. **Windows PC, night of 2026-11-23** (one job at a time, Medium integrity, BelowNormal, scratch toolchain homes; no release binary run anywhere): job 33 at `c3abefbf`, the Linux x86-64 archive in the existing WSL2 distribution as files: PASS (verify, digests, loader check without running, GLIBC_2.30 max against 2.39, `install-selftest.sh` 41/0, install, repeat, update, rollback). Job 34, the first `build-release.ps1` run: stopped at provenance (a UTF-8 BOM from Windows PowerShell 5.1 hid `cfg-if`), fixed in `7ec2d33a`. Job 35, `crates/stategen` at `3c08bc38` natively on Windows: 10 unit and 13 fault-set pass. Job 36: stopped at `verify_artifact` (`combase.dll`), fixed in `5348551b`. Job 40 at `5348551b`: **the first Windows archive, built and verified** (zip sha256 `4b87c78e…`, verified again on the Mac), installed as files; `crates/stategen` 10 unit and 16 fault-set pass on Windows; it showed **M08-W1-F1** (a rollback after an executable-only update left the install without its WSL helper), fixed in `1ea93bf2` with seven self-test cases and two revert proofs. Job 43 at `3c8265c5`: **F1 closed on Windows** (self-test 60/60 and revert proofs PASS under 5.1 and 7; the archive rebuilt and verified, zip `6811f627…`; the exe-only update, the both-halves update, and the refused incomplete rollback all as expected). Observed: the job 40 and 43 executables differ only in the PE link timestamp and PDB GUID, so the Windows build is not reproducible (no claim made; `/Brepro` is a W2 item). Gate on `3c8265c5`: `check.sh` exit 0, 4009 passed, 0 failed, 200 ignored. **Fuzz closing pass (1800 s each, all 17, 0 findings):** stopping rule **met for 7** (signing_request, registry_hm1, frame_codec, registry_line, known_hosts_match, runtime_instance, registry_script), **not met for 10** (sshconf_parse, gitedit_scan, agent_reply, control_frame, userauth_request, project_manifest, runtime_config, sshconf_eval, issuer_protocol, issuer_backup), which run on toward the 8 CPU-hour ceiling; per-target cov and ft in `fuzz/README.md`. Fuzz: the report now prints a stopping-rule column, claimed only from a last run of at least 1800 s whose coverage at corpus load equals its coverage at the end, with at least 7200 s in total and no finding. |
| M08 W2 (the W1 review's findings R01 to R09; then A34, the floors and matrix, the release set, reproducibility) | implemented_unverified | Branch `m08/w2`, on main `b157352e`. First commit: the post-merge records (the review archived; R09's stale lines fixed; the fuzz extracts kept under `tests/evidence/artifacts/m08-fuzz/` for R08(d)). R08 a, b, c, e: fuzz time counted per build (build identity per run; `fuzz/accounting.txt`), edges as the rule with features and corpus recorded, the six exit-1 runs named. **R01 to R03 (stategen):** a failed cleanup keeps the intent, so start-up removes the leftover (R01, moderate); only real generation directories count as evidence of a lost pointer (R02); a final ledger record of zeros is a torn tail (R03). By ruling, an append to a damaged ledger (anything but a torn tail) is refused and writes nothing; whether an attended repair may truncate is U0-Q8 in `docs/architecture/m07-u0-handoff.md`. **R04 to R07 (installers), one commit:** an interrupted update is recognised from the run's own evidence (R04; W2.1 replaced the leftover staged executable with an update marker, M08-W2-R01, and W2.2 made the marker end with its update, RC01); failure messages, the header and the runbook say what the code does (R05); the live-process check compares resolved paths in `install.ps1` and files (`-ef`) in `install.sh` (R06); staged helper files are hashed before any rename (R07). `install-selftest.ps1` 69 checks and `install-revert-proofs.ps1` PASS under pwsh 7 on macOS; `install-selftest.sh` 43 ok. **PC job 47 at `3ca2f844`: R05 to R07 closed on Windows; R04 reopened by the W2 review (M08-W2-R01), fixed in W2.1, Windows run pending** (69/69 and revert proofs under 5.1 and 7; the real archive's R04, R06 with a live PING copy through a relative and a junction prefix, and R07 cases all as expected). Part B: the Windows executable of `2bcf4dc0` is reproducible across two clones (`0624fbbf…`); the archive waits for a pair at a commit with the record split. A misleading closing message about `.previous` (job 47's observation) fixed, with two self-test cases. **W2-6:** reproducible across checkout paths: the Linux x86-64 and arm64 archives of `a186a293`, the macOS arm64 archive of `fb96ac35` (`-Wl,-S`), the Windows executable of `2bcf4dc0`. **W2-5:** the dry run at `76595543` recorded under `tests/evidence/artifacts/m08/release-dryrun/`. **Fuzz build `9dd72f8f` closed** after round 2's closing run (ruled after M06 W5): 8 met, 8 not met, and `gitedit_scan` with **finding M08-W2-F1** (low; owner U0): `find_blocks` in `crates/sshconf/src/edit.rs` is quadratic in time and allocation (993 KB: 4.2 s, 7.3 GB allocated in total on stable); the fuzzer's out-of-memory was the sanitizer keeping that churn. **F1 closed (2026-11-24):** fixed on main (`b14c210b`); on the merged fuzz build `13453c69d123f948` the whole-corpus replay at 1,024 MB passed (peak 636 MB) and 3,600 s of `gitedit_scan` ran clean (peak 816 MB). **Main merged into `m08/w2` at `1d7b2870`** (gate 4161/0/203). **Rehearsals done:** benchmark rehearsal 2 (all measurable spec 15.1 rows within budget; key handling under fast concurrent operations only, as ruled) and the six-hour soak rehearsal (both lanes pass). One regression test each, and each fails with its fix taken out; stategen 12 unit and 18 fault-set tests pass on the Mac (the devbox ran 11 and 18, at `19ddcb41`, before the 12th); clippy clean for the host and `x86_64-pc-windows-gnu`. **W2.1 and W2.2 (the W2 review's R01–R07 and the scoped re-check's RC01–RC07) are fixed; the merge candidate is `7905a671`** (records: `tests/native/m08/lifecycle/README.md` W2.1 and W2.2, `fuzz/README.md`, `tests/evidence/artifacts/review-m08/w2.md`). **Gate at `7905a671`:** every step exit 0 except `native-harness-selftest` (591 passed, 2 failed), both failures in M03's `lock_harness_records_unverified_lock_as_blocked`, with the Mac's load average about 14–18. That area is unchanged since `3943738d`, where the step passed. Rerun green at the same commit: the M03 self-test 23/23 three times, and the whole step 593/0. Accepted by the orchestrator as a timing flake of that self-test's ~1 s timeouts under load (it flaked once before, in M07's gates); its robustness fix is follow-up **F-LOCKFLAKE**. Rust tests 4161 passed, 0 failed, 203 ignored. **PC job 57 at `7905a671`:** every step passed except one finding. The installer self-test passed (85 checks) under 5.1 and 7, and the revert proofs passed to their closing line. The real-archive cases 7a to 7e were as expected, so R01, RC01 and R04 are closed on Windows. stategen passed, 12 unit and 18 fault-set tests. **The Windows archive is reproducible:** the two clones' zips are byte-identical (`7e47f124…`). stage-exe staged the reported executable (`5152a7a7…`), and `CARGO_TARGET_DIR` was refused before the build. **M08-W2-F2:** an unquoted `-Features default,iroh` failed PowerShell 5.1's parameter binding before the script's own refusal, so it failed closed. Fixed in W2.3 `2215e8a0`; closed by PC job 59 (below). stage-exe's first release run anywhere was the Linux x86_64 archive of `7905a671` on the Mac (`0a6e1545…`). **Devbox at `2215e8a0`:** every step passed but one (`tests/evidence/artifacts/m08/devbox-w22/`). The agent-delay self-test showed that W2.2's RC07 check missed a replaced socket on Linux, which reuses inode numbers. It was fixed in W2.3 `21e3a3ab`, which pins the peer process, and then passed 10 runs of 10 there. **PC job 59 at `8ba4f28c`:** `build-release-features-selftest: PASS (18 checks)` under 5.1 and 7, so **M08-W2-F2 is closed**. The self-test prints each case's exit code and `ok`, not the refusal line; printing that line is a note for the next change to it. **Gate at `8ba4f28c`:** every step exit 0, native-harness-selftest 593/0, Rust tests 4161/0/203. **Merged to `main` at `7b98f6b2`** (no-ff, tree = `8ba4f28c`). Reviews archived: `tests/evidence/artifacts/review-m08/w2.md` and `w2-recheck.md`. **Follow-ups:** F-LOCKFLAKE, the M03 lock-harness self-test's ~1 s timeouts under load (test-only, assigned by the orchestrator); and two fuzz memory watch items, `runtime_config` at 934 MB and `project_manifest` at 904 MB peak RSS of the 1024 MB limit in the defect hunt, for the campaign of record to settle. Status stays `implemented_unverified`: the candidate phase (W3) carries the records of record (A34 soak, fuzz campaign, benchmark, reproducibility pair) on the candidate build. |
| M08 W3 (U3c's test-kit-free release graph; U2b-1, the durable store-generation layout with H12 and H15; U1b's hostile-input boundaries; U2b-2 and H13's request epoch; the W3 review fixes) | implemented_unverified | **Merged to `main` at `e7fdb6d5`** (2026-11-26; tree = `ae600472`). Branch `m08/w3`, with main `3716ae1f` merged in at `ee022654`: U3c (`69283801`, `7f337da0`), U2b-1 (`7287ddaa`), U1b (`a9135472`), U2b-2 with follow-ups A and B (`065f3a45`), the review fixes (`a8641372`) and their records. **Reviews** (a fresh Claude Opus 5.5, the implementers' model family, a stated limit; `tests/evidence/artifacts/review-m08/w3.md`, `w3-recheck.md`, `w3-fix-report.md`, `w3-recheck-logs/`): the independent review at `065f3a45`, one blocking finding (W3-R01, fixed with a `BEGIN IMMEDIATE` re-read, a test, a revert proof and an audit of the class) and five that do not block (R02 to U2b-3; R03 to R06 fixed or recorded); the scoped re-check of `064f812b..a8641372` resolved all six items, and its RC01 to RC03 are handled (a GPT-6.2 Sol attempt stopped on a usage limit and wrote nothing). **Gate at `a8641372`:** every step exit 0, 4301 passed, 0 failed, 203 ignored; release gate 56 probes, 0 failed; native harness 612 passed. **Gate at `ae600472`** (documentation and evidence only above `a8641372`): 20 of 21 steps exit 0; the test step failed 2 of 4301 tests in code W3 did not change, under a heavy load from another project's build (`e2e_enroll_m03`'s 10 s step bound; `e2e_environment_runner_m06`'s operation still running at the caller's timeout), and both passed 3 of 3 focused reruns there (W4 follow-ups). **Native:** PC jobs 63 to 66c (H15 under a fault and R01 on NTFS, the rig `.tmp` counts) and the devbox runs for U2b-1, U2b-2 and the fix diff (`tests/evidence/artifacts/m08/`). Source: the merge's message and the records named. |
| M08 W4 (the security units SEC-1 to SEC-5 with their review fixes; the bounded request ledger and authority history; state restore, reset and repair; the live-grant index; the support bundle; the generated compatibility matrix; the Windows packaging fixes; the W4 review fixes RF1 to RF4b) | implemented_unverified | **Merged to `main` at `954a1512`** (2026-11-29). Branch `m08/w4` at `f772430b`, with main `49095eb2` merged in at `f101d4cc`; its units and rulings are in `docs/architecture/m08-w3-units.md`. **Reviews:** split by author family, with Grok accepted as the third family (`475415f1`); RF2 (GPT-6.2 Sol) fixed SEC-4's W4C-1 to W4C-7; RF1, RF1b, RF3, RF3b, RF4 and RF4b (Claude Opus) fixed the rest and PC job 74's findings. The RF1 re-check (Grok, W4F-R): 24 fixed, 1 partly fixed, 0 not fixed; the joint re-check of RF1b, RF3 and RF3b (Grok, W4J-R, at `b986c486`): 8 fixed, no new finding, so every W4 review fix has a cross-family re-check. **PC job 74 at `b986c486`: FAIL** (3,840 passed, 13 failed, 52 ignored). Its J74-1 was a test-isolation breach: five `e2e_run_m02` tests started the real in-box `ssh.exe` with fixture aliases under the owner's account, and it failed with "Could not resolve hostname", so no connection was made. RF4 moved those tests to the `HEIMDALL_TEST_PINNED_CLIENT` seam, and a debug build now refuses the in-box client under the `run`/`connect` test variables without it; J74-2 to J74-5 were fixed there too. **PC job 75 at `894288fb`, the run of record: PASS** (152 binaries, 3,872 passed, 0 failed, 52 ignored; every named W4, RF4 and RF4b row `ok`; the installer self-test 86 of 86 under 5.1 and `pwsh`; the eight SEC-2 rows; no residue; `tests/evidence/artifacts/m08/pc-job75-894288fb/`). **Devbox:** 15 steps at `b986c486` and 19 at `894288fb`, all passed (`devbox-w4cand`, `devbox-w4cand2`). **Open at the merge:** `a26_iroh_routes_trust`, an intermittent that predates W4 (fixed in RT1); the flat-backups purge test is `#[cfg(unix)]`, so on Windows `remove_flat_backups` is compiled and linted only. The W4 tip's gate figures are not recorded in the repository. Source: the merge's subject, the branch's commits and the records named. |
| M08 RT1 (a moved authority generation never re-issues a live grant; a re-key keeps its bindings and rewrites their files; client revocation and a pause leave running grants to their bounds; the login-item poll; the regenerated M06 inventory) | implemented_unverified | **Merged to `main` at `417474f4`** (2026-11-29): one commit, `7be04615` (Claude Opus), on `954a1512`. `maintain` counts a pair live while the runner reports an unexpired certificate, whatever its generation (ADR-0012 §4 item 2, dated note); `RunnerIssuance::prepare` refuses (`KeyInstalled`) to replace a fully installed key; a re-key of a key not fully installed keeps every binding, and their files are written again at the completing install; narrowing stays the runner's, and `docs/user/limitations.md` says that client revocation and a policy pause leave a running grant signing to its bound. Tests: the moved-generation, prepare-guard, narrowing, lifted-cutoff and re-key-files integration tests, the two-job plain-ssh e2e, `a26_iroh_routes_trust` made timing-independent; `login_entry_m04` polls launchd (bounded) before asserting; the M06 case index and inventory regenerated (48 W4-era tests). **Re-check** (Grok via Cursor; `docs/architecture/m08-w3-units.md`, RT1): no blocking finding; it ran both revert proofs (tests 1 and 5), and Q4's file-login test fails with the fix reverted; N1 (nothing retries a failed rewrite; the comment that claimed a retry is corrected) does not block. **Devbox at `7be04615`:** rows r1 to r5 and rq4 each 1 passed, the whole controller-driver suite 80 passed (`tests/evidence/artifacts/m08/devbox-rt1/`). **PC job 76 at `7be04615`: PASS** (`rt1-test1` 1 passed; the controller-driver suite 78 passed: its two `#[cfg(unix)]` tests are runner-only paths, and Windows is not a runner in 1.0; `tests/evidence/artifacts/m08/pc-job76-7be04615/`). **Post-1.0:** Q5 (an ended grant stays in the controller's delivered set). The M02 inventory script's `jq` filter that RT1 named is fixed in `m08/a33h` (merged into `m08/rc` at `0ea5a91e`). Source: the merge's subject, the commit's message and the records named. |
| M08 U8 (the combined exit suite, the M08 records, the claim audit, the gate ledger and the candidate worksheet; m08-plan §2 U8) | in_progress | **Phase A** on `main` `872921c2` (branch `t3/u8-phase-a`, local; not reviewed, not gated): the M08 case index (`tests/native/m08/case-index.json`, 68 sections, every earlier exit group reused by reference, m08-plan rule 7) with its runs template, generator wrapper (`m08-evidence.py`: reuse, linked records, labelled exit rows, account kinds, the claim-audit gate), `refresh-inventory.sh` (refuses until the M02 `jq` filter is fixed), `steps-to-log.py` and self-tests; the claim audit (`claim-audit.json`, `claim_audit.py`: 165 sentences, 19 claims-table entries, 14 residuals; 22 rows open, 160 intended); nine record skeletons `tests/evidence/m08-*.json`, every one `not_started` (no run at a candidate build); `docs/architecture/m08-exit.md` (the gate ledger; verdict pending); `docs/release/candidate-worksheet.md` (populated where the candidate is not needed; decision empty). Static checks only (`--check-sources`, `claim_audit.py --check`, `validate-records.py`); nothing built. **Phase B** written on C1 `8ea666d7` and rebased onto C3 `e2349a2c` (branch `t3/u8-phase-b`, local; not reviewed, not gated). C2 `4b1cf159`: `tests/evidence/m08-claims-a07-a23.json` from the C1 runs, verified on macOS, the devbox and the PC, with C1's four failures by construction declared under the orchestrator's ruling (A) (the harness-only `87f395fa` and `5843be82`). For C4 and later: the index corrections (A31's `restore::tests` path; M01-A17-local's test renamed by W10's `2f55a86a`, read through the new `renamed` reuse key; `observation_targets` holding every target the references pull in, which `--check-index` now enforces; WINDOWS-EXACT = PC job RC-3.3's four tests; A33's release-container row from A33H's harnesses); the generator's record-level `environment` and `supplementary_pre_candidate` (citations that set no row); the claim audit (every W10 sentence has a row; Q5: LIM-062 named, LIM-063 and LIM-109 narrowed; five W10 narrowings and an estimates sentence accepted by the lead and the orchestrator, with three post-1.0 items; 202 rows intended and 19 open at C1; rebased onto C3, 221 intended and 0 open, the 19 claims-table rows re-pointed as C3's `claims.rs` points them); A33R's evidence (`tests/evidence/artifacts/m08/a33r-af88b1a4/`, supplementary, pre-candidate); the record skeletons rewritten at C1, all still `not_started` (the soak with lane L's previous build and Docker's figures; the fuzz campaign with all 24 targets from zero, one container); `m08-exit.md` and the worksheet re-read at C1; the shared self-test line (Q8) and the W3, W4 and RT1 rows (Q10). Static checks only. The freeze check's two outputs are in the worksheet and the soak record: 46 paths, every one on the allow-list, and in `crates/` only `claims.rs`. **C4 records batch** (2026-12-01; not reviewed, not gated): C3's bundles archived and `tests/evidence/artifacts/m08/exit-e2349a2c/runs.json` filled at C3; T's build records (`m08-archives-c3/`); `m08-a34-benchmarks.json` `implemented_unverified`; the umask-002 set, the CLI wording check and the fuzz setup archived. Round 3 (the orchestrator's rulings (A) to (E)): `fill-run-facts.py --tested-commit` (build_commit C3); `named_failures_by_row` in `m08-evidence.py`; `matrix_check_candidate` and `claim_audit` moved to the gate; attempt 1 archived, not a row source; `m08-release-artifacts.json` `blocked` with C4's checks. The case records wait for `claims_table` and PC job 82's `windows_launch` rows. |
| M08 rc.1 candidate (C5: T, the records commit X, X+1 and the candidate archives; the go/no-go record) | implemented_unverified | T `34bd8f06` (the tested commit), X `e4b782d0` (the release base: records, documents and harness files; check A empty), X+1 `9a1609ad` (the candidate matrix only); four candidate archives built from X+1, each equal to T's executables (check B) and passing `verify_artifact --candidate`; the external index `SHA256SUMS` `aca505e1` (`tests/evidence/artifacts/m08-archives-x1-9a1609ad/`). The go/no-go record is `docs/release/candidate-worksheet.md`, its decision `preview-only` (§16), revised to `no-go` as built on 2026-12-16 (ruling 78, WINT-R01) and superseded by the next candidate; nothing was published. The records stay below `verified` for the rows blocked on owner inputs (B2, B3, B9, B13, B15, B16, the owner's PC window and lockable console). |
| M08 rc.2 candidate (C6: T2, the records commits X, X+1 and the candidate archives; the go/no-go record) | implemented_unverified | T2 `89ac7ffc` (the tested commit, 1.0.0-rc.2), X `70ac770b` (the release base: records, documents and harness files; check A from T2 empty), X+1a `20049118` (records only) and X+1 `3d1f3426` (the candidate matrix only; `02a452d9`, which also carried the C6 review records, was a superseded build attempt, ruling 121); four candidate archives built from X+1, each equal to T2's executables (check B), the Windows zip reproducing T2's `heimdall.exe` `2d0b9895` (ruling 123), each passing `verify_artifact --candidate`; the external index `SHA256SUMS` `fe4341a5` (`tests/evidence/artifacts/m08-archives-x1-3d1f3426/`); `check.sh` exit 0 at X, X+1 and X+2 `85a3f02b`. The go/no-go record is `docs/release/candidate-worksheet.md`, its decision `preview-only` (§16, ruling 125); publication is not authorized. The records stay below `verified` for the rows blocked on owner inputs. **Owner inputs** (§15): B13 and B16 (signing); B15 (clean machines); B2 and B3 (fresh accounts, including the Windows local-mode cross-user rows); B9 (native Linux arm64); the owner's idle window on the PC (WSL, with the 6-hour PC cross-check); the soak's lane R; the devbox account's `authorized_keys` line for the NucBox relay key (the owner keeps or removes it; nothing of Heimdall's uses it after C6); the owner's release authorization (M09-T06). **Next actions after rc.2:** the M01 harness residual (re-point A17-local's removed test, make M01's lister resolve `model_operations`, regenerate the required inventory; worksheet §8); A32's Codex items (a) `--meta-fd` with an fd redirect, (b) the capture gap for non-shell tool calls, (c) the exit-3 `interaction_unknown` guidance (§10); the UX exit-3 guidance for `run` refused before launch (§8); the soak's lane M (no harness, ruling 88); the benchmarks' watch limits (P's watch and the load in B's windows unmeasured, rulings 93 and 96). |

## Owner decisions under delegation (2026-10-31)

ADR-0004 records every decision. Still blocked on a physical input only the owner has:
- an operator at the console for logout/reboot probes and for observing a UAC prompt (P-A06); screen-lock probes may run when the console has been idle ≥ 15 min (ADR-0004 §2);
- one elevation consent to create a disposable second Windows account (P-W05, P-W06 cross-user, P-B11);
- a disposable 1Password account (P-W10) and a disposable Windows host (P-W11);
- Apple Developer membership for Developer ID signing and notarization (G04 D3, ADR-0002 Q-F).

## Worklog (current)

- Goal: release-ready V1 candidate (plan §10), all open items done; publishing stays a separate action (plan §10.3).
- Done 2026-10-31: ADR-0004 (delegated decisions), ADR-0005 (recipe B1; three Codex review rounds, accept), ADR-0006 (G08 baseline) + Rust workspace skeleton f5616784; X4 Windows stores verified; G03 P-B08/09/10 verified.
- M01 wave 1 ran as workflow `wf_244d841f-7b7` (U1 contract tests, U2 authority, U3 time, U4 store, U6+U7 Unix IPC + signing framer, U6w Windows pipe tested on the PC) + integrator.
- Design review done (Codex, `tests/evidence/artifacts/review-m01-design/`): proceed after fixes, 1 blocker (time model: boot-scoped continuous budgets, high-water, reboot sync) + 8 major (expired-key markers, attended confirmation decisions, binding/snapshot store APIs, recovery intent/receipts, issuance substrate, OutcomeUnknown settled-vs-final, event snapshot/replay/live, test harness wiring) + 1 minor (hello required ⊆ negotiated). Orchestrator rulings as summarized in the 2026-10-31 thread; applied by a design-fix round after wave 1, before U5.
- Wave 1 committed bae96744 + 78c701cc (implemented_unverified; check.sh 0, 253 tests).
- Design-fix round M01-T00-design-fix integrated (implemented_unverified):
  - What went in: the review's blocker and majors, escalations E1–E15, and rulings R1–R8 (ADR-0006 §13.2) plus the §13 questions (§13.3).
  - check.sh 0 with the test-discovery step: 308 tests, no 0-test target.
  - Store migration 0002 (SCHEMA_VERSION 2).
  - Windows pipe SDDL owner = the creating process's SID. Natively the first run exited 101 (ERROR_INVALID_OWNER) and the second exited 0 (`tests/evidence/artifacts/m01/u6w-native/r6-owner-sddl{,-2}/`). The cross-user case is blocked on the second Windows account.
- Design-fix round committed as f9ed3454.
- Codex design re-review round 2 at f9ed3454 (`tests/evidence/artifacts/review-m01-design/round2/review.md`): proceed after fixes.
  - F02, F04, F05, F07 and F10 are resolved. F01, F03, F06, F08 and F09 are partial.
  - New findings: N01–N04 and N06 major, N05 minor.
  - I checked N01 (shorten drops the tolerance margin) and N05 (reboot below the high-water mark accepted) against the code: both are real.
  - Rulings (in the fixer's brief; it records them in ADR-0006 §13.4):
    - every widening action and every added authority goes through a decision record;
    - the client gets an explicit y/N confirmation;
    - the reboot check is strict;
    - the full issuance predicate applies at reserve and at publish;
    - an oversized event ends the subscription at the last delivered cursor;
    - the fake adapter gets a durable effect ledger, for service-death A06.
- Fixer M01-T00-review2-fix is done (implemented_unverified; check.sh 0 on the shared checkout). N01–N06 are applied, and the rulings are recorded in ADR-0006 §13.4.
- My rulings on the fixer's three questions are in ADR-0006 §13.5 and the m01-plan U5 notes:
  - every ancestor must be issuable, and a delegated child holds an owned reference on its parent;
  - generation is compared with the last validated generation, with automatic re-validation;
  - extensions come from the resolved scope.
- Wave 2 (workflow `wf_11ee3572-cd2`, 12 agents, all completed) and the round-2 fixes are committed as ea074b8b (implemented_unverified).
  - My own check.sh run: exit 0, 513 passed, 0 failed, 1 ignored (the launcher child entry). The 7 m01 records validate against the schema; all are `in_progress`.
  - Native runs: Linux devbox ran all 21 test binaries, all passed, but on a build from before the gap fix. Windows ran on an earlier build. vps1-edge is blocked: Tailscale SSH policy refuses the configured user.
  - The critic found G01–G18. The gap fix closed all but G09 (Windows service-level runs), G14 (records not tied to a commit) and G15 (attendance order).
  - Rulings on the wave-2 escalations: ADR-0006 §13.6.
    - A pause blocks only new activations and bindings (POLICY_PAUSED). This corrects a stricter reading.
    - Pending decisions after an unrelated generation change: strict DECISION_STALE.
    - The child's parent reference is also dropped at `revoking`.
    - N06 can be proven in-process for M01, with jitter required.
    - Policies are merged fail-closed.
    - A later cutoff is widening.
    - The CLI sends Attend first.
    - New `Request::Shutdown` (`service-control/1`), with Windows runtime tests run natively.
- Rulings committed as 93c60d3b.
- Code reviews:
- Codex code reviews of 93c60d3b are done (`tests/evidence/artifacts/review-m01-code/area-{a,b,c}.md`). All three say "fix first".
  - A: 7 majors and 1 minor, reproduced with probes.
    - A01: publish uses a stale time observation.
    - A02: commit is admitted under TIME_UNCERTAIN.
    - A03: prepare runs after the deadline.
    - A04: an unmet offline minimum still reports ACCESS_READY.
    - A05: a failed event catch-up skips an event.
    - A06: a fresh decision reuses the old delta.
    - A07 (minor): duplicate approval records.
    - A08: pause revalidation, covered by §13.6 item 1.
  - B: 4 majors and 2 minors.
    - B01: the harnesses `rm -rf` non-exclusive scratch directories.
    - B02: a stale cleanup retry causes a zero-delay loop.
    - B03: the Windows IPC harness masks a later suite's failure.
    - B04 (minor): sleep detection waits for the next tick.
    - B05 (minor): a pipe-name buffer length is given in bytes, not UTF-16 units.
    - B06 (minor): the unsafe inventory is incomplete.
    - B07/B09 (majors) and B08 (minor) are covered by §13.6.
  - C: 2 majors and 1 minor.
    - C01: a JSON usage error returns no envelope.
    - C02: the evidence generator loses wildcard coverage when a target is missing.
    - C03 (minor): a nonzero exit does not block `verified`.
  - The reviewers confirmed sound: the idempotency, decision-completion, recovery, IPC permission, framing and exit-code paths.
  - Fixes for all of these start once the §13.6 workflow finishes, because they touch the same files.
- The §13.6 rulings are implemented (workflow `wf_c0198760-330`) and committed as 452fcbd4. My check.sh run: exit 0, 541 passed, 0 failed, 1 ignored. The native Windows run 2 exited 0 on an uncommitted tree; run 1 found that inherited stdio handles hung the detached runtime, and that is fixed. ADR-0006 §13.6 items 10–11 are recorded.
- The code-review fixes (workflow `wf_886acd0c-ce2`) are committed as 10414f10. My check.sh run: exit 0, 576 passed, 0 failed, 1 ignored.
  - Every finding has a red-at-base test.
  - B05's Windows unit test and the B01/B03 harness changes are not yet run natively.
  - ADR-0006 §13.7 records my rulings on the fixers' escalations. ADR-0005 §3.5 has an amendment for the re-reservation ordering.
- Running:
- Codex fix-delta re-review at 10414f10 (`tests/evidence/artifacts/review-m01-code/round2.md`): fix first.
  - A01–A04, A06, A08, B01–B08 and C01–C03 are fixed. A05, A07 and B09 are partial.
  - New findings:
    - R01 (major): a re-reservation is published before the issuer signs it.
    - R02 (minor): a shared-approval wait is multiplied by the number of waiters.
    - R03 (major): retention can silently drop a held-back event.
  - R04–R09 are the §13.7 items now being implemented.
  - Next: fix R01–R03, then a targeted round-3 re-check.
- The §13.7 items are implemented (workflow `wf_b2f9242d-155`) and committed as c0af11a6. My check.sh run: exit 0, 595 passed. Migration 0003 sets SCHEMA_VERSION 3. The ADR-0006 §13.8 rulings are recorded.
- Running: workflow `wf_a33d445a-5c2`, the §13.8 rulings, with three fixers:
  - H1, operations: R01 issuer re-reservation, R02 one wait bound per request, terminal transitions for withdrawn authority, and creator cancel after approval;
  - H2, events: R03 retention-gap resync;
  - H3, runtime: descriptor hygiene for the intermittent concurrent-start hang.
  - The integrator runs check.sh twice, to catch flakiness.
- The §13.8 work is committed as 01747a6b.
  - The integrator's two check.sh runs were identical: 620 passed, 2 ignored.
  - I pruned target/ from 19G to 0 and ran check.sh from a clean build: exit 0, 620 passed. target is now 3.2G.
  - The macOS descriptor leak was reproduced at the base (7 hangs in 60 runs) and is fixed.
  - The ADR-0006 §13.9 rulings are recorded:
    - under uncertain time, only the continuous budget expires a grant;
    - re-validation takes its context from the grant;
    - interrupted withdrawals complete;
    - the Windows handle-list residual moves to M04.
- Running:
  - the Codex code review round 3 at 01747a6b, writing to `review-m01-code/round3.md`;
  - workflow `wf_0b82e5b5-9e6` for §13.9 items 1–4.
- Codex code review round 3 at 01747a6b (`review-m01-code/round3.md`): fix first.
  - R01–R09 are all fixed.
  - S01, S02, S03 and S05 are the §13.9 items 1, 2, 3 and 4. S01 and S02 were reproduced with probes.
  - S04 is new (minor): the descriptor-hygiene fallback scan is partial but still reports success.
  - My S04 ruling: scan up to the hard limit if it is finite and at most 1,048,576; otherwise return an error, so spawn and startup refuse.
  - Delegated as M01-review3-S04 (Claude Opus 5.5, shared checkout, platform.rs scope).
- §13.9 items 1–4 (workflow `wf_0b82e5b5-9e6`, migration 0004, SCHEMA_VERSION 4) and S04 are committed as 2142c81a. My check.sh run: exit 0, 637 passed, 0 failed, 2 ignored. The ADR-0006 §13.10 rulings are recorded:
  - the grant origin is a column;
  - a missing mechanism makes the grant degraded instead of ending it;
  - revoke-sweep retries use bounded jittered backoff;
  - the case index covers r136–r139.
- §13.10 items 2, 3 and 5 (workflow `wf_e4d70f86-2c6`) are committed as ca21d621, with the §13.11 confirmations. My check.sh run: exit 0, 652 passed, 0 failed, 2 ignored.
- Running at ca21d621, both at once:
  - task M01-evidence-ca21d621: macOS check.sh, Linux devbox via run-linux.sh, the Windows PC via run-windows.sh plus the windows-ipc harness, regenerated m01 records, a redaction scan;
  - Codex code review round 4 of 01747a6b..ca21d621, writing to `review-m01-code/round4.md`.
- Round 4 is done: fix first.
  - S01, S02, S04 and S05 are fixed. S03 is partial.
  - New, both reproduced with probes:
    - T01 (major): a failed completion commit bypasses the remote-revocation retry cap.
    - T02 (major): removing the original adapter falsely completes a pending remote revocation.
  - Rulings in ADR-0006 §13.12 (not committed yet; the evidence run is building ca21d621 in the main checkout):
    - T01: claim a round durably before calling the adapter.
    - T02: track each obligation per adapter. A missing adapter leaves it pending and visible (adapter_unavailable).
  - Fixer M01-review4-T01-T02 is running in its own worktree, from ca21d621.
  - After it: apply its diff, validate, commit, re-run the native evidence at that commit, and run a round-5 check.
- Native evidence at ca21d621 (`tests/evidence/artifacts/m01/exit-ca21d621/`):
  - macOS 652 passed, 0 failed, 2 ignored (check.sh 0); Linux devbox 587/0/2; Windows 11 546/0/1. Every script, step and binary exited 0.
  - The Windows-only B05 test ran natively.
  - Records: A06 and A07 are verified. A08, A17-local, A19, A29-local and the exit claims are in_progress, because 8 Unix-only tests are absent on Windows (no failures).
  - Ruled in §13.12 item 4: those 8 are marked platform_only; the Windows owner-only ACL check moves to M04.
  - The validator (`minischema.validate`) returns errors and never raises, so the earlier one-line checks were vacuous.
  - New check.sh step `evidence-records`, which self-checks. Re-check: 86 records, 0 invalid.
- T01/T02 are fixed: the fixer's worktree diff is applied and committed as d64503f5. My check.sh run: exit 0, 664 passed, 0 failed, 2 ignored. ADR-0006 §13.13 rulings:
  - the adapter identity is stored on the grant origin;
  - every pending answer is tracked;
  - the retry cap is per obligation;
  - interrupted rounds are due immediately.
- Running: task M01-rulings-13-13 (shared checkout), for §13.13 items 1–4, plus the case index (8 Unix-only tests marked platform_only; r1310/r1312 indexed).
- Then, at that commit and in parallel: Codex review round 5 and the final native evidence run. Then the M01 exit record.
- §13.13 items 1–4 and the case index are committed as b933d3eb.
  - I pruned target/ (9.5G to 0) and ran check.sh from a clean build: exit 0, 675 passed. The 20 mutations were all caught.
  - ADR-0006 §13.14 rulings:
    - the preparing adapter is the only responsible adapter in M01;
    - an effect receipt with the adapter unavailable becomes an adapter_unavailable obligation;
    - the remaining store/domain tests get indexed.
- Running:
  - Codex review round 5 at b933d3eb, writing to `review-m01-code/round5.md`;
  - task M01-rulings-13-14 for §13.14 items 2–3, in the shared checkout.
- Next:
  - integrate those;
  - run the final native evidence at the resulting commit;
  - write the M01 exit record.
- Codex review round 5 (`review-m01-code/round5.md`): T01 and T02 are fixed. U02 (major) is the §13.14 item 2 gap; U01 (minor) is the inspect view overwriting overlapping records.
- Task M01-rulings-13-14 is done (uncommitted): 678 passed, 4 mutations caught. It surfaced an existing intermittent time-property failure: props_rev2 has no fixed seed, and a synchronized reboot with drift −1 is admitted at the true bound.
- My ADR-0006 §13.15 rulings:
  - U02 regression for the reviewer's path;
  - U01: inspect combines every record covering a grant;
  - recovery cleanup never calls revoke for a grant that has a pending record;
  - time property: `sync: true` ⇒ drift 0 (trusted-sync assumption), a named limitation test, a fixed seed.
- Committed as 6230acf9: §13.14 items 2–3, §13.15 items 1–5 and §13.16 (`remote_pending_reasons` is always an array). check.sh exit 0, 686 passed, 0 failed, 2 ignored; 86 records valid. Includes the round-5 review.
- Running at 6230acf9, both at once:
  - task M01-evidence-6230acf9: the final native evidence on macOS, devbox and Windows 11, and the records;
  - Codex review round 6 of b933d3eb..6230acf9.
- If both come back clean: write the M01 exit record, then plan M02.
- Then: validate, commit, final native evidence and a small final review check, then the M01 exit record.
- After that, at one commit and in parallel:
  - native evidence runs (devbox, the Windows PC) and regenerated m01 records;
  - a final Codex check of 01747a6b..HEAD.
  - Then the M01 exit record.
  - Workflow `wf_b2f9242d-155`, implementing §13.7 items 2–6 and 8: G1 authority (items 2–5, maybe a store migration 0003) and G2 evidence/CLI (items 6 and 8), then an integrator.
- After that: native reruns on devbox and the Windows PC from one commit, regenerated m01 records (G14), and the M01 exit record.
- Next:
  - native reruns on Linux and Windows and regenerated records against a commit;
  - fixes for the review findings;
  - then M01 exit, then M02.
- Note for G06: Dependabot reports 4 rustls advisories (1 medium, 3 low) in the disposable X5 evidence lockfile `tests/evidence/artifacts/g02-r4/x5/rust-embed/Cargo.lock`. Production does not use it. An Iroh embedding in M06 must pin a patched rustls.
- If interrupted: resume the workflow from its script in the session's workflows/scripts dir, using resumeFromRunId. Units write only their owner paths (docs/architecture/m01-plan.md).

## Owner decisions and inputs (2026-10-06)

- **G02:**
  - D1 language: deferred until more research and experiments (round 4) and
    G03 Windows/WSL testing.
  - D2: the owner's personal ergonomics are not a factor; the row becomes
    agentic and open-source maintainability.
  - D3: the orchestrator's rulings stand.
- **G04:** D1–D5 are all yes (new grants under lock; memory-only working key;
  signed macOS bundle; P5 may create and delete a CTK identity in the real
  token store; encrypted offline K_ca backup). Q4 was delegated, and the
  decision is recorded in g04 §9.1.
- **G03:**
  - E-2: default non-exposure is accepted.
  - E-3: the clients are Claude Code, Codex, Pi, Cursor and OpenCode. The
    upstream set is re-asked.
  - E-4: delegated; no packaged client (keep it simple).
  - E-5: delegated; accept and disclose. Recorded in g03 §6.1.
- **Primitives Q1:** accept and disclose (option a).
- **Windows host:** the owner's Windows 11 PC with WSL2 Ubuntu
  (reached over the owner's tailnet) is
  available for G03/G02 testing. A dedicated, revocable test key is waiting
  for the owner to install it (the orchestrator does not extract the owner's
  Termius credentials).
- **Cleanup:** `d.env`, `p.env` and the Heimdall `/tmp` residue (1209
  entries) were deleted on 2026-10-06 with owner approval.
- **Still open from the owner:**
  - macOS lock/logout/reboot probes;
  - the SSH pain-point list;
  - E6 (Win32-OpenSSH Preview baseline);
  - E8 (doc snapshots);
  - whether a record that ran everywhere except Windows is `verified` or
    `blocked`;
  - whether synthetic canary-format strings in test inputs break the canary
    rule;
  - the E-3 upstream set.

## Decisions recorded by the orchestrator

- 2026-10-03: G02 contract clarifications K1–K12 (`docs/g02/slice-contract.md` §9).
- 2026-10-03: gate-probe status convention (`tests/evidence/README.md`).

## Blockers

- Windows 11 / WSL2 host: available (owner PC). Access works with a dedicated test key (`from=`-restricted) since 2026-10-06. Probes that need a second Windows account or admin rights are still blocked until authorized.
- Owner-driven macOS screen lock, logout and reboot cycles block the G04 lock probes.
- An owner pain-point list blocks the ADR-0001 baseline-friction worksheet.

## Resume notes

- Workflow results are in `tests/evidence/artifacts/m00-wf{1,...,6}/`. `m00-wf6/` holds round 3c.
- G02 prototype rounds are closed (contract §9.5, 6de1d95).
- Final commits:
  - harness 2.4.2: c07f702
  - TS verdict: 767aeac
  - Go: 38b6b72, 139/139 darwin+linux
  - Rust: d8f0cbe, 139/139 darwin+linux
  - measurements: 97417f7
- ADR-0002 revised after review-2 (a8cf583) and parity probes (§6.1). It is ready for the owner.
- `d.env` / `p.env` in the repo root (2026-10-03 16:50, keys PATH and HOME only) are stray env dumps from an earlier session. They are not committed. Delete them at cleanup with the /tmp residue: `/tmp/hpa*` (~930 dirs), `/tmp/M00-T05-*`, `/tmp/r4fix`, `/tmp/hp-*`, `/tmp/bun-src`, `/tmp/ts-research`.

## Next actions

0. **2026-10-31 session (heimdall-27):**
   - Owner rule change: `git push` and use of the owner's SSH config, keys and agent to reach the owner's machines (Windows PC, devbox, vps1-edge) are allowed (AGENTS.md, 218e7417). The repository is public; `main` was pushed for the first time (fast-forward from the initial commit). Older commits still contain the owner's user names, the PC's host name and tailnet address, and one Windows SID (identifiers, not credentials); the current tree is redacted.
   - Done and pushed: G04 P5 v3 real-store run (b5a528cb: unlocked row verified/fail, login measured, limit clause fails again; ran without the D4 confirmation the v1 record asked for, disclosed); X1c post-fix artifacts natively on linux-x64 (972321ce, 139/139 both); X5 Iroh natively on linux-x64 (51413ebb, verified; Windows blocked on Q-G; X5's loopback claim corrected: a transient wildcard-bound UDP socket per endpoint); X1d post-fix artifacts on two Linux hosts without any Go or Rust toolchain (c1327d1e, 139/139 both).
   - M00-T02: fix3 and fix4 with two independent rechecks (Codex GPT-6.1 Sol): verified. New: compare exit 5 (off-pin), GONE class, per-source deadline, word-boundary excerpts, recorded upstream URLs, head-less HTML fix; the 2026-10-31 drift ledger; S34 qualification recorded for G07 (default T3 pairing now includes relay management; a shell/full-access agent can mint a fully scoped session); S29 (OpenTUI now needs Zig 0.17.0) does not affect the frozen TS candidate. The default python3 3.15.2 cannot reach the OpenBSD/OpenSSH sources over TLS; live steps used python3.13.
   - Owner questions now: ADR-0002 §10 D1 and Q-A–Q-G (Q-G new: Iroh on Windows), D3 (k)/(l); D4 coverage of further P5 real-store runs; the rest under "Still open from the owner".
1. G02 round 4 (owned by session heimdall-83 since the 2026-10-09 reboot):
   - **X2 done** (101aeeb; `tests/evidence/artifacts/g02-r4/x2/RESULTS.md`). 24 cells, all hidden checks pass, effort equal. Calibrated cross-cell reviews (`t1-calibration/`, `cross-review/T{2,3,4}/`): two causes of an untested major, each in 2–3 of 3 Go cells and no Rust cell (T1 job-control recovery; T3 Bubble Tea wide-character renderer bug), each reproduced independently (`t1-calibration/verify/`, `cross-review/T3/verify/`). History of the three attempts, the excluded contaminated cells and the reruns: RESULTS.md §3 and `runs-excluded/NOTE.md`. Scratch: `~/.local/share/heimdall-m00/r4-scratch/` (x2c-audit, rescore*, review3-*).
   - **Re-score done:** three blind scorers (Codex GPT-6.1 Sol 3.75/3.80, Claude Fable 5.1 3.70/3.90, Claude Opus 5.5 3.50/4.00, Go/Rust) and the orchestrator's pre-registered 3.50/3.90 all lean Rust (`tests/evidence/artifacts/review-adr-0002/rescore-r4/`).
   - **ADR-0002 revision 3 done:** gates updated with native Windows/linux-x64, §7 re-scored (Go 3.50, Rust 3.90; provisional until Q-D), Iroh section from X5, owner questions Q-A–Q-F with a default path, D3 (k) §9.7 batch path and (l) X2 rubric. Review-3: evidence fidelity (Codex GPT-6.1 Sol) and decision logic (Claude Fable 5.1), two rounds each, every finding applied (§13; `tests/evidence/artifacts/review-adr-0002/review-3/`). Also `slice-contract.md` §9.7 and `tests/evidence/g02-{go,rust}-x1b-windows.json` (verified/pass, 71/71).
   - **Next:** the owner answers D1 and Q-A–Q-F. No M01 work before D1 is recorded in ADR-0002 §10.
2. X1 is done:
   - G03: commit 36a8751. Windows 9/12 executed; WSL 11 pass, 2 in_progress, 5 blocked.
   - G02 native: commit 48f854a. linux-x64 139/139 for both; windows-x64 Go 63/63, Rust 60/63 gating before §9.6.
   - Contract §9.6 (Windows rulings): 7127b20.
   - X1b Windows fix round is done:
     - Baseline under §9.6: Go 67/71 (batch-file injection), Rust 68/71.
     - After one fix round each: Go 71/71 (refuses .bat/.cmd, 84c7665) and Rust 71/71 (GetFileType checks, 001a791). Both still 139/139 on darwin+linux.
     - Independent reviews found no major in either.
3. Still blocked on the owner, for G03:
   - a disposable second WSL distribution and WSL restarts (P-B08/09/10);
   - a second Windows account (P-W05, P-W06 cross-user, P-B11);
   - a disposable 1Password (P-W10);
   - a disposable host (P-W11);
   - an operator at the console (P-W07 Ctrl-C, P-A06 UAC, P-B07 lock);
   - X4 Windows DPAPI/CNG/TPM, which write to the user key store and the TPM.
4. ADR-0002 re-score: done (item 1).
5. G04 follow-ups:
   - P5 ran twice, both unlocked, against the real store (one identity each, deleted by exact hash; store empty before and after). Record: `blocked` / fail. Unlocked row `verified` / fail; lock row `blocked`.
     - v1, 2026-10-09 (commits 34ffe3e and 26fed81): fixture login not measured, because of a v1 probe defect.
     - v3, 2026-10-31T20:09:28Z (probe v3 as committed in 34ffe3e; Aqua session; macOS 27.0.1; self-test 132/0 just before): exit 1, run record `verified` / fail. Artifacts: `tests/evidence/artifacts/g04/p5/20261031T200928Z-unlocked/`.
       - Reproduced from v1: the CTK key loads and signs only through `ssh-add -K -S`; export is refused but `sc_auth` exits 0; after delete the agent lists the key but cannot sign.
       - Limit clause (fail, reproduced): a random non-matching `KEYCHAIN_CERTIFICATES` still loads the key, so Heimdall cannot rely on it to select an identity.
       - New: fixture login measured. Certificate login to ca1 through the dedicated agent passed in the setup check and 3/3 samples; the ca2 and no-agent controls were refused. The user-presence flag was not observed (inferred set, because sshd accepted without `no-touch-required`).
       - Orchestrator reports, not archived: the fixture came up at 20:09:20Z on 127.0.0.1 only and `down.sh` exited 0; `sc_auth list-ctk-identities` listed 0 identities afterwards.
   - Remaining for P5: the lock row, which needs the owner at the console (`g04_ctk_probe.sh --mode lock`, v3; it creates and deletes one more identity).
   - Open owner question: does D4 cover further real-store runs, including the lock run? Disclosure: the v3 unlocked run was started without that confirmation, relying on the earlier note here ("The next real-store run creates and deletes one more identity under D4"). The v1 record had said it needed the confirmation. The identity was deleted by exact hash and the store matches its pre-run state.
   - Incident to disclose: the P5 agent ran a bare `ssh-agent` once. It created a socket in `~/.ssh/agent`, and without `-U` it may have removed stale sockets there. The agent was killed by exact PID and its socket removed. It held no keys, and the owner's agent was untouched.
6. M00-T02 is verified (3622c56; fix3/fix4 2026-10-31, see item 0). The recheck2 minors are closed.
   - The record-wording escalations were applied: `g04-windows-*` and `g03-wsl-b-other-windows-user` `blocked_on`; `g03-win-stale-squat-pipe` is now `blocked` under the lowest-row rule. The status order is now written down in `tests/evidence/README.md`.
- Native exit evidence at 6230acf9 is committed as d0c8cb7c (`tests/evidence/artifacts/m01/exit-6230acf9/`).
  - Test counts: macOS 686/0/2, Linux devbox 621/0/2, Windows 11 580/0/1, all exits 0.
  - Every platform row is verified.
  - A06, A07, A17-local and A19 are verified.
  - A08, A29-local and the exit claims are blocked only on M04 native sleep/logout/reboot and the second Windows account.
- Code review round 6: ship M01, no new findings.
- The automated security review of 6230acf9 found a fail-open edge in the cleanup() guard. Ruling ADR-0006 §13.17: skip only for a live obligation; a late effect re-arms or adds one.
- Running:
  - task M01-rulings-13-17, the fix;
  - task M02-T00-design, the M02 architect: docs/architecture/m02-plan.md plus ADR-0007, docs only.
- Next:
  - integrate the fix;
  - native evidence at the fix commit;
  - the M01 exit record;
  - an independent review of the M02 design;
  - the M02 waves.
- The M02 design is committed as f217bb28: docs/architecture/m02-plan.md (U0–U11) and ADR-0007 (D1–D8, proposed).
  - Orchestrator rulings in ADR-0007 §12.1: Q1–Q8 and P1–P2 accepted as recommended.
  - New owner-only input: a disposable macOS user account.
- Running:
  - task M02-T00-design-review, Codex, in a worktree at f217bb28;
  - task M01-rulings-13-17, the cleanup guard fix.
- The §13.17 fix is committed as 8d17ace9 (checkpoint). Fixer-reported validation: check.sh 0 twice, 697 passed. 11 mutations caught.
- ADR-0006 §13.18 rulings (on the fixer's questions):
  - the re-arm bound is per (token, state);
  - only a round claimed after an effect can clear it (inferred race, fail-open);
  - each record stores its cap, and recovery uses min(stored, configured).
- Running:
  - task M01-rulings-13-18;
  - M02-T00-design-review (Codex).
- The automated security review of 8d17ace9 found 3 issues in cleanup():
  - HIGH: an in-flight round;
  - MEDIUM: the re-arm bound key collides;
  - MEDIUM: the bound skips a late effect.
  Rulings are in ADR-0006 §13.18 item 4. They were steered into the running M01-rulings-13-18 task.
- M02 independent design review (`tests/evidence/artifacts/review-m02-design/review.md`): proceed after fixes. 1 blocker (M2-D01, inherited IdentityFile fallback) and 9 majors (D02–D10).
  - Rulings are in ADR-0007 §12.2; every fix is accepted.
  - Running: task M02-T00-design-fix (docs only).
- The §13.18 fixes (round-claim ordering, stored cap, and the 3 automated security findings) are committed as 250a029d.
  - My clean-build check.sh: exit 0, 716 passed, 0 failed, 2 ignored; 86 records valid.
  - §13.18 item 5: the cap is not configurable in M01 production. If it becomes configurable, it must go through OperationsConfig.
- Running, each in its own worktree at 250a029d:
  - task M01-evidence-250a029d, the final native evidence;
  - task M01-code-review-round7, a Codex review of 6230acf9..250a029d.
- Also running, in the main checkout: M02-T00-design-fix (docs only).
- M02 design revision 2 is committed as 8263ee6c (13 units, with U0b for the M01 integration points). The §12.2 rulings are now actually committed: 250a029d's message overstated that.
  - ADR-0007 §12.4: QR1–QR6, P3, P4 and P6 accepted; P5 is a crate or FFI with pinning.
  - New blocked owner input B10: Windows Developer Mode or one elevation, for the A22 Windows symlink row only.
- Running:
  - M02-T00-design-review-round2 (Codex, worktree);
  - M01-evidence-250a029d;
  - M01-code-review-round7.
- Codex review round 7 at 250a029d (`review-m01-code/round7.md`): fix first.
  - W01 (HIGH): a first-round claim identity collides after an explicit re-arm, so an old confirmation erases a newer pending obligation.
  - W02 (HIGH): a durable late confirmation can lose its cleanup across a restart when the operation is already settled.
  - Both reproduced against production libraries. The r1318 property does not exercise real transitions.
  - Rulings, ADR-0006 §13.19: a never-reset claim_seq; the cleanup obligation or intent is written in the same transaction as the late effect, and recovery processes intents for settled operations; a real-transition property.
  - Running: task M01-rulings-13-19.
  - The M01 native evidence at 250a029d (still running) will be superseded. M01 exit waits on the W01/W02 fix, then fresh evidence and a round-8 check.
- M02 design review round 2 (`review-m02-design/round2.md`): proceed after fixes.
  - Resolved: D01, D07, D09. Partial: D02–D06, D08, D10.
  - New: R01–R07 (major) and R08 (medium).
  - Rulings in ADR-0007 §12.5, taking the fail-closed option at each choice:
    - undetermined restores need a new decision;
    - declarations are revalidated before launch;
    - fallback identities on the no-interaction path are refused without the opt-in;
    - --allow-config-commands is required whenever running against the real tree;
    - new requests fail closed until their drivers land;
    - recovery follows a state table, and the final unlink either has its assumption enforced or moves the file to quarantine.
  - Running: task M02-T00-design-fix-2 (docs only), alongside M01-rulings-13-19 (code) and M01-evidence-250a029d (worktree).
- Native evidence at 250a029d is committed as 5de6c82b.
  - Test counts: macOS 716/0/2, Linux devbox 651/0/2, Windows 11 610/0/1. Every platform row is verified; blocked only on M04 and the second Windows account.
  - It is superseded once the W01/W02 fix lands.
- Removed 14 integrated T3 worktrees (about 5.7 GB). The 12 clean ones were removed normally. The 2 with uncommitted work were removed with --force, after verifying every file was identical to, or contained in, the committed versions.
- M02 design revision 3 is committed as d96a9b1c.
  - All §12.5 rulings are applied: a recovery state table, quarantine instead of unlink, fail-closed landing, typed LocalReceipt, per-kind approvals.
  - My rulings in ADR-0007 §12.7: QR7–QR11 and P7–P9 accepted.
- Running:
  - M02-T00-design-review-round3 (Codex, worktree);
  - M01-rulings-13-19, the W01/W02 fixer, editing the main checkout.
- M02 design review round 3 (`review-m02-design/round3.md`): proceed after fixes.
  - R01, R03–R06, R08 and QR3 resolved; R02 and R07 partial.
  - New: S01–S03 and S05 (major), S04 (medium).
  - My rulings, ADR-0007 §12.8:
    - a total recovery function, where an unmatched case is a preserving conflict;
    - content-checked discard;
    - a deterministic Git lock is presumed foreign;
    - honest reporting of config commands;
    - rendered nonsecret target bytes durable in SetupIntent;
    - atomic admission.
  - Running: task M02-T00-design-fix-3 (docs only).
- The W01/W02 fixes are committed as b89743ae: claim_seq, effect_seq, cleanup intents in the settling transaction, a real-transition property at 1024 cases, and visible cleanup_pending.
  - check.sh exit 0, 735 passed, 0 failed, 2 ignored. ADR-0006 §13.20 recorded.
- Running at b89743ae, each in its own worktree:
  - task M01-evidence-b89743ae, native macOS/devbox/Windows evidence;
  - task M01-code-review-round8, Codex.
- Also running, in the main checkout: M02-T00-design-fix-3 (docs only).
- **M01 exited** at b89743ae.
  - Native evidence (`exit-b89743ae/`): macOS 735/0/2, Linux devbox 670/0/2, Windows 11 629/0/1, all exits 0.
  - Every platform row is verified. Code review round 8 says ship, with no findings.
  - Exit record: docs/architecture/m01-exit.md, including the limits carried forward.
- Running: M02-T00-design-fix-3. Then a focused design check, then M02 wave 0.
- M02 design revision 4 is committed as 99e6fc9f.
  - Total recovery function with hold outcome H; content-checked discard; Git lock claimed by a no-replace rename; honest config-command reporting; durable StepContent; atomic admission.
  - ADR-0007 §12.10: QR12–QR15 and P10–P11 accepted.
- Running: M02-T00-design-review-round4. It is focused: S01–S05, totality, and U0b against the current M01 code.
- M02 design review round 4 (`review-m02-design/round4.md`): proceed after fixes.
  - S02, S04 and atomic admission resolved; S01, S03 and S05 partial.
  - New: T01, T02, T04, T06 (major); T03, T05 (medium); and an interface reconciliation list against the M01 exit code.
  - Rulings in ADR-0007 §12.11. Once applied, wave 0 starts. The integrator verifies them against code first, and the wave-0 code review covers them; no further full design review.
  - Running: M02-T00-design-fix-4.
- M02 design revision 5 is committed as 9c458501, and the design gate is closed.
  - Separate Git lock holder K; materialize takes the full step; held fingerprints; RecoveryState; properties over concrete effects; adapter-call timeouts in U0b phase 2.
  - ADR-0007 §12.13: QR16, QR17 and P12 accepted. QR17 carries an M03 retry requirement.
- Running: workflow `wf_ce8d2e38-72a`, M02 wave 0. Stages, in order:
  1. verification against the code;
  2. W0-contract, W0-domain-store and W0-skeleton in parallel;
  3. U0b phase 1;
  4. the integrator, running check.sh twice.
  - Then: an independent code review, and wave 1.
- Incident, M02 wave 0: my SendMessage reply to W0-skeleton (agent ad327f7) resumed it while it was waiting on a background task. Two instances then ran the same packet, and each saw the other as a foreign writer.
  - Told the instances apart: the instance that paused stays read-only; the active one finishes.
  - The wave-0 integrator reconciles anything left inconsistent.
  - Lesson: never SendMessage to a running workflow agent. If coordination is needed, let the integrator stage handle it.
- **M02 wave 0** is committed as d57bf7c4: contract rev 3, frozen interfaces, migration 0005, skeleton crates, CLI tree, U0b phase 1 fail-closed landing.
  - My clean-build check.sh: exit 0, 828 passed (735 M01 + 93 new), 0 failed, 2 ignored.
  - ADR-0007 §12.14 records the rulings on E1–E16 and the integration escalations, including:
    - RecoveryState::build gains a files argument;
    - RestoreCtx::Done carries a cause;
    - IdentitySelectionReport crosses the port in full.
- Running:
  - task M02-W0-code-review (Codex, worktree at d57bf7c4);
  - workflow `wf_71536525-4b6`, M02 wave 1: U1, U2, U7, U6 and U8 core in parallel, then an integrator.
- M02 wave-0 code review (Codex, `tests/evidence/artifacts/review-m02-code/wave0.md`): fix first.
  - Three frozen recovery interfaces disagreed with ADR-0007 §12.14:
    - Z01: RestoreCtx::Done lacked its cause;
    - Z02: the RecoveryState::build argument order was wrong;
    - Z03: StepDecision was in localenv.
  - Everything else was sound: the M01 preserve list, the fail-closed landing, migration 0005, the frozen data contracts, and the duplicate-skeleton tree.
  - I fixed Z01–Z03 myself in bd4215e2, with regression tests. Wave-1 units do not own those files.
- **M02 wave 1** is committed as f704ce93, status implemented_unverified: U1 sshconf parse, U2 eval/render/edit/consent/gitedit, U7 testkit fixtures, U6 adapters and the bounded agent client, U8 core launch.
  - The integrator ran check.sh four times, all exit 0. My own run also exited 0: 1064 passed, 0 failed, 4 ignored.
  - I applied integrator finding B: the production binary takes testkit with default features off.
  - ADR-0007 §12.15 records the rulings. Main items:
    - raw command text in the behaviour digest;
    - source role in the digest (a §5.2 defect);
    - retired keywords ignored, as OpenSSH does;
    - code-loading constructs listed;
    - the §8 SIGPIPE text corrected.
  - Items deferred to wave 3: the PairIntegration report field, clearance against the adopted fingerprint, the provider error mapping, reconcile after restart from PreparedFacts, serde_json for launch, and MAX_ARGV_BYTES.
  - Wave-2 preparation (my commit): sys.rs split into sys/mod.rs (U3) and sys/quarantine.rs (U4a); the localenv→ipc edge, dev-dependencies and seven wave-2 test targets pre-registered as placeholders.
- Next: an independent Codex review of wave 1 (worktree at the wave-2 base), and the wave-2 workflow in parallel.
  - Wave-2 units: W2-U2r (sshconf follow-ups), W2-U3, W2-U4a (primitive), W2-U4b (recovery), W2-U4c (transaction), then an integrator.
- Running (2026-11-01):
  - task M02-W1-code-review: the first run on provider `codex` failed at once on the account usage limit (until Nov 7). The retry on `codex-cpamc` also failed on its usage limit. Final attempt: provider `codex_20237520…` (ChatGPT - Personal 2), same model gpt-6.1-sol, reasoning effort high, worktree, read-only. That failed too (subscription sharing limit). All three Codex instances are out of quota until about Nov 7. The wave-1 review now runs as a fresh-context Claude Opus 5.5 reviewer (claude-cpamc, effort xhigh, worktree, read-only). It is labelled single-model. Owed: a cross-model Codex review of waves 1 and 2 together once a Codex quota resets;
  - workflow `wf_51ee2673-42a`, M02 wave 2, failed: all 6 agents hit Claude 429 rate limits after 1.28M tokens. No unit finished and no file changed; the tree was checked clean at f06a687a. The Claude fallback wave-1 reviewer also hit the rate limit.
  - Cleanup (2026-11-03): removed the failed agents' scratch dirs in /tmp, by exact name; deleted the 3.6G target/ in review worktree t3-25bc06c7. PID 5439 is the owner's own ssh-agent (since Oct 9) and was left alone.
  - Relaunched (2026-11-03):
    - wave 2 as workflow `wf_2a33ac4a-86c`: one retry per unit continuing its partial work; integration skipped when a unit fails, so a resume reruns only that unit; W2-U2r on Sonnet 5.5 to spread the model rate limit;
    - wave-1 review on Codex `codex-cpamc` (retry 3).
  - Dependabot: 4 open alerts (rustls, 1 moderate and 3 low), all in the archived M00 prototype lockfile `tests/evidence/artifacts/g02-r4/x5/rust-embed/Cargo.lock`. rustls is not in the production Cargo.lock. Record this in the M09 release record.
- M02 wave-1 code review (Codex `codex-cpamc`, retry 3; `tests/evidence/artifacts/review-m02-code/wave1.md`): fix first, Y01–Y06.
  - Y01 (high): environment references reuse consent.
  - Y02 (high): the fixture guard checks the shell invocation only.
  - Y03: a quoted Include target is still globbed.
  - Y04: `Match sessiontype` ignores a `SessionType` directive.
  - Y05: a Unix backslash is rewritten.
  - Y06: a Unicode slice panic.
  - Workspace checks passed in the reviewer's worktree: 1071 passed, fmt 0, clippy 0.
  - ADR-0007 §12.16 rules on all six. They are fixed after wave 2 integrates, by one fixer `W2b-fix` (sshconf plus testkit home.rs), because W2-U2r owns sshconf during wave 2.

- **M02 wave 2** (`wf_2a33ac4a-86c`, relaunched 2026-11-03): all 6 agents done, with no API errors this time.
  - Units, all implemented_unverified:
    - W2-U2r: raw command text, source role, retired keywords, code-loading constructs;
    - W2-U3: discovery, passive doctor, probes, Git observation, `adopt_inherited_fd`, `create_owner_only_exclusive`, the `ssh -G` corpus;
    - W2-U4a: the replace primitive, quarantine, materializer;
    - W2-U4b: `RecoveryState::build`, `normalize`, `decide`, `decide_item`, `effects`;
    - W2-U4c: preview, apply, reconcile, the cleaner, the Git lock.
  - Integrator check.sh: 2× exit 0, 1278 passed, 0 failed. No placeholder remains. The only `todo!()` left is `launch::eligibility::check_noninteractive` (wave 3; no callers).
  - ADR-0007 §12.17 rules on the escalations and defines **wave 2b**:
    - W2b-fix: §12.16 Y01–Y06 and §12.17 item 9;
    - W2b-U4r: §12.17 items 1, 2, 4, 7 and the per-row recovery test;
    - W2b-U4t: §12.17 items 2, 3, 4, 5, 6, 8 and 9 — the §5.5 conflict rename, the Git parse check, consent waivers, repair previews, generated domain for GitLock and Removal, and a real process-abort crash test.
  - m02-plan U4: the symlink race test is renamed `…_is_held`.
- Wave 2 is committed as 3e51f49b. My check.sh: exit 0, 1278 passed, 0 failed, 4 ignored.
- Running (2026-11-03):
  - workflow `wf_6f9a053c-b88`, wave 2b: W2b-fix, W2b-U4r and W2b-U4t in parallel, then an integrator that builds a done/partial/not_done table over §12.16 and §12.17. One retry per unit; integration is skipped if a unit fails.
  - task M02-W2-code-review: Codex `codex-cpamc`, gpt-6.1-sol, reasoning effort high, worktree at 3e51f49b, read-only. This is the owed cross-model review, for wave 2.
- M02 wave-2 code review (Codex `codex-cpamc`; `tests/evidence/artifacts/review-m02-code/wave2.md`): fix first, X01–X05. In the reviewer's worktree: 1278 passed, fmt 0, clippy 0.
  - X01 (P1): fd adoption could double-own a descriptor.
  - X02 (P1): a create rollback moved a concurrently edited file.
  - X03 (P1): random markers made first-adoption previews irreproducible.
  - X04 (P2): fresh Git apply ignored a lost K.
  - X05 (P2): DNS outside the probe timeout.
  - ADR-0007 §12.18 rules on all five.
  - I fixed X01 (duplicate via F_DUPFD_CLOEXEC; still safe) and X05 (resolution bounded by the deadline) in the working tree. They are uncommitted until wave 2b integrates, and untested so far, because sshconf is mid-edit by W2b-fix and does not compile yet.
  - X02–X04 go to wave 2c (`W2c-U4`) after wave 2b.
- **M02 wave 2b** (`wf_6f9a053c-b88`): all 4 agents done, with no API errors.
  - Integrator check.sh: 3× exit 0, 1320 passed, 0 failed.
  - Done: every §12.16 item (Y01–Y06) and §12.17 items 1–11.
  - Partial:
    - 8d: `MoveIncludeToTop` takes two operations; accepted in §12.19 item 7;
    - the per-row recovery test runs in memory only; it goes to W2c-rows under §12.19 item 10.
  - The integrator fixed a fail-open in `probe::snapshot` (non-UTF-8 HOME) and added a regression.
  - X01 and X05 (mine): mutation-checked. Removing X01's duplicate makes the test process abort with an "IO Safety violation", the reviewer's defect. Removing X05's bound makes the slow-resolver test fail after 5 s.
  - ADR-0007 §12.19 rules on the wave-2b escalations.
- Next, wave 2c:
  - W2c-U4: §12.18 X02 (create rollback re-checks the active file), X03 (derived markers), X04 (observe K before B_git), and §12.19 item 8 (`verified_client_unavailable` for the Git parse check);
  - W2c-rows: the filesystem-backed `recovery_table_rows_each_have_a_test_vector` (placeholder target pre-registered).
- Wave 2b is committed as 26f94dc8. My check.sh: exit 0, 1321 passed, 0 failed.
- Running: workflow `wf_7ede658e-ecf`, wave 2c (W2c-U4 and W2c-rows in parallel, then an integrator). Base 26f94dc8.
- After wave 2c: a Codex review of waves 2b and 2c (range 3e51f49b..HEAD), then wave 3. Wave 3 is the activation change set, U5 with U0b phase 2, followed by U8 wiring (m02-plan §2).
- **M02 wave 2c** (`wf_7ede658e-ecf`): all 3 agents done.
  - W2c-U4 completed §12.18 X02 (create rollback re-checks the active file), X03 (derived markers) and X04 (live K check before B_git).
  - W2c-rows: the filesystem-backed `recovery_table_rows_each_have_a_test_vector` builds all 80 §5.7 rows on disk (132 + 11 vectors); the in-memory test is renamed `…_each_decide_as_their_row`.
  - check.sh: the integrator ran it twice and I ran it once, all exit 0, 1327 passed, 0 failed.
  - New high finding (integrator probe): without a birth time, a successful Git apply never releases K. Ruled in §12.20 item 1; it blocks the M02 exit.
- ADR-0007 §12.20 rules on the wave-2c escalations and defines wave 3a:
  - W3-U0b: U0b phase 2;
  - W3-U5: drivers and runtime wiring;
  - W3-U4: K release, durable outcome reasons, stale docs.
  - Wave 3b (U8 wiring) follows.
- Wave 2c is committed as 88ac9850. My check.sh: exit 0, 1327 passed.
- Running (2026-11-03):
  - workflow `wf_84d1745b-aed`, wave 3a, the activation change set: W3-U0b, W3-U5 and W3-U4 in parallel, then one integrator. Base 88ac9850.
  - task M02-W2bc-code-review: Codex `codex-cpamc`, worktree at 88ac9850, range 270a8b49..88ac9850. It also re-checks Y01–Y06 and X01–X05.
- M02 wave-2b/2c code review (Codex; `tests/evidence/artifacts/review-m02-code/wave2bc.md`): fix first. In the reviewer's worktree: 1327 passed, fmt 0, clippy 0.
  - Y01–Y06 and X01–X05 re-checked: all closed.
  - New:
    - V01 (high): manual mode skips consent for an active P;
    - V02 (high): consent is evaluated for the shell profile only.
  - ADR-0007 §12.21: fixed in wave 3b by `W3b-consent`, alongside `W3b-U8`.
- **M02 wave 3a** (`wf_84d1745b-aed`), the activation change set: all 4 agents done.
  - W3-U0b, U0b phase 2:
    - decide and drive arms; `setup/1` offered;
    - every adapter call bounded at 30 s;
    - setup cancel;
    - the full identity report; clearance against the adopted fingerprint;
    - provider error mapping; reconcile from PreparedFacts.
  - W3-U5: setup and catalog drivers, runtime wiring, held repairs, consent flow.
  - W3-U4: K released without birth times; durable outcome reasons; `ConflictKind::VerifiedClientUnavailable`.
  - Setup is active end to end through the real runtime: preview → APPROVAL_REQUIRED → approve → apply → inspect → rollback, byte for byte.
  - check.sh: the integrator ran it three times and I ran it once, all exit 0, 1390 passed, 0 failed.
  - ADR-0007 §12.22 rules on the escalations. Wave 3b is now three units:
    - W3b-U8: U8 wiring;
    - W3b-consent: §12.21 V01 and V02, plus §12.22 items 2 and 8;
    - W3b-gaps: §12.22 items 3, 9 and 10.
- Wave 3a is committed as 482c9e70. My check.sh: exit 0, 1390 passed.
- Running (2026-11-03):
  - workflow `wf_4b438985-0b9`, wave 3b: W3b-U8, W3b-consent and W3b-gaps in parallel, then an integrator. The integrator also flips the workspace lint `todo` to "deny" once no `todo!()` is left. Base 482c9e70.
  - task M02-W3a-code-review: Codex `codex-cpamc`, worktree at 482c9e70.
- After wave 3b: wave 4 (U9 CLI and U10 TUI), then wave 5 (U11 exit suite, native evidence on macOS, devbox and Windows, the compatibility matrix), then the M02 exit record.
- M02 wave-3a code review (Codex; `tests/evidence/artifacts/review-m02-code/wave3a.md`): fix first.
  - U01 (P1): cancelling a running held repair reports no effect while the repair continues.
  - U02 (P1): the adapter timeout cannot interrupt the real adapters' synchronous store and filesystem work.
  - ADR-0007 §12.23 rules on both. Wave 3c (`W3c-fix`) runs after wave 3b integrates.
- **M02 wave 3b** (`wf_4b438985-0b9`): all 4 agents done.
  - W3b-U8 handed back in_progress; the integrator finished it (pty hang fixed, mutation checks, scratch cleanup).
  - W3b-consent and W3b-gaps: implemented_unverified.
  - `run` and `connect` work end to end against the loopback fixture sshd: a 1 MiB plus 256-value round trip; the decoy agent is never contacted.
  - No `todo!()` remains; the lint `todo` is now deny.
  - Integrator check.sh: 2× exit 0, 1480 passed.
  - ADR-0007 §12.24 rules on the escalations and defines wave 3c:
    - W3c-ops: U01, U02, inspect listing, decision-deadline wake, `ErrorDetail.entries`, catalog stale reissue;
    - W3c-run: connect with observed aliases, replayed-bind re-check, filling the entries, manual first adoption always needing a decision, and 5 missing A27/A11 tests.
- Wave 3b is committed as 7b5015ef. My check.sh: exit 0, 1480 passed.
- Pruned `target/debug`, 27G → 653M, under cargo's lock with no build running.
- Running (2026-11-03):
  - workflow `wf_69e1c65c-1d4`, wave 3c: W3c-ops and W3c-run, then an integrator;
  - task M02-W3b-code-review: Codex, worktree at 7b5015ef.
- M02 wave-3b code review (Codex; `tests/evidence/artifacts/review-m02-code/wave3b.md`): fix first, all P1.
  - T01: the pre-launch check is shell-only.
  - T02: `Match localuser` comes from `$USER`.
  - T03: the authentication probe accepts an exclusive key through an undeclared agent.
  - T04: overlapping runs share one holder.
  - ADR-0007 §12.25 rules on all four. Wave 3d (W3d-select, W3d-holder) runs after wave 3c.
- **M02 wave 3c** (`wf_69e1c65c-1d4`): all 3 agents done.
  - W3c-ops:
    - U01: a held repair records its attempt first;
    - U02: adapter inputs are snapshotted before the bound, and a late answer is OutcomeUnknown;
    - inspect destinations lists the catalog; the integrator finished inspect profiles;
    - the decision-deadline wake; `ErrorDetail.entries`; stale declarations reissued.
  - W3c-run: connect with observed aliases, the replayed-bind re-check (run), filling entries, manual first adoption requiring a decision, and the 5 A27/A11 tests.
  - Integrator check.sh: 2× exit 0, 1502 passed.
  - ADR-0007 §12.26 rules on the escalations. Wave 3d:
    - W3d-select: §12.25 T01–T03, refusal entries at ensure, a changed alias in manual mode, the privacy path_display fix;
    - W3d-holder: T04, the `binding_released` reason, and no default for prepare_from/read_sources.
- Wave 3c is committed as 6066df3e. My check.sh: exit 0, 1502 passed.
- Running (2026-11-03):
  - workflow `wf_04c83924-030`, wave 3d: W3d-select and W3d-holder, then an integrator;
  - task M02-W3c-code-review: Codex, worktree at 6066df3e; it also re-checks U01 and U02.
- M02 wave-3c code review (Codex; `tests/evidence/artifacts/review-m02-code/wave3c.md`): fix first.
  - U01 and U02 closed.
  - S01 (P2): a declaration withdrawn after the snapshot still lets a non-interactive ensure activate.
  - ADR-0007 §12.27: I fix S01 after wave 3d integrates.
- **M02 wave 3d** (`wf_04c83924-030`): all 3 agents done.
  - W3d-select:
    - T01: the pre-launch check and the auth probe cover every profile;
    - T02: the account comes from the account database;
    - T03: the declared endpoint is required;
    - refusal lines at ensure (the integrator finished it via `OpError.entries`);
    - a changed alias in manual mode needs a decision;
    - path_display privacy.
  - W3d-holder:
    - T04: one live holder per binding;
    - `binding_released` and `binding_in_use`;
    - `prepare_from` and `read_sources` are required.
  - check.sh: the integrator ran it twice and I ran it once, all exit 0, 1526 passed.
  - ADR-0007 §12.28 rules on the escalations and defines wave 4:
    - W4-fix: S01, ensure readiness over every profile, `local_user: Option`, paths as written, the binding_released cleanup;
    - W4-U9: CLI;
    - W4-U10: TUI.
- Wave 3d is committed as d23a66c5. My check.sh: exit 0, 1526 passed.
- Running (2026-11-03):
  - workflow `wf_e8039e4d-ddd`, wave 4: W4-fix, W4-U9 (CLI) and W4-U10 (TUI), then an integrator. Base d23a66c5.
  - task M02-W3d-code-review: Codex, worktree at d23a66c5; it also re-checks T01–T04.
- After wave 4: wave 5, U11. That is the M02 exit suite and native evidence:
  - macOS host;
  - Linux devbox;
  - Windows 11 PC through the scratch-directory harness;
  - the compatibility matrix;
  - evidence records.
  Then the M02 exit record.
- M02 wave-3d code review (Codex; `tests/evidence/artifacts/review-m02-code/wave3d.md`): fix first.
  - T01–T04 closed.
  - R01 (P1): the authentication probe accepts a replaced adopted public key.
  - ADR-0007 §12.29: I fix R01 after wave 4 integrates.
- **M02 wave 4** (`wf_e8039e4d-ddd`): all 4 agents done.
  - W4-fix: §12.27 S01; §12.28 items 3, 5, 6 and 7.
  - W4-U9: the CLI for setup, doctor, catalog and uninstall.
  - W4-U10: the first TUI.
  - Integrator check.sh: 2× exit 0, 1623 passed. No command answers "not available".
- Orchestrator fixes in the same commit:
  - §12.29 R01: the auth probe binds the adopted key's fingerprint;
  - §12.30 item 1: a decided operation resumes in its own request's interaction mode. This was a real defect: an interactive `run` was refused after approval.
  - Both mutation-checked. The fixtures now record fingerprints, as production does.
- My check.sh results:
  - one earlier run had one failing test, unidentified because I deleted the log before reading it. It did not recur: a no-fail-fast rerun passed 1623/0. Lesson: keep logs until read.
  - final run: exit 0, 1625 passed, 0 failed.
- ADR-0007 §12.30 rules on the wave-4 escalations. The remaining items go to wave 5 (W5-U11, with the exit suite).
- Wave 4 is committed as bac4be49.
- Running (2026-11-03):
  - workflow `wf_0a557c90-850`, wave 5, the exit wave:
    1. W5-fix (§12.30 items) and W5-harness (tests/native/m02 harnesses, case index, evidence generator) in parallel;
    2. the integrator;
    3. W5-run: native runs on macOS, the devbox and the Windows 11 PC; m02 evidence records; matrix rows; `docs/architecture/m02-exit-draft.md`.
  - task M02-W4-code-review: Codex, worktree at bac4be49.
- After wave 5: review the native evidence and the Codex W4 review; fix any findings; write the M02 exit record; then M03.
- M02 wave-4 code review (Codex; `tests/evidence/artifacts/review-m02-code/wave4.md`): fix first.
  - Q01 (P1): purge-state without confirmation.
  - Q02 (P1): a skipped doctor authorization still executes.
  - Q03 and Q04 (P2): the TUI truncates decisions; the authorization list cannot scroll.
  - S01 and R01 closed.
  - The intermittent test is identified: `heimdall-launch` `meta::tests::fd_protocol_writes_whole_lines_and_epipe_is_an_error_not_a_signal`.
  - ADR-0007 §12.31: fixed in wave 5b (W5b-fix), then native runs repeated at the exit build.
- Wave 5 (`wf_0a557c90-850`) failed: all 4 agents hit Claude 429 rate limits after 1.1M tokens. They left partial work, uncommitted:
  - W5-fix: 18 files;
  - W5-harness: tests/native/m02/, 13 files, about 4100 lines.
  - The tree compiles. No process was left running.
- Relaunched (2026-11-05) as workflow `wf_aec0e2ec-a5e`. Every unit continues its partial work. Wave 5b (§12.31) is folded in, so the native runs happen once, at the exit build. Units:
  - W5-fix (Opus): §12.30 items and Q02;
  - W5-harness (Sonnet);
  - W5-tui (Sonnet): Q03 and Q04;
  - W5-safety (Sonnet): Q01 and the flaky launch pipe test;
  - then the integrator, then W5-run (native macOS, devbox, Windows 11; evidence; matrix; exit draft).
- **M02 wave 5** (`wf_aec0e2ec-a5e`): all 6 agents done.
  - W5-fix: §12.30 items and Q02.
  - W5-harness: tests/native/m02 harnesses, case index, evidence generator, self-test.
  - W5-tui: Q03 and Q04.
  - W5-safety:
    - Q01;
    - the intermittent pipe test, diagnosed: a sibling `spawn()` copies the pipe fd into its child; fixed with a fork gate; 44/1000 failures before, 0/1000 after.
  - check.sh: the integrator ran it three times and I ran it once, all exit 0, 1665 passed, 0 failed.
  - Native runs at bcad82de plus the tree:
    - macOS 1664/1 (intermittent `a27_ctrl_c_reaches_child_once`);
    - devbox 1519/29 (pty harness defect, OpenSSH 9.6p1 differences, git 2.43 refusal);
    - Windows blocked.
  - 14 m02 records, all blocked (lowest-row rule). Matrix rows and `docs/architecture/m02-exit-draft.md` added.
- Windows diagnosis (read-only T3 agent on the PC):
  - WSL sshd is healthy on 2222, but NAT mode leaves only a loopback relay, so no remote route exists. Restoring one needs owner action (elevation or `wsl --shutdown`).
  - The PC has rustup 1.98.1 (msvc), VS Build Tools 2026, pwsh 7, Windows OpenSSH 10.3p1, and WSL OpenSSH 9.6p1 with git 2.43.
  - Decision (§12.32 item 17): the Windows run goes through a local-mode runner started by a T3 agent on the PC, with the toolchain installed in scratch.
- ADR-0007 §12.32 rules on the wave-5 escalations and defines wave 5c: W5c-sshconf, W5c-git, W5c-app, W5c-harness. A §13 entry for §12.30 item 9 is added.
- Artifact scan: the only hits are synthetic self-test fixtures. Real user and host names: 0, except the devbox host name, which is the generic label "devbox".
- Wave 5 is committed as d2b78ed5. My check.sh: exit 0, 1665 passed.
- Running (2026-11-06):
  - workflow `wf_6ad18190-1ba`, wave 5c:
    - W5c-sshconf (Opus; devbox ssh -G for 9.6p1 gating);
    - W5c-git (Sonnet; devbox git 2.43 diagnosis);
    - W5c-app (Sonnet);
    - W5c-harness (Opus; includes the Windows local-mode runner);
    - then the integrator.
  - task M02-W5-code-review: Codex, worktree at d2b78ed5.
- After wave 5c:
  1. commit the exit build;
  2. native runs at that commit: macOS (run-macos.sh), devbox (run-linux.sh), Windows (T3 agent on the PC with run-windows-local.ps1);
  3. regenerate the m02 records, matrix and exit record;
  4. Codex review of 5c.
- M02 wave-5 code review (Codex; `tests/evidence/artifacts/review-m02-code/wave5.md`): fix first.
  - Q01–Q04 closed; the fork gate is sound; the 14 records are consistent and reproduce exactly; no personal data in the artifacts.
  - P01 (P1): the Docker fallback can tear down another run's fixtures.
  - P02 (P2): the scenario inherits XDG Git configuration.
  - ADR-0007 §12.33: I fix both after wave 5c, before the exit-build runs.
- Owner question (boat.dev): answered. It provides Linux-only cloud VMs, so it does not cover B1–B7 or B10. B9 only if it offers arm64 (unstated). Suggested local macOS and Windows VMs for B2/B3 as an owner option.
- **M02 wave 5c** (`wf_6ad18190-1ba`): all 5 agents done.
  - W5c-sshconf: OpenSSH 9.6p1 gating from devbox `ssh -G` observations; DEFAULT_IDENTITIES is the union.
  - W5c-git:
    - git 2.43 was not the cause; the devbox umask 0002 fixture was;
    - preview now checks the global Git file's manageability.
  - W5c-app: writer-owned snapshots; `plan_too_large`; purge counts.
  - W5c-harness:
    - HM_REPO_ROOT; pty fixes; cli_m02 json cases cross-platform;
    - the a27 Ctrl-C cause: SIGINT ignored at entry; 100/100 failures before, 0/200 after;
    - harness defects; the Windows local-mode runner.
  - check.sh: the integrator ran it three times and I ran it once, all exit 0, 1704 passed, 0 failed.
- ADR-0007 §12.34 rules on the escalations. Wave 5d:
  - W5d-app: summarized removals for rollback/uninstall diffs; a state_dir guard test;
  - W5d-git: a re-preview after applying the Git item can plan an update; rollback preview checks manageability;
  - me: §12.33 P01 and P02, plus building the .ps1 self-test canary at run time.
- I fixed §12.33 P01 and P02, both mutation-checked:
  - P01: up.sh exits 3 on "already exist"; run-macos.sh owns the fixtures only after that; self-test M17b;
  - P02: scenario Git pins XDG_CONFIG_HOME inside the scratch home; self-test S17.
  - The .ps1 self-test canary is now built at run time.
  - native-harness-selftest: 271 passed, 0 failed.
- M02 wave-5c code review (Codex; `tests/evidence/artifacts/review-m02-code/wave5c.md`): fix first.
  - N01 (P1): an unknown-version Include `%` expansion stays determined.
  - N02: an invalid backup entry suppresses the snapshot.
  - N03–N05: bundle-import and Windows-runner gaps.
  - ADR-0007 §12.35. N01 and N02 go to wave 5e (`wf_485f9ce9-99c`, Sonnet); I fixed N03–N05, mutation-checked, harness self-test 271/0.
- Near-miss: fce9a06b was pushed before its pre-commit scan finished, because the scan crashed on a regex error and the commit was a separate line rather than chained after it.
  - The post-push scan is clean: only synthetic `someone` paths, which are rejection-test inputs.
  - Lesson: chain the commit after the scan with `&&`, and make the scan exit nonzero on any finding.
- **Waves 5d and 5e** integrated:
  - 5d: summarized own-file removals so rollback is never blocked by size; the state_dir guard test; the Git re-preview after apply; rollback-preview manageability.
  - 5e: N01, an unknown-version Include `%`/`${VAR}` is opaque; N02, only a valid existing snapshot counts.
  - The hung test binary (PID 28481, from W5d-app's first check.sh, blocked on the old N02 FIFO test) was stopped by exact PID. Its two orphaned scratch dirs were removed by path.
  - check.sh: the W5d integrator ran it twice and I ran it once, all exit 0, 1744 passed, 0 failed.
  - ADR-0007 §12.36 rules on the 5e escalations; §12.37 on the 5d escalations, defining wave 5f (W5f-git: doctor own value, `git_user_value_shadowed`, rollback finds B_git where written, the diff doc). No native scenario expects `git_ssh_command_present`.
- Waves 5d and 5e are committed as ee09084a. My check.sh: exit 0, 1744 passed.
- Running (2026-11-06):
  - workflow `wf_ebca271f-51b`, wave 5f (W5f-git, Sonnet);
  - task M02-W5de-code-review: Codex, worktree at ee09084a. It covers the P01/P02 and N01–N05 fixes and wave 5d.
- Then the exit build:
  1. refresh-inventory.sh;
  2. run-macos.sh;
  3. run-linux.sh on the devbox;
  4. run-windows-local.ps1 through a T3 agent on the PC, then import-windows-bundle.py;
  5. m02-evidence.py --write;
  6. matrix, exit record, progress.
- M02 wave-5d/5e code review (Codex; `tests/evidence/artifacts/review-m02-code/wave5de.md`): fix first, L01–L04, all harness and importer.
  - P02, N01, N02, N05, the removal summaries and the Git re-preview are closed.
  - I fixed L01–L04 (ADR-0007 §12.38), each mutation-checked:
    - L01: the Docker fallback is opt-in, under an exclusive lock;
    - L02: the runner protects its metadata;
    - L03: only exact profile components are exempt;
    - L04: the CLI read is bounded.
  - Harness self-test: 274 passed, 0 failed.
- **Wave 5f** (`wf_ebca271f-51b`):
  - the doctor recognises Heimdall's own Git value and emits `git_user_value_shadowed` (origins and digests, never values);
  - rollback finds B_git through the new `ItemRecord.include_file`;
  - the FileChange.diff doc is updated and the schemas regenerated.
  - check.sh: the unit ran it twice and I ran it once, all exit 0, 1755 passed.
  - ADR-0007 §12.39 defines wave 5g (W5g-git: the re-preview uses the recorded file; rollback consent sees the shadowed case).
- I fixed §12.38 L01–L04 (74f63f7f) and corrected the importer's macOS rule after the automated security review (3b0154c5).
- Wave 5f is committed as a961f4d5. My check.sh: exit 0, 1755 passed.
- Running (2026-11-06):
  - workflow `wf_d87f0ae7-de4`, wave 5g (W5g-git, Sonnet);
  - task M02-W5f-code-review: Codex, worktree at a961f4d5. It covers 5f and the L01–L04 fixes.
- Exit-build runbook, after 5g:
  1. check.sh, then commit;
  2. refresh-inventory.sh, then commit and push: that commit is the exit build E;
  3. in parallel:
     - macOS: run-macos.sh;
     - devbox: run-linux.sh;
     - Windows: a T3 agent on the PC (project "No project" scratch) clones E into scratch A and runs `pwsh -File A\tests\native\m02\run-windows-local.ps1 -Commit E -ScratchRoot B`, then returns bundle.b64 between markers and removes A;
  4. import-windows-bundle.py;
  5. m02-evidence.py --config <artifacts>/runs.json --write;
  6. matrix, M02 exit record and progress.
- **Wave 5g** (`wf_d87f0ae7-de4`):
  - the Git re-preview finds B_git through the recorded file, with the search fallback;
  - rollback consent sees the shadowed case.
  - check.sh: the unit ran it twice and I ran it once, all exit 0, 1760 passed.
  - ADR-0007 §12.41 ratifies it, amends §5.6 Rollback, and records three Git residuals for M03 in §13.
- I fixed the wave-5f review's K01 (cb5139e4).
- **M02 exit build: cb16c2d6** (wave 5g plus the refreshed inventory), pushed. Native runs started 2026-11-06, artifacts under `tests/evidence/artifacts/m02/exit-cb16c2d6/`:
  - macOS: run-macos.sh, background task b4flj90z3;
  - devbox: run-linux.sh, background task bpk6agk5v;
  - Windows: a T3 agent on the PC runs run-windows-local.ps1 and returns the bundle.
- Exit-build native runs at cb16c2d6:
  - macOS: run-macos.sh exit 0; check.sh every step 0; 1760 passed, 0 failed, 8 ignored; observations 85 passed; canary 0; owner ~/.ssh and Git digests unchanged.
  - devbox: run-linux.sh exit 101; 1756 passed, 1 failed; canary 0. The failure is `heimdall_testkit` `repo::tests::unset_or_empty_is_the_compile_time_root`, which asserts the compile-time (build-host) repo path exists, so it is build-host-only. Classify it in case-index `build_host_paths` (no source change).
  - Windows: run-windows-local.ps1 exit 1 (11:28–11:35Z). It is the first native Windows run of the whole suite.
    - Build, toolchain, WSL scratch and the fixture sshd all exit 0. The tests exit 101: 12 of 51 binaries fail, 56 tests in all.
    - The canary scan counts 2. Both are the masked canary in the failure message of `e2e_run_m02` `a27_argv_canary_absent_…`: the child echoed `<canary> \r\n`, and the assertion prints both values. That is a test defect: an assertion must never print the canary.
    - `%USERPROFILE%\.ssh` and the Git metadata are unchanged; no Heimdall state is left; no test pipes are left.
    - The bundle was copied from the PC (scp, read only) and imported to `exit-cb16c2d6/windows/` (import-windows-bundle.py exit 0, 1333 test results).
  - devbox: `heimdall_testkit-unit::repo::tests::unset_or_empty_is_the_compile_time_root` is now in case-index `build_host_paths` (neutral; the evidence tool's tests pass, 102 OK).
- The Mac now reaches the PC over ssh (Windows OpenSSH server, pwsh). That session runs at High integrity (elevated), so it is used only to copy files out of scratch, never to run tests or change anything. Tests on the PC run through its T3 agents at Medium integrity.
- Windows failure groups at cb16c2d6, from `exit-cb16c2d6/windows/tests.txt`:
  - tests canonicalize scratch roots into `\\?\C:\…`, and `RenderPath::windows` refuses device and verbatim paths (`RefusedValue("path")`: git_observe ×4, sshconf_vs_ssh_g ×2);
  - Git origins are not shown under `~` on Windows (git_observe ×6), plus Git exit 1 and 128 cases;
  - Windows ssh 9.5p2 differences: `~` follows the account profile, not HOME; `${VAR}` expansion; identity exclusivity (sshconf_vs_ssh_g, model_sshconf_eval, e2e a21);
  - projection replace on Windows: NotFound in restore, a sharing violation (os error 32) in remove (projection_replace ×6; e2e setup, uninstall and diff-bound);
  - launch and run on Windows: PATH entries, a batch-name test whose name is invalid on Windows, LAUNCH_FAILED 127, retry and replay records, `/bin/sh` in the cli tests, app holders UsageError ×6;
  - Unix assumptions in tests: test hooks need Windows absolute paths, `/tmp/a.sock`, `/scratch/home` separators, and the adapters drop, counting-proxy and hook-mode fixtures;
  - the harness's WSL fixture sshd authenticates only the WSL account, while the clients log in as the Windows user.
- **Wave 6w (Windows native fixes)**, started 2026-11-06 ~12:05Z. The units are T3 agents on the PC, working natively in a dev scratch `%LOCALAPPDATA%\hm-m02-windev-c020e3be` (toolchain 1.99.1 installed there, sha256-checked rustup-init; a base clone at 1f5b8156; a full native build takes about 1 min). Each unit clones base and returns `units\<unit>\unit.patch`; I copy the patches back over ssh (read only), integrate, run check.sh on macOS, commit and push.
  - w6-git (Opus): integration_git_observe ×15.
  - w6-sshconf (Opus): sshconf_vs_ssh_g ×7, model_sshconf_eval ×1, e2e a21, doctor_cmd authorization text.
  - w6-projection (Codex Sol): projection_replace ×6, e2e setup, uninstall, diff-bound and a11.
  - w6-launch (Sonnet): launch ×2, e2e_run_m02 ×4 (including the assertion that printed the canary), holders ×6, cli, testcfg and tui ×5.
  - w6-fixtures (Sonnet): testkit_fixtures ×2, adapters drop, agent locators; the WSL fixture sshd account; `fixture-sshd-at-end=mismatch`.
  - Then a new exit build, with all three platforms rerun at it.
- GitHub reported 4 Dependabot alerts on the default branch at 1f5b8156 (1 moderate, 3 low): to triage.
  - Triage: all four alerts are `rustls` < 0.23.46 in `tests/evidence/artifacts/g02-r4/x5/rust-embed/Cargo.lock`, a disposable G02 X5 study's lockfile kept as evidence. The product Cargo.lock has no rustls. Nothing shipped is affected. To be recorded in the release go/no-go record; the evidence file is not edited.
- Running (2026-11-06, local):
  - M03 design author: Opus xhigh, worktree; writes `docs/architecture/m03-plan.md` and `docs/decisions/0008-managed-credential-integration.md`.
  - M02-W5g-code-review: Codex Sol high, worktree at 1f5b8156.
- target/ pruned: the unused `x86_64-pc-windows-gnu` cross dir removed (80G to 66G); the Linux cross dir kept for the next exit build.
- Wave 6w results so far (native on the PC; patches copied back over ssh and checked against their sha256):
  - w6-git: done. 15 of 15 fixed, all test-side. A `\\?\` canonical scratch root makes Git for Windows fail (exit 128); Git prints origins as `file:C:/…`; the default is the bundled MSYS ssh. Patch applied.
  - w6-sshconf: 8 of 10 fixed. One product fix: a rooted Windows `IdentityFile` path (`/…`, no drive) is absolute, as Win32-OpenSSH treats it. The rest are test-side. Patch applied. Observed on 9.5p2: `~` in an Include follows HOME; `~` in ControlPath and IdentityAgent, and `%d`, follow the account profile.
    - Escalation, display separators: ruled `/` everywhere (ADR-0007 §12.26 item 7, applied to `paths::display_path`). The `doctor_cmd` and a21 tests are to be re-run on Windows.
  - w6-projection: 5 of 10 fixed, test-side. Two product defects in `sys/quarantine.rs`: every pin requests DELETE without delete sharing, so a second live pin fails (os error 32); and the owner-only DACL check always expects the directory form, so setup rejects its own snapshot file. Ruled and sent back to the same unit, with `sys/**` now granted.
  - Lesson: Git for Windows' system config on the PC sets `core.autocrlf=true`, so fresh clones check out CRLF. The units re-check out with LF; the harness clone must as well (w6-fixtures checks this).
- I fixed the wave-5g review's R01–R03 (ADR-0007 §12.42; review record `review-m02-code/wave5g.md`).
- The selftest's L06, L15, L62 and W20 now follow `build_host_paths`. 1f5b8156 had broken them; it was pushed without a full check.sh, a lapse. Lesson: run check.sh before pushing any change to the harness inputs.
- **M03-T00 design, draft 1** (author: Opus xhigh, worktree; self-reviewed only): `docs/architecture/m03-plan.md` (1963 lines; U0, U0b and U1–U13, waves 0–6) and ADR-0008 (proposed; D1–D13; Q1–Q17 and P1–P9 with recommended answers). Next: two independent design reviews (Codex Sol; Opus) at the commit holding the draft, then rulings and a design fix.
- M03 design review round 1, two independent reviews, both "proceed after fixes":
  - A (Codex Sol): 3 blockers and 12 majors (M03-R01–R15). Record: `tests/evidence/artifacts/review-m03-design/round1-a-codex.md`.
  - B (Opus): 1 blocker, 13 majors and 13 minors (F01–F27). Record: `round1-b-opus.md`.
  - Where they converge: the negative verification can pass on a transport failure; sign and revoke have no linearization point; Windows strict close hits the launcher, not ssh.exe; gaps in the state table; foreign removal; the master ControlPath against P.
  - Rulings: ADR-0008 §17.1, items 1–18; the Q and P answers are accepted with amendments. Next: design fix revision 2 by the author thread, then a round-2 re-review.
- M03 design revision 2 (author thread, same context): every §17.1 ruling applied and marked ⟨r2⟩. The plan is now 207 KB and ADR-0008 197 KB, each with a change log. A pure `heimdall-registry` crate and the `TargetEvaluator` and `ManagedEffects` ports remove the app/enroll cycle; a new check.sh step, `crate-graph`, enforces the absence of cycles. Q18–Q21 are ruled in ADR-0008 §17.3 (each default accepted; the exit rule is as for M01). Next: a round-2 re-review (two fresh independent reviewers).
- M03 design review round 2:
  - A (Codex): another round, 2 blockers (A R2-01: an inherited `KnownHostsCommand` defeats the approved-key pin, reproduced by a loopback probe; A R2-02: the stale-lock protocol lets an old writer append, reproduced by a scratch model) and 7 majors.
  - B (Opus): ready after fixes, 9 majors and 9 minors (among them `principals_not_enforced` unproducible by its fixture, reproduced by a loopback probe).
  - Records: `round2-{a-codex,b-opus}.md`. Rulings: ADR-0008 §17.4, items 1–12.
  - Next: revision 3, then a targeted re-check of the R2 findings only.
- M03 design revision 3 (author thread): every §17.4 ruling applied (⟨r3⟩); plan 248 KB, ADR-0008 263 KB. It adds the host-trust option table (`NoHostAuthenticationForLocalhost=no` added after checking the pinned sources), the start-identity table per target shell, a symlink lock, a ready handshake and `ApproveTargetChange`. Q22–Q25 ruled in ADR-0008 §17.6 (each default accepted). Next: a targeted re-check of the round-2 findings (Codex).
- M03 design round-3 targeted re-check (Codex): ready after fixes.
  - Blocker R3-01: the dash group probe syntax error was read as "gone", and the reproduction lost a write.
  - Majors: R3-02 expiry during the enqueue wait; R3-03 gate order when the set grows; R3-04 foreign removal absent from the frozen table.
  - Minor: R3-05.
  - Every other round-2 finding was confirmed closed, the host-key cases by probe.
  - Record: `round3-recheck-codex.md`. Rulings: ADR-0008 §17.7. Next: revision 4, then a re-check of R3 only, with the fencing probes on each shell.
- Wave 6w, more units done (each native on the PC, LF tree):
  - w6-launch: 14 of 14, all test-side (Windows absolute executables, `cmd` argument quoting, forbidden file-name characters, the Windows `launching, spawned, exited` record sequence, a canary-safe assertion). Patch applied.
  - w6-fixtures: 4 of 4. Three product fixes:
    - `agents::locator_for` uses a leading `/`, not the host's `is_absolute`;
    - the testkit hook disinherits its std handles (122 s down to 2.7 s);
    - `remote-lib.sh` `hm2_stop_recorded` matches the retitled sshd. The leftover sshd from the cb16c2d6 run was stopped by its exact PID.

    The runner keeps `core.autocrlf=false` in the clone and aborts on CR. Patch applied.
    - The counting-proxy test is adjusted for Windows: a silent pipe client cannot be identified (1368).
    - No Windows test uses the harness sshd today, so `HM_FIXTURE_SSHD_USER` is not needed.
  - w6-projection, after the §12 rulings on `sys/quarantine.rs`: 10 of 10. Live pins drop DELETE and gain `FILE_LIST_DIRECTORY` (needed for the exclusion to apply). Removal uses a separate DELETE open, revalidated. The DACL check is kind-aware and exact. 4 Windows regressions, each mutation-checked. Patch fetched (sha256 104c13e3…).
  - A stale pending question on the projection thread had blocked it since 13:09; answering it started a superfluous run, which was interrupted.
- New unit w6-ipc (Opus, PC): `ipc::windows` `accept` impersonates before the client has written (`ImpersonateNamedPipeClient` gives 1368), so a slow same-user client can be refused. The fix: identify only after the client's first write, bounded, without head-of-line blocking.
- Wave 6w part 4 and the exit-build candidate (2026-11-06):
  - w6-ipc (Opus, PC): Windows pipe clients are identified after their first write. Bounded, no head-of-line blocking, at most 64 pending; reproduced natively before the fix, 5 regressions mutation-checked. Recorded in ADR-0006 §13.21.
  - The native dry run at 3fe6119f failed to link `model_operations` (LNK1140, MSVC PDB limit). A workspace `[profile.dev] debug = "line-tables-only"` (5111a09f) broke `refresh-inventory.sh`: the Windows cross build lost the v0 test-function names `platform-tests.py` reads. It is reverted. The Windows local runner alone now sets `CARGO_PROFILE_{DEV,TEST}_DEBUG=line-tables-only`, with host fact `build-debuginfo` and self-test E03 (ADR-0007 §12.43 item 2).
  - Linux dry run at 3fe6119f on the devbox: exit 0, 1756 passed, 0 failed, canary 0.
  - `required-inventory.json` was refreshed at the candidate tree (exit 0).
- **M03 design gate closed** (ADR-0008 §17.14; m03-plan and ADR-0008 revision 6). Five review rounds:
  - round 1: two reviewers, 42 findings;
  - round 2: two reviewers;
  - rounds 3, 4 and 5: targeted Codex checks with probes, per-shell fencing in containers, and executable models.
  - Records: `tests/evidence/artifacts/review-m03-design/`.
  - M03 wave 0 starts after the M02 exit.
- **M02 exit build 1e69263d** (pushed 2026-11-06). Native runs; artifacts under `tests/evidence/artifacts/m02/exit-1e69263d/`:
  - macOS: run-macos.sh exit 0. check.sh every step 0: 1760 passed, 0 failed, 8 ignored. Observations: 85 passed. Canary 0, leak 0. Owner ~/.ssh and Git metadata unchanged.
  - devbox: run-linux.sh exit 0, 1756 passed, 0 failed, 8 ignored. Canary 0, leak 0. ~/.ssh and Git unchanged; scratch removed.
  - Windows, first attempt (`%LOCALAPPDATA%\hm-m02-exit-ae6d72f2`): exit 1 after 86 s. The build failed with "no space on device", so no tests ran. Cause: my wave-6w dev scratch `hm-m02-windev-c020e3be` had grown to 150 GB (six unit clones, each with its own build). Lesson: give units one shared target, or remove each unit's clone as soon as its patch is integrated.
  - Windows, second attempt (2026-11-08): a T3 agent removes exactly the dev scratch and the two finished run directories, then reruns. C: had 367 GB free at that point.
  - Windows, second attempt: run-windows-local.ps1 exit 0, 372 s. All 49 binaries exit 0: 1340 passed, 0 failed, 1 ignored. Canary 0, leak 0. Owner .ssh and Git metadata unchanged; `fixture-sshd-at-end=stopped`. The cleanup freed 150 GB (C: 494 GB free).
    - The first import was refused: an "unredacted Unix home path" false positive, `<scratch>/home/.gitconfig`, a fixture's own `home` directory. The importer now exempts a dot segment (a user name never starts with "."), with a regression test and a mutation check (103 tests OK). The bundle then imported: 1341 results, digest 442ba289….
    - `windows_launch` (the pseudoconsole drivers) did not run, because it needs `-ArgvDump`. argvdump.exe was cross-built here with Go (sha256 409f9f0b…) and copied to the PC.
  - WSL disposable distribution: run-wsl-distro.sh local mode (b024b994). The Linux heimdall cross-built at b024b994 is byte-identical to the exit build's (sha256 09d04d50…, linux/build.txt line 220); it was copied to `%LOCALAPPDATA%\hm-m02-wsl-1c734111`.
- Running (2026-11-08):
  - PC agent: the WSL disposable-distribution run in local mode (b024b994, prebuilt exit-build binary), then a second Windows run of 1e69263d with `-ArgvDump` (the pseudoconsole drivers).
  - **M03 wave 0** (U0 skeleton and contract revision 4, plus U0b phase 1, as one change set): an integrator agent (Opus 5.5 high, worktree from 410ec237), with questions in `.m03-wave0-questions.md`. A Codex code review follows.
  - Note: the local `claudeAgent` provider is not authenticated; local Claude delegates use `claude-cpamc`.
- Still to do for the M02 exit:
  - import the WSL run and the second Windows bundle;
  - runs.json and digests for exit-1e69263d, then `m02-evidence.py --write`;
  - the compatibility matrix and the M02 exit record (from `docs/architecture/m02-exit-draft.md`);
  - remove the PC scratch dirs `hm-m02-exit-ae6d72f2` (the failed attempt), `hm-m02-exit-38e55915` and `hm-m02-wsl-1c734111` once imported.
- Second Windows run of 1e69263d, with `-ArgvDump`: all 49 binaries passed, but `windows_launch` `ctrlc.event` and `ctrlc.keystroke` failed (the child saw no interrupt). The WSL local run (b024b994) passed its scenario, 10 of 10, but exited 1 on a leak-scan false positive (the default distribution name inside the pinned image URL). Both are harness defects, ruled in ADR-0007 §12.44:
  - WSL: the default-name rule (ac3a8df7).
  - Ctrl-C: confirmed natively through the PEB ConsoleFlags bit 0. The agent's shells start processes with Ctrl-C ignored, Windows hands that to their children, and heimdall passes it through unchanged. The driver now enables Ctrl-C processing just before it creates heimdall, and records `ctrl-c-inherited`. All four rows passed in 3 of 3 runs after the fix (unit w6-ctrlc, Opus, PC).
- **Final M02 exit build: the next commit.** Its crates/ and tests/ `*.rs` sources equal 1e69263d's, so the inventory still holds. All four platforms are rerun on it.
- **Final M02 exit build ce21a76f, 2026-11-08.** All four native platforms ran on it:
  - **macOS:** exit 0; 1760 passed, 0 failed; observations 85.
  - **devbox:** exit 0; 1756 passed, 0 failed. The Linux CLI binary has sha256 09d04d50…, identical to the one the WSL run used.
  - **Windows** (local mode, with `-ArgvDump`): exit 0; 1340 passed, 0 failed; all four `windows_launch` rows ok; `ctrl-c-inherited=ignored` recorded.
  - **WSL disposable distribution** (local mode): exit 0; `wsl_ordinary_ssh` 10 of 10; the default distribution name is recorded; the user config hash is the same after uninstall; the registered set is unchanged.
  - Canary 0 and leak 0 everywhere. The owner's files were unchanged everywhere.
  - Records (`m02-evidence.py --write`, aca07d0c): 8 verified (A21, A22, R-RT-05, adapter call bounds, R-SE-04, T06, no remote change, no unattended claim). 6 are blocked only on owner inputs: A01 (B2, B3, B9), A11 (B1, B4, B6), A27 (B5), A35 (B1, B4, B9), the no-mandatory-wrapper claim (B7), and the aggregate.
  - A22's Windows file-symlink row is `deferred_with_decision` to M04 (ADR-0007 §12.45): B10 is satisfied, but no native test exists.
- Running: a documentation unit (the M02 exit record and the matrix's M02 rows), the PC scratch cleanup, and M03 wave 0.
- **M02 is not exited.** The exit-record unit found Windows rows that read `verified` without their declared coverage having run:
  - **A35:** no Windows test connects `ssh.exe`, `scp.exe` or `sftp.exe` to a server, so "fixture pipe agent × in-box ssh, Git, scp, sftp" is unproven. The transport tests are `cfg(unix)`.
  - **R-SE-04:** host-key substitution is Unix-only.
  - **Projection:** the projection integration binaries have no Windows tests, so the `ReplaceFileW` Git name transitions never ran.
  - **A22:** the planned Windows junction test does not exist.
  - **Account name:** `sys::account_name` is Unix-only, so §12.28 item 4 is not closed on Windows.
  - **Review:** no independent review covers the wave-6w product fixes.
  - **Why the tool missed it:** the generator counts only the tests that exist for a platform. A planned test that was never written is invisible to it.
- The exit-record text is held (doc worktree t3-80823b54; `/tmp/hm-w6/patches/m02-exit-doc.patch`) until the gaps are closed.
- Running:
  - M02-W6-code-review (Codex Sol, the wave-6w product fixes);
  - an audit of the declared Windows and WSL coverage against the tests that ran (Opus), proposing a case-index mechanism and the Windows fix units.
- Lesson: the generator's `verified` means "every test that exists passed". Planned coverage needs its own required entries per platform, or a missing test reads as a pass.
- **Wave 6x (M02 Windows coverage), started 2026-11-08.** Rulings: ADR-0007 §12.47. The audit is saved as `review-m02-code/windows-coverage-audit.md`: 314 required tests were absent on Windows, 295 of them excluded by the scan alone.
  - Running on the PC, natively, each unit in its own self-contained `%LOCALAPPDATA%\hm-m02-wx-<unit>-<hex>`:
    - WU-0: fixture sshd (Opus);
    - WU-2a: projection (Opus);
    - WU-2b: Git projection and recovery rows (Codex Sol);
    - WU-3: setup drivers (Sonnet);
    - WU-7: 9.5p2 encoding rows (Sonnet).
  - Running here: WU-6, the evidence guard (Opus, worktree).
  - Waiting for WU-0: WU-1 (CLI transport, plus the D4 T06 split), WU-4 (the doctor, plus `account_name`), WU-5 (`run` and `connect`).
  - Then a new exit build, and a rerun on all four platforms.
- I fixed the wave-6w review's W6W-R01 (importer) and the canary comparison (96611c6f). W6W-R02 (opens counted before identification) and R03 (silent-client timing) go to WU-0 or WU-5.
- **Wave 6x integrated** (2026-11-08 to 2026-11-09):
  - WU-0 to WU-8 landed in 250029ea and c167736e.
  - The independent review's W6X-R01 to R04 are fixed (ADR-0007 §12.50).
  - The independent re-check (Codex; `review-m02-code/wave6x-recheck.md`) left R02, R03 and R04 partly resolved, with two defects introduced by the fixes. Rulings are in ADR-0007 §12.51:
    - items 1 to 3 (the evidence generator and the importer) are fixed in the harness;
    - item 4 (the preview's quarantine checks) goes into the next exit build.
- **Exit build c167736e, 2026-11-09.** Artifacts are under `tests/evidence/artifacts/m02/exit-c167736e/`. All four platforms exited 0, with canary 0, leak 0, and the owner's files unchanged:
  - **macOS:** 1778 passed, 0 failed, 8 ignored; observations 197.
  - **devbox:** 1774 passed, 0 failed, 8 ignored.
  - **Windows** (local mode, 487 s): 1653 passed, 0 failed, 1 ignored; `windows_launch` 4 of 4.
  - **WSL disposable distribution** (local mode, 101 s): 11 of 11; the registered set is unchanged.
- **The coverage guard keeps A22's Windows row `in_progress`** (ADR-0007 §12.51 item 5), so no evidence record is written from c167736e:
  - `a22_crlf_bom_no_trailing_newline_preserved` is required on Windows (D5), but was still compiled for macOS only;
  - `a22_foreign_owner_or_unwritable_is_manual_mode` became Unix-only without a case-index rationale.
- **Next:** a new exit build with §12.51 items 4 and 5 and a regenerated inventory; all four platforms run again.
- **Exit build 517160e0, 2026-11-10** (ADR-0007 §12.51 items 4 and 5). Artifacts: `tests/evidence/artifacts/m02/exit-517160e0/`.
  - **macOS:** exit 0; 1779 passed, 0 failed, 8 ignored; observations 197.
  - **Windows:** exit 0, 377 s; 1654 passed, 0 failed, 1 ignored. `windows_launch` passed 4 of 4, and the BOM/CRLF round trip passed natively. A22's Windows row is `verified`.
  - **WSL:** exit 0, 59 s; 11 of 11.
  - **devbox:** exit 101; 1774 passed, 1 failed. The failure is `model_revocation::sharing_never_merges_unrelated_scopes_or_outlives_the_deadline`.
    - It is a test-timing assumption (ADR-0007 §12.51 item 7): the property assumed its spawned requests overlap, but spec §8.2 coalesces only concurrent work.
    - The old binary failed 24 of 48 runs on the devbox under load and 0 of 256 on macOS.
    - The property now holds every preparation until all requests have joined, and a new test records the non-concurrent case.
  - The independent review of `9bce3f9b..517160e0` (Codex) returned **merge** (`review-m02-code/exit-517160e0.md`).
  - No records are written from 517160e0. The next exit build carries the test fix, and all four platforms run again.
- The M03 wave-0 worktree's build output (42 GB) was removed. Its notes are archived in `review-m03-code/wave0-notes/`.
- **Exit build e4f43f84, 2026-11-10** (ADR-0007 §12.51 item 7). Artifacts: `tests/evidence/artifacts/m02/exit-e4f43f84/`.
  - All four platforms exited 0, with canary 0, leak 0, and the owner's files unchanged:
    - **macOS:** 1780 passed, 0 failed, 8 ignored; observations 197.
    - **devbox:** 1776 passed, 0 failed, 8 ignored.
    - **Windows** (374 s): 1655 passed, 0 failed, 1 ignored; `windows_launch` 4 of 4.
    - **WSL** (138 s): 11 of 11.
  - **Records** (`m02-evidence.py --write`; `validate-records.py`: 100 records, 0 invalid): 8 `verified`, 6 `blocked`. Every row not `verified` is either blocked on a named owner input (B1 to B7, B9) or `deferred_with_decision` with its ruling:
    - A01: Windows personal profile, §12.49 item 4;
    - A11 and A27: Windows interactive connect, §12.47 D3;
    - A21: Windows TUI pty cases, §12.47 D2;
    - T06: Windows typed-yes purge, §12.49 item 2.
  - **Next:** the documentation unit writes the M02 exit record and the matrix rows from these records. Then the M03 wave-0 merge.
- **M02 exits at e4f43f84** (`docs/architecture/m02-exit.md`; ADR-0007 §12.51 item 9).
  - The documentation unit wrote the exit record and the matrix's M02 rows. The draft is removed.
  - The five Windows gaps that held the `ce21a76f` exit all ran natively:
    - the in-box `ssh.exe`, `scp.exe` and `sftp.exe` now connect to the WSL fixture sshd;
    - R-SE-04 runs 8 of 8 on Windows;
    - the projection binaries run on Windows, including the Git name transitions;
    - the junction and file-symlink tests pass;
    - the account lookup passes.
  - **Still not covered on Windows:** a Windows sshd, Git choosing its own client, and the interactive pty cases (deferred to M04).
  - **The exit-gaps review** (Codex, `review-m02-code/exit-gaps.md`) covers the changes no earlier review did. It found two pre-existing medium defects in the evidence tool:
    - R1: a configured exit code could hide a logged failure;
    - R2: `//home/<name>` passed the importer.

    Both are fixed with regressions. Neither touches the M02 records: the fixed generator rates `e4f43f84` identically.
- **Next:** merge M03 wave 0 (`6c6b5e06`). `check.sh` on the merged tree already passed, with every step 0 and 2049 tests passed, 0 failed, 8 ignored. Then M03 wave 1.
- **M03 wave 1 merged** (`c97e6be2`, 2026-11-10). It covers U1 (credential core), U4 (secret stores, D5 backup, ceremonies, recovery bundle), U5 (enrollment remote protocol and verification), U9 (session lock) and U11 (fixtures).
  - **How it was built:** one integrator agent (Opus 5.5) ran a subagent per unit in a single worktree.
  - **Rulings:**
    - ADR-0008 §17.17 rules on 40 escalations. Items 1–6 changed code: the macOS `__CF_USER_TEXT_ENCODING` addition, the Darwin boot identity, retirement by the recorded locator, the session-lock floor, Linux `PR_SET_PDEATHSIG`, and `write_failed`.
    - §17.18 rules on the review (W1-R01..R03) and on INT-Q10–Q12.
  - **Reviews:** the independent review was fix first, with three findings: secret stores were not scoped to the installation, and the lock evidence passed on `Unknown`. The re-check was merge.
  - **Native development checks** (not exit evidence):
    - **Windows:** all 72 binaries exit 0 (2090 passed). DPAPI, the owner-only DACL, the WTS lock source and the credential core passed natively.
    - **devbox:** all selected M03 binaries pass. The OpenSSH 9.6p1 verification trace row is recorded only from lines observed on the devbox.
  - **Open for wave 2, INT-Q10:** with the managed-alias shape, OpenSSH 9.5p2/9.6p1 never ask the agent for the certificate (observed natively). The signer still never signs with the plain key (F17). U2 and U8 must find a certificate-only form, or report `client_unsupported`.
  - **For U13:** the devbox (12 GB free) cannot hold all 72 debug test binaries, so the Linux harness needs batching. Use `HM_ONLY` until then.
  - **check.sh:** every step 0; 2373 passed, 0 failed, 187 ignored.
- **M03 wave 2 merged** (`0e581fc1`, 2026-11-11). It covers U2 (signer and endpoints), U3 (issuer child, protocol and client) and U8 (projection and consumer integration, plus the M02 residuals).
  - **How it was built:** one integrator agent (Opus 5.5) ran a subagent per unit in a single worktree, in two rounds.
  - **Rulings, ADR-0008 §17.19:**
    - W2-R01/S01: authorization builds `SafeNow` from the observation the time gate assessed;
    - W2-R02: a persisted `IssuanceEntry::continuing` fact;
    - W2-R03: `stop()` fences issuer restarts;
    - INT-Q10: the managed alias names the certificate as its identity file;
    - INT-Q13: a per-operation verification gate, in wave 4;
    - the U2, U3 and U8 readings.
  - **Reviews:**
    - the code review was fix first, with W2-R01 to W2-R03;
    - the security review (plan §6.7) was fix first, with W2-S01: a wall-clock rollback between assessment and `SafeNow` released a signature, reproduced by a probe;
    - the re-check of the fixes was merge, with no new findings.
  - **INT-Q10 is closed:** `IdentitiesOnly yes` with `IdentityFile <cert.pub>` completes through the certificate alone. It was observed on macOS 10.5p1, natively on the devbox's 9.6p1, and natively on Windows' in-box 9.5p2. D10's original shape fails on all three. No client needs `client_unsupported`, and F17 stands.
  - **Native development checks at `5adb67da`** (not exit evidence):
    - **devbox:** all 18 selected binaries pass (799 passed), canary count 0;
    - **Windows:** all 78 binaries pass (2183 passed, 0 failed, 5 ignored), canary count 0. The first attempt never reached the WSL fixture sshd because localhost forwarding did not answer. The repeat, with the harness unchanged, reached it.
  - **check.sh**, the integrator's round 2: every step 0; 2482 passed, 0 failed, 188 ignored.
  - **Left failing closed for wave 4 (U10):**
    - verification signatures (INT-Q13);
    - the signer's install view (U2-Q2);
    - `credential_instances` rows (U2-Q1);
    - the `preference` field on `inspect destinations` (U8-Q6).
- **M03 wave 3 merged** (`336c9a2f`, 2026-11-11): U6 (the managed credential adapter) and U7 (connection control: owned masters, owned dedicated connections, the policies, and the Windows kill-on-close job with registration while the child is suspended).
  - **How it was built:** one integrator agent (Opus 5.5) with a subagent per unit, in five rounds.
  - **Reviews** (Codex, independent, on `codex-cpamc`; the `codex` account is out of quota until 2026-11-16):
    - **the code review:** fix first, with W3-R01 to W3-R11, six of them high: stale-generation writes and clears, unserialized master replacement, a restart keeping overdue masters, a non-holder replacing the slot's master, and readiness over-claimed by a short certificate;
    - **the security review (plan §6.7):** fix first, with W3-S01 to W3-S05, four reproduced by probes: an overdue master surviving restart, a foreign listener reused after revocation, `-O exit` reaching a replacement master, symlinked managed directories, and a stale write rolling a slot back;
    - **three re-checks:** they confirmed every original finding fixed, and found fixture-only issues W3-C01 to W3-C04, which are fixed. The W3-C03 residual, an indefinitely stopped and reparented pre-pidfile shell, is accepted and disclosed.
  - **Native development checks** (not exit evidence):
    - **devbox, 9.6p1:**
      - at `3f7a582e`, W3-N01: ext4 reused a socket's inode at once, so the socket identity became a per-slot lock and a `-O check` PID proof;
      - at `5ee3e143`, the new owner-only directory check refused `tempfile` anchors under umask 002;
      - at `155d2f6c` and `66932c68`, all selected binaries passed.
    - **Windows, 9.5p2:** all 81 binaries passed at `3f7a582e`, `5ee3e143` and `155d2f6c` (2239, 2252 and 2252 passed), with all 11 `platform_only` U7 tests and the DACL and junction test.
  - **Rulings:** ADR-0008 §17.20 items 1 to 17. The managed `ensure` example names the binding endpoint locator (U6-Q6, W3-R2-Q1), and m03-plan §0.6 gains the runtime → sshconf edge (U7-Q1).
  - **check.sh at `d26724d1`:** every step 0; 2588 passed, 0 failed, 188 ignored.
  - **Still failing closed for wave 4 (U10 and U0b phase 2):**
    - `drive_preparation`, the install view and verification signatures (INT-Q13);
    - managed `connect` (U8-Q6) and `run`'s slot table;
    - Windows registration dispatch and the managed-alias `exclusive` classification.
- **M03 wave 4 merged** (`fef2aecc`, 2026-11-13): U10 (application drivers and runtime wiring) with U0b phase 2, the activation change set. Managed bindings are materialized, enrollment drivers run end to end, and the runtime wires the issuer, re-issue, cleanup and verification.
  - **How it was built:** one integrator agent (Opus 5.5) with worker subagents, in six rounds: `d74e35cf` (round 1, checkpoint), `e566cc46` (round 2), `4866642d` (rounds 3–4), `a533fc40` (round 5) and `4560b9e5` (round 6, the Win32 trace row, mine).
  - **Reviews** (Codex, independent, on `codex-cpamc`):
    - **the code review:** fix first, with W4-R01 to W4-R09: expiry not destroying the key, a re-issue reporting repair before restoring consumers, unmaterialized follower bindings, evidence not invalidated at comparison, cleanup owners recorded too late, a lost cleanup retry, a released binding keeping its slots, and byte identity;
    - **the security review (plan §6.7):** fix first, with W4-S01 to W4-S03, all reproduced by probes: a held foreign removal executing an unapproved descriptor, foreign bytes in the journal, and a dropped service leaving the issuer running;
    - **re-check 1** (`e566cc46..4866642d`): fix first, with W4-C01 (a released, re-issued, slotless binding kept its endpoint and files with no cleanup obligation) and W4-C02 (high: a joined follower met a scope minimum with invalidated evidence);
    - **re-check 2** (`4866642d..a533fc40`): merge, with no new finding; its own five reverts each failed and passed restored.
  - **Rulings:** ADR-0008 §17.21 to §17.24. The last of these keeps the supervisor's cleanup and re-issue passes serial unless they are fenced (§17.24 item 6).
  - **W4-N01:** at `e566cc46`, `e2e_enroll_m03` ran no tests on Windows, so the enrollment e2e flows were ported. They use the in-box `ssh.exe`, the harness's WSL fixture sshd and pipe endpoints. The port's first native run found one Windows-only bug: a foreign removal used the raw catalog pipe locator instead of the rendered one (fixed in round 5).
  - **The in-box client's trace row (Win32 9.5p2)** is recorded from native lines only (§17.24 item 5). Its matched-path fields spell everything as the portable rows do. Its host-key-failure set comes from the changed-key and unknown-host observations.
  - **Native development checks** (not exit evidence):
    - **devbox, 9.6p1:** all 14 selected binaries at `e566cc46` (631 passed); all 20 at `a533fc40` (837 passed, `e2e_enroll_m03` 67 of 67); canary count 0;
    - **Windows, 9.5p2:**
      - all 84 binaries at `e566cc46` (2317 passed), but with no enrollment e2e (W4-N01);
      - at `4866642d`, 20 `e2e_enroll_m03` failures: 15 unrecorded-row failures and the 5 foreign-removal failures;
      - at `a533fc40`, only the 16 expected unrecorded-row failures;
      - at `4560b9e5`: all 84 binaries pass (2385 passed, 0 failed, 7 ignored), with `e2e_enroll_m03` 53 of 53, including the 16 tests the row gated; canary count 0.
  - **check.sh at `a533fc40`:** every step 0; 2785 passed, 0 failed, 188 ignored. `linux-xcheck --workspace` and the umask-002 runs also exited 0. At `4560b9e5`, fmt, clippy (workspace and Windows) and the enroll tests exited 0.
  - **Left for wave 5 (U12, CLI and TUI):**
    - the owner-present CLI half of issuer deletion (R2B);
    - the terminal handoff (U5IO-Q3);
    - the doctor items `slot_free` and `managed_dir_unsafe`;
    - `descriptor_mismatch`'s surface (m03-plan §5 item 14).
- **M03 wave 5 merged** (`f6ed0cee`, 2026-11-15): U12 (the CLI and TUI surfaces), including the owner-present half of issuer deletion, the terminal handoff, the doctor items, `descriptor_mismatch`'s surface, and the hardening of `heimdall uninstall --purge-state`.
  - **How it was built:** one integrator agent (Opus 5.5) with worker subagents, in 16 rounds on `m03/wave5`:
    - rounds 1–10, `dd08b282` to `142fe3fa`: U12, then the code, security and re-check fixes;
    - round 11, `e068e049`: holder leases and the `RESIDUALS` manifest;
    - round 12, `94d6076d`: quarantine-then-validate;
    - round 13, `b5f0a715`: the database family as one recovery unit;
    - round 14, `40a8d1d4`: read-only validation and a `VACUUM INTO` recovery copy;
    - round 15, `20aa899c`: a marker that binds a checked copy, Windows coverage, and the Linux issuer identity fix;
    - round 16, `965b509e`: restore, verify, then delete, and a Windows write-denying hold.
  - **Reviews** (all archived under `review-m03-code/`):
    - **Codex** (`codex-cpamc`):
      - the code review, W5-R01 to R06;
      - the security review, W5-S01 to S06;
      - re-checks 1 to 6: W5-C01 to C05, D01 to D05, E01 to E06, F01 to F04, G01 to G04 and H01 to H02. The provider's content filter stopped re-checks 4 and 6, which were reconstructed from their logs.
    - **Audits inside the integrator** (Claude subagents): A1 to A8, L1 to L2, B1 to B6, C0 to C4 and D1 to D5.
    - **Gemini** (`gemini-4-hydrogen-xhigh`): the round-14 audit, E1 to E3 fixed, plus F1 and F2.
    - **Grok** (`grok-4.7`):
      - the final review, W5-I01: a planted marker made recovery delete the only database;
      - re-check 7, W5-J01: the copy overwritten after its last check;
      - re-check 8: **merge**, with no new finding.
  - **Rulings:** ADR-0008 §17.25 to §17.40.
    - **The stopping rule** (§17.33 item 6, sharpened by item 10, §17.38 item 2 and §17.39) fixes any lasting effect on remote trust, recovery records or the owner's data, and any consent bypass. It records anything that is fail-closed only, or that needs a hostile same-user program, except for destructive deletion.
    - **`RESIDUALS`** lists 10 accepted limits, each with its probe. They are carried to U13 and the claims table.
  - **Native development checks** (not exit evidence):
    - **Windows, 9.5p2:**
      - at `40a8d1d4`: 86 of 86 binaries, 2588 passed;
      - at `20aa899c`: 86 of 86, 2610 passed, with all 35 database-family purge tests natively for the first time;
      - at `965b509e`: 86 of 86, 2614 passed, with all 37 database-family tests, including the held-copy test.
    - **The devbox, 9.6p1, in two batches** (the disk has about 9 GB free):
      - at `40a8d1d4`: 26 of 27. `e2e_cli_m03` failed 3 tests, all on Linux only;
      - at `20aa899c`: 27 of 27 (901 + 491 passed);
      - at `965b509e`: batch A, 13 of 13 (904 passed).
    - **One product bug found natively:** on Linux, the non-dumpable issuer child's `/proc/<pid>/exe` is unreadable, so `signal_exact` could never end a hung child. Now the image is part of the identity only when it was readable at spawn; otherwise the identity is the PID, the start token and the owned, unreaped handle.
  - **check.sh at `965b509e`:** every step 0. Round 15 had 3104 passed, 0 failed, 192 ignored. `linux-xcheck --workspace` and the umask-002 runs also exited 0.
  - **Left for wave 6 (U13):**
    - the Windows interactive harness for U12's `#[cfg(unix)]` pty tests (§17.26 item 8);
    - real issuer-child activation, re-issue and revocation on each platform (§17.26 item 3);
    - the `RESIDUALS` limits in the claims table;
    - optionally, moving the copy check ahead of the tree deletion (§17.38 item 6).
- **ADR-0009 (delivery economy), 2026-11-15:** the owner asked for faster delivery and only meaningful work. The new rules:
  - one review cycle per wave;
  - hostile same-user findings go to `RESIDUALS` unless they gain the program something it could not do itself;
  - native runs at merge candidates;
  - a new test only for behaviour no existing test covers;
  - `check.sh` once per commit;
  - parallel milestone tracks;
  - workers block on their own long commands.
- **M03 wave 6 (U13), 2026-11-18/19.** Exit builds E5 (`da51b055`, the managed residual settles, ADR-0008 §17.42) to
  E9 (`2b79aac1`, no console window for a background child on Windows, §17.43; ruling I-24); the macOS and Linux
  release `heimdall` are byte-identical from E5 to E9. Native runs: macOS with Docker, the devbox and WSL M03/M02 at E5;
  Windows at E9 (2646/0/18, no readiness retry). Records commit `9176fc5e` (18 records; `verified`: A07, A23, A33,
  R-AU-08, no self-renewal, honest limits; the rest blocked only on named owner inputs). Exit record:
  `docs/architecture/m03-exit.md`.
  - **The Windows revert proof of E9's fix** (`m03/e9-revert-proof` at `4043acb7`, never merged) failed as required
    (2026-11-20: the console-window test reads `window` without `CREATE_NO_WINDOW`), so the test guards the fix.
  - **M03 exit, 2026-11-20, at E9 `2b79aac1`** (`docs/architecture/m03-exit.md`; `m03/wave6` merged into main by the
    orchestrator).
  - **The A03/P1 macOS lock row is `verified`** (mechanism evidence: debug build, test store). It was `blocked` on the
    owner's unlock; the orchestrator's watcher ran it at E8 (2026-11-20T14:45Z to 2026-11-21T01:23:02Z, exit 0: the
    lock verified within 30 s, the 7 lock steps and the P1 signal test passed, the unlock observed after 10.6 h). It
    binds to E9: the lock run's binaries built at E8 and E9 are identical in every section, symbol and LC_UUID
    (`tests/evidence/artifacts/m03/exit-da51b055/macos-lock/e8-e9-identity/`). P1 is `verified`; A03 stays `blocked`
    only on B1, B2, B3, B4 and B11.
  - **M03-F1 (`verified` at `80304f12` on `m03/f1-claims`; record `tests/evidence/m03-f1-claims.json`; merges into
    main after M05's final candidate, `fb3c3f38`):** the claim update deferred by ruling I-25. Claim-table entries now apply only
    within their platform, OS release floor (exact tested release; native Linux of the same flavour; WSL is its own
    platform), client range and pinned signer build; the client version is bound to its executable's identity and
    re-read after the effect driver; stored verdicts are history; the 19 A07 and A23 entries are in the table. One
    Codex review and one scoped re-check (both FIX FIRST, all fixed; the last fixes accepted by the orchestrator);
    reruns at `80304f12`: macOS targeted, the devbox's whole workspace (108 binaries), Windows targeted.
  - **M04-F4 (open; due before any `lock_continuity` claim entry ships; filed 2026-11-20 from the Codex review of the M04 claims update, M04-CL-R05):** a follower commit that requires unattended access must check the binding's own verified lock continuity. Its commit minimums omit `required.unattended` today (`heimdall-app` operations), so with a native lock row in the claim table a WSL Mode B follower of an ordinary leader could commit without a verified binding outcome. Fix with a coalesced follower test (a synthetic native lock row, a non-native leader). No code yet: the table has no lock row.
  - **M04-F2 (fixed at the M04 exit commit 50dbc86b; filed 2026-11-20 by the orchestrator):** the `heimdall-localenv` unit test
    `sys::tests::adopt_inherited_fd_checks_type_and_mode_once_and_clears_nonblock` (`crates/localenv/src/sys/mod.rs`,
    from M04 wave 1, 806ab489) is an intermittent fd-number race: it closes a descriptor and expects its number to stay
    closed, while other tests of the same binary, running in parallel, can reuse it. First observed in `check.sh` at
    85e67bfe on macOS (`adopt_inherited_fd(closed).is_err()` failed at line 1648; the crate's unit tests then passed 3 of
    3, and `check.sh` passed on a rerun of the same tree). Fix the test, not the product: a number known to stay closed
    (for example a high descriptor the test reserves for itself by dup'ing onto it), or serialize it with that
    binary's other descriptor tests.
  - **M05-F1 (open; M07 hardening; ruled 2026-11-20 by the orchestrator in the M05 wave 4 re-check, finding
    M05-W4F-RC-R03 without an import):** `destination remove` with live grants or bindings should refuse with a finding
    listing them, or end them; the owner decides which. Today removing a destination ends neither, so a replayed
    `ensure` can return the old binding until it is revoked or expires: access already held, continuing within its
    limits, not an escalation, so not an M05 blocker.
  - **M07-F1 (open; M08's path and authority boundary unit; ruled 2026-11-22 by the orchestrator; filed from M07 W3):** a
    runtime is found only under the spelling of `HEIMDALL_HOME` it was started with. Observed on macOS with a scratch
    home: started under `/tmp/<root>/hh`, `--json status` answers `OK` (exit 0) under that spelling and
    `SERVICE_UNAVAILABLE` (exit 5) under `/private/tmp/<root>/hh`, the same directory; the reverse likewise. It fails
    safe (the wrong runtime is never reached). M08 either canonicalizes the home or refuses with a message naming the
    likely cause. No M07 fix.
- **Next: three parallel tracks:**
  - M03 wave 6 (U13: the exit suite, native harnesses, evidence, the matrix and the claims update, then the M03 exit);
  - the M04 design and build;
  - the M05 design and build.
