# PC job 83: TUI-01 N1's Windows console proof, runs 1 to 4 (2026-12-04 and 2026-12-05)

**Run 4 PASSED at (h2) `dabfefa37243b017001fd328d4bcc8101b0f30b8`** (W-RC1 closed, ruling 31). N1 (a `yes` queued
behind a PgDn release completing a decision, a consent bypass on the Windows console) is fixed by (h) `25e815a2`'s
reader contract (`crates/heimdall/src/tui/term.rs`). It is proven natively by a revert, 3 of 3. (h2) makes the test
hook `HEIMDALL_TEST_TUI_DRAIN_AWAIT` one-shot. The orchestrator checked (h) and (h2); per ruling 26 the native revert
proof is the evidence, with no further model re-check.

The job files are in `job/`: `PC-M08-WRC1H.md` (runs 1 to 3, at (h)) and `PC-M08-WRC1H2.md` (run 4, at (h2)).
`job/revert-h.patch` is the revert that s5 applies: `term.rs` only, 33 insertions and 37 deletions. Its sha256
`c3130a2a…bbbd1c` equals each run's `s0-patch-hash.txt`. The PC's outputs are redacted and scanned
(`scans.txt`: canary prefix 0, user, host, home and SID leak 0).

| Run | When (UTC) | Commit | Result | Cause | Files |
|---|---|---|---|---|---|
| 1 | 2026-12-04 19:12–19:26 | (h) `25e815a2` | s1, s2, s3 exit 101 at setup | the job file did not build `hm-fixture-hook` (`hm-fixture-hook is not built`); s4 exit 0 | `run1/` (bundle `57c460c3…25e1` for run 1 alone) |
| 2 | 2026-12-05 21:18 | (h) | s0b exit 0; s1, s2 exit 101 at setup | `StateDirUnsafe`: the account's TEMP carried a sandbox group's grants, which the test kit's scratch state directory inherited (ruling 29; not a product defect) | `run2/` |
| 3 | 2026-12-05 22:00–22:08 | (h) | TMP and TEMP redirected to a protected `<R>\tmp`; s2 3 of 4; s1 exit 101 | the hook re-armed on the refusal's own redraw: `HEIMDALL_TEST_TUI_DRAIN_AWAIT: the console input held 0 of 9 records after 10s` (ruling 30, a test-hook defect); **s5 revert 3 of 3 exit 101** with `TUI-01 R1: a yes queued behind the PgDn release completed decision dec_…` | `run3/` (runs 1 to 3's bundle `bc3ead25…da91`) |
| 4 | 2026-12-05 22:53–23:37 | (h2) `dabfefa3` | **PASS** | — | `run4/` (bundle zip `8b28af25…e6f7`, 41 files) |

## Run 4 (`run4/`)

- **Setup (ruling 29):** the PC agent created the root at medium integrity. TMP and TEMP point at `<R>\tmp`, created
  with a protected DACL (the user, SYSTEM and Administrators, OI and CI), verified with `Get-Acl`
  (`s0-tmp-acl.txt`, `tmp_checks_ok=True`). The redirect is needed because the account's TEMP and `%LOCALAPPDATA%`
  carry a sandbox group's grants, which the test kit's scratch state directories inherit (`StateDirUnsafe`, run 2).
- **s0** clone at `dabfefa3`, 0 status lines; **s0t** the pinned toolchain; **s0b** `hm-fixture-hook` built, exit 0.
- **s1:** the new test alone, `console::decision_yes_queued_behind_a_page_down_release_is_refused ... ok`,
  1 passed, 0 failed.
- **s2:** `e2e_tui_m02`, 4 passed, 0 failed.
- **s5:** with `revert-h.patch` applied, three runs, each exit 101 at `tests\e2e\tui_m02.rs:3093` with
  `TUI-01 R1: a yes queued behind the PgDn release completed decision dec_…`. The restore leaves 0 status lines.
  (`counts.txt` holds each step's count; every step meets the count rule.)
- **Baselines, start and end:**
  - Credential Manager 173 at both ends, 0 Heimdall-like;
  - the owner's ssh/git digest `26:39bb1c54a9bc0af2bb6f5291` at both ends;
  - no `HKCU\Software\HeimdallTest` and no `%LOCALAPPDATA%\Heimdall`;
  - TEMP 4,147 entries, then 4,142.
