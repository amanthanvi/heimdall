# M07 wave 10: the independent review and its scoped re-check

Archived at M07's exit (2026-11-30) from the reviewers' output directories. Each report is as its reviewer wrote it.
The paths inside are the reviewers' scratch directories.

**Reviewers:** Cursor `grok-4.7` (reasoning effort `xhigh`, 500k context, fast mode off), a different model family from
the code's authors. Each worked read-only in its own worktree and built nothing. Briefs: the integrator's, approved by
the orchestrator.

| File | Scope | Verdict (as reported) | Disposition |
|---|---|---|---|
| `w10-a.md` | Scope A, the read protocol: pages, views, events, bounds (U3-1a … routes/1) | 0 blocking; W10A-01 … W10A-03 | Fixed in `2f55a86a` per the orchestrator's rulings (A-02 option (a): the newest 32 revisions, `history_total`/`history_truncated`, ADR-0013 PC17) |
| `w10-b.md`, `w10-b-tests/` | Scope B: security fixes, client verification, the CLI and the TUI (U7b, S1-03, S4-02, S2-07/S2-08, D12, the job 77 fix) | 0 blocking; W10B-01 … W10B-05 (`w10-b-tests/` holds the tests it proposed, not run by the reviewer, as `.rs.txt` so no tool reads them as sources) | Fixed in `2f55a86a`; W10B-01 narrowed ADR-0006 §13.6/§13.7 item 8 (the orchestrator, 2026-11-30) |
| `w10-c.md` | Scope C: requests, projections, WSL, docs and the merges' conflict resolutions | 0 blocking, 0 non-blocking, 1 nit (W10C-01) | Wording fixed in `2f55a86a` |
| `w10-recheck.md` | The one scoped re-check (ADR-0009 §2): `86f6f2cd`, `5968ab20` (A33H), `2f55a86a`, `159c9c23` | 0 blocking, 3 non-blocking, 2 nits; every first-round finding closed except W10B-04 (W10R-01) | W10R-01, W10R-04, W10R-05 fixed in `523e6478`; W10R-02, W10R-03 (records) corrected in `dbd7c52f` with job 77's archived outputs |

The re-check's own findings were not re-checked again (ADR-0009 §2: one review and one scoped re-check per wave).
`dbd7c52f` passed `tools/validation/check.sh` (24 of 24 steps), and the orchestrator verified it before merging W10
(`af88b1a4`).
