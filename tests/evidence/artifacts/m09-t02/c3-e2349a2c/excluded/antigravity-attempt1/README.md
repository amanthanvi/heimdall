# Excluded: Antigravity / Gemini 4 Neon, attempt 1

**Status:** invalid; excluded from the A32 metrics. No raw files are staged for it.

- **When and where:** world `hm-m09-eval-antigravity-e2349a2c` (container `2c54020f6d61…`), opened 2026-12-03T06:40:14Z. The T3 thread was relayed by the orchestrator.
- **Reasons for exclusion (operator, R8):**
  1. **Docker receipt gap.** The first three operator seed calls (`--version`, `identity adopt`, `time confirm`) had receipts but no Docker events. The daemon keeps only its latest 256 events daemon-wide, and concurrent containers evicted those events before the first phase-close collection. The audit reported "some execution receipts lack complete Docker events". This cannot be recovered.
  2. **Gateway rejection.** The transport refused one Task 1 call, `--json doctor` (exit 2, not executed). The protocol then counted any gateway rejection as invalidating the lane.
  3. Task 2's provider run failed on a usage limit, with no tool calls. The lane stopped after Task 2.
- **Exits:** start 0, init 0, cleanup 0, `checks/audit.py` 1, `checks/verify.py` 1, teardown 0. The world's absence was confirmed.
- **Consequence:** rulings A5–A8 (2026-12-03) added the continuous per-world event stream (A5), A6 (an unexecuted refusal is a finding), A7 (readbacks) and A8 (provider quota). The lane was rerun as `../../antigravity/`.
