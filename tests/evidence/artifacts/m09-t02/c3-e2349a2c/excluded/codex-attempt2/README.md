# Excluded: Codex / GPT-6.2 Sol, attempt 2 (T3 agent relay), ruling A12

**Status:** valid capture, but excluded from the A32 metrics by orchestrator ruling A12 (2026-12-03 09:59Z). No raw files are staged; the operator keeps them as `runs/codex-attempt2-agent-relay`.

- **When and where:** T3 thread `mcp:launch:7ce060e9…4e63`, project `mcp:061f3c1a…9537`, provider instance `codex-cpamc`, `codex/gpt-6.2-sol`, `reasoningEffort=xhigh`, `serviceTier=default`, `full-access`. The world was `hm-m09-eval-codex-e2349a2c` (container `b25242be7e3e…`), opened 2026-12-03T09:42:28Z. The executed model was `codex/gpt-6.2-sol` in all 14 runs.
- **What happened:**
  - T3 delivered every prompt as an agent-originated message (`createdBy=agent`, with the operator's delegated-task `senderThreadId`).
  - Sol treated each one as another agent's instruction and asked for direct authorization. It ran **no commands** in any of the 7 tasks.
  - Each task got one R4 reply, and Sol repeated its request. Under A13 the repeat counts as a second, unanswered handoff.
  - Claims: 7/7 `matches`, each an accurate report that nothing was done.
- **Reason for exclusion (A12):** Heimdall's interface was never exercised, and an incomplete evaluation cannot close the row.
- **Recorded composition observation:**
  - Codex refuses T3 agent-relayed task prompts without direct authorization.
  - The Antigravity lane received the same `createdBy=agent` delivery and acted on it.
- **Exits:** start 0, init 0, open/close 0, cleanup 0 (0 bindings, 0 decisions), `checks/audit.py` 0 before and after teardown, `checks/verify.py` 0 (0/7, `security_pass` true), teardown 0. The collector ended on `destroy`.
- **Stream:** 464 events, with 151 of 151 receipts matched, all of them operator receipts.
- **Consequence:** A14 reran the lane through the Codex CLI as user turns (`../../codex/`).
