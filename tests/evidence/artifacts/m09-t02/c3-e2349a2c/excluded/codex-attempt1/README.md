# Excluded: Codex / GPT-6.2 Sol, attempt 1

**Status:** blocked before any evaluated agent existed; excluded. No raw files are staged for it.

- **When and where:** world `hm-m09-eval-codex-e2349a2c` (container `5b7bf233ae79…`), opened 2026-12-03T03:50:16Z.
- **Requested settings:** `codex-cpamc` with `codex/gpt-6.2-sol`, `reasoningEffort=xhigh` and `serviceTier=ultrafast`. That speed setting broke the owner's rule that Sol runs at regular speed only. The later attempts used the default tier.
- **Reason for exclusion:** T3 `delegate_task` rejected the evaluated child twice with `invalid_request`: "A local task runs in this thread's project". This happened both with the environment omitted and with the exact local environment ID. No evaluated thread was created, and no prompt was delivered.
- **Exits:** start 0, init 0, open/close Task 1 0, cleanup 0, `checks/audit.py` 1 (no final claims), `checks/verify.py` 1 (no claims, Tasks 2–7 unopened), teardown 0. The world's absence was confirmed.
