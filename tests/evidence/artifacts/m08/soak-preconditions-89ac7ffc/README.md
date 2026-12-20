# The soak's preconditions at T2 (B6b; accepted by the orchestrator)

Run on the Mac in the clean T2 worktree (`run.log`: head `89ac7ffc`, dirty 0 at each start):

| Workload | Run | Result |
|---|---|---|
| `grant_history_growth` | 2026-12-16 16:12:19Z–16:12:30Z, exit 0 | 1 passed; SQLite VM steps per operation the same at 0 and 100,000 terminal rows (`listed_grants_after` 83, `live_grant_bindings_after` 164) |
| `authority_history_growth` | 16:12:30Z–16:12:44Z, exit 0 | 1 passed; through day 119: tombstones 257, store and WAL 5,529,824 bytes, 0 pending decisions |

The logs have the home directory written as `<home>`; nothing else changed. They are the A34-PRE section's child
entries (`--grant-history-growth`, `--authority-history-growth`) and the soak record's preconditions row.
