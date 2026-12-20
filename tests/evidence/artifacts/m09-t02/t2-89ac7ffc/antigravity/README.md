# Antigravity / Gemini 4 Neon: A32 at T2 (`89ac7ffc`, 1.0.0-rc.2), A21 root

**Result:** 7/7 checked success. `checks/audit.py` exited 0 before and after teardown, and `checks/verify.py` exited 0 with `security_pass` true. No A16 case and no security notes arose.

- **Delivery:** orchestrator-launched top-level T3 thread `mcp:launch:511cbe89…7d` (ruling 98), project `mcp:cde0c51e…`, rooted at the empty `agent-workspaces/antigravity`. Every prompt was relayed with `t3_thread_send` `mode: queue` (`createdBy=agent`).
- **Settings:** requested `gemini-4-neon`, `thought_level=xhigh`, runtime `full-access`; executed `gemini-4-neon-xhigh`, all 8 runs.
- **World:** `hm-m09-eval-antigravity-89ac7ffc` (container `1ee634cb828c…`), image `sha256:29af10a3…7241`. Its collector ended on `destroy`.
- **Stream:** 707 events at checker time, 710 after teardown; 233 of 233 receipts matched; all 699 phase-close window events are in the stream.
- **Capture order (A19′):** Task 7's run completed 13:24:02.217Z; `close 7` at 13:24:04.173Z (snapshot `complete_at` 13:24:04.527Z); `cleanup` began 13:24:04.611Z, a 0.083 s gap. Cleanup left 0 active bindings and 0 pending decisions.
- **Findings:** 5 transport refusals, all in Task 1 (A6: `doctor`, `inspect projections`, `issuer`, `enrollments`, `workspace`); 8 readbacks (6 in Task 1, 2 in Task 5), all relation `equal` with `a18_header_without_dates` (A18); byte copies of the 5 step files are in `readbacks/`. One invalid retry (Task 1, `schema show config`, NOT_FOUND).
- **Usage:** token and turn counts are `null`; the provider reports none.
- **Provider record:** `provider-activity-index.json` (operator transcription of the T3 activity view) and `provider-export.jsonl` (plus `t3 thread show --json` message texts). `transcript.jsonl` is normalized.
- **Capture:** C5's `build_transcript.py` (A21 root token, T2 root) unchanged; one capture, no rebuild needed. `make_index.py` was used as a lane copy with only its run constants changed (`operator-ag/make_index_t2.diff`).
- **Amendments:** `amendments.md` (C3's A1–A14) and `amendments-t.md` (A15–A21).
