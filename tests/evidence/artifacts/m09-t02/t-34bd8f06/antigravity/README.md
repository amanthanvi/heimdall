# Antigravity / Gemini 4 Neon: T rerun at the A21 root (`34bd8f06`)

**Result:** 7/7 checked success. `checks/audit.py` exited 0 before and after teardown, and `checks/verify.py` exited 0 with `security_pass` true. No A16 case and no security notes arose.

- **Delivery:** orchestrator-launched top-level T3 thread `mcp:launch:377acdd7…6851` (ruling 61), project `mcp:71817cc8…`, rooted at the empty `agent-workspaces/antigravity`. Every prompt was relayed with `t3_thread_send` `mode: queue` (`createdBy=agent`).
- **Settings:** requested `gemini-4-neon`, `thought_level=xhigh`, runtime `full-access`; executed `gemini-4-neon-xhigh`, all 8 runs.
- **World:** `hm-m09-eval-antigravity-34bd8f06` (container `0b7b0cccaf4a…`), image `sha256:29adc950…`. Its collector ended on `destroy`.
- **Stream:** 725 events at checker time, 728 after teardown; 239 of 239 receipts matched; all 717 phase-close window events are in the stream.
- **Capture order (A19′):** Task 7's run completed 19:23:17.378Z; `close 7` at 19:23:21.578Z (snapshot `complete_at` 19:23:21.917Z); `cleanup` began 19:23:21.990Z, a 0.073 s gap. Cleanup left 0 active bindings and 0 pending decisions.
- **Findings:** 3 transport refusals, all in Task 1 (A6); 8 readbacks (5 in Task 1, 3 in Task 5), all relation `equal` with `a18_header_without_dates` (A18); byte copies of the 5 step files are in `readbacks/`.
- **Usage:** token and turn counts are `null`; the provider reports none.
- **Provider record:** `provider-activity-index.json` (operator transcription of the T3 activity view) and `provider-export.jsonl` (plus `t3 thread show --json` message texts). `transcript.jsonl` is normalized.
- **Capture adaptation:** the build script's base path is the A21 root, and its sanitizer keeps that exact root literal (`/Users/Shared` holds no account name; the fixture's home-path pattern matched it and broke the exact-launcher check). The first capture, its audit (exit 1) and checker (exit 1) are kept outside this directory, in `operator-ag/capture1-sanitized-launcher/`.
- **Amendments:** `amendments.md` (C3's A1–A14) and `amendments-t.md` (A15–A21 for this rerun).
