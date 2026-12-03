# M09-T02 A32 LLM-harness evidence at C3 (`e2349a2c`, 1.0.0-rc.1)

The record is [`tests/evidence/m09-a32-llm-harness-metrics.json`](../../../m09-a32-llm-harness-metrics.json). Captured files were redacted when captured: host home paths become `/[host-home]`, fixture public keys are withheld, and sensitive-shaped streams are withheld.

| Directory | Contents |
| --- | --- |
| `antigravity/` | Antigravity / Gemini 4 Neon, lane 2, the valid lane. T3-relayed prompts; 6/7 (Task 5 not verifiable, A11). Audit 0, checker 0. |
| `codex/` | Codex CLI / GPT-6.2 Sol, attempt 3, the valid lane (A14). CLI user turns; 7/7. Audit 0, checker 0. |
| `smoke-r3/` | Scripted non-LLM baseline on the final fixture (r3): 7/7, every exit 0. Its README also cites `smoke/` and `smoke-r2/`, which are not copied. |
| `excluded/` | One README per excluded attempt (antigravity attempt 1, codex attempts 1 and 2): the reason, the exits and the key facts. No raw files. |
| `harness/` | The fixture (`world/`), the checks (`checks/`), self-test outputs, the operator tools, `protocol.md` and `amendments.md` (A1–A14). |
