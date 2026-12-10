# M09-T02 A32 LLM-harness evidence at T (`34bd8f06`, 1.0.0-rc.1)

The record is [`tests/evidence/m09-a32-llm-harness-metrics.json`](../../../m09-a32-llm-harness-metrics.json), status **`verified`** at T. A32 needs two independent harness styles and the deterministic baseline; all three passed at T:

| Row | Status | Result |
| --- | --- | --- |
| smoke-t (scripted, no LLM) | pass | 7/7, every exit 0, `security_pass` true, 179/179 receipts matched |
| Antigravity / Gemini 4 Neon (row of record, ruling 63) | pass | 7/7, `security_pass` true, audit 0 before and after teardown, checker 0, 239/239 receipts, 717/717 window events |
| Codex CLI / GPT-6.2 Sol (2026-12-10, after packaging; ruling 73) | pass | 7/7, `security_pass` true, audit 0 before and after teardown, checker 0, 217/217 receipts, 651/651 window events |

C3's verified run (`../c3-e2349a2c/`) is superseded at T (ruling 47: 34 files changed under `crates` outside `crates/testkit` between C3 and T, 33 outside test modules, all in crates linked into `heimdall`). It is kept unchanged as history.

**Candidate:** T = `34bd8f061f64fccc4d158eafaee02a196c829e66`. The aarch64 archive is `ce463b15…9219`, the executable `30b79d7f…6873`. The image is `hm-m09-eval-t:34bd8f06` = `sha256:29adc950…d2e1`, checked by ID and label and not rebuilt. smoke-t and both LLM lanes ran on this image. The platform is a Linux arm64 container on Docker Desktop on a macOS arm64 host; the Docker and macOS versions were not recorded.

Captured files were redacted when captured: host home paths become `/[host-home]`, fixture public keys are withheld, and sensitive-shaped streams are withheld. `/Users/Shared/hm-a32-t34bd8f06`, the A21 root, holds no account name and is kept (see the capture adaptation).

## Directories

| Directory | Contents |
| --- | --- |
| `harness-t/` | The harness at T. `AMENDMENTS-T.md` (A15–A21, the teardown ending, the admission rule); `PIN-DIFF.txt` (the candidate pins against C3); `VERIFY-A16.diff`, `AUDIT-A18.diff`, `OPERATE-A20.diff` (against C3's committed files); `SHA256SUMS` (the three modified files and three diffs; all OK); `IMAGE-CHECK.txt`, `REALPATH.txt`; the modified `checks/` and the full `world/`. |
| `harness-t/operator-tools/` | The adapted capture tools with their diffs against C3's: `antigravity-build_transcript.py` (+ `.diff`), `codex-cx_run.py` (+ `cx_run.diff`, sha256 `943eb90f…0fee`) and `codex-build_transcript_cli.py` (+ `build_transcript_cli.diff`, sha256 `2d3a9ce0…3119`). |
| `smoke-t/` | The scripted non-LLM baseline at the A21 root: smoke-r3's byte-identical `run.py`, `journey/`, and the start, run, audit, checker, teardown and post-teardown audit outputs and exits (all 0). |
| `antigravity/` | The lane of record, laid out like C3's `antigravity/`: prompts, transcript, provider record, receipts and stream, every phase's log and exit (22 exits, all 0), `readbacks/`, `audit*.json`, `checker.json`, `claim-assessment.json`, `run-facts.json`, `amendments.md` (C3's A1–A14) and `amendments-t.md`. |
| `codex/` | The Codex CLI lane, laid out like C3's `codex/`: prompts and `operator-prompts/`, `provider-stream/` and `provider-export.jsonl`, `transcript.jsonl`, receipts and stream, every phase's log and exit (22 exits, all 0), `audit*.json`, `checker.json`, `claim-assessment.json`, `run-facts.json`, `amendments.md` and `amendments-t.md`. |
| `selftests/` | `audit.py --self-test` (A18 cases) and `verify.py --self-test` (A16 cases), both exit 0. |
| `regression/` | The C3 regression: the T checks and C3's own checks on fresh copies of C3's smoke-r3, codex and antigravity runs with only the launcher path rewritten (`REWRITE.txt`, `out-*/`, every exit 0; C3's results reproduced). `COMPARE.txt` lists the only differences from C3's committed outputs: the post-teardown stream fields, and one launcher quote in antigravity Task 1's claim. `a18-restore/` and `a16-restore/` repeat it after rulings 61 and 62, with smoke-t's checks re-run offline (no exit files were kept there; the JSON shows `audit_pass` / `security_pass` true). |
| `rejected/a16`, `rejected/a18` | The A21 rebuild's first A16 and A18, refused by rulings 62 and 61. **Record only.** |
| `excluded/antigravity-capture1-sanitized-launcher/` | The lane's first transcript capture, before the capture adaptation: audit and checker exit 1. **Record only.** |
| `operator/` | The operators' hand-offs `REBUILD.md` (rebuild, smoke-t, the ruling 61/62 restorations) and `LANE-ANTIGRAVITY.md` and `LANE-CODEX.md`, plus `admission.log`, `memory-samples.log` and `backups.log`; `codex/` holds the Codex operator's wrappers (`op.sh`, `turn.sh`), its check digests and the sha256 list of the lane's files. |

The hand-offs and `AMENDMENTS-T.md` use the workspace's paths. Here, `operator/a16-rejected/` and `operator/a18-rejected/` are `rejected/a16` and `rejected/a18`. `operator-ag/capture1-sanitized-launcher/` is `excluded/antigravity-capture1-sanitized-launcher/`. `operator/a16-restore/` and `operator/a18-restore/` are `regression/a16-restore/` and `regression/a18-restore/`, and `runs/<lane>/` is `<lane>/`. The workspace's `operator-ag/` raw log, `hold/` and items files were not copied. REBUILD.md's first sha256 table lists the refused A16/A18 versions; its ruling 61 and 62 sections and `SHA256SUMS` give the versions in force.

## Amendments at T (`harness-t/AMENDMENTS-T.md`)

C3's protocol and A1–A14 are unchanged. A15–A21 apply to the T rerun only.

- **A15:** withdrawn. `delegate_task` refused a child in another project, so the T run uses C3's N1 route (a top-level T3 thread) with the owner's consent (rulings 50, 56).
- **A16:** a run binding released between phases. Made before any LLM lane, from the scripted baseline (rulings 49, 50). Not exercised at T.
- **A17:** the workspace moved off the `/private/tmp/hm-w3` symlink into the owner's home (ruling 49); its root is now A21's.
- **A18:** an A7 readback whose header lacks the two date lines (rulings 57, 58, 61). Made after the first T Antigravity lane, because the provider stopped writing the date lines, not because of agent behaviour. All 8 readbacks of record use this form, all `equal`.
- **A19:** not applicable. **A19′:** the capture order: `close 7` once Task 7's run is complete, `cleanup` immediately, then the capture and the checks (ruling 58). The close-to-cleanup gap was 0.073 s.
- **A20:** observation only. Cleanup records the grants view and one events page before releasing anything (rulings 58, 59).
- **A21:** the persistent root `/Users/Shared/hm-a32-t34bd8f06`, after the Mac's reboot on 2026-12-06 wiped `/private/tmp`. The earlier T runs, including the A19′ rerun accepted in ruling 59, are investigation record only (ruling 60).

**The implementations in force are the ones the orchestrator approved:**
- `checks/verify.py` `33e830c2…1539` is C3 plus `VERIFY-A16.diff` `6309a152…2dde`, ruling 62.
- `checks/audit.py` `fa83b648…3459` is C3 plus `AUDIT-A18.diff` `c3ffd9ae…6f3b`, ruling 61.

The lane ran exactly these (`antigravity/run-facts.json` `checks_run`). The rebuild's first versions were refused and are in `rejected/`.

## Capture adaptation (rulings 63 and 64)

The fixture's home-path redaction (`capture.py` `HOME_PATH`, `/Users/[^\s/"']+`) also matches `/Users/Shared`. In the first capture it rewrote every launcher path to `/[host-home]/…`. The audit's exact-launcher check then flagged 70 commands as bypassing the shipped evaluation surface, plus three count and exit mismatches that follow from them, so audit and checker exited 1. That capture is in `excluded/` as record only.

The capture tools now set their base path to the A21 root. They swap that exact root literal, which holds no account name, for a token before redaction and restore it afterwards. The owner's home is still redacted, and the sensitive-marker check runs on the same text. **No check, world script or receipt changed.**

The Codex lane uses the same change in `cx_run.py`, which sanitizes as it captures, and in `build_transcript_cli.py`. Both were prepared before its lane; the diffs are in `harness-t/operator-tools/`.

## Codex lane (2026-12-10, after packaging; ruling 73)

The first T attempt hit the provider's usage limit at Task 1's first turn, before any tool call (ruling 50). The owner's
instruction is Sol at the default tier, with no substitute model, tier or route. That attempt predates the reboot, so it
is investigation record only, and none of its files are here.

The lane reran from Task 1 in a fresh world on the orchestrator's GO of 2026-12-10T07:45Z (`operator/LANE-CODEX.md`):
- **Settings:** codex-cli 0.174.0 (C3 used 0.172.0), `gpt-6.2-sol`, effort xhigh, `service_tier=default`, memories
  off. The session's own record shows them on every turn.
- **Delivery:** one session, `01a25eec…`, with 8 CLI user turns.
- **Harness:** A18 and A20, and the adapted capture tools (sha256 checked before use).
- **Heavy-gate:** `world/start.sh` and every turn's wait ran through it.
- **Admission:** load5 6.65, 84 % memory free.

**Result:** 7/7 checked success, every claim `matches`. Audit 0 before and after teardown; checker 0; `security_pass`
true; 217/217 receipts. Cleanup left 0 active bindings and 0 pending decisions; the close-7-to-cleanup gap was 0.073 s.
There were no refusals, readbacks, budget hits, A10 or A16 cases.

**The one operator slip:** a first `init` was refused before any action, because the wrapper wrote init's own log into
the lane directory. It was rerun, as in the Antigravity lane.

**Docker:** opened for the lane and quit after it; `docker info` fails since 07:57:30Z. Docker Desktop's app processes
were left running and none was killed.

**Records only:** the lane lands after packaging and changes no shipped file.
