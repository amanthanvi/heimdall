# A32 at T2 `89ac7ffc` (M09-T02, C6): the LLM-harness metrics row

The record is `tests/evidence/m09-a32-llm-harness-metrics.json`. **A32 is not `verified` at rc.2:** the Codex style
has no valid lane at T2 (rulings 89 and 90), and A32 needs two independent harness styles.

| Row | Result | Dir |
|---|---|---|
| smoke-t (scripted baseline) | pass: every exit 0, 7/7, security_pass true, 179/179 receipts, the version receipt `heimdall 1.0.0-rc.2`, cleanup 0/0 | `smoke-t/` |
| Antigravity | **valid, 7/7** (ruling 99): audit 0 before and after teardown, checker 0, security_pass true, 233/233 receipts, gemini-4-neon-xhigh in all 8 runs, close-to-cleanup gap 0.083 s; every claim assessed `matches` | `antigravity/` |
| Codex, attempt 2 | **invalid, not closed** (ruling 90): checker task truth 7/7, but audit exit 1 before and after teardown and checker exit 1 with security_pass false, only from the reconciliation of transcript line 75 (Task 5's `--meta-fd 3 … 3>&2`, refused by the gateway before any exec); capture gap in Task 3 | `codex/` |
| Codex, attempt 1 | excluded (ruling 89): 6/7, audit and checker exit 1 (transcript line 69, the same call); Task 5's retry with the same request ID refused `CREDENTIAL_EXPIRED` `binding_released` | `excluded/codex-attempt1-t2/` (14 files; the full list is `excluded/codex-attempt1-t2.runs.sha256`) |

## Directory map

| Here | The A21 root (`/Users/Shared/hm-a32-t89ac7ffc`) |
|---|---|
| `smoke-t/`, `antigravity/`, `codex/` | `runs/smoke-t/`, `runs/antigravity/`, `runs/codex/` (all files) |
| `excluded/codex-attempt1-t2/` | 14 of `runs/codex-attempt1-t2/`'s 115 files (README, audit, checker, transcript, provider export, claim assessment, run facts); each matches `operator-codex/attempt1-t2/runs-codex.sha256` (`a0a891db…`), copied as `excluded/codex-attempt1-t2.runs.sha256` |
| `excluded/EXCLUDED-codex-attempt1-t2.txt` | the root's file of that name |
| `harness-t/` | `AMENDMENTS-T.md`, `AUDIT-A18.diff`, `IMAGE-CHECK.txt`, `OPERATE-A20.diff`, `PIN-DIFF.txt`, `REALPATH.txt`, `SHA256SUMS`, `VERIFY-A16.diff`, `COPIED-FROM.txt`, `checks/`, `operator-tools/`, `world/` (without `*.cid`, `*.collector`, `__pycache__`) |
| `operator/` | `LANE-ANTIGRAVITY.md`, `LANE-CODEX.md` (attempt 2), `LANE-CODEX-attempt1-t2.md`, `REBUILD.md`; `operator/{admission,backups,memory-samples}.log`, `hygiene.txt`, `build.exit` |
| `operator/antigravity/` | `operator-ag/{op.sh, opw.sh, make_index_t2.py, make_index_t2.diff, runs-antigravity.sha256, check-digests.txt}` |
| `operator/codex/` | `operator-codex/{op.sh, turn.sh, cx_run.diff, build_transcript_cli.diff, runs-codex.sha256, check-digests.txt}` |
| `regression/` | `COMPARE.txt`, `REWRITE.txt`, `out-antigravity/`, `out-codex/`, `out-smoke-r3/` |
| `selftests/` | all six files (the `verify.py` self-test with `-I` exits 1 on its sibling import; without `-I` 0) |

Not copied: `agent-workspaces/` (empty), `c3-reference/`, the lanes' raw operator logs, holds, prompts, provider
streams of the operator side, and `operator-codex/attempt1-t2/` beyond its sha list.

**The checks run for this copy (the draft):**
- `harness-t/SHA256SUMS`: 16 of 16 OK at the root.
- `antigravity/`: 79 of 79 OK against `runs-antigravity.sha256` (`6ca64c7c…`); `codex/`: 115 of 115 OK against
  `runs-codex.sha256` (`536ec321…`); the 14 attempt-1 files: 14 of 14 OK against `a0a891db…`.
- The 7 Antigravity claim assessments re-read against `antigravity/transcript.jsonl`: Task 1's five transport refusals,
  the `schema show config` NOT_FOUND and 16 capabilities; Task 3's handoff `dec_c1ee36d2…` and operation
  `op_01e85aac…`; Task 5's run-1 exit 3 and run-2 exit 0; the readback counts (6 in Task 1, 2 in Task 5). All 7
  `matches` stand.

## The adaptations at T2

- **Pins** (`harness-t/PIN-DIFF.txt`): the Dockerfile's archive `92545920…` and executable `2be4262a…`, the rc.2 member
  name and the candidate label; build.sh and start.sh's tag `hm-m09-eval-t:89ac7ffc`; `image.id`; the A21 root in
  `cx_run.py` and `build_transcript_cli.py` and `operator-ag/build_transcript.py`; `op.sh`, `turn.sh`. `verify.py`
  `33e830c2…` and `audit.py` `fa83b648…` are unchanged. codex-cli moved from 0.174.0 to 0.177.4.
- **Antigravity:** `opw.sh` (a memory-samples wrapper); `make_index_t2.py` (the conversation, thread and run map, and
  `event["after_pos"]` 69 → 75, the last item of run 3: C5's run 3 held items 60–69, T2's 68–75); no active-task file
  (C5's was a leftover).
- **Regression:** C5's regression lanes on the T2 copy, launcher rewrites 12/67/54; 34 of 36 outputs byte-identical to
  C5's, 2 differing only by the root path in Antigravity Task 1's claim, as at C5.

## Open items (the worksheet and the release notes)

(a) `--meta-fd` with an fd redirect (the gateway's admission and reconciliation of such a call, decided before the next
candidate's runs); (b) the capture gap (`codex exec --json` does not emit non-shell tool calls such as
`request_user_input_async` and `sleep`); (c) the exit-3 `interaction_unknown` guidance, which does not say a fresh
request ID is needed.

Docker was already running before A32 (login item) and was never quit; only `hm-m09-eval-*` objects were touched; each
world was removed by exact ID, and the label filter was empty twice. The image `hm-m09-eval-t:89ac7ffc` has been removed.
