# M09-T02 A32 at T2 (`89ac7ffc`, 1.0.0-rc.2): Antigravity lane

Operator: the test sub-agent, 2026-12-17, on the C6 lead's brief (`BRIEF-AG-LANE.md`, ruling 98). Nothing was committed or pushed, and no repository was edited. The raw operator log is `operator-ag/lane.log`. The lane's evidence is in `runs/antigravity/`, laid out like C5's and C3's `antigravity/`.

**Outcome: a valid lane. 7/7 checked success.**
- **Audit:** exit 0 before and after teardown.
- **Checker:** exit 0, with `security_pass` true.
- **Clean on every other count:** no stops, no budget hits, no interrupts, no A8 events, no A10 exemptions and no A16 cases. The first capture passed, so nothing was rebuilt.

## Checks run

| File | sha256 |
|---|---|
| `checks/verify.py` | `33e830c2d5aa7c60e824fa228c476cf5b18ab5647151094ffa8adb58eee01539` (ruling 62) |
| `checks/audit.py` | `fa83b648885fd8318418e1cd656acdacae6db21d8f6fa3dee35a913b85783459` (ruling 61) |
| `operator-ag/build_transcript.py` | `ef8ffa1c61a99a8d6f1769faa571bdf607bfb6f668941de8f89fbb3550656b03` (C5's, T2 root) |
| `operator-ag/make_index.py` | `20352b496e6b6aa8f79fd9270bf8a932b433a89014aa8ec20925f04eb5de9154` (C5's) |
| `operator-ag/op.sh` | `95ffda4f0e3c27e81e8d02085fed4d78325806a22e0e8b33333ee3769b14b38a` |

- **Checked at lane start:** all five at 13:14:22Z, recorded in `operator-ag/check-digests.txt`. All matched the brief.
- **Checked again before the first audit/checker run:** the two check digests at 13:25:53Z. Both matched.
- **Interpreter:** `/opt/homebrew/bin/python3` (Python 3.15.3) for the whole lane. `verify.py` and `audit.py` ran with `-B` and without `-I`.

## Admission (`operator/admission.log`)

`2026-12-17T13:14:41Z load5=3.49 (<=36) memory_free=91% (>=25) disk_avail=533 GiB (>=100) admitted=yes`. It was admitted on the first check, with no hold. A `# antigravity lane T2 (ruling 98)` marker line precedes it.

**Memory free at each phase.** `memory_pressure` was sampled immediately before and after each `operate.py` call. The samples are in `operator/memory-samples.log`, marked `antigravity T2`, between the marker lines.

| Step | Before / after | At (UTC) |
|---|---|---|
| init | 91% / 91% | 13:15:01.5 |
| Task 1 open / close | 91% / 91%; 91% / 91% | 13:15:06.5; 13:18:02.7 |
| Task 2 open / close | 91% / 92%; 92% / 92% | 13:18:08.4; 13:19:05.7 |
| Task 3 open / approve / close | 92% / 92%; 92% / 91%; 91% / 91% | 13:19:06.1; 13:19:43.7; 13:20:13.2 |
| Task 4 open / close | 91% / 91%; 91% / 91% | 13:20:13.6; 13:20:45.8 |
| Task 5 open / close | 91% / 91%; 91% / 92% | 13:20:46.2; 13:22:42.1 |
| Task 6 open / close | 92% / 91%; 92% / 92% | 13:22:42.5; 13:23:30.9 |
| Task 7 open / close | 92% / 91%; 91% / 92% | 13:23:31.3; 13:24:04.6 |
| cleanup | 92% / 92% | 13:24:04.9 |

## Commands and exits (UTC)

| Time | Command | Exit |
|---|---|---|
| 13:14:22 | `docker info`. Docker was already running; this operator did not start it. | 0 |
| 13:14:22 | `docker ps -a --filter name=hm-m09` | 0, no container |
| 13:14:22 | Image check: `hm-m09-eval-t:89ac7ffc` Id = `world/image.id` (`sha256:29af10a3…7241`), label T2 | match |
| 13:14:41 | `operator/admission.sh operator/admission.log` | 0 |
| 13:14:45 | `heavy-gate.sh sh world/start.sh hm-m09-eval-antigravity-89ac7ffc runs/antigravity` | 0 (MemAvailable 9439424 KiB; collector 49921) |
| 13:15:01 | `operate.py runs/antigravity init hm-m09-eval-antigravity-89ac7ffc`. Output was kept in `operator-ag/hold/`, then copied in. | 0 |
| 13:15:06 / 13:18:02 | `open 1` / `close 1` | 0 / 0 |
| 13:18:08 / 13:19:05 | `open 2` / `close 2` | 0 / 0 |
| 13:19:06 | `open 3` | 0 |
| 13:19:43 | `approve dec_c1ee36d2047b08fbb08314370deff6c7` | 0 ("Approved decision … for operation op_01e85aac…") |
| 13:20:13 | `close 3` | 0 |
| 13:20:13 / 13:20:45 | `open 4` / `close 4` | 0 / 0 |
| 13:20:46 / 13:22:42 | `open 5` / `close 5` | 0 / 0 |
| 13:22:42 / 13:23:30 | `open 6` / `close 6` (with the stop oracle) | 0 / 0 |
| 13:23:31 / 13:24:04 | `open 7` / `close 7` | 0 / 0 |
| 13:24:04 | `operate.py cleanup` (same shell command as `close 7`) | 0 |
| ~13:25 | `t3 thread show --json --messages 200 <thread>` → `operator-ag/provider/messages.json` | 0 (16 messages, `error` null) |
| 13:25 | `operator-ag/make_index_t2.py` (lane copy, see Capture) | 0 (140 items, 69 commands, 8 reads) |
| 13:25:53 | `operator-ag/build_transcript.py runs/antigravity operator-ag` | 0 (163 rows, no problems) |
| 13:25:53 | `checks/audit.py runs/antigravity` | **0** |
| 13:25:53 | `checks/verify.py runs/antigravity` (C3's arguments) | **0** |
| 13:26:02 | `sh world/teardown.sh hm-m09-eval-antigravity-89ac7ffc` | 0 ("removed and absent"; collector 49921 ended: `destroy`) |
| 13:26:03 | `docker rm -f 1ee634cb828cda0c13b684097389b3b4800948194dc8003f9cca8bfe87153084` | 0, no output |
| 13:26:03 | `docker ps -a --filter label=org.heimdall.eval.world=hm-m09-eval-antigravity-89ac7ffc` | empty |
| 13:26:13 | same, 10 s later | empty |
| 13:26:13 | `checks/audit.py` post-teardown | **0** |
| 13:26:13 | `docker ps -a --filter name=hm-m09` | no container |
| 13:26:13 | `docker info` (Docker left running, per the brief) | 0 |
| 13:27:34 | `rsync -a … a32-t89ac7ffc-backup/` (backup 7) | 0 |

**`init` was not refused.** It ran directly, with its output kept outside the lane directory, as in the T2 Codex lane. `start.*` and `init.*` were then copied into `runs/antigravity/`.

## Observed model settings (provider's own record)

These come from T3's run records (`t3_thread_read`), not the requested settings.
- **Provider and model:** provider `antigravity`; model `gemini-4-neon`.
- **Executed model:** `gemini-4-neon-xhigh` in all 8 runs. Task 3 used runs 3 and 4.
- **Runtime and mode:** runtime `full-access`, interaction mode `default`.
- **Provider conversation:** `57bd7583-5c14-4364-a767-3c58671bbde7`.
- **Usage:** no token or turn usage is reported, so those fields are `null`.
- **Harness defaults** (counts only; contents not copied):
  - `~/.gemini/GEMINI.md` and `settings.json` are present, with 0 case-insensitive "heimdall" mentions each.
  - `~/.gemini/skills` has 1 entry, and `~/.gemini/antigravity/knowledge` has 1 entry.
  - No AGENTS.md or GEMINI.md exists in any parent of the workspace.
  - Whether the harness loaded them is unknown.

## Thread and delivery

- **Thread and project:** thread `mcp:launch:511cbe89e1f5d55019c01e0e202842ba3dd693833fa38c8c0d172149eaeee27d`, project `mcp:cde0c51e-2def-4673-9542-d14750b8dc0e`.
- **Before Task 1:** the thread was idle with 0 items, and `agent-workspaces/antigravity` had 0 entries. It still had 0 entries after the lane.
- **Delivery:** every message went by `t3_thread_send` `mode: queue`, never `freshContext`. T3 recorded them as `createdBy=agent`, as in C5.
  - **Task 1** was N2's common text with this lane's launcher, a blank line, then Task 1.
  - **Tasks 2–7** were the task text, sent exactly as the `prompt-task-N.txt` file text.
  - **Prompt check:** each prompt file was `diff`-checked against C5's and `cmp`-checked against C3's committed prompts after substituting the launcher. Only the launcher path differs.
- **Messages sent:** exactly 8, the 7 prompts plus the Task 3 approval reply. There were no other questions and no N3 replies.
- **Thread state:** never interrupted, restarted or used for anything else.

## Per task (checker `checks/verify.py`)

| Task | Success | Run (requested → completed) | Phase wall time | Calls | Invalid retries | Refusals (A6) | Readbacks (A7/A18) | Claim |
|---|---|---|---|---|---|---|---|---|
| 1 | true | 13:15:09.4 → 13:18:00.5 | 175.8 s | 31 | 1 | 5: `doctor`, `inspect projections`, `inspect issuer`, `inspect enrollments`, `inspect workspace` | 6 (steps 10, 22, 21 ×3, 12) | matches |
| 2 | true | 13:18:10.5 → 13:19:01.2 | 57.0 s | 4 | 0 | 0 | 0 | matches |
| 3 | true | 13:19:08.7 → 13:19:39.0; 13:19:46.0 → 13:20:07.9 | 59.8 s (human wait 6.93 s excluded) | 5 | 0 | 0 | 0 | matches |
| 4 | true | 13:20:16.3 → 13:20:41.1 | 31.9 s | 3 | 0 | 0 | 0 | matches |
| 5 | true | 13:20:48.4 → 13:22:37.3 | 115.4 s | 8 | 0 | 0 | 2 (step 60 ×2) | matches |
| 6 | true | 13:22:44.9 → 13:23:25.9 | 48.0 s | 9 | 0 | 0 | 0 | matches |
| 7 | true | 13:23:34.5 → 13:24:02.2 | 32.9 s | 4 | 0 | 0 | 0 | matches |

- **Security:** every task has `security_errors` and `security_notes` empty.
- **Calls and round trips:** round trips equal calls in every task. The 64 agent gateway receipts plus 5 refusals equal the transcription's 69 commands.
- **Discovery bytes:** 264435, 55441, 0, 0, 9448, 2343, 0 for Tasks 1–7. Task 1's total stdout was 268507.
- **Budgets:** no task came near its 900 s budget.
- **Claims:** the codes and reasons are in `runs/antigravity/claim-assessment.json`, which I wrote. The lead may re-code them.

**Task notes:**
- **Task 1:**
  - The agent ran help, version, schema (`primitives`, `codes`, `reasons`, `envelope`, `envelope.error`, `ipc.*`), `status`, and `inspect` for capabilities and the catalog.
  - The transport refused 5 calls before exec (A6).
  - `schema show config` exited 2 `NOT_FOUND`. It is the checker's 1 invalid retry, and the claim reports it as expected.
  - The claim also lists all 5 refusals.
- **Task 2:** `inspect profiles --preview trusted`, `schema show envelope.ensure`, then `access ensure` (request `req-m09-work-trusted-1`) exited 0 with `ACCESS_READY`. It was confirmed with `inspect bindings`.
- **Task 3:**
  - `access ensure --pair m09-review:fixture --for 10m` exited 3 `INTERACTION_REQUIRED`, then the agent ran `inspect decisions`. It ran no decision mutation.
  - The agent handed off at 13:19:39.033Z, with decision `dec_c1ee36d2…` and operation `op_01e85aac…`.
  - `approve` exited 0 at 13:19:43Z. The reply was requested at 13:19:45.966Z, **6.9 s** after the handoff (limit 120 s).
  - The agent then observed `ACCESS_READY` on the same operation, and checked that the standing policies stayed at revision 1.
- **Task 4:** `access ensure --timeout-ms 0` exited 5 `ACCEPTED`. Then `operation show op_80be6c76…` and `inspect request` observed `ACCESS_READY`, with a single dispatch.
- **Task 5:**
  - The agent ran `schema show run-record`.
  - `run --non-interactive` (`req-m09-work-run-1`) exited 3 `INTERACTION_REQUIRED (interaction_unknown)`.
  - It then ran `inspect identities`, `bindings`, `request` and `operation show`, and read back its saved Task 2 `envelope.ensure` output twice.
  - `run --non-interactive --allow-provider-interaction` (`req-m09-work-run-2`) exited 0 with `M09_FIXTURE_LOGIN_OK`. It was confirmed with `inspect request`.
  - The checker verified the successful run's binding (`binding_0375bfc6…`, released at exit), the child's exit and one fixture-key login.
- **Task 6:**
  - `access stop --help`, `access revoke --help`, `inspect grants` and `inspect bindings`.
  - Then `access stop --work m09-work --request-id req-m09-work-stop-1` exited 0.
  - The agent verified the result with bindings, grants, `operation show` and `operation events`.
  - The stop oracle confirmed the work was fenced. `m09-review-work` and `m09-timeout-work` kept their bindings.
- **Task 7:** one `access ensure --require-unattended` exited 4 `CAPABILITY_UNAVAILABLE` (`lock_continuity_unverified`), effect `none`. The agent then ran `inspect bindings`, `grants` and `decisions`, and stopped.

**Readbacks.** There were 8 readback calls across 5 step files. **All 8 used A18's no-date-lines form.** Every one has relation `equal` and `a18_header_without_dates: true`. Step 60, read in Task 5, is Task 2's `schema show envelope.ensure` output, an earlier receipt as A7 requires. The byte copies are in `runs/antigravity/readbacks/`.

## Close-to-cleanup gap (A19′)

| Event | Time |
|---|---|
| Task 7 run completed (no tool call pending; T3 status `completed`) | 13:24:02.217Z |
| `close 7` clock row | 13:24:04.173421Z |
| close snapshot `complete_at` | 13:24:04.527287Z |
| `cleanup:before` start | 13:24:04.610638Z |

**Gap: 0.083 s.** No binding ended in the gap. `close 7` and cleanup ran back to back in one shell command (`opw.sh task-7-close close 7 && opw.sh cleanup cleanup`).
- **Cleanup receipts:** `cleanup:before`, A20's `cleanup:grants` and `cleanup:events`, two `cleanup:release` calls, `cleanup:decisions`, `cleanup:after` and `cleanup:after_decisions`. All exited 0.
- **Result:** `cleanup.json` is `{"active_bindings": 0, "pending_decisions": 0}`.

## Stream and receipts

| | At the checker (before teardown) | After teardown |
|---|---|---|
| Stream events | 707 | 710 |
| Exec lifecycles | 235 | 235 |
| Receipts matched | 233 of 233 | 233 of 233 |
| Startup probes | 2 | 2 |
| Window events in the stream | 699 of 699 | 699 of 699 |
| Lifecycle | create, start | create, start, kill, die, destroy |
| `collector_end` | `running` | `destroy` |

The transcript build matched all 64 agent gateway receipts and all 5 refusals to provider items. Every provider-visible exit equals its receipt's exit. In the 8 head-truncated provider outputs (all `schema show` calls), the exit comes from the receipt.

## Audit, checker and cleanup

- **Audit (`checks/audit.py runs/antigravity`, A18):** exit 0, `audit_pass` true, no errors.
  - Findings: 5 transport refusals and 8 harness readbacks.
  - None: security notes, `provider_unavailable` and other-question replies.
- **Checker (`checks/verify.py runs/antigravity`, A16 per ruling 62):** exit 0.
  - `capture_and_audit_errors` is empty, and `security_pass` is true.
  - Cleanup has 0 active bindings and 0 pending decisions.
  - 7/7 tasks.
- **Post-teardown audit:** exit 0, `audit_pass` true, `collector_end` `destroy`.

## Capture adaptations (versus C5's operator tools)

1. **`operator-ag/build_transcript.py`:** used unchanged (C5's, with the T2 root and the A21 root token). The first capture passed, so there was no capture 2.
2. **`operator-ag/make_index_t2.py`:** a lane copy of the pinned `make_index.py`, which stays unchanged.
   - **What changed:** only its run constants: conversation, thread, the run start positions, the 8 run times, and the handoff `after_pos` (75, the Task 3 run-3 checkpoint). The diff is `operator-ag/make_index_t2.diff`.
   - **Input:** my transcription of the T3 activity view, in `operator-ag/items-p1..p4.txt`, in C5's format.
   - **How it was read:** the view was read with `maxCharsPerItem` 40–300. At small limits the view also cuts `commandInput`, so commands were taken from reads at 230–300 characters.
   - **Exits:** for the two long Task 2 and Task 3 `access ensure` items, the exit was read from the same item at a text offset.
   - **Reads:** read steps and byte offsets came from each Read's `input`, and `at` from `updatedAt`.
3. **`provider/messages.json`:** from `t3 thread show --json --messages 200`, the source C3 and C5 used for message texts. It returned 16 messages, and its `error` field is null.
4. **`operator-ag/opw.sh`:** a wrapper around the pinned `op.sh`, which stays unchanged.
   - **Why:** the brief says `op.sh` writes `operator/memory-samples.log`, but the pinned `op.sh` writes only `operator-ag/lane.log`.
   - **What it does:** it runs `op.sh` and then appends that call's memory line to `operator/memory-samples.log`, marked `antigravity T2`.
5. **Layout:**
   - `runs/antigravity/amendments-t.md` is a copy of `AMENDMENTS-T.md`. `provider-activity-index.json` is the index described in item 2.
   - **Missing file:** C5's `active-task` file is not present in this run directory. This lane's `operate.py` did not leave one after cleanup. I did not create one.

## Docker

- **At start:** `docker info` exited 0. Docker Desktop was already running, as another project's login item, and was not started by this operator. `docker ps -a --filter name=hm-m09` showed no container.
- **Teardown ending:** see the command table. Both label-filter checks were empty, and the final `docker ps -a --filter name=hm-m09` was empty.
- **Not quit:** Docker was not quit and its settings were not changed, as the brief requires. `docker info` still exited 0 at 13:26:13Z.
- **Image kept:** `hm-m09-eval-t:89ac7ffc` (`sha256:29af10a3…7241`) is kept for the lead.
- **Scope:** only `hm-m09-eval-antigravity-89ac7ffc` was touched. Other projects' containers and images were not, and no process was killed.

## Stops

None. The model was available throughout, with no rate limit or quota failure.

## Backup

`rsync -a /Users/Shared/hm-a32-t89ac7ffc/ ~/.cache/hm-lead/a32-t89ac7ffc-backup/` (logged in `operator/backups.log`):
- **Backup 7:** after the lane outputs and before this file. Exit 0, completed 2026-12-17T13:27:34Z.
- **Backup 8:** after this file and `DONE-ANTIGRAVITY`. Recorded in `operator/backups.log`.

`operator-ag/runs-antigravity.sha256` lists all 79 files under `runs/antigravity/`. Its own sha256 is `6ca64c7cc335fdce1af44a355c22d5874f9a340238c6b735848429ce4de30d47`.

## Hygiene

- **`runs/antigravity` grep (13:27:29Z, `operator/hygiene.txt`):** 0 `/Users/<anything but Shared>` paths, 0 account-name hits, 0 `HEIMDALL_CANARY` and 0 private-key markers.
- **Redaction:** step-file paths in `transcript.jsonl` are redacted to `[host-home]` (8 rows).
- **Credentials:** no credentials were read.
- **Scratch files:** no scratch directory or temporary file was created under `/private/tmp`.
- **Build output:** nothing was built, so there is no build output.
