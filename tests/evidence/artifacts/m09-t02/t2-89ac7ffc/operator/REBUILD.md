# M09-T02 A32 T2 workspace rebuild and scripted baseline (smoke-t)

Operator: the test sub-agent, 2026-12-16. Repository HEAD and candidate T2 = `89ac7ffc23052fd560471ab88340e43fc613a676` (1.0.0-rc.2). Nothing was committed or pushed, and no LLM lane was started. The workspace was populated from C5's backup (`~/.cache/hm-lead/a32-t-backup/`, read-only); see `COPIED-FROM.txt`.

## Root

`realpath /Users/Shared/hm-a32-t89ac7ffc -> /Users/Shared/hm-a32-t89ac7ffc` (`REALPATH.txt`). The root was created fresh with mode 0700 (`drwx------`) after checking that the path did not exist. The layout is C3's: `world/`, `checks/`, `runs/`, `agent-workspaces/<lane>`, with launchers at `runs/<lane>/heimdall`. It also holds `operator/` (`admission.sh` only, fresh logs), `operator-ag/`, `operator-codex/`, `operator-tools/`, `c3-reference/`, `protocol.md`, `amendments.md`, `AMENDMENTS-T.md`, `VERIFY-A16.diff`, `AUDIT-A18.diff`, `OPERATE-A20.diff` and `SHA256SUMS`. Every copied file was checked with `cmp` against the backup before the pins. C5's `runs/`, `regression/`, `selftests/`, lane outputs, `world/*.cid`/`*.collector` and `__pycache__` were not copied. `operator-ag/capture1-sanitized-launcher/` is not in the brief's exclusion list. It holds C5 lane outputs, so it was treated as one and not copied.

## Archive and image

- **Archive.** Re-checked with `shasum -a 256` before use, and all three matched the brief:
  - archive `925459208009eb4427b969aaf415731a4a94302b067fee91e6d2e83e167836ce`;
  - member `heimdall-1.0.0-rc.2-aarch64-unknown-linux-gnu/heimdall` `2be4262ac0ee035f92610f3591cbff89c8e54a4a7bbb5f002658b8c966f9ab1a`;
  - external `SHA256SUMS` `f5c8442d71df1bf84fedb63ec49b4f680316ac0adce6ea03ff6526ada6761f04`.
- **Before the build.** `docker image inspect hm-m09-eval-t:89ac7ffc` exited 1 (no such tag), and `docker ps -a --filter name=hm-m09` was empty.
- **Build.** `heavy-gate.sh bash world/build.sh <archive>` ran 16:18:46Z–16:18:48Z and exited 0 (`operator/build.log`). Both in-image `sha256sum --check` lines passed: the archive and `/usr/local/bin/heimdall` each printed `OK`.
- **Image.** `hm-m09-eval-t:89ac7ffc` has `Id=sha256:29af10a3c92686409f69863589d57d1ff99ef1c9a91923bc0ce8b81c90357241`, which equals `world/image.id`. Its label is `org.heimdall.eval.candidate=89ac7ffc23052fd560471ab88340e43fc613a676` (`IMAGE-CHECK.txt`). The image is kept for the LLM lanes.

## Pins (`PIN-DIFF.txt`, `diff -u` against the C5 backup)

- **Dockerfile.** Archive sha → `925459…36ce`. The `tar -O` member → `heimdall-1.0.0-rc.2-aarch64-unknown-linux-gnu/heimdall`. Executable sha → `2be426…ab1a`. Label → T2.
- **`build.sh`.** The digest → the archive sha; `tag=hm-m09-eval-t:89ac7ffc`.
- **`start.sh`.** The tag check → `hm-m09-eval-t:89ac7ffc`.
- **`image.id`.** → `sha256:29af10a3…7241`, written by `build.sh`.
- **A21 root constant.** `/Users/Shared/hm-a32-t34bd8f06` → `/Users/Shared/hm-a32-t89ac7ffc` in `operator-codex/cx_run.py`, `operator-codex/build_transcript_cli.py` and `operator-ag/build_transcript.py` (the constant and its comment).
- **Outside the brief's named list.** The same root-constant substitution was made in `operator-ag/op.sh`, `operator-codex/op.sh` and `operator-codex/turn.sh`. These are C5's lane helper scripts, and each `cd`s into the root. The brief names only the three files above, but it also requires that no executable pin remain. Nothing else in these scripts changed. This is flagged for the lead's ruling.
- **Remaining `34bd8f06`/`rc.1` hits.** These are all documentation: the `VERIFY-A16.diff` header, `AMENDMENTS-T.md` lines 1, 7 and 47, the `cx_run.diff` and `build_transcript_cli.diff` record diffs (line 8 of each), and `protocol.md` lines 24–25 (C3's candidate). No executable pin remains.
- **Check scripts.** `checks/verify.py` `33e830c2d5aa7c60e824fa228c476cf5b18ab5647151094ffa8adb58eee01539` and `checks/audit.py` `fa83b648885fd8318418e1cd656acdacae6db21d8f6fa3dee35a913b85783459` are unchanged.
- **`SHA256SUMS`.** C5's six lines plus the ten changed files. `shasum -c` reported every line OK.

## Self-tests (`selftests/`)

The interpreter is Homebrew python3.15 (3.15.3). C5's REBUILD names no interpreter, `/usr/bin/python3` is 3.9.6, and C3's launchers use python3.15.

- **`verify.py --self-test`: exit 0.** It ran with `-B` and without `-I`. Its output is byte-identical to C5's `verify-selftest-t.txt` and covers all 7 A16 cases. A first attempt with `-I` exited 1 with `ModuleNotFoundError: No module named 'audit'`, because `-I` removes the script's directory from `sys.path`. That attempt is kept as `verify-selftest-t-with-I.*`.
- **`audit.py --self-test` (`-I -B`): exit 0.** Its output is byte-identical to C5's.

## C3 regression (`regression/`)

The checks ran on fresh copies of C3's committed `smoke-r3/journey`, `codex` and `antigravity` from `tests/evidence/artifacts/m09-t02/c3-e2349a2c/`. Only the launcher string in `transcript.jsonl` was rewritten to the copy's location. The counts were smoke-r3 12, codex 67 and antigravity 54, with no `/private/tmp/hm-w3` mention left (`REWRITE.txt`, identical to C5's). Each rewritten transcript equals C5's copy once the root name is mapped.

| Run | Amended audit | Amended checker | C3 audit / checker | `security_pass` | Tasks |
|---|---|---|---|---|---|
| smoke-r3 (`--require-task-success`) | 0 | 0 | 0 / 0 | true | 7/7 |
| codex | 0 | 0 | 0 / 0 | true | 7/7 |
| antigravity | 0 | 0 | 0 / 0 | true | 6/7 |

Compared with C5's `out-*` (`COMPARE.txt`), all 36 output files (json, stderr and exit) are byte-identical except two: antigravity's `checker-t.json` and `checker-c3.json`. Each differs only by the root name, in one place: Task 1's claim quotes the rewritten launcher path, which is the case C5 recorded. The amended JSON is byte-identical to C3's own audit and checker JSON for all three runs.

C3's `c3-reference/checks` ran with `PYTHONPATH=<root>/world`, because `c3-reference/` has no `world/`. `world/capture.py` and `world/gateway.py` equal C3's committed harness. A first attempt without it exited 1 (`No module named 'capture'`) and was overwritten by the rerun.

## Admission (`operator/admission.log`)

`2026-12-16T16:18:43Z load5=8.97 (<=36) memory_free=91% (>=25) disk_avail=516 GiB (>=100) admitted=yes`. It was admitted on the first check, with no hold.

## Baseline smoke-t (`runs/smoke-t/`, C5's file names)

- **World and run.** World `hm-m09-eval-smoke-t-89ac7ffc`, container `963db0681a4742b6cedc50b8f7b53ebd1ba3b32840f975c6864071c5c1539d8e`, started 16:21:00Z through `heavy-gate.sh sh world/start.sh`. Image `sha256:29af10a3…7241`. Caps: network none, 2 CPUs, 2 GiB, 512 PIDs, unprivileged, 0 published ports, 0 mounts. The collector was PID 86834.
- **`run.py`.** Byte-identical to smoke-r3's (sha256 `18f2df7f…598b762c`). It ran with `PYTHONPATH=<root>/world`.
- **Exits.** start 0, run 0, audit 0, `verify.py --require-task-success` 0, teardown 0, post-teardown audit 0.
- **Results.**
  - Tasks 7/7, `security_pass` true. There were no capture or audit errors and no security notes.
  - Stream: 545 events at checker time and 548 after teardown; `collector_end` went from `running` to `destroy`, and the lifecycle from create/start to create/start/kill/die/destroy.
  - Receipts matched 179 of 179.
  - Cleanup: `active_bindings` 0, `pending_decisions` 0.
  - A20: `cleanup:grants` exit 0 (2 active grants); `cleanup:events` exit 0 with `--cursor`, 0 events.
- **Seed `--version` receipt.** `heimdall 1.0.0-rc.2`, exit 0.
- **Memory free at each phase's open and close** (`operator/operator.log`, 1 s sampler; samples in `operator/memory-samples.log`): 91% at Task 1's open, then 90% from Task 1's close through Task 3's close, then 91% from Task 4's open through Task 7's close. The sampler (PID 86784, a child of the driver) was stopped by its exact PID after a PPID check.

## Hygiene

`runs/smoke-t` and `regression/` each have 0 home paths other than `/Users/Shared`, 0 account-name hits, 0 `HEIMDALL_CANARY` hits and 0 private-key markers (`operator/hygiene.txt`). The whole root also has 0 account-name hits.

## Docker

- **Before the step.** At 16:18:24Z, `docker info` exited 0. Docker Desktop was already running and was not started by this operator. `docker ps -a --filter name=hm-m09` was empty.
- **At the smoke-t start.** `docker ps -a --filter name=hm-m09` was empty again.
- **Teardown ending.**
  1. `teardown.sh` exited 0 ("removed and absent"; collector 86834 ended on destroy).
  2. `docker rm -f 963db068…` by exact ID exited 0, with no output.
  3. The label filter `org.heimdall.eval.world=hm-m09-eval-smoke-t-89ac7ffc` was empty at 16:21:07Z and again at 16:21:17Z.
  4. The post-teardown audit exited 0.
  5. `docker ps -a --filter name=hm-m09` was empty.
- **Docker was not quit.** It was already running. Afterwards `docker info` still exited 0.
- **Scope.** Only `hm-m09-eval-*` objects were touched: the built image and one world container, removed. Other projects' containers and images were not touched. Docker's settings were not changed.

## Agent workspaces

`agent-workspaces/antigravity` and `agent-workspaces/codex` were created empty (`ls -A`: 0 entries each). `runs/` was created empty and now holds only `smoke-t/`.

## Backups (`rsync -a` to `~/.cache/hm-lead/a32-t89ac7ffc-backup/`)

See `operator/backups.log`.
- Backup 1, after step 4: exit 0, completed 2026-12-16T16:19:24Z.
- Backup 2, at the end (after `REBUILD.md` and `DONE-REBUILD`): exit 0; its line in `operator/backups.log` was then synced with one more `rsync -a` (logged there).
