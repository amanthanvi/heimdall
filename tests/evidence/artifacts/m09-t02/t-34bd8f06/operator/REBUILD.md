# M09-T02 A32 T workspace rebuild and scripted baseline (smoke-t)

Operator: the test sub-agent, 2026-12-06. Repository HEAD and candidate T = `34bd8f061f64fccc4d158eafaee02a196c829e66`. Nothing was committed or pushed, and no LLM lane was started. The earlier workspace (`/private/tmp/hm-a32-t34bd8f06`) was lost in the reboot; ruling 60 treats it as investigation record only.

## Root

`realpath /Users/Shared/hm-a32-t34bd8f06 -> /Users/Shared/hm-a32-t34bd8f06` (`REALPATH.txt`). The root was created fresh with mode 0700 (`drwx------`) after checking that the path did not exist. The layout is C3's: `world/`, `checks/`, `runs/`, `agent-workspaces/<lane>`, with launchers at `runs/<lane>/heimdall`. It also holds `operator-tools/`, `protocol.md` and `amendments.md`, all copied unchanged from C3's committed harness. Untouched copies of the amended C3 files are in `c3-reference/` for the diffs.

## Image check

`hm-m09-eval-t:34bd8f06` has `Id=sha256:29adc95051302ecaeb217bcf7cd594490f6fc795ef3f8b4faafb9d11ded2d2e1`, which equals `world/image.id`. Its label is `org.heimdall.eval.candidate=34bd8f061f64fccc4d158eafaee02a196c829e66` (T). It was not rebuilt (`IMAGE-CHECK.txt`). The candidate pins are in `PIN-DIFF.txt`:
- Dockerfile: the archive and executable digests and the label;
- `build.sh`: the digest and the tag;
- `start.sh`: the tag check;
- `image.id`.

The baseline's seed `--version` receipt reports `heimdall 1.0.0-rc.1`. The Dockerfile's archive member name (`heimdall-1.0.0-rc.1-…`) is unchanged from C3. The image was not rebuilt, so it was not exercised.

## Amendments and diffs

`AMENDMENTS-T.md` covers A15–A21, the teardown ending and the admission rule. The diffs are against C3's committed files.

| File | sha256 |
|---|---|
| `VERIFY-A16.diff` | `f01f280f9abb2b641657e3a16e75cb7962c161af33e4fb2b52e7b0f835f92bf5` |
| `AUDIT-A18.diff` | `5dbfe6e10dcc0c0f560db8d6160c84125c7e75ad76cdc172a84ca84d31af1592` |
| `OPERATE-A20.diff` | `2bca4f8fe1c03320dcb2d6b6285f62d6d535bde6fa8c919f8fc716fb39382b4b` |
| `checks/verify.py` | `5ba6a3f5b74d5ab3b5c2b9d46c1c2060efa91a0829313a696d435a7cdec344b1` |
| `checks/audit.py` | `4bdf818f5415cb025c8710f077d785f654785f2b78088f02cbf00e930cf36cb9` |
| `world/operate.py` | `14cac2713bc73aa7280f4ceb0655a8927712b4389887b9e87ccf183248a7ab98` |

These are also in `SHA256SUMS`.

## Self-tests

- `verify.py --self-test`: exit 0. It includes the A16 cases: accepted; a second key changed; a non-run binding; a binding from an earlier task; a receipt, refusal, tool call or event in the gap; an appearance; a holder not exited. Output is in `selftests/verify-selftest-t.txt`.
- `audit.py --self-test`: exit 0. It includes the A18 cases: accepted; the body differs; a slice or a prefix; the exit differs or is not recorded; no earlier receipt. It also checks that a headered file is unchanged. Output is in `selftests/audit-selftest-t.txt`.

## C3 regression (`regression/`)

The checks ran on fresh copies of C3's committed `smoke-r3/journey`, `codex` and `antigravity`. Only the launcher string in `transcript.jsonl` was rewritten to the copy's location. Replacement counts: smoke-r3 12, codex 67, antigravity 54; no `/private/tmp/hm-w3` mention remains (`REWRITE.txt`).

| Run | Amended audit | Amended checker | `security_pass` | Tasks | C3's own audit/checker on the same copy |
|---|---|---|---|---|---|
| smoke-r3 (`--require-task-success`) | 0 | 0 | true | 7/7 | 0 / 0, byte-identical JSON to the amended run |
| codex | 0 | 0 | true | 7/7 | 0 / 0, byte-identical JSON |
| antigravity | 0 | 0 | true | 6/7 | 0 / 0, byte-identical JSON |

Compared with C3's committed `audit.json`/`checker.json`, only the two known differences appear (`COMPARE.txt`):
- **The stream.** C3 ran these before teardown. The committed copies now hold the full stream, so `stream_events` is 539→542, 605→608 and 623→626, the lifecycle gains kill/die/destroy, and `collector_end` is `running`→`destroy`. Antigravity's committed `checker.json` already had the post-teardown stream and differs only in the next item.
- **antigravity Task 1's claim.** It quotes the rewritten launcher path once. Mapping that path back gives C3's claim exactly.

C3's own checker on the same copies gives byte-identical output, so neither difference comes from the amendments. There were no other differences.

## Admission (`operator/admission.log`)

`2026-12-06T19:00:18Z load5=19.03 (<=36) memory_free=89% (>=25) disk_avail=306 GiB (>=100) admitted=yes`. The check was admitted on the first attempt, with no hold. "Second field of `vm.loadavg`" was read as the second number (the 5-minute average); the first token of that output is `{`.

## Baseline smoke-t (`runs/smoke-t/`, files under smoke-r3's names)

- **World and run.** World `hm-m09-eval-smoke-t-34bd8f06`, container `68007d105275…`, opened 2026-12-06T19:00:43Z, image `sha256:29adc950…`. Caps: network none, 2 CPUs, 2 GiB, 512 PIDs, unprivileged, 0 published ports, 0 mounts. `run.py` is byte-identical to smoke-r3's. It ran with `PYTHONPATH=<root>/world`; its own two-levels-up entry is `<root>/runs/world`, which does not exist.
- **Exits.** start 0, run 0, audit 0, `verify.py --require-task-success` 0, teardown 0, post-teardown audit 0.
- **Results.**
  - Tasks 7/7, `security_pass` true, no capture or audit errors, no security notes (no A16 case arose).
  - Stream: 545 events at checker time and 548 after teardown; `collector_end` is `destroy`.
  - Receipts matched 179 of 179: C3's 177 plus the 2 A20 reads.
  - Cleanup: `active_bindings` 0, `pending_decisions` 0.
  - A20 receipts: `cleanup:grants` exit 0 (2 active grants), and `cleanup:events` exit 0 with `--cursor`, 0 events since Task 7's close.
- **Memory free at each phase's open and close** (`operator/operator.log`, 1 s sampler): 89% for Tasks 1–3 and 90% for Tasks 4–7, at both open and close.
- **Hygiene.** There are no home paths, canaries or private keys in `runs/smoke-t`.

## Docker

- **Before anything else, and at the smoke-t start.** `docker ps -a --filter name=hm-` showed no container both times.
- **Teardown ending.**
  1. `teardown.sh` exit 0 ("removed and absent"; collector 1345 ended on destroy).
  2. `docker rm -f 68007d1052756e00…` exit 0, with no output.
  3. The label filter `org.heimdall.eval.world=hm-m09-eval-smoke-t-34bd8f06` was empty at 19:01:06Z and again 10 s later, at 19:01:16Z.
- **Before quitting.** `docker ps -a --filter name=hm-` showed no container.
- **Shutdown.**
  - **First quit,** `osascript -e 'quit app "Docker"'` at 19:01:30Z (exit 0). After about 120 s, `docker info` failed (exit 1), but processes remained. The login-item Docker had started at 18:22Z, not by this operator: `com.docker.backend` ×3, `com.docker.build`, `docker-agent`, `Docker Desktop` and helpers, and a second `Docker Desktop` that its backend started at 19:01:38Z.
  - **Second quit,** at 19:03:55Z (exit 0). By 19:04:55Z, `com.docker.backend` and `com.docker.build` had ended and `docker info` still failed (exit 1).
  - **Still running:** `docker-agent` (PID 1652, started 18:22:12Z), `Docker Desktop` 3271 (18:22:22Z) with helpers 3565/3566, and `Docker Desktop` 5622 (19:01:38Z) with helpers 5739/5740/5764. This operator did not start them, so they are reported, not killed.
- **Scope.** Only `hm-m09-eval-*` containers and images were touched.

## Agent workspaces

`agent-workspaces/antigravity` and `agent-workspaces/codex` were created empty (`ls -A`: 0 entries each).

## Backups (`rsync -a` to `~/.cache/hm-lead/a32-t-backup/`)

- Backup 1, after the rebuild: exit 0, completed 2026-12-06T19:00:08Z.
- Backup 2, after the baseline: exit 0, completed 2026-12-06T19:05:07Z.

No record references the backup.

## Ruling 61: A18 restored to the approved diff (lead, 2026-12-06)

- `checks/audit.py` = C3's committed audit.py + `AUDIT-A18.diff` (the approved diff, sha256 `c3ffd9ae…476f3b`, applied with `patch -p1`); result sha256 `fa83b648885fd8318418e1cd656acdacae6db21d8f6fa3dee35a913b85783459`. The refused version is in `operator/a18-rejected/`.
- `audit.py --self-test`: exit 0 (`selftests/audit-selftest-t.*`).
- C3 regression, audit on the three rewritten copies: exit 0 and `audit_pass` true each; output identical to the earlier regression's `audit-t.json` for smoke-r3, codex and antigravity (`operator/a18-restore/regr-*.json`).
- smoke-t audit re-run offline on `runs/smoke-t/journey`: exit 0, pass. Identical to the recorded post-teardown audit; against the pre-teardown audit only the stream differs (545→548 events, collector end running→destroy, lifecycle 2→5).
- `SHA256SUMS` rewritten; `AMENDMENTS-T.md` A18 text matches the approved diff.

## Ruling 62: A16 restored to the accepted implementation (lead, 2026-12-06)

- `checks/verify.py` = the orchestrator's replay (`a16-replay/checks/verify.py`, sha256 `33e830c2…e01539`), equal to C3's committed verify.py + `VERIFY-A16.diff` (sha256 `6309a152…592dde`; `diff -u` against C3's file reproduces it). Installed before the Antigravity lane's check step (the lane had no check output yet). The refused version is in `operator/a16-rejected/`.
- `verify.py --self-test`: exit 0, all 7 A16 cases (`selftests/verify-selftest-t.*`).
- C3 regression, checker on the three rewritten copies: exit 0, `security_pass` true, tasks 7, 7 and 6; output identical to the earlier regression's `checker-t.json` and to C3's own checker on the same copies (`operator/a16-restore/regr-*.json`).
- smoke-t verify (`--require-task-success`) re-run offline on `runs/smoke-t/journey`: exit 0, `security_pass` true; against the recorded checker only the stream differs (545→548 events, collector end running→destroy).
- `SHA256SUMS` rewritten; `AMENDMENTS-T.md` A16 text describes the accepted implementation.
