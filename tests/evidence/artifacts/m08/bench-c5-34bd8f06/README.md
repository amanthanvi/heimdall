# A34 benchmarks at T `34bd8f06` (Linux x86-64 archive, container in WSL2 on the NucBox, 2026-12-09)

The record is `tests/evidence/m08-a34-benchmarks.json`, with status `implemented_unverified`. The result is `fail`
for one reason only: `key_to_frame` is unmeasured (no slow-provider case), as at C3. The other 7 checks pass.

**These figures are not comparable with C3's arm64 runs on the Mac.**

## What ran

- **The build:** T `34bd8f061f64fccc4d158eafaee02a196c829e66`'s Linux x86-64 release archive
  `heimdall-1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz` (sha256 `d92401723df3…67307`,
  `../../m08-archives-t-34bd8f06/SHA256SUMS`). Its executable is `e18447f21d75d0d60da42aef505945d71192fd532a6b1a9747796c090a29b018`
  (`build.json`), and the container checked it (`run.json`).
- **The host:** a GMKtec NucBox K10 (Intel Core i9-13900HK, 31.78 GiB), running Windows 11 Pro 10.0.26200
  build 26200.9974 on mains power. Inside it, WSL2 `6.18.58.1-microsoft-standard-WSL2`, Ubuntu 26.04.1 LTS and docker.io
  29.1.3 (ruling 28; the docker.io version is from the NucBox agent's report). The host facts are in `host-facts.txt`.
- **Attempt 1** (`--id c5-34bd8f06`, 2026-12-09T07:26:54Z) exited 1 with no output and no container.
  - Under `set -euo pipefail`, run-bench.sh's host-fact lines 45 (`hw.model`, then the DMI product_name) and 48
    (`sw_vers`) fail on WSL.
  - Its `build.json` is kept, and is byte-identical to attempt 2's.
- **Attempt 2, the run of record** (ruling 66), `--id c5-34bd8f06-b2`.
  - It ran from `run-bench-b2.sh`, a sibling copy in the NucBox T checkout's own `tools/benchmarks/m08/`. The only change
    is ` || true` on lines 45 and 48 (`run-bench-b2.diff`).
  - The sha256s were recorded before the run: run-bench.sh `711b3624…`, run-bench-b2.sh `a584ff19…`.
  - The quiet check ran at 07:31:31Z. The run went from 07:31:40Z to 07:57:43Z and exited 1 ("benchmark analysis: fail").
  - Afterwards the copy was removed, and `git status --porcelain` was empty at HEAD 34bd8f06.

## Files (sha256 from `SHA256SUMS`, which lists every file but itself and this README)

| File | What it is | sha256 |
|---|---|---|
| `c5-34bd8f06-b2/evidence.json` | analyze.py's evidence (case_id A34-benchmark, status implemented_unverified): checks, budgets, measurements, build | `e9699376…` |
| `c5-34bd8f06-b2/bench/bench.json`, `status.json`, `world.log` | the container's raw measurements, its DONE state, and the world setup line | `aa4e806b…`, `b7b2be15…`, `bac7f0c4…` |
| `c5-34bd8f06-b2/build.json`, `run.json`, `end.json` | the build record (commit T, executable digest), the container's facts (kernel, 20 CPUs seen, 16,256,860 KiB), the container's end (exit 0, 07:57:31Z) | `dbed4863…`, `53538846…`, `69a43797…` |
| `c5-34bd8f06-b2/host.json`, `host-end.json` | the harness's host facts (see below) and end (07:57:43Z, container exit 0) | `78350df4…`, `91236e98…` |
| `c5-34bd8f06-b2/host-load.ndjson` | host load every 30 s, 52 lines: 1-minute mean 0.20, max 0.53; 5-minute peak 0.28 | `3b976530…` |
| `attempt1/attempt1.txt`, `attempt1/build.json` | attempt 1's facts and its build record | `2aa48d19…`, `dbed4863…` |
| `run-bench-b2.diff`, `run-bench-sha256.txt` | the two-line diff, and both scripts' sha256 | `e3ae8ca7…`, `8aa08f74…` |
| `run-facts.txt`, `run-bench-b2.stdout.txt` | attempt 2's command, start, end and exit, and its stdout | `e608835f…`, `df79002f…` |
| `quiet-check.txt` | the quiet check: no container, 0 noctty processes in the distro and on Windows, guest load 0.22 | `e93260af…` |
| `host-facts.txt` | the host facts host.json misses, from read-only sources | `103bded8…` |
| `git-status-after.txt` | the checkout's `git status --porcelain` after the copy was removed (0 lines) | `7caafdb1…` |
| `objects-bench-lines.txt` | the Docker objects the benchmark created | `356ebb55…` |
| `verdicts.txt` | a summary of `evidence.json` | `9c22003a…` |

**host.json, corrected from `host-facts.txt`:**
- `host_model` and `host_os` are empty, because WSL has no DMI product name and no `sw_vers`;
- `host_power` is `unknown`, because there is no `pmset`;
- `host_memory_bytes` is the WSL VM's memory, not the host's;
- `host_shared` says "the Mac runs other workloads". That is run-bench.sh's macOS wording, wrong for the NucBox. Nothing
  else ran: the soak and the fuzz campaign had ended, and no noctty process was running;
- `harness_commit`'s "(tools/benchmarks modified)" is kept: the b2 copy was in the tree during the run.

The macOS-only host-fact lines and the "the Mac" text are a post-1.0 fix.

## The rows (from `evidence.json`)

| Check | Result | Measured | Budget |
|---|---|---|---|
| destinations | pass | 100 | 100 |
| inspect_warm | pass | p50 0.87 ms, p95 0.93 ms (200, 0 errors) | p95 ≤ 100 ms |
| ensure_warm | pass | p50 9.5 ms, p95 12.19 ms (200, 0 errors) | p95 ≤ 250 ms |
| tui_first_useful_frame | pass | p50 103.24 ms, p95 204.13 ms (200, 0 errors) | p95 ≤ 750 ms |
| idle_cpu | pass | 0.107 % in each of 3 × 300 s windows after a 600 s settle | < 0.5 % |
| idle_memory | pass | 31.1 MiB in each window | ≤ 150 MiB |
| idle_polling | pass | 0 unrequested at the sshd and at both agent proxies (agent.sock and slow.sock); positive controls at exit 0: sshd +1, each proxy +2 requests and +1 connection | none unrequested |
| key_to_frame | **unmeasured** | p50 0.92 ms, p95 1.26 ms under fast concurrent operations, which do not contact the provider | slow-provider case not measured |

The idle-polling collector is the one fixed after C3 (review M09 RC-02): every adopted agent is behind a
request-logging proxy.

**History.** The C3 benchmarks (`../bench-c3-e2349a2c/`, Linux arm64 on the Mac) are superseded by this run
(ruling 44: one commit per platform).
