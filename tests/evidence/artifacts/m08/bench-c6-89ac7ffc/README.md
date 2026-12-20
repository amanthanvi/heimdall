# The A34 benchmark at T2 on the NucBox (B, B7; ruling 96): the run of record

The record is `tests/evidence/m08-a34-benchmarks.json`, with status `verified`. All 8 checks pass. key_to_frame is
judged from P's row (`../probe-c6-89ac7ffc/`), which has the same binary digest and arch (`verdicts.txt` line 10).

These files come from the bundle `bench-c6-89ac7ffc/`, which returned through the devbox. The orchestrator checked its
`SHA256SUMS` on the Mac (22 OK) and scanned it clean. All bytes are as filed.

**These figures are not comparable with C3's arm64 runs on the Mac.**

## What ran

- **The build:** T2 `89ac7ffc23052fd560471ab88340e43fc613a676`'s Linux x86-64 release archive
  `heimdall-1.0.0-rc.2-x86_64-unknown-linux-gnu.tar.gz` (sha256 `a14b9762…caeff`,
  `../../m08-archives-t2-89ac7ffc/SHA256SUMS`). Its executable is `4644616346c610e607fbd7ddefce3c062e8507c55388f485b5692e524bb5a4b1`
  (`build.json`: commit T2, `tree_clean` true), and the container checked it (`run.json`).
- **The host** (`host-facts.txt`, byte-identical to `bench-c6-89ac7ffc/host.json`): NucBox K10, a
  13th Gen Intel(R) Core(TM) i9-13900HK, Windows build 10.0.26200.9974, WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`,
  Ubuntu 26.04.1 LTS. The NucBox records give docker ServerVersion 29.1.3 (`records/prechecks-distro.txt`; that bundle
  is not in the repository). `host_power` reads `unknown` because WSL has no pmset. `power.txt` (07:11:34Z) reads
  `PowerLineStatus=Online BatteryChargeStatus=NoSystemBattery Win32_Battery_count=0`.
- **The command**, from the NucBox checkout at H (`run-commit.txt`): `run-bench.sh --stage <T2's x86_64 archive> --id
  c6-89ac7ffc --slow-store target/m08-probe/c6-89ac7ffc`.
  - B started at 2026-12-17T07:01:42Z, by the harness watch log (`quiet-check-bench.txt` lines 15 and 17; primary).
    The wrapper pid 501616's lstart reads `Wed Dec 16 23:01:41 2026` PST (UTC−8), 07:01:41Z (secondary: the WSL
    lstart runs up to 1 s early, ruling 109).
  - The container `hm-m08-bench-c6-89ac7ffc` ran 07:01:57Z–07:27:25Z and exited 0 (`run.json`, `end.json`).
  - The host side ended at 07:27:30Z (`host-end.json`). `bench.exit`: `exit=0 end=2026-12-17T07:27:31Z`.
  - `bench.log`: "benchmark analysis: pass (evidence.json), key_to_frame: pass".
- **The image:** `hm-m08-soak:1`, built by run-bench.sh itself ("docker image inspect || docker build -q"). It was
  created `2026-12-16T23:01:51.882632406-08:00`, which is 07:01:51Z (`processes-during-B.txt`). The soak reused it:
  `sha256:9e1c4ab1…` (`../soak-c6-89ac7ffc/soak-run.txt` line 4).
- **After the run:** `git-status-after.txt` (07:29:20Z) reads HEAD `fda98c54`, 0 porcelain lines.

## The quiet check and the watch (`quiet-check-bench.txt`; quiet-sample.sh, ruling 93)

- **Before B** (06:51:17Z–07:01:22Z): `RESULT quiet avg_not_ours=1.6% max_1min=5.6%`. No hm-m08 container was running,
  and DWM was 217 MB.
- **During B:** `RESULT step-quiet windows=2 unreadable=4`. The watch recorded "measurement windows UNMEASURED (noisy,
  ruling 93)".
  - The readable windows fall only in the settle: 07:02:43Z at 7.1 %, including B's own image build, and 07:07:44Z at
    3.1 %.
  - None falls in the three 300 s windows (about 07:12–07:27Z).
  - The likely cause, a closed launch-session interop socket, is not proven.
  - The pass stands, because load can only worsen latency, and idle CPU, memory and polling are unaffected.
- **Hand-run read-only commands** during B are recorded as a light observation in `processes-during-B.txt` (07:11:42Z).
  It lists the bench wrapper's and the watcher's descendants. Their lstart column is the distro's local clock (PST,
  UTC−8): 23:01:41 to 23:11:28 on Dec 16 is 07:01:41Z to 07:11:28Z on Dec 17.
- **The host's load** (`bench-c6-89ac7ffc/host-load.ndjson`, 51 lines, 07:01:57Z–07:27:00Z): 1-minute mean 0.19,
  max 0.54; 5-minute peak 0.27.

## The rows (from `bench-c6-89ac7ffc/evidence.json`)

| Check | Result | Measured | Budget |
|---|---|---|---|
| destinations | pass | 100 | 100 |
| inspect_warm | pass | p50 0.72 ms, p95 1.0 ms, max 1.26 ms (200, 0 errors) | p95 ≤ 100 ms |
| ensure_warm | pass | p50 9.19 ms, p95 11.77 ms, max 15.71 ms (200, 0 errors) | p95 ≤ 250 ms |
| tui_first_useful_frame | pass | p50 14.43 ms, p95 16.03 ms, max 19.63 ms (200, 0 errors) | p95 ≤ 750 ms |
| idle_cpu | pass | 0.1, 0.107 and 0.103 % of one core in 3 × 300 s windows after a 600 s settle | < 0.5 % |
| idle_memory | pass | 29.8 MiB in each window | ≤ 150 MiB |
| idle_polling | pass | 0 unrequested at the sshd and at both agent proxies (agent.sock and slow.sock), requests and connections. Positive controls, each at exit 0: sshd +1 (1 connection), and each proxy +2 requests and +1 connection | none unrequested |
| key_to_frame | pass | from P: p95 0.67 ms under the slow store, with the unlock at 49.1× the baseline (`../probe-c6-89ac7ffc/README.md`) | p95 ≤ 100 ms, unlock ≥ 10× |

## Files (sha256 from `SHA256SUMS`, which lists every file but itself and this README)

| File | What it is | sha256 |
|---|---|---|
| `bench-c6-89ac7ffc/evidence.json` | analyze.py's evidence (A34-benchmark, status `verified`, result `pass`): checks, budgets, measurements, build | `677fd58e…` |
| `bench-c6-89ac7ffc/bench/bench.json`, `status.json`, `world.log` | the container's raw measurements, its DONE state (07:27:25Z) and the world setup line | `22c2cafc…`, `3bf6c5e4…`, `bac7f0c4…` |
| `bench-c6-89ac7ffc/build.json`, `run.json`, `end.json` | the build record (commit T2, executable digest); the container's facts (kernel, 20 CPUs seen, 16,256,860 KiB); the container's end | `bf94ea1a…`, `a6488e65…`, `b20d3586…` |
| `bench-c6-89ac7ffc/host.json`, `host-end.json`, `host-load.ndjson` | the harness's host facts (harness_commit H); its end (container exit 0); the host load every 30 s | `2530d77f…`, `1fa936df…`, `b5138e8d…` |
| `bench-c6-89ac7ffc/slow-store/` | P's `slow-store.json`, `run.json` and `end.json` as run-bench.sh read them, byte-identical to `../probe-c6-89ac7ffc/probe-c6-89ac7ffc/` | `4af3c313…`, `e3693079…`, `81052648…` |
| `bench.exit`, `bench.log` | the harness's exit and stdout | `0916311b…`, `86e51722…` |
| `verdicts.txt` | a summary of `evidence.json` | `62d62e70…` |
| `host-facts.txt` | the host facts (= host.json) | `2530d77f…` |
| `power.txt` | the power line status | `0fdc089d…` |
| `quiet-check-bench.txt` | the quiet check and the watch | `6885f416…` |
| `processes-during-B.txt` | our processes during B, and the image build line | `4dac760c…` |
| `git-status-after.txt` | the checkout's state after B | `4d96fb5c…` |
| `run-commit.txt` | the run commit, the drift, the binary, and host_power | `eead83e1…` |

**History.** The C5 benchmarks (`../bench-c5-34bd8f06/`, `implemented_unverified`: key_to_frame unmeasured) are
superseded by this run and P (ruling 44: one commit per platform).
