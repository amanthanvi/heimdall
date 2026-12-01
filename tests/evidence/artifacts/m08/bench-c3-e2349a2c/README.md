# A34 benchmarks on the candidate C3 `e2349a2c` (Linux arm64 archive, container on the Mac)

The record is `tests/evidence/m08-a34-benchmarks.json` (status `implemented_unverified`). Both runs measured C3's
release executable `d23abc93d72261c45571856debad200affa39274de46504dc7002b96a55c6f4b`, from
`heimdall-1.0.0-rc.1-aarch64-unknown-linux-gnu.tar.gz` (`dc81f041…`), with `tools/benchmarks/m08/run-bench.sh` in the
Mac's Docker (image `hm-m08-soak:1`, network none, 2 CPUs, 2 GiB, 512 pids). Nothing of ours was building during either.

| Run | Directory | Window (UTC) | Harness | Result | Host load (1-minute mean / max; 5-minute peak) |
|---|---|---|---|---|---|
| 1 (archived, cited) | `run1/` | 2026-12-01 01:26:55–01:54:37 | before the idle-polling collector | `fail`: `key_to_frame` and `idle_polling` unmeasured; destinations, `inspect_warm`, `ensure_warm`, `tui_first_useful_frame`, `idle_cpu` and `idle_memory` pass | 53.2 / 135.8; 94.4 |
| **rerun (the run of record for every row)** | `rerun/` | 2026-12-01 04:24:50–04:51:56 | `87f34f87` (the idle-polling collector; tooling only) | `fail`: `key_to_frame` unmeasured; every other check passes | 23.2 / 67.4; 52.8 |

**The rerun's rows:** destinations 100; `inspect_warm` p50 3.97 ms, p95 13.75 ms; `ensure_warm` 22.16 / 57.43 ms;
`tui_first_useful_frame` 309.69 / 319.14 ms (200 samples each, 0 errors); idle CPU 0.30, 0.27 and 0.22 % of one core
and idle memory 29.5 MiB in three 300 s windows after a 600 s settle; idle polling 0 unrequested sshd connections and
0 unrequested agent-proxy requests, with the positive control moving both counters (sshd +1, the proxy +2 requests and
+1 connection). `key_to_frame` is "measured under fast concurrent operations; slow-provider case not measured" (the
ruled wording): p50 1.65 ms, p95 2.01 ms with operations that do not contact the provider.

**Regenerated at C4.** `python3 -I tools/benchmarks/m08/analyze.py --benchmark tests/evidence/artifacts/m08/bench-c3-e2349a2c/rerun`
exited 1 ("benchmark analysis: fail"), and the `evidence.json` it rewrote is byte-identical to the run's own (sha256
`e38658c758ce741624bbc6a39dd01e6038b8ee75c953a0ac065c512a75bd48d7`).

**Files.** Each run's directory is the run's output copied unchanged (scanned first: no home path, account name, canary
prefix or key armour): `build.json`, `host.json`, `host-end.json`, `run.json`, `end.json`, `host-load.ndjson`,
`evidence.json`, `run.log`, `run.info`, and for the rerun `bench/` (`bench.json`, `status.json`, `world.log`). Run 1's
`bench/` directory was not kept in the lead's copy (its `evidence.json` lists `bench/bench.json`); its measurements are
in its `evidence.json`, and run 1 exited 1 (`run.exit`).
