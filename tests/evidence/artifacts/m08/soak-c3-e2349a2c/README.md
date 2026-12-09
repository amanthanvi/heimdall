# The soak on C3's archive: 69.83 h of 72, ended by an external stop (2026-12-01 to 2026-12-04)

**Not an A34 result and not citable for the candidate** (the orchestrator's ruling 11 of 2026-12-04). It ran 251,380 s
of the planned 259,200 s. It ended when Docker Desktop's backend was killed during a host overload at
2026-12-04T00:30:23Z. Nothing of ours sent the kill, and no final state was written. As recorded: `implemented_unverified`,
with no 72-hour claim. The C5 72-hour soak runs regardless. The soak half of the C3→C5 carry-over is dropped; its A32
half stays.

## What ran

- **The build:** C3 `e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39`'s Linux arm64 release archive
  `heimdall-1.0.0-rc.1-aarch64-unknown-linux-gnu.tar.gz` (sha256
  `dc81f041d0e6cda5edec97e92f086e773594b67e9bab152cc776580ddc5da26d`). Its executable is
  `d23abc93d72261c45571856debad200affa39274de46504dc7002b96a55c6f4b`, equal to `run/run.json`'s `binary_sha256` and to
  the C3 build record (`../../m08-archives-c3/aarch64-unknown-linux-gnu.BUILD-RECORD.json`).
- **The harness:** `tools/benchmarks/m08/run-soak.sh` at C3. One container, `hm-m08-soak-c3-e2349a2c-72h` (image
  `hm-m08-soak:1`), on Docker Desktop on the Mac (aarch64, kernel 7.0.14-linuxkit). Limits: network none, 2 CPUs,
  2 GiB, 512 pids (`run/host.json`). Seed 20261201, one tick a minute. Lanes S (steady) and L (lifecycle).
- **Started** 2026-12-01T02:40:36Z (the container at 02:40:37Z). The last heartbeat was 2026-12-04T00:29:49Z.

## Files

- `run/`: the run directory as the harness wrote it, copied byte for byte (`run.json`, `host.json`,
  `host-load.ndjson`, and `S/` and `L/` with `status.json`, `samples.ndjson`, `root-samples.ndjson`, `events.ndjson`,
  `lane.log`). Its 13 files match the archive's sha256 manifest, which was taken when the run stopped.
- `analysis.txt`: `python3 -I tools/benchmarks/m08/analyze.py run` at the records head, exit 1. Its only FAIL lines
  are `the lane ended RUNNING: None`, one for each lane, because the external stop meant no final state was written.
  The analyzer labels any run shorter than 72 h a rehearsal ("REHEARSAL (not an A34 result), 69.83 h").
- `checks.txt`: the interim checks at +1 h, +6 h, +24 h, +48 h and +72 h, with the lane S memory-slope line after
  +24 h, +48 h and +72 h (the lead's check script with `analyze.py`'s own `slope_per_hour`). One Docker error message
  had a home path, now redacted to `<home>`.
- `batch-s-inspect.txt`: the container's final state, read on 2026-12-06 in C5's Mac Docker session (batch S, ruling
  27 Q2). It shows `exited`, ExitCode 255, OOMKilled false, an empty Error, StartedAt 2026-12-01T02:40:37.13Z and
  RestartPolicy `no`. Its FinishedAt (2026-12-04T10:29:16.60Z) is the value Docker recorded after its backend
  restarted, not the stop time (ruling 33). The container was then removed by exact name. Two anonymous volumes matched
  the `soak|c3` filter only by their hex IDs (48.48 MB and 49.06 MB, 0 links); they are not ours by name and were left
  alone.

## What it showed, over the 69.83 h that ran (from `analysis.txt` and `checks.txt`)

| | Lane S | Lane L |
|---|---|---|
| Ticks | 4,190 | 4,190 |
| Logins ok / expected failures / unexpected failures | 3,146 / 1,044 / 0 | 3,449 / 741 / 0 |
| Faults injected | 348 | 493 |
| Unrequested attempts; minimum attempt gap | 0; 0.005 s | 0; 0.005 s |
| On-demand recoveries | 0 | 246 |
| Resident memory | peak 26.0 MiB; median 25.9 MiB at 6–12 h, 24.3 MiB over the last 6 h; slope −0.036 MiB/h over 58.19 h | peak 25.4 MiB |
| Descriptors (first/max/last, root sampler) | 16/17/16 | 16/17/16 |
| Write-ahead log, database, log | wal 0.83→4.12 MB (0.8 KiB/h at the end); db 0.72→0.75 MB; log 3.0→3.3 KB | wal 0.83→4.12 MB; db 0.72→0.88 MB (2.0 KiB/h); log 3.0→220 KB (3.1 KiB/h) |
| Panic lines | none | none |

The lane S memory check, the descriptor and thread check, the retry check and the panic check pass over what ran. They
are not A34 results, for two reasons: the run is shorter than 72 h, and the files check's "final quarter" is measured
against a run that never reached its planned end.

**Not covered by this run** (`run/S/status.json` `not_covered`): grants and expiry, stops, the managed and runner
lanes, update and rollback, full-volume and damaged-file faults, the idle TUI, canaries. Lane M did not run. Lane R is
blocked on M06's containers.

**The host was overloaded for much of the run** (`run/host-load.ndjson`, 8,335 samples every 30 s):
- 1-minute load: mean 57.8, maximum 776.9; 5-minute peak 453.6.
- The 5-minute load was above 100 in 1,671 samples, from 2026-12-01T02:48:39Z to the last sample at
  2026-12-04T00:28:46Z.
- The overload stretches the per-tick timings: lane S's last login took 9.8 s. This harness version has no latency
  budget, so it isn't a check here.
