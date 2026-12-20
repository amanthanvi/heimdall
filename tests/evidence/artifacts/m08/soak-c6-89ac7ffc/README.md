# A34's 72-hour soak at T2 `89ac7ffc` (Linux x86-64 archive, container in WSL2 on the NucBox, 2026-12-17 to 12-20)

**This is the soak of record (B6a).** The record is `tests/evidence/m08-a34-soak.json`. Its status is `blocked` by the
lowest-row rule:
- lanes S and L are `verified`;
- the preconditions are `verified` (B6b at T2, `../soak-preconditions-89ac7ffc/`);
- lane M is `in_progress` with reason `incomplete_run`: there is no harness at T2 (rulings 68 and 88, option (a));
- lane R is `blocked` on M06's containers;
- the 6-hour PC cross-check is `blocked` on the owner's idle window;
- the release-managed row is `blocked` on B3 or B11.

No bundle closes any of the three blocked rows.

These files come from the bundle `soak-c6-89ac7ffc/`, which returned through the devbox. The orchestrator checked its
`SHA256SUMS` on the Mac (22 OK) and scanned it clean. The bytes are as filed. Only the run directory's name changed:
the bundle's `c6-89ac7ffc-72h/` is `run/` here, as in C5's soak directory.

**These figures are not comparable with C3's arm64 runs on the Mac.**

## What ran

- **The build:** T2 `89ac7ffc23052fd560471ab88340e43fc613a676`'s Linux x86-64 release archive
  `heimdall-1.0.0-rc.2-x86_64-unknown-linux-gnu.tar.gz` (sha256 `a14b9762…caeff`, `../../m08-archives-t2-89ac7ffc/SHA256SUMS`).
  Its executable is `4644616346c610e607fbd7ddefce3c062e8507c55388f485b5692e524bb5a4b1`, equal to `run/run.json`'s
  `binary_sha256`.
- **The host:** the NucBox K10 of `../bench-c6-89ac7ffc/host-facts.txt` (i9-13900HK, Windows build 10.0.26200.9974,
  WSL2 `6.18.58.1-microsoft-standard-WSL2`, Ubuntu 26.04.1 LTS).
- **The harness:** `tools/benchmarks/m08/run-soak.sh --seconds 259200 --id c6-89ac7ffc-72h --lanes SL`, run from the
  NucBox checkout at H `fda98c54` (`soak-run.txt`), started detached. `soak-start.exit` reads `exit=0
  end=2026-12-17T07:29:30Z`.
  - One container, `hm-m08-soak-c6-89ac7ffc-72h`, id `434b4d6158e307684cce25032ab75f8cf6f3c24b903ab58df14c70217740d1ee`.
  - Its image is `hm-m08-soak:1`, `sha256:9e1c4ab168237c11a97496659848b50845d9f7f8029187c3bdec0fc470158e6f`, which
    run-bench.sh built at 07:01:51Z and the soak reused.
  - Limits: network none, 2 CPUs, 2 GiB, 512 pids (`run/host.json`).
  - Seed 1, one tick a minute (`run/run.json`).
- **Container times** (`docker-inspect.txt`): StartedAt 2026-12-17T07:29:29.917593737Z, FinishedAt
  2026-12-20T07:29:32.324198577Z (72 h 0 min 2 s), ExitCode 0, OOMKilled false, RestartCount 0.
- **The analysis:** `python3 -I tools/benchmarks/m08/analyze.py <run dir>` from the same checkout. `analysis.exit` reads
  `analyze_exit=0`, and its stdout is `analysis.txt`.

## The result (`analysis.txt`; `run/S/status.json`, `run/L/status.json`)

| | Lane S | Lane L |
|---|---|---|
| analyze.py | `lane S: pass \| soak, 72.00 h, 4320 samples` | `lane L: pass \| soak, 72.00 h, 4320 samples` |
| State, ticks | DONE, 4320/4320 | DONE, 4320/4320 |
| Logins ok / expected failures / unexpected failures | 3,240 / 1,080 / 0 | 3,558 / 762 / 0 |
| Faults injected | 360 | 508 |
| Unrequested attempts | 0 | 0 |
| On-demand recoveries | 0 | 254 (= C5's) |
| Resident memory | peak 30.8 MiB over 4320 samples; median early 21.4 MiB, final 21.5 MiB | peak 30.8 MiB over 4066 samples |
| Memory slope | 0.016 MiB/h over 59.99 h | — |
| WAL | 824,032 → 4,120,032 bytes, ceiling reached | 824,032 → 2,900,512 bytes (peak 4,120,032) |

- **Lane L's 254 samples without a resident-memory reading** each fall in a planned fault: 127 `runtime_kill` and 127
  `service_stop` (`run/L/samples.ndjson`). That matches its 254 on-demand recoveries.
- **The label:** both lanes print "soak, 72.00 h", A4's label from the planned duration. C5's run printed "REHEARSAL,
  71.98 h" before that fix.
- **The interim checks** come from the NucBox agent's reports, not from files here:
  - +24 h (2026-12-18T07:36Z): 1447 ticks per lane, 0 unexpected, 0 unrequested; L had 85 recoveries.
  - +48 h (2026-12-19T07:37Z): 2887 ticks; L had 169 recoveries.

## The guard, the sampler and the shared host

- **`guard-soak.log`** is the soak guard's full log, every 300 s, 864 state lines from 2026-12-17T07:48:27Z to
  2026-12-20T07:34:18Z. Two instances wrote it. Their lstarts are the distro's local clock (PST, UTC−8), with UTC in
  brackets (`../../m08-fuzz/c6-t2/fuzz-run.txt` lines 16 and 18):
  - phase 1: pid 521555, lstart `Wed Dec 16 23:48:27 2026` [2026-12-17T07:48:27Z]. The chain stopped it with SIGTERM
    at 15:49:44Z (exact pid, lstart re-checked).
  - phase 2: pid 575796, lstart `Thu Dec 17 07:49:42 2026` [2026-12-17T15:49:42Z]. It exited on its own at
    2026-12-20T07:34:18Z: "container no longer running (exited); guard exits".
- **It never stopped the soak:**
  - DWM read 85–285 MB, with `dwm_over600_streak` 0 throughout;
  - C: free fell from 722 GB to 307 GB (other work on the host), and distro free from 884 GB to 823 GB. The stop lines
    are 100 GB and 10 GB.
- **No guard line exists** for the run's first 19 minutes (07:29:29Z–07:48:27Z).
- **Both guards ran through the keep-alive session's `WSL_INTEROP`** (accepted, ruling 96).
- **The fuzz bundle's `guard-soak.log`** is the copy-out's copy of 2026-12-18T07:43Z, a byte prefix of this one.
- **`run/host-load.ndjson`** was written by run-soak.sh's own sampler for the whole run: 8,607 lines from
  2026-12-17T07:29:30Z to 2026-12-20T07:29:06Z.
  - No gap exceeds 60 s. The longest is 45 s (2026-12-20T06:26:21Z–06:27:06Z, lines 8483–8484).
  - `sampler-note.txt` says the longest gap was 35 s: that was the longest at the 48 h check, when it was written, not the final value.
  - `soak-sampler.sh` was never started.
  - Detached mode wrote no `host-end.json`.
- **The shared host:** the C6 fuzz campaign ran beside the soak from 2026-12-17T07:48:24Z to 19:19:54Z (3 CPUs; rulings
  36 and 43, as at C5).
  - Over that stretch, the 1-minute load averaged 2.13 (max 3.53; 5-minute peak 3.31; 1,379 samples).
  - After it, the 1-minute mean was 0.13 (max 2.01; 5-minute peak 2.81; 7,190 samples).
  - The soak's acceptance (ADR-0014 §6.2) does not depend on a quiet host.

**Not covered** (`run/S/status.json` `not_covered`): grants and expiry, stops, the managed and runner lanes, update and
rollback, full-volume and damaged-file faults, the idle TUI, canaries.

## Files (sha256 from `SHA256SUMS`, which lists every file but itself and this README)

| File | What it is | sha256 |
|---|---|---|
| `run/run.json`, `run/host.json`, `run/end.json` | the harness's start facts (kernel, arch, executable digest, seed, tick, planned_s), host facts, and end (lane_S_exit 0, lane_L_exit 0, 2026-12-20T07:29:32Z) | `94c3a1b4…`, `b5a3d253…`, `6812e370…` |
| `run/S/`, `run/L/` | each lane's `status.json`, `samples.ndjson`, `root-samples.ndjson` (descriptors), `events.ndjson` and an empty `lane.log` | S: `e81af74b…`, `41662af8…`, `349931a7…`, `0b122948…`; L: `6e53a128…`, `b7596dbb…`, `9e8013d1…`, `230edd78…` |
| `run/host-load.ndjson` | the host's load every 30 s, 8,607 lines | `d788886d…` |
| `analysis.txt`, `analysis.exit` | analyze.py's stdout, and its exit (0) | `cffff7f9…`, `7665dd40…` |
| `docker-inspect.txt` | the container's final state | `4dbf5e06…` |
| `guard-soak.log` | the soak guard's full log | `dafe80a5…` |
| `soak-run.txt` | the command, the run commit, the container and image IDs, and the start | `93662238…` |
| `soak-start.log`, `soak-start.exit` | run-soak.sh's start line and exit | `d5798050…`, `ac7b90c4…` |
| `sampler-note.txt` | the NucBox agent's note on the host-load sampler | `a76046ea…` |

**History.** The C5 soak at T (`../soak-c5-34bd8f06/`) is superseded by this run (ruling 44: one commit per platform).
