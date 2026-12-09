# A34's 72-hour soak at T `34bd8f06` (Linux x86-64 archive, container in WSL2 on the NucBox, 2026-12-06 to 12-09)

**The soak of record** (the orchestrator's ruling 65), despite `analyze.py`'s REHEARSAL label. The record is
`tests/evidence/m08-a34-soak.json`. Its status is `blocked` by the lowest-row rule:
- lanes S and L are `verified`;
- lane M and the preconditions are `in_progress` with reason `incomplete_run`: both were runnable and were not run at T
  (the orchestrator's ruling 68; no earlier commit ran either);
- lane R is `blocked` on M06's containers;
- the 6-hour PC cross-check is `blocked` on the owner's idle window;
- the release-managed row is `blocked` on B3 or B11.

**These figures are not comparable with C3's arm64 runs on the Mac.**

## What ran

- **The build:** T `34bd8f061f64fccc4d158eafaee02a196c829e66`'s Linux x86-64 release archive
  `heimdall-1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz` (sha256
  `d92401723df3413c8b0c90db44a2c5c4522113658da11fc4459004682ec67307`,
  `../../m08-archives-t-34bd8f06/SHA256SUMS`). Its executable is
  `e18447f21d75d0d60da42aef505945d71192fd532a6b1a9747796c090a29b018`, equal to `run/run.json`'s `binary_sha256`.
  `soak-run.txt` records the staged copy's checks: MANIFEST.sha256 218/218 OK and verify_artifact PASS.
- **The host:** a GMKtec NucBox K10 (Intel Core i9-13900HK), running Windows 11 Pro 10.0.26200 build 26200.9974.
  Inside it, a WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, Ubuntu 26.04.1 LTS and docker.io 29.1.3 from the Ubuntu
  archive (ruling 28). The host facts are in `../bench-c5-34bd8f06/host-facts.txt`; the docker.io version is from the
  NucBox agent's report.
- **The harness:** `tools/benchmarks/m08/run-soak.sh --seconds 259200 --id c5-34bd8f06-72h --lanes SL`, run from the
  NucBox T checkout and started detached, exit 0.
  - One container, `hm-m08-soak-c5-34bd8f06-72h` (image `hm-m08-soak:1`, `sha256:b270b1df…`), with network none,
    2 CPUs, 2 GiB, 512 pids and `--init`.
  - Seed 1, one tick a minute.
- **Container times** (`docker-inspect.txt`): StartedAt 2026-12-06T07:17:01.754Z, FinishedAt 2026-12-09T07:17:04.051Z
  (72 h 0 min 3 s), ExitCode 0, OOMKilled false, RestartCount 0.

## Files (sha256 from `SHA256SUMS`, which lists every file but itself and this README)

| File | What it is | sha256 |
|---|---|---|
| `run/run.json`, `run/host.json`, `run/end.json` | the harness's start facts (kernel, arch, executable digest, seed, tick), host facts and end (lane_S_exit 0, lane_L_exit 0) | `b3a3cf7b…`, `d2f4915e…`, `370868a0…` |
| `run/S/`, `run/L/` | each lane's `status.json` (DONE, 4320 ticks, totals, `not_covered`), `samples.ndjson`, `root-samples.ndjson` (descriptors), `events.ndjson` and an empty `lane.log` | S: `81a0e8b7…`, `3c25f8c0…`, `7702a1a5…`, `77383972…`; L: `b302d31f…`, `0bc942fe…`, `b720f506…`, `abb9ea14…` |
| `run/host-load.ndjson` | the host's load every 30 s, 8,620 lines from 2026-12-06T07:17:39Z to 2026-12-09T07:16:43Z | `f7c520a8…` |
| `analysis.txt` | stdout of `python3 -I tools/benchmarks/m08/analyze.py <run dir>` from the T checkout; exit 0, stderr empty | `a69dad59…` |
| `docker-inspect.txt` | the container's final state | `9655f278…` |
| `guard-soak.log` | the soak guard, every 300 s (DWM and free-space stop lines); units in its NOTE line | `af3adbe0…` |
| `soak-run.txt` | the command, the stage checks, and the guard and sampler PIDs | `d9b496eb…` |
| `soak-sampler.sh` | the host-load loop, restarted detached (see the gap below) | `4115d7b9…` |
| `objects-soak-lines.txt` | the Docker objects this soak created, from the NucBox objects list | `a07768e4…` |
| `README.txt` | the NucBox agent's own note on the bundle | `21103ce8…` |

**Gaps.**
- `run/host-load.ndjson` has no line from 07:17:01Z to 07:17:39Z on 2026-12-06. run-soak.sh's own sampler subshell ended
  with the `wsl.exe` session that started it, and the same loop was restarted at 07:17:39Z.
- Detached mode wrote no `host-end.json`.
- No lane has a sample gap above 3 ticks.

## The result (ruling 65; values from `analysis.txt`, recomputed from `run/S/` with analyze.py's definitions)

| | Lane S | Lane L |
|---|---|---|
| State, ticks | DONE, 4320/4320 | DONE, 4320/4320 |
| Logins ok / expected failures / unexpected failures | 3,240 / 1,080 / 0 | 3,558 / 762 / 0 |
| Faults injected | 360 | 508 |
| Unrequested attempts | 0 | 0 |
| On-demand recoveries | 0 | 254 |
| Resident memory | peak 31.5 MiB; median 31.46 MiB at hours 6–12, 29.35 MiB over the final 6 hours (limit 38.61) | peak 31.2 MiB over 4,066 samples |
| Memory slope | −0.057 MiB/h over 59.99 h (analyze.py); −58.04 KiB/h, n = 3,600, −3.40 MiB over 59.98 h (slope_per_hour) | — |
| Descriptors, threads (max, hours 6–12 → final 6 h) | 16 → 16; 5 → 7 (limit +2, met exactly) | — |
| Files under the home | 22 → 22 | — |
| analyze.py | pass | pass |

- **Lane L's 254 samples with no resident-memory reading** each fall in a planned fault: 127 `runtime_kill` and 127
  `service_stop`. That matches its 254 on-demand recoveries.
- **The REHEARSAL label.** `analysis.txt` prints "REHEARSAL (not an A34 result), 71.98 h" for both lanes, and it stays
  as printed.
  - analyze.py:322 labels a run `soak` only when `hours >= 72`.
  - `hours` is the last sample's t, which is the run's duration less one tick: 259,141 s here. So a complete run can
    never print `soak`.
  - The fix (the configured duration, or the last t plus one tick) is post-1.0, not in X.
- **The interim checks** are from the NucBox agent's reports, not files here. At +24 h (2026-12-07T07:21Z) and +48 h
  (2026-12-08T07:21Z), nothing fired and nothing changed, the guards were clean, and DWM stayed at about 121–124 MiB.
  `guard-soak.log` agrees: DWM was 120–125 MiB over the whole run.

## The shared host

The C5 fuzz campaign ran beside the soak until 2026-12-07T23:06:51Z, as rulings 36 and 43 allow. Over that stretch the
1-minute load averaged 2.76 (max 3.50). After it, the mean was 0.14.

Another project's tool (noctty) also shared the NucBox in two windows. Its load was light interactive-desktop work, with
no WSL or Docker use:
- 2026-12-07 about 23:31Z to 12-08T01:31Z;
- 2026-12-08T02:55:18Z to 10:58:01Z.

The `host-load.ndjson` lines in those windows are shared-host readings: 1-minute mean 0.12 and 0.14, max 0.44 and 0.51.
The soak's acceptance (ADR-0014 §6.2) does not depend on a quiet host. The +48 h checkpoint read falls inside the
second window. The windows come from the orchestrator's brief, not a file here.

**Not covered** (`run/S/status.json` `not_covered`): grants and expiry, stops, the managed and runner lanes, update and
rollback, full-volume and damaged-file faults, the idle TUI, canaries.

**History.** The C3 soak (`../soak-c3-e2349a2c/`, 69.83 h, ended by an external stop, not an A34 result) is superseded
by this run (ruling 44: one commit per platform).
