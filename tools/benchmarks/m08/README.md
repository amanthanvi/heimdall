# Benchmark and soak harness (M08 U5a)

Runs a **release archive** in a container with no network and measures it from outside
(m08-plan §6; ADR-0014 §6). The soak and the [A34 benchmarks](#the-a34-benchmark-harness-w2-3)
use separate runs.

| File | What it does |
|---|---|
| `Dockerfile` | `debian:13-slim` with OpenSSH, Git, Python and two unprivileged lane accounts. No toolchain |
| `run-soak.sh` | Starts one run: no network, 2 CPUs, 2 GiB, 512 processes; the repository and the archive read-only; output under `target/m08-soak/<id>/`. `--block` waits and analyzes (rehearsals); without it the run is detached (the 72-hour run only, ADR-0014 §6.6) |
| `entry.sh` | Container entry: starts one process per lane account, and a root-side sampler for descriptor counts (the runtime is non-dumpable, so its own account cannot list them) |
| `lane.sh` | Builds a lane's world as `tests/native/m02/scenario-ordinary-ssh.sh` does: a disposable key, a provider agent, a decoy agent, the fixture sshd on 127.0.0.1, `identity adopt`, `destination add`, `setup apply` with a typed yes. No test variable is set |
| `workload.py` | Per tick: `status`, `inspect capabilities`, an ordinary `ssh` login, a `heimdall connect`; samples the runtime and the account's files; applies the seeded fault schedule; writes the heartbeat; stops itself on its thresholds |
| `analyze.py` | Judges the samples against ADR-0014 §6.2, with windows scaled to the run's length. The soak label requires a completed lane with at least 72 hours planned and all configured ticks recorded. Without a recorded plan, duration is the last sample time plus one tick |

**Lanes:** S (steady: the fixture sshd down, the provider agent down) and L (lifecycle: the
same, plus `service stop` and a `SIGKILL` of the runtime). While the sshd is down, a
counting listener on its port records every connection attempt, so unrequested retries are
visible.

**What version 1 does not cover** (each is named in m08-plan §6.2 and must be in the record
of any run made with it): grants with deadlines, explicit stops and expiry probes; the
managed lane; the runner lane; update and rollback; the full-volume and damaged-file
faults; an idle TUI; canary planting; and the benchmark table of spec §15.1 (100
destinations, request timing on one open session through M07's wrapper, the first TUI
frame, idle CPU). The per-tick samples carry the CLI's end-to-end times for `status`,
`inspect` and `connect`, which include process start and are not the §15.1 measures.

**Key stores (the boundary of 2026-11-22).** This harness runs only a release build, only
inside its Linux container, as accounts that exist only there. It never runs a `heimdall`
on the host, so it cannot reach the macOS login keychain, and the container holds no secret
service. The product code it runs today predates M06 and has no management or transport
key. When M06 is merged, a lane that pairs an environment or enables the transport would
use whatever store the build selects **inside the container**; it must still never be
started on the host. Any future debug-build lane (the managed or runner lane) must export
`HEIMDALL_TEST_MGMT_STORE` and `HEIMDALL_TEST_IROH_KEY_STORE` to scratch paths, alongside
`HEIMDALL_HOME`, `HOME` and `HEIMDALL_TEST_SSH_HOME`, before it starts anything.

**Machine rule:** the container is capped at 2 CPUs and takes no heavy-gate slot; run at
most one such container (soak or fuzz) at a time.

## Grant-history growth preflight

Run `bash tools/benchmarks/m08/run-soak.sh --grant-history-growth` before the
lifecycle soak. This workload uses a disposable on-disk store and the same
transactions and query methods as production. It needs Cargo and runs locally
without SSH or a container.

It adds 0, 1,000, 10,000 and 100,000 terminal grants while keeping three live
grants, two of which are due. It samples 1,000 transactions per operation at
each history size and emits JSON lines with p50 and p95 latency in nanoseconds,
the number of documents read and the number of SQLite VM instructions per
operation. The operations are `live_grants`, `grants_due`, and (W-INT.1, WINT-R02)
the first page of `inspect grants` (`listed_grants_after`) and of `inspect bindings`
(`live_grant_bindings_after`); each ended grant leaves a released binding behind.
Compare latency across sizes on the same machine. The workload asserts that the row and VM counts stay constant. Timing is reported separately
because other activity on the machine can affect it. The longer release-build
lifecycle soak runs separately.

## Authority-history growth preflight

Run `bash tools/benchmarks/m08/run-soak.sh --authority-history-growth` beside the
grant-history preflight (M08 W4 SEC-3b; ADR-0006 §7.4 and ADR-0012 §7.4 as amended
2026-11-27). It drives a runner's real store (a disposable file), operations, runner runtime
and sync service, and a controller's real outbox, resynchronization and issuer barrier, in
process, with a virtual clock. It needs Cargo and runs locally without SSH or a container.
The design's paging parts are not in it (no paging in 1.0).

Each simulated day, at a scaled `retention.operations` of one day (the floor): a grant is
admitted and revoked by a delivered effect; 100 revokes of grant IDs the runner never held are
delivered (past the cap of 256 per controller they are refused `BACKPRESSURE`, as a
compromised controller's flood is); a pause the runner's owner lifts and both owners
acknowledge; four widening requests that lapse; the controller's resynchronization; then the
retention pass. 120 days, over 12,800 delivered events. It emits one JSON line per day: the
history's row counts, the report frame's bytes, the database's and its log's bytes, and the
resynchronization's time. It passes when every report frame is within 768 KiB and, from
day 40 on (the cap, the 30-day window of a never-held grant's revoke, one retention day and a
margin), no count passes its earlier peak, the database stays within 1.25× and the median
resynchronization within 3× its earlier median. A 50-day short form
(`authority_history_stays_flat_across_retention_cycles`) runs in every test run.

## Runs so far

| Date | Build | Length | Result |
|---|---|---|---|
| 2026-11-22 | the Linux arm64 rehearsal archive of `bd6e0f40` (`--allow-dirty`), in the Mac's Docker | 400 s, tick 8 s, seed 7 (`smoke3`) | Both lanes DONE and passed the scaled checks. 50 samples each; 4 faults each; 0 unexpected login failures; 0 unrequested connection attempts during sshd outages; the runtime came back by itself after each stop and kill; resident memory about 19 MiB; 16 descriptors. **A smoke run of the harness, not a rehearsal and not evidence** |
| 2026-11-22 13:05–15:05 UTC | the same archive (executable sha256 `79073dad…f55f`), the Mac's Docker, kernel 7.0.14-linuxkit, aarch64 | 7200 s, tick 60 s, seed 20261122 (`rehearsal1`), detached, 2 CPUs, 2 GiB, no network | **The 2-hour rehearsal. Both lanes DONE (exit 0) and passed the scaled checks; a rehearsal of the harness, not an A34 result.** Lane S: 120 samples, 10 faults, 90 logins and 90 connects ok, 30 of each failed during faults as expected, 0 unexpected; one runtime process throughout; resident memory 19.1–19.3 MiB, fitted slope 0.010 MiB/h; 16 descriptors; 3 threads. Lane L: 13 faults, 102 ok, 18 failed as expected, 0 unexpected; 8 runtime processes over the run; the runtime was back by an on-demand start after each of 7 stops and kills. 0 unrequested connection attempts in 8 sshd outages. CLI end-to-end times outside faults, P50/P95 in ms (process start included; not the spec §15.1 measures): `status` 8/17, `inspect capabilities` 13/27, `connect` 103/156 |

| 2026-11-22 20:10–22:10 UTC | the Linux arm64 archive of the `m08/w0` tree at `8f1295f4` (`main` `6a087fbb` merged; executable from archive sha256 `f60f72df…0e71a`), the Mac's Docker | 7200 s, tick 60 s, seed 20261123 (`laneS-v2`), **lane S alone, harness version 2** | Lane S DONE and passed. 120 samples, 9 faults, 93 logins and 93 connects ok, 27 of each failed during faults as expected, 0 unexpected, 0 unrequested attempts; resident memory 21.6 MiB flat. **File sizes by kind: see below** |

**Which file grew in the first rehearsal, and does it have a ceiling? (version 2's answer)**

| Kind | Start | After 20 minutes | Minutes 20 to 119 |
|---|---|---|---|
| Write-ahead log | 1,676,872 bytes | 4,120,032 | **constant at 4,120,032** |
| Database | 4,096 | 684,032 | **constant at 684,032** |
| Shared-memory file | 32,768 | 32,768 | constant |
| Logs | 2,106 | 2,106 | constant |
| Backups, other | 114; 5,584 | the same | constant |

- **It was the write-ahead log.** It grew by about 136 KiB a minute until it reached
  4,120,032 bytes, which is 1000 pages of 4,120 bytes, SQLite's default automatic checkpoint
  point. At that moment the database went from 4 KiB to 684 KiB, and from then on neither
  file changed size for the remaining 100 minutes: the log is reused in place.
- **So the growth has a ceiling within this run:** about 4.1 MB of write-ahead log plus the
  database. The first rehearsal's 1.5 MB to 4.7 MB was this fill, seen as a total. Lane L
  stayed small then because each restart of the runtime checkpoints and truncates the log.
- **What two hours cannot show:** whether the database grows over days as history
  accumulates up to the seven-day retention. Here it did not grow at all after the first
  checkpoint; the 72-hour run, with the retention shortened as ADR-0014 §6.2 item 4 says, is
  what settles that.
- Until the first checkpoint, the database file itself is one 4 KiB page and all state is
  in the write-ahead log. That is ordinary for this journal mode; it matters to anything
  that copies the database file alone (a backup or a support tool must take the family, or
  go through SQLite).

**The first rehearsal's leftover-process result is unreliable.** `rehearsal1` and the smoke
runs before it ran without an init process in the container, so a runtime that exited after
a stop or a kill could stay as a zombie, and a zombie could also have hidden a real leftover.
Nothing about leftover processes may be concluded from them. `laneS-v2` and every later run
use `--init`.

**Is the write-ahead log a backup hazard? Checked, and no defect found** (2026-11-22, the
lifecycle journey's `--kill-before-update` variant, `tests/native/m08/lifecycle/README.md`).
The migration backup is made with `VACUUM INTO` through an open connection, not by copying
the file: with the main file at 4,096 bytes, the destination only in a 1.46 MB write-ahead
log, and the runtime ended by `SIGKILL`, the backup the update made was 532,480 bytes,
passed its integrity check at schema 8, and held 7 rows naming the destination.

Two earlier smoke runs failed on harness defects, not on the product: the lane read a
pseudo-terminal transcript as one JSON document, and it identified processes through
`/proc/<pid>/exe`, which is unreadable for `ssh-agent` and for the non-dumpable runtime, so
an agent it believed stopped was still running.

## The A34 benchmark harness (W2-3)

Run the slow Secret Service probe alone before the benchmark, soak and fuzz runs.
For the candidate use the staged Linux x86-64 release archive. Linux arm64 on the Mac
is a rehearsal only. Use fresh IDs and the same stage for both commands.

```bash
bash tools/benchmarks/m08/run-secret-service-probe.sh --stage "$stage" --id "$id" --mode slow --delay-ms 50
bash tools/benchmarks/m08/run-bench.sh --stage "$stage" --id "$id" --slow-store "target/m08-probe/$id"
```

The first command writes `target/m08-probe/<id>/`. The second runs the remaining
benchmarks of spec §15.1 (network none, 2 CPUs, 2 GiB), one capped container at a time,
and writes `target/m08-bench/<id>/` (never committed).
The stage must include `BUILD-RECORD.json` and its recorded Linux executable. The runner
checks the digest before starting the container. After the container exits, `analyze.py`
writes `evidence.json` against `tests/evidence/record.schema.json`. It records the build,
platform, ADR-0014 §6.1 budgets, measurements, and the verdict for each metric. Re-run
`python3 -I tools/benchmarks/m08/analyze.py --benchmark <run-dir>` to regenerate the record.
An incomplete or failing benchmark exits 1.

**The key-handling budget.** The row of record measures "key handling while the runtime's issuer child reloads its CA from a slow Secret Service (50 ms per bus request)".
The scope ruling states that "signing latency from a slow agent has no product path: the runtime never waits on an adopted agent (ADR-0014 §6.1 as ruled; m08-w3-plan W3-6)".

`--slow-store DIR` copies the probe's `slow-store.json`, `run.json` and `end.json` into
`<run-dir>/slow-store/`. The analyzer uses `slow-store/slow-store.json` only when the
probe exited 0 and its executable digest and architecture match the benchmark and build.
The combined record keeps the fast and quiet rows from `bench/bench.json` and puts the
probe under `observed_result.measurements.slow_store`. Its `key_to_frame_slow_store`
row supplies `observed_result.checks.key_to_frame` (200 samples, zero errors, P95 ≤ 100 ms).

The probe times three real-bus unlocks before restarting behind the relay. The baseline is
the median of successful timings, including process start and the pseudo-terminal. The
baseline and the samples' background unlocks are timed by the same helper
(`slow-store-keys.py`'s `timed_unlock`) on one monotonic clock, `time.perf_counter`; the
row's `control.clock` names it, and the analyzer requires it (C6R-03).
`agent-delay.py --bus` logs connections and complete D-Bus method calls in `bus.requests`
without payloads. Only calls count. The row's `control` brackets the measured keys after
warm-up and before the background thread joins. It records `requests_before`,
`requests_after`, `requests_delta`, `successful_unlocks`, `successful_unlock_ms`,
`baseline_samples_ms`, `baseline_ms`, `delay_ms` and `clock`. The full-loop `background_unlocks`
summary includes warm-up and teardown and is informational.

Both collector and analyzer require a positive counter delta, at least one successful
unlock completed during the samples and at least one of those latencies ≥ 10× the
same run's positive baseline. A missing probe, a different delay, a false `slow_provider`
or insufficient proof leaves the row `unmeasured`.

The benchmark sets up 100 loopback fixture destinations, applies the projection and creates a profile `bench`, a
standing personal policy for it (`heimdall access allow --profile bench`, one attended `yes` on
a pty), and a trusted fixture project for the informational hook row. The host's model, CPU,
memory, OS build and power source are recorded, and its load is sampled every 30 s.

Run `bash tools/benchmarks/m08/run-bench.sh --host-facts` to print just the host facts
without staging an archive or starting Docker. Linux reports the distribution and kernel.
On WSL the collector also queries the Windows build and hardware model through interop,
with a five-second timeout per command. Unavailable facts read `unknown`. The collector
omits host and account names.

| Metric | Definition (ruled 2026-11-23 where marked) |
|---|---|
| `inspect_warm` | `inspect destinations` on one open control session, after 20 warm-up requests (spec "warm status or inspect"; process start excluded) |
| `inspect_session` | the same on a new session each time (connect, hello, request) |
| `ensure_warm` | **the spec "warm already-authorized ensure"** (ruled): one open session, the profile the standing personal policy covers, a new request ID each time, after 20 warm-up requests |
| `ensure_replay` | informational: the approved request ID replayed (answered from its record) |
| `activate_covered` | informational: `heimdall activate --hook --cwd <trusted project>` end to end, including process start |
| `cli_status`, `cli_inspect` | informational: the CLI end to end, including process start |
| `tui_first_useful_frame` | **the spec row** (ruled): spawn of `heimdall tui` on a 120x40 pty to the first screen showing the catalog counts (`<N> destinations ·`, previously `<N> destinations,`) |
| `tui_first_runtime_frame` | informational: spawn to the first screen showing "lists read" (previously "listings read") |
| `key_to_frame_slow_store` | **the budget row** in the separate probe. In one TUI, time alternating view keys (`2`, `1`) to the last byte before 20 ms of quiet. The selected title (`[2 Destinations]` or `[1 Overview]`) must be absent before the key and visible within 2 s. An already-visible title or a missing effect counts in `errors` and `missed` (M08-W2-R07, M08-W2-RC04). Background `issuer unlock` calls reload the CA through the delayed bus |
| `key_to_frame` | informational in `bench.json`. Same timing under fast concurrent operations. Policy-covered ensures on a second session for profile `slow` do not contact the provider |
| `key_to_frame_quiet` | the same with no background work, for comparison |
| `idle` | after a settle (600 s), three 300 s windows: the runtime's CPU time as a share of one core, and its RSS. **The runtime process alone**, as the spec's rows say ("Idle runtime CPU \| < 0.5% of one logical core over a five-minute idle sample"; "Idle runtime memory \| Target ≤ 150 MiB RSS/working set; report platform measurement method", spec §15.1): its children at each window's end are named in the record (`children_not_measured`), not measured |
| `idle_polling` | over the same idle windows only (after the settle): the connections the fixture sshd accepted (`Connection from` in its LogLevel VERBOSE log) and, for **every adopted agent**, the connections and requests its proxy relayed (`agent-delay.py`'s request log): `agent.sock` (0 ms proxy in front of the primary agent; `hmb000`..`hmb099`, profile `bench`) and `slow.sock` (the `BG_DELAY_MS` proxy; `hmbslow`, profile `slow`) (review M09 RC-02), written as `idle.unrequested_polls = {"sshd": n, "agent_proxy_agent": m, "agent_proxy_slow": k}` with the proxied sockets under `idle.agent_proxies` (spec §15.1 "no unrequested active credential/network probe"). Then the **positive control** (ruled 2026-12-01): one requested ssh login (`ssh hmb000 true`) and one requested signature through each proxy (`ssh-keygen -Y sign` with that agent's key), each counter's `exit`, `delta` and `connections_delta` recorded under `idle.positive_control`. `analyze.py` passes the row only when every count is 0, both agents are recorded as proxied, **and** every control exited 0 with positive `delta` and `connections_delta`: a counter that did not move on its control may be blind, so the row is `unmeasured`, never `pass`. The decoy agent is not adopted and holds no key; it is not monitored. C3's run (before this change) monitored only `slow.sock` |

The TUI and key rows read a reconstructed screen (`Screen` in `bench.py`: cursor position and forward,
erase, CR, LF, text), never raw bytes: the TUI redraws only changed cells and moves the cursor
over the rest, so a raw byte search misses whole words (`lists\x1b[3;30Hread`).

Every latency metric has at least 200 samples (a floor) except the two informational CLI rows,
`cli_status` and `cli_inspect`, which take 50. Each reports P50 and P95. A run on any
build but the candidate's is a rehearsal and is labelled with its executable's digest.

**The proxies relay only to fixture agents.** Each `agent-delay.py` upstream is a plain
`ssh-agent` the run starts inside the container, holding a key generated for that run.
Before starting each proxy, `bench-world.sh` checks that the agent at the upstream holds exactly
the key generated for it. The proxy itself refuses an upstream that, with every link
resolved, is not a socket of the calling account inside the directory named on its command line
(the run's scratch directory; `agent-delay.py self-test` shows it refusing another directory's
socket, a link out, a climb out, a sibling with the same prefix, a file and a missing path).
`bench-world.sh` refuses outside a container and with any `HEIMDALL_TEST_*` variable set, as
`lane.sh` does. The container boundary and `--network none` also keep the owner's agent
unreachable.

