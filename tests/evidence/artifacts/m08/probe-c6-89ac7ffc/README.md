# A6's key_to_frame probe at T2 on the NucBox (P; ruling 95): the row of record

The record is `tests/evidence/m08-a34-benchmarks.json` (key_to_frame). The probe ran on a GMKtec NucBox K10 (WSL2
Docker, x86_64), alone and first (ruling 83), on T2's x86_64 archive `a14b9762…` (executable `46446163…`, equal to
`probe-c6-89ac7ffc/run.json`'s `binary_sha256`).

These files come from the bundle `probe-c6-89ac7ffc/`, which returned through the devbox. The orchestrator checked its
`SHA256SUMS` on the Mac (12 OK) and scanned it clean. `attempt1/` is copied from the NucBox records bundle
(`records/probe-attempt-1/`; `run-commit.txt` names it as `nucbox-records-c6/probe-attempt-1/`, but it is filed under `records/`, with identical bytes), whose `SHA256SUMS` was also checked. All bytes are as filed.

| Attempt | Commit | Result |
|---|---|---|
| 1 | T2 `89ac7ffc` | Started 2026-12-17T06:23:16Z (wrapper pid 496022), `exit=1` at 06:23:20Z. The secret-service image build failed at apt: "did not complete successfully: exit code: 100", on Debian's dbus security update. No measurement (`attempt1/README.txt`, `probe.exit`, `probe.log`). |
| 2 (of record) | H `fda98c54` (dbus pins 1.16.6-0+deb13u1; ruling 94) | `run-secret-service-probe.sh --mode slow --delay-ms 50`. The wrapper pid 497480 started at lstart `Wed Dec 16 22:46:03 2026`, the distro's local clock (PST, UTC−8), which is 2026-12-17T06:46:03Z (`quiet-check-probe.txt` line 17). The measurement ran 06:47:11Z–06:47:23Z (`slow-store.json`). `probe.exit`: `exit=0 end=2026-12-17T06:47:23Z`. |

## The result (`probe-c6-89ac7ffc/slow-store.json`, `key_to_frame_slow_store`)

| Value | Observed |
|---|---|
| slow_provider | true |
| clock | `time.perf_counter` |
| bus delay | 50 ms per request |
| requests_delta | 60 (142 → 202) |
| successful_unlocks | 2: 1802.27 ms and 1802.08 ms |
| baseline | 36.71 ms (samples 36.293, 37.565, 36.71) |
| max unlock ÷ baseline | 1802.27 ÷ 36.71 = 49.1× (the budget asks ≥ 10×) |
| key_to_frame | p50 0.55 ms, **p95 0.67 ms**, max 2.13 ms, min 0.48 ms; 200 samples, 0 missed, 0 errors (budget p95 ≤ 100 ms) |
| key_to_frame_quiet (comparison) | p50 0.57 ms, p95 0.71 ms, 200 samples, 0 errors |
| key_to_first_byte, slow store / quiet | p95 0.46 ms / 0.49 ms |
| background unlocks | 4, all succeeded, p50 1802.27 ms |

`facts.ndjson` holds the probe's setup facts: the session bus is present, `heimdall 1.0.0-rc.2`, the runtime is up,
issuer init exits 0, three fast-bus unlocks (36.293, 37.565 and 36.710 ms) and three slow-bus unlocks
(1802.540, 1803.875 and 1806.459 ms). Those six unlocks are the setup's own calls, separate from the two successful
unlocks during the samples.

## Image, quiet check and watch

- **Image:** `hm-m08-secret-service:1` `sha256:96c99f967a35d018041497621102dc0619e26e1fb9cf994d93407384489666e1`, amd64,
  created `2026-12-16T22:46:51.318311651-08:00`, which is 2026-12-17T06:46:51Z (`probe-c6-89ac7ffc/image.json`).
  `packages.txt` lists the image's packages.
- **The quiet check before P** (`quiet-check-probe.txt`, 06:35:10Z–06:45:15Z): `RESULT quiet avg_not_ours=1.1%
  max_1min=1.6%`. No hm-m08 container was running, and DWM was 217 MB.
- **The watch during P** (06:46:04Z–06:52:34Z): `RESULT UNMEASURED windows=0 unreadable=1 (counts as noisy; ruling 93)`.
  The load watch was UNMEASURED (noisy, ruling 93). The cause was a tool failure: the WSL launch session ended in the
  middle of a PowerShell interop call.
- **Attempt 1's watch** was also unmeasured (one unreadable window, 06:23:19Z). Its quiet check was `avg_not_ours=1.3%
  max_1min=2.6%` (`attempt1/quiet-check-probe-attempt1.txt`).

## Run commit

Run commit H. The drift from T2 to H is `tools/benchmarks/m08/Dockerfile.secret-service` only, which is not on check A's
list (`run-commit.txt`). The record's `environment.run_commit_drift` states it.

## Files (sha256 from `SHA256SUMS`, which lists every file but itself and this README)

| File | What it is | sha256 |
|---|---|---|
| `probe-c6-89ac7ffc/slow-store.json` | the probe's measurements (above) | `4af3c313…` |
| `probe-c6-89ac7ffc/run.json`, `end.json`, `image.json` | the container's facts (kernel 6.18.58.1-microsoft-standard-WSL2, x86_64, binary sha256); `{"exit":0}`; the image | `e3693079…`, `81052648…`, `b76df808…` |
| `probe-c6-89ac7ffc/facts.ndjson`, `probe.log`, `bus.requests`, `packages.txt` | the setup facts; the container's dbus log; the bus request log; the image's packages | `2163546e…`, `52f16a73…`, `acd30661…`, `9e6cf311…` |
| `probe.exit`, `probe.log` | the harness's exit and stdout line | `cc1b8094…`, `4e896a78…` |
| `quiet-check-probe.txt` | the quiet check and the watch (quiet-sample.sh `635549a9…`, ruling 93) | `c6f37c3f…` |
| `run-commit.txt` | the run commit, the drift and the binary under test | `c1c3e66c…` |
| `attempt1/README.txt`, `probe.exit`, `probe.log`, `quiet-check-probe-attempt1.txt` | attempt 1 (T2): the image build failure | `c5407169…`, `966f7741…`, `ff9eb953…`, `b5c3f762…` |
