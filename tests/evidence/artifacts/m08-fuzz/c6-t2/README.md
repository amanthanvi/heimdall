# The fuzz campaign for T2 `89ac7ffc`, run at H `fda98c54` on the NucBox (F, B8; 2026-12-17)

The record is `tests/evidence/m08-fuzz-campaign.json`, with status `in_progress` as drafted. Whether it can be `verified`
is open for the orchestrator (see the end of this file). Its `build_commit` is T2. Its per-platform run commit is H
`fda98c542fd9f84605ab4719f8b5d3903bb559bf` (`fuzz-run.txt` line 4; ruling 94).

- **The three targets the T2 changes reach had full campaigns from seeds** (PLAN-C6 B8, rulings 79 and 81):
  - `registry_hm1` and `registry_script` met ADR-0014 §2.3's stopping rule at 9,000 s counted;
  - `sshconf_eval` reached the 8 CPU-hour ceiling (28,800 s counted) still gaining coverage (last run 1600 → 1603). This
    is a residual under §2.3 item 5 and the worksheet's post-1.0 obligation 13, not a finding.
- **The other 21 targets each had one 30 CPU-minute campaign from seeds.** This is the fallback for the corpus replay:
  C5's corpora were removed with the NucBox volume at the 2026-12-09 cleanup.
- **0 findings, and 0 artifacts on all 24 targets** (`artifacts-count.txt`). All 38 run lines exited 0 (`results.txt`).

These files come from the bundle `fuzz-c6t2/`, which returned through the devbox. The orchestrator checked its
`SHA256SUMS` on the Mac (38 OK) and scanned it clean. `evid.sh`, `evid-c6.sh`, `evid-c6.sha256-and-diff.txt` and
`copyout-attempt-1/` come from the NucBox records bundle (117 OK). All bytes are as filed.

Not comparable with C3's arm64 campaign on the Mac.

## The run commit and T2

From T2 to H (`89ac7ffc..fda98c54`, one commit), the only changed path is `tools/benchmarks/m08/Dockerfile.secret-service`
(the probe image's dbus pins). It is not on release_payload check A's list and is outside `fuzz/`. So the fuzz build's
inputs are the same at T2 and H.

## What ran

All times are UTC. Every lstart below is the distro's local clock, PST (UTC−8), as `fuzz-run.txt` line 3 states; UTC
follows in brackets.

- **Where:** the NucBox's WSL2 Docker (x86_64, 13th Gen Intel Core i9-13900HK; Ubuntu 26.04.1 LTS). The host facts are in
  `../../m08/bench-c6-89ac7ffc/host-facts.txt`.
- **Setup:** `HM_FUZZ_VOLUME=hm-m08-fuzz-c6t2 bash fuzz/run-campaign.sh setup`, 07:29:37Z–07:47:49Z, exit 0, built 24 of
  24. `build-id show` exited 0 and `fuzz/check-lock.sh` exited 0.
  - The build is `c527f0ece3d2f478` (`build-id`). The fuzz lock sha256 is
    `f37e340be930d0e93a81b001c94981f24fe772bf725ce6518b6607460846a8fe` (`fuzz-lock.sha256`, and `report.txt`'s last two lines).
  - The fuzz image is `sha256:45b50376c03d24119174b5e29f43a20f6823b4c9b0304f0632846992930eb951`
    (`objects-fuzz-lines.txt`).
- **The volume:** `hm-m08-fuzz-c6t2`, fresh. Every target started from its seeds (`corpus-meta.txt`: `origin=seed` for
  all 24; the phase logs: "no corpus of this build; it starts from the seeds").
- **Phase 1:** `HM_FUZZ_VOLUME=hm-m08-fuzz-c6t2 HM_FUZZ_CPUS=3 setsid nohup … nice -n 10 bash fuzz/run-campaign.sh
  campaign sshconf_eval registry_script registry_hm1`.
  - The wrapper pid 521205 and the campaign pid 521211 have lstart `Wed Dec 16 23:48:24 2026` [2026-12-17T07:48:24Z].
  - Schedule 7200:1800:28800 (`fuzz-campaign-phase1.log` line 2). That line also lists ASan `quarantine_size_mb=0` for
    remote_join, which ran in phase 2. Phase 2's log prints no ASan setting, so the bundle does not show the option for
    remote_join's run. Its closing extract shows a clean `Done` with no OOM.
  - It ended `exit=0 end=2026-12-17T15:49:20Z` with "campaign end: registry_hm1=met registry_script=met
    sshconf_eval=ceiling".
- **The chain** (`helpers/fuzz-chain.sh`, sha256 `cd9edeb64db9a4424cbaf7be287aaabc75f27edaba8633b2332bd00fe7e61888`;
  ruling 97): pid 521676, lstart `Wed Dec 16 23:48:37 2026` [07:48:37Z]. It waited for phase 1's wrapper, then at
  15:49:42Z started phase 2 and its two guards, stopped the old soak guard by exact pid at 15:49:44Z, and finished
  (`chain.log`).
- **Phase 2:** `… bash fuzz/run-campaign.sh run 1800 <the 21 targets>`.
  - The wrapper pid 575544 and the campaign pid 575547 have lstart `Thu Dec 17 07:49:40 2026` [2026-12-17T15:49:40Z].
  - It ended `exit=0 end=2026-12-17T19:19:54Z` (`fuzz-campaign-phase2.log`).
- **The guards** (`guard.log`): the campaign guard v2, every 600 s, 71 samples. The volume read 5.277–5.418 GB, and DWM
  100–217 MB (the stop line is 600 MB on 2 consecutive readings). It never stopped the campaign. There were two instances:
  - phase 1: pid 521502, lstart `Wed Dec 16 23:48:25 2026` [07:48:25Z], exited on its own at 15:58:44Z;
  - phase 2: pid 575755, lstart `Thu Dec 17 07:49:41 2026` [15:49:41Z], exited on its own at 19:29:52Z.

  All guards ran through the keep-alive session's `WSL_INTEROP` (accepted, ruling 96). guard2.sh is `c98ea942…`, and
  guard-soak.sh is `19edb652…` (`fuzz-run.txt` line 14).
- **The soak guard's log:** `guard-soak.log` here is the copy-out's copy of 2026-12-18T07:43Z, a byte prefix. The full
  log is `../../m08/soak-c6-89ac7ffc/guard-soak.log`.
- **The soak** ran beside the campaign from 2026-12-17T07:29:29Z (rulings 36 and 43, as at C5).

## How the evidence was copied (rulings 110–112)

- **The copy-out of record** used C5's form. `evid.sh` (C5's, sha256 `fc17e4d4…`) was copied as `evid-c6.sh` (sha256
  `0db2c694…`). `evid-c6.sha256-and-diff.txt` gives both digests and the diff, which changes:
  - the paths;
  - the image (by ID) and the volume;
  - the container names (`hm-m08-fuzz-c6t2-evid-report` and `-evid-extract`);
  - the byte copies: the two phase logs, `chain.log` and `guard-soak.log` replace C5's single campaign log and its
    `fuzz-run.txt`.
- **The run, 2026-12-18T07:43:23Z–07:43:26Z** (the NucBox records' `evid-cmd.log`):
  - it extracted the `report)` script from the checkout's run-campaign.sh: 55 lines, sha256 `6592f04c…`, the same digest
    as C5's `report-case-text.sh`;
  - the report container (volume `:ro`) exited 0. `report.txt` is byte-identical to the last 26 lines of
    `fuzz-campaign-phase2.log`;
  - the extract container (`:ro`) exited 0.
- **`fuzz-run.txt`** was written by the NucBox agent after the run, from the phase records (2026-12-20T07:47:12Z).
- **Copy-out attempt 1, superseded** (ruling 111), is in `copyout-attempt-1/`, with its own `SHA256SUMS`:
  - it used a reconstructed helper, `fuzz-copyout-inner.sh` (sha256 `1c23c765…`, `README.txt`);
  - it ran 2026-12-18T07:39:33Z–07:39:42Z, exit 0;
  - it differs from the record set only in `corpus-digests.txt` field 7, the manifest formula.

## Files (sha256 from `SHA256SUMS`; the three scripts and the diff in `SHA256SUMS.extra`)

| File | What it is | sha256 |
|---|---|---|
| `report.txt` | one line per target: exit, end, secs, build, counted s, cov/ft/corp, the last run's execs, its cov and ft, new units, findings and the stopping rule; then the lock and build lines | `3f67af61…` |
| `results.txt` | every run line, 38, each `exit 0` and ending `build=c527f0ece3d2f478` (the record's `artifact_digest`) | `88640804…` |
| `fuzz-campaign-phase1.log`, `fuzz-campaign-phase2.log` | each phase's log: each run, each decision, `campaign end`, and the closing report | `85a40468…`, `245088e1…` |
| `chain.log` | the chain's log | `2ee87de3…` |
| `build-id`, `fuzz-lock.sha256` | the build identity and the fuzz lock digest | `d8b89728…`, `2284d6fc…` |
| `artifacts-count.txt` | files in each target's artifact directory: 0 for all 24 | `6349be5a…` |
| `corpus-meta.txt` | each corpus's build and origin (`seed`) | `e0889d62…` |
| `corpus-digests.txt` | each target's whole corpus directory: files, bytes, manifest digest (C5's formula) | `463e6ba4…` |
| `<target>.closing-extract.txt` (24) | from the target's last run's log: `INITED`, the last coverage lines, `DONE`, `Done` and libFuzzer's final statistics | in `SHA256SUMS` |
| `fuzz-run.txt` | the commands, PIDs, lstarts and ends; the chain and guard versions | `74011ca2…` |
| `guard.log` | both campaign guard instances | `9ad643e9…` |
| `guard-soak.log` | the soak guard's log up to 2026-12-18T07:43Z (a prefix) | `5b939e7a…` |
| `objects-fuzz-lines.txt` | the Docker objects the setup, the campaign and the copy-outs created | `d2dcadb0…` |
| `copyout-attempt-1/SHA256SUMS` | the superseded attempt's own index | `f6073ae5…` |
| `evid.sh`, `evid-c6.sh`, `evid-c6.sha256-and-diff.txt` | C5's copy-out driver, the C6 copy, and the digests and diff | `fc17e4d4…`, `0db2c694…`, `a39503a8…` |

## Result per target (from `report.txt`; runs counted in `results.txt`; INITED → DONE from each closing extract)

| Target | Counted s | Runs | The last run (closing extract) | Closing (report.txt) | Result |
|---|---|---|---|---|---|
| sshconf_eval | 28,800 | 13 | INITED cov 1600 → DONE cov 1603 (ft 6668 → 6680) | cov 1603 ft 6680 corp 1146/412Kb | **ceiling** (residual) |
| registry_script | 9,000 | 2 | INITED cov 416 → DONE cov 416 (ft 1276 → 1277) | cov 416 ft 1277 corp 481/98Kb | met |
| registry_hm1 | 9,000 | 2 | INITED cov 554 → DONE cov 554 (ft 1423 → 1436) | cov 554 ft 1436 corp 506/100Kb | met |
| sshconf_parse | 1,800 | 1 | INITED cov 152 → DONE cov 432 (ft 239 → 2929) | cov 432 ft 2929 corp 1025/467Kb | 30 CPU-min from seeds |
| gitedit_scan | 1,800 | 1 | INITED cov 269 → DONE cov 754 (ft 270 → 4510) | cov 754 ft 4510 corp 1590/1726Kb | 30 CPU-min from seeds |
| agent_reply | 1,800 | 1 | INITED cov 27 → DONE cov 960 (ft 28 → 2337) | cov 960 ft 2337 corp 308/32Kb | 30 CPU-min from seeds |
| control_frame | 1,800 | 1 | INITED cov 333 → DONE cov 2742 (ft 334 → 9531) | cov 2742 ft 9531 corp 2718/146Kb | 30 CPU-min from seeds |
| signing_request | 1,800 | 1 | INITED cov 28 → DONE cov 96 (ft 29 → 97) | cov 96 ft 97 corp 21/228b | 30 CPU-min from seeds |
| userauth_request | 1,800 | 1 | INITED cov 43 → DONE cov 568 (ft 44 → 700) | cov 568 ft 700 corp 181/10066b | 30 CPU-min from seeds |
| project_manifest | 1,800 | 1 | INITED cov 1120 → DONE cov 5240 (ft 1121 → 27516) | cov 5240 ft 27516 corp 7391/3749Kb | 30 CPU-min from seeds |
| runtime_config | 1,800 | 1 | INITED cov 842 → DONE cov 5307 (ft 843 → 25214) | cov 5307 ft 25214 corp 6783/3743Kb | 30 CPU-min from seeds |
| frame_codec | 1,800 | 1 | INITED cov 36 → DONE cov 98 (ft 37 → 417) | cov 98 ft 417 corp 81/7794b | 30 CPU-min from seeds |
| registry_line | 1,800 | 1 | INITED cov 44 → DONE cov 115 (ft 45 → 721) | cov 115 ft 721 corp 274/132Kb | 30 CPU-min from seeds |
| issuer_protocol | 1,800 | 1 | INITED cov 88 → DONE cov 2690 (ft 89 → 9950) | cov 2690 ft 9950 corp 2814/918Kb | 30 CPU-min from seeds |
| issuer_backup | 1,800 | 1 | INITED cov 87 → DONE cov 4642 (ft 88 → 11904) | cov 4642 ft 11904 corp 5100/1795Kb | 30 CPU-min from seeds |
| known_hosts_match | 1,800 | 1 | INITED cov 50 → DONE cov 139 (ft 51 → 704) | cov 139 ft 704 corp 259/50Kb | 30 CPU-min from seeds |
| runtime_instance | 1,800 | 1 | INITED cov 46 → DONE cov 1852 (ft 47 → 5266) | cov 1852 ft 5266 corp 2146/431Kb | 30 CPU-min from seeds |
| remote_bridge | 1,800 | 1 | INITED cov 2558 → DONE cov 4294 (ft 3290 → 10202) | cov 4294 ft 10202 corp 1755/295Kb | 30 CPU-min from seeds |
| remote_join | 1,800 | 1 | INITED cov 803 → DONE cov 7973 (ft 881 → 23495) | cov 7973 ft 23495 corp 6771/13233Kb | 30 CPU-min from seeds |
| sshd_policy | 1,800 | 1 | INITED cov 376 → DONE cov 722 (ft 431 → 2705) | cov 722 ft 2705 corp 860/278Kb | 30 CPU-min from seeds |
| route_preident | 1,800 | 1 | INITED cov 61 → DONE cov 68 (ft 89 → 267) | cov 68 ft 267 corp 93/62Kb | 30 CPU-min from seeds |
| iroh_policy | 1,800 | 1 | INITED cov 323 → DONE cov 801 (ft 403 → 3453) | cov 801 ft 3453 corp 1265/6354Kb | 30 CPU-min from seeds |
| page_select | 1,800 | 1 | INITED cov 423 → DONE cov 1855 (ft 614 → 6835) | cov 1855 ft 6835 corp 2382/453Kb | 30 CPU-min from seeds |
| route_ssh_g | 1,800 | 1 | INITED cov 316 → DONE cov 585 (ft 331 → 2156) | cov 585 ft 2156 corp 817/1112Kb | 30 CPU-min from seeds |

`report.txt` prints "stopping rule: not met" for each of the 21 short targets, as it does for any target under 7,200 s.
Each gained coverage over its run (INITED → DONE above). That is expected for a 30-minute run from seeds; it is not a finding.

**Reachability per target** is PLAN-C6 B8's rule (rulings 79 and 81), recomputed for 9d4f5058 -> T2 by the lead
(ruling 115) and given per target in the record's `observed_result.reachability`:
- `sshconf_eval` is reached through `heimdall_sshconf::include` (75bf504f's parse cache);
- `registry_script` and `registry_hm1` are reached by A2 (`script.rs` and `hm1.rs`);
- the other changed library files (crates/app, store, runtime, localenv, ipc's unix.rs, domain's claims.rs, adapters,
  the binary crate) reach none of the 21 other targets;
- `fuzz/Cargo.lock` (serde_json 1.0.154 -> 1.0.157 and the version bump) reaches all 24, which is why the 21 ran.

The trace's depth is module imports plus the first call layer of each changed module, not a whole-program call
graph; it is the lead's trace with the orchestrator's read-only spot-check, not an independent review.

**Status: `verified`** (ruling 115, in C5's form). Every target met C6's exit condition: registry_hm1 and
registry_script met the stopping rule at 9000 s; sshconf_eval reached the 28,800 s ceiling from seeds, a residual under
worksheet obligation 13 as C5's seven were; the 21 others each ran 1800 s from seeds under ruling 87's no-corpus case
(no copy of the C5 corpora existed), exit 0, 0 crashes, 0 artifacts. Rulings 79/81, 87, 109-112 and 115.

**History.** The C5 campaign (`../c5-h4/`, build `113c034dd6955c40`) is superseded by this campaign (ruling 44: one
commit per platform).
