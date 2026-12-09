# The fuzz campaign for T `34bd8f06`, run at (h4) `9d4f5058` on the NucBox (2026-12-06 to 12-07)

The record is `tests/evidence/m08-fuzz-campaign.json`, with status `verified`. Its `build_commit` is T, and its
per-platform run commit is (h4) `9d4f5058fbfb3dfe7769ccf7b46dcb02f68308c4` (rulings 36, 42 and 44).

- **17 targets met ADR-0014 §2.3's stopping rule.**
- **7 reached the 8 CPU-hour ceiling** (28,800 s counted) without meeting it: control_frame, project_manifest,
  runtime_config, sshconf_eval, remote_bridge, remote_join and route_ssh_g. These are §2.3 residuals, not findings.
- **0 findings, and 0 artifacts on all 24 targets.**

Not comparable with C3's arm64 campaign on the Mac.

## The run commit and T

From (h4) to T (`9d4f5058..34bd8f06`, three commits: (h5) to (h7)), exactly one path on release_payload check A's list
changes: `crates/registry/src/keys_file.rs`.
- The change is 3 lines inside its `mod tests`, under `#[cfg(all(test, unix))]` (ruling 37).
- The fuzz targets do not compile test modules, so the fuzz build's inputs are the same at (h4) and T.
- The other 5 paths in the range are tests and fixtures, none of them on check A's list.

(h4) itself adds the one `fuzz/Cargo.lock` line the `--locked` fuzz build needs (ruling 36).

## What ran

- **Where:** the NucBox's WSL2 Docker (x86_64, Intel Core i9-13900HK; Ubuntu 26.04.1, docker.io 29.1.3 from the
  Ubuntu archive). The host facts are in `../../m08/bench-c5-34bd8f06/host-facts.txt`; the docker.io version is from the
  NucBox agent's report.
- **The command:** from the (h4) checkout, `HM_FUZZ_VOLUME=hm-m08-fuzz-c5h3 HM_FUZZ_CPUS=3 setsid nohup nice -n 10 bash
  fuzz/run-campaign.sh campaign`, started 2026-12-06T03:35:32Z (`fuzz-run.txt`).
- **The volume:** fresh. Every target started from its seeds (`corpus-meta.txt`).
- **The schedule:** the default 7200:1800:28800. `HM_FUZZ_MEMORY` was 5g (the default), with three targets at a time in
  one `--network none` container.
- **remote_join** ran with no ASan quarantine: the harness fix after C3's corpus-load OOM.
- **The build and lock:** build `113c034dd6955c40` (`build-id`); fuzz lock sha256
  `50a2845310c18b0cdc4a38b2c515fd717387ec55b3aed696356eee769eaae828`.
- **The harness:** the committed `fuzz/run-campaign.sh`, sha256 `3280560f…`, byte-identical to
  `git show 9d4f5058:fuzz/run-campaign.sh` (and to T's).
- **The end:** 2026-12-07T23:06:51Z (`campaign end` in `fuzz-campaign.log`). All 164 runs exited 0. The campaign's exit
  code was not captured; it is inferred to be 0, because no target was stopped and every run line logged exit 0.
- **The guard:** `guard.log`, every 600 s. The volume reached at most 6.491 GB, and DWM read 120–214 MiB (the stop line
  is 600 MiB). It never stopped the campaign.
- **The soak** ran beside the campaign from 2026-12-06T07:17:01Z.

## How the evidence was copied

run-campaign.sh's own `report` mode mounts the volume read-write, which the read-only brief forbade. So:
- **The report:** the `report)` case's container script was copied verbatim from the (h4) run-campaign.sh into
  `report-case-text.sh`: 55 lines, run-campaign.sh lines 467–521, sha256 `6592f04c…`. It ran in its own container,
  `hm-m08-fuzz-c5h3-evid-report`, at 2026-12-07T23:29:02Z, with the volume mounted `:ro`, exit 0. Its output,
  `report.txt`, is byte-identical to the last 26 lines of `fuzz-campaign.log` (the campaign's own closing report).
- **Everything else:** `hm-m08-fuzz-c5h3-evid-extract` (23:29:03Z to 23:29:47Z), also with the volume `:ro`, exit 0.
- **Both containers** ran `--rm --network none --cpus 1` under nice.
- **objects-fuzz-lines.txt** was re-copied after the agent corrected two dates in the NucBox objects list.

## Files (sha256 from `SHA256SUMS`; the two scripts in `SHA256SUMS.extra`)

| File | What it is | Source | sha256 |
|---|---|---|---|
| `report.txt` | one line per target: exit, end, secs, build, counted s, cov/ft/corp, the last run's execs, the last run's cov and ft, new units, findings and the stopping rule; then the lock and build lines | the evid-report container (above) | `a3ede6af…` |
| `results.txt` | every run line, 164, each `exit 0` and ending `build=113c034dd6955c40` (the record's `artifact_digest`) | the volume's `out/results.txt`, read-only | `797a2192…` |
| `fuzz-campaign.log` | the campaign's log: each run, each decision (`stopping rule met`, `ceiling`), `campaign end`, and the closing report | the NucBox host log | `28a43869…` |
| `build-id`, `fuzz-lock.sha256` | the build identity and the fuzz lock digest | the volume, read-only | `e81ef102…`, `40aedda5…` |
| `artifacts-count.txt` | files in each target's artifact directory: 0 for all 24 | the volume, read-only | `6349be5a…` |
| `corpus-meta.txt` | each corpus's build and origin (`seed`) | the volume, read-only | `989bbcdc…` |
| `corpus-digests.txt` | each target's whole corpus directory: files, bytes, manifest digest. These counts exceed libFuzzer's in-memory `corp:` | the volume, read-only | `ec97c987…` |
| `<target>.closing-extract.txt` (24) | from the target's last run's log: `INITED`, the last coverage lines, `Done` and libFuzzer's final statistics | the volume's `out/<target>.log`, read-only | in `SHA256SUMS` |
| `fuzz-run.txt` | the campaign's command, PID and start; the guard versions | the NucBox agent | `0ed2c053…` |
| `guard.log` | the guard's samples | the NucBox host log | `d211cc63…` |
| `objects-fuzz-lines.txt` | the Docker objects the fuzz setup, the campaign and the copy-out created | the NucBox objects list | `5317b896…` |
| `run-campaign.sh`, `report-case-text.sh` | the (h4) harness and the verbatim `report)` script | `git show 9d4f5058:fuzz/run-campaign.sh` | `3280560f…`, `6592f04c…` |

**remote_join's closing run loaded cleanly** (`remote_join.closing-extract.txt`): INITED at cov 9967 (corp 7926/33Mb,
rss 134Mb), Done 15,896,253 runs in 1,801 s, peak_rss_mb 173, no OOM.

## Result per target (from `report.txt`; runs counted in `results.txt`)

| Target | Counted s | Runs | Closing (cov, ft, corp; last run cov) | Result |
|---|---|---|---|---|
| sshconf_parse | 16,200 | 6 | cov 457 ft 3151 corp 1035/685Kb; 457 -> 457 | met |
| gitedit_scan | 25,200 | 11 | cov 962 ft 6112 corp 1945/4564Kb; 962 -> 962 | met |
| agent_reply | 14,400 | 5 | cov 1211 ft 3173 corp 357/60Kb; 1211 -> 1211 | met |
| control_frame | 28,800 | 13 | cov 3275 ft 11823 corp 2429/203Kb; 3261 -> 3275 | **ceiling** (residual) |
| signing_request | 10,800 | 3 | cov 96 ft 97 corp 19/199b; 96 -> 96 | met |
| userauth_request | 16,200 | 6 | cov 735 ft 902 corp 196/10918b; 735 -> 735 | met |
| registry_hm1 | 9,000 | 2 | cov 537 ft 1321 corp 453/53Kb; 537 -> 537 | met |
| project_manifest | 28,800 | 13 | cov 5710 ft 31405 corp 7435/10175Kb; 5709 -> 5710 | **ceiling** (residual) |
| runtime_config | 28,800 | 13 | cov 6434 ft 30623 corp 7315/10208Kb; 6417 -> 6434 | **ceiling** (residual) |
| sshconf_eval | 28,800 | 13 | cov 1595 ft 6667 corp 1139/404Kb; 1592 -> 1595 | **ceiling** (residual) |
| frame_codec | 10,800 | 3 | cov 98 ft 423 corp 81/9353b; 98 -> 98 | met |
| registry_line | 9,000 | 2 | cov 115 ft 722 corp 238/94Kb; 115 -> 115 | met |
| issuer_protocol | 23,400 | 10 | cov 3304 ft 11558 corp 2993/1185Kb; 3304 -> 3304 | met |
| issuer_backup | 19,800 | 8 | cov 4994 ft 13010 corp 5557/1254Kb; 4994 -> 4994 | met |
| known_hosts_match | 9,000 | 2 | cov 139 ft 704 corp 226/47Kb; 139 -> 139 | met |
| runtime_instance | 9,000 | 2 | cov 1853 ft 5281 corp 1905/183Kb; 1853 -> 1853 | met |
| registry_script | 9,000 | 2 | cov 416 ft 1277 corp 476/98Kb; 416 -> 416 | met |
| remote_bridge | 28,800 | 13 | cov 5409 ft 15188 corp 1581/1332Kb; 5366 -> 5409 | **ceiling** (residual) |
| remote_join | 28,800 | 13 | cov 10158 ft 28774 corp 8003/35Mb; 9967 -> 10158 | **ceiling** (residual) |
| sshd_policy | 14,400 | 5 | cov 726 ft 2756 corp 762/182Kb; 726 -> 726 | met |
| route_preident | 9,000 | 2 | cov 68 ft 267 corp 73/36Kb; 68 -> 68 | met |
| iroh_policy | 9,000 | 2 | cov 784 ft 3413 corp 1022/5755Kb; 784 -> 784 | met |
| page_select | 9,000 | 2 | cov 1862 ft 6902 corp 2081/161Kb; 1862 -> 1862 | met |
| route_ssh_g | 28,800 | 13 | cov 593 ft 2241 corp 707/1151Kb; 589 -> 593 | **ceiling** (residual) |

**Status, under ADR-0014 §2.3.** Every target met the stopping rule or reached the ceiling, with no open finding. The C3
record's ruled wording (RC-03 / A36-02, restated in `d28337a7`) kept that record `in_progress` "until those 13 targets
meet the stopping rule or reach the ceiling". So the record is `verified`.

The 7 ceiling targets' curves are residuals: §2.3 item 5 leaves another round to the orchestrator. Continued fuzzing past
the ceiling is the candidate worksheet's post-1.0 obligation 13.

**History.** C3's campaign (`../c3-e2349a2c/`, build `6ecb0473ed8eca49`), its setup (`../setup-c3-e2349a2c/`) and
remote_join's C3 closure (`../remote_join-c3-closure.txt`) are superseded by this campaign (ruling 44: one commit per
platform).
