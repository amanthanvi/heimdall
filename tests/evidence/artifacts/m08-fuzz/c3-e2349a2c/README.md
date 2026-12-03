# The fuzz campaign at the candidate C3 `e2349a2c` (2026-12-01 to 12-02)

All 24 targets from zero on C3's build (fuzz build `6ecb0473ed8eca49`; `build-id` holds the full line), through the ruled
scratch harness copy and one 2-CPU container. The setup (the relock and pins, lock `f370fe20…`, the harness copy
`run-campaign.sh` sha256 `6eb21704…` and its diff, the image `sha256:404db6bb61bcecd70bdb989ba8ff5e5e95698598e4efcbd3572d4affc88ab0a5`,
attempts 1 to 6, the smoke run and the launch incident) is in `../setup-c3-e2349a2c/` and is not repeated here. The record is
`tests/evidence/m08-fuzz-campaign.json`.

This directory is a separate subdirectory, not an update of the `<target>.closing-extract.txt` files one level up: those
are the W1/W2 campaign's on build `13453c69d123f948` (supplementary, pre-candidate), and neither `m08-evidence.py` nor any
validator reads the extracts by path (the fuzz record is linked from A29 and the exit record by its JSON path only).

## Rounds (the driver `drive.sh`, its log `progress.txt`)

| Round | Window (UTC) | Run | Targets | Exit |
|---|---|---|---|---|
| r1 | 2026-12-01T04:54:14Z to 22:54:44Z | 5400 s | all 24 | 0 |
| r2 | 22:54:44Z to 2026-12-02T04:55:28Z | 1800 s | all 24 | 0 |
| r3 | 04:55:28Z to 09:25:53Z | 1800 s | 18 (not meeting the rule after r2) | 0 |
| r4 | 09:25:53Z to 13:27:31Z | 1800 s | 15 | 0 |
| r5 | 13:27:31Z to 16:58:02Z | 1800 s | 14 | 1 |

In r5 the guard saw a new artifact (`FINDING: artifacts 0 -> 1`, 16:00:41Z); the round finished and the driver logged
"FINDING in round r5: stop and report" and exited 1 (drive.sh's documented behaviour; the orchestrator's ruling of
2026-12-02, recorded as is). `driver.out` was empty (not copied). The first, aborted driver (04:53:51Z to 04:54:14Z, the
orphaned container `angry_euclid`; `../setup-c3-e2349a2c/campaign-launch-incident.txt`) wrote no results line.

## Files

| File | What it is | Source |
|---|---|---|
| `round-r1.log` … `round-r5.log` | `run-campaign.sh report` after each round: one line per target (exit, end time, requested secs, build, counted s, cov/ft/corp, execs of its last run, last run cov a -> b, findings, stopping rule), then the fuzz lock digest and the build line | the driver's, byte-identical (no home path, no account or host name in them) |
| `progress.txt`, `drive.sh` | the driver's log and the driver | byte-identical (`drive.sh` names `$HOME`, not a path) |
| `guard.ndjson`, `guard-summary.txt` | the driver's 30 s samples (4,251, VM MemAvailable and the fuzz container's name) and their summary (min 7,372,984 KiB at 2026-12-01T12:22:16Z) | byte-identical; the summary computed from it |
| `results.txt` | the volume's `out/results.txt`: every run line, 96 (the smoke run, then 24 + 24 + 18 + 15 + 14) | byte-identical to the volume's (sha256 `09ed8d5f…`) |
| `corpus-digests.txt` | each target's corpus at the end: files, bytes and a manifest digest | the lead's host copy, sha256 `99596e48…` |
| `build-id` | the build identity line | the volume's `out/build-id`, read-only (sha256 `a997cf1c…`) |
| `<target>.closing-extract.txt` | from the target's log of its closing (last) run: the `INITED` line, the last three coverage lines, `Done` and libFuzzer's final statistics (the W1/W2 format) | the volume's `out/<target>.log`, read-only, `grep -a` |
| `remote_join.closing-extract.txt` | the r5 run hit the RSS limit during corpus load (no `INITED` line): libFuzzer's corpus, OOM, heap and statistics lines, `/vol` shown as `<volume>`; the allocation stacks left out | `out/remote_join.log` (= the host copy `r5-remote_join.log`, sha256 `358ced18…`, 9,570 bytes) |
| `targets.tsv` | per target: the result under ADR-0014 §2.3 and the RC-03 ruling, counted seconds, the runs, total execs, cov/ft per round, the last run's cov gain, findings per round | computed from the round logs |

`frame_codec`'s total execs exclude its 60 s smoke run's (the round logs do not carry them); its counted 7,260 s include the
smoke run (same build; ruling 1).

The remote_join input and its closure note are one level up, beside F1's: `../oom-a234859c4a10a344f9972d9519d91235f1f8e0f4`
and `../remote_join-c3-closure.txt`.

## Result (ADR-0014 §2.3; the orchestrator's ruling RC-03 / A36-02)

The ruling withdraws the 2026-12-02 rulings that stopped the campaign after r5 with no extension and set the record
`verified`: ADR-0014 §2.3's ceiling is 8 CPU-hours per target per candidate, and the ceiling is not a waiver. The record
(`tests/evidence/m08-fuzz-campaign.json`) is `in_progress`.

- **The stopping rule** as documented in `run-campaign.sh`: at least 7,200 s counted, a last run of at least 1,800 s with no
  cov gained, and no finding; judged on cov only. `frame_codec`'s 60 s smoke run counts (same build).
- **Met (11), `verified`:** registry_hm1, frame_codec, registry_line, known_hosts_match, registry_script, route_preident,
  signing_request, runtime_instance, page_select, sshconf_parse, iroh_policy.
- **Not met (12), `in_progress`:** gitedit_scan, agent_reply, control_frame, userauth_request, project_manifest,
  runtime_config, sshconf_eval, issuer_protocol, issuer_backup, remote_bridge, sshd_policy, route_ssh_g (`targets.tsv`).
  Each stopped after r5 at 12,600 s counted, below the 8 CPU-hour ceiling, still gaining cov, with 0 findings in every
  round: stopped below ADR-0014's ceiling by the orchestrator's withdrawn ruling; continued at C5.
- **remote_join, `in_progress`:** not met (finding at r5 corpus load: OOM at the harness's 1024 MB RSS limit). The input
  alone runs in 2 ms at 56 MB, exit 0; the whole-corpus replay at the same limit OOMs at 24,892 units, live heap 42.3 MB,
  quarantine 240 MB, every symbolised site in libFuzzer; with quarantine off and `-malloc_limit_mb=64`: INITED, Done 25569
  runs, peak_rss_mb 115, exit 0 (`../remote_join-c3-closure.txt`). Residual: per-input transient peaks were not measured
  one by one. Finding closed as a harness RSS/ASan artifact, see remote_join-c3-closure.txt; rerun after the harness fix.
  Its input's promotion to the regression corpus (as F1 §4) is the worksheet's post-1.0 obligation 13.
- **Findings:** 0 for every other target in every round.
