# M08 fuzz campaign: extracts kept outside the Docker volume (review M08-W1-R08(d))

Copied read-only from the campaign volume `hm-m08-fuzz` on 2026-11-23, after the closing
pass, so the evidence survives `run-campaign.sh clean`. No corpus, no crash input and no
binary is kept here.

| File | What it is |
|---|---|
| `results.txt` | Every run's line as `run-campaign.sh` wrote it: target, exit code, end time (UTC), requested seconds. Runs before W2 do not record their build; from W2 each line ends with `build=<id>` (`fuzz/accounting.txt` says which earlier runs count); from W-RC1 (ruling 13) `corpus=<origin>` (`seed` or `kept-from:<build>`, the target's own corpus origin from its stamp `work/corpus-meta/<target>`, ruling 17) comes before it |
| `fuzz-lock.sha256` | The fuzz crate's `Cargo.lock` digest the campaign was built from |
| `artifacts-count.txt` | Files in each target's artifact (crash) directory: 0 for all 17 |
| `<target>.closing-extract.txt` | From the target's log of its closing run (1800 s): the `INITED` line (coverage when the corpus was loaded), the last three coverage lines, and libFuzzer's final statistics |

`control_frame` and `project_manifest` had no extract in the first copy: their logs were being
rewritten by the make-up run when it was taken.
- `project_manifest.closing-extract.txt` was added in W2.1 from that run's log (2026-11-23, ending
  14:56Z). It was copied read-only out of the volume on 2026-11-24 before the defect hunt rewrote it.
- `control_frame.closing-extract.txt` is **not raw lines**. The defect hunt's `control_frame` run
  (started 2026-11-24 09:17Z) rewrote that log before it was copied out. The file holds the
  `run-campaign.sh report` line for the round-2 run, saved on the host when it ended, and says so.

**Second copy (2026-11-24, after the defect hunt; review M08-W2-R05(f)).** Copied read-only out of
the volume after the hunt's last run ended (13:17Z):
- `results.txt`, `build-id`, `fuzz-lock.sha256` and `artifacts-count.txt` now hold every run line
  to that time (from W2, each ends with `build=`), the build identity `13453c69d123f948`, the lock
  digest and 0 artifacts on all 17 targets;
- `hunt-13453c69/`: the defect hunt on the merged build (every target 1800 s, two at a time,
  2026-11-24 08:47Z to 13:17Z). `report.txt` is the report after it; `<target>.extract.txt` are
  the closing extracts of those runs, in the format above. Every run exited 0, with no finding;
- `f1-closure.txt`: M08-W2-F1's closure checks. The corpus replay and the old artifact are
  libFuzzer's own lines (paths shown as `<volume>`). The 3600 s run's raw log was rewritten by
  the hunt, so its line is the saved report line.

`secs` in `results.txt` is the requested `-max_total_time`, in wall-clock seconds. Two
targets ran at a time in a container capped at 2 CPUs, so one wall-clock second of a target
is about one CPU-second; ADR-0014 §2.3's "CPU-hours" are counted that way.

**The C3 campaign's setup (2026-11-30 to 12-01, added at C4).** `setup-c3-e2349a2c/` records how the candidate's
campaign build was set up: the two harness defects a fresh volume showed (the stale fuzz lock; the apt packages only in
the toolchain step's `--rm` container), the relock and the 32 pins (lock `f370fe20`), the ruled scratch harness copy
(redacted, with both digests), the derived image, attempts 1 to 6, the smoke run and the launch incident. It is setup
only: the campaign's results go into `tests/evidence/m08-fuzz-campaign.json` from its own run.

**The C3 campaign (2026-12-01 to 12-02, added at C4).** `c3-e2349a2c/` holds the candidate's campaign on build
`6ecb0473ed8eca49`: the five round reports, the driver and its log, the memory guard and its summary, `results.txt`,
the corpus digests, the build identity, every target's closing extract and a per-target table (`targets.tsv`). It is a
subdirectory so the W1/W2 extracts above (build `13453c69d123f948`, supplementary and pre-candidate) are left as they
were. Its README gives each file's source and the ruled result: 11 targets met the stopping rule, 12 did not (rounds
exhausted after r5, 0 findings), and remote_join's r5 run hit the RSS limit at corpus load. Beside F1's:
- `oom-a234859c4a10a344f9972d9519d91235f1f8e0f4`: that unit, byte for byte (41,451 bytes, sha256
  `945cdb8c` in the closure). It is evidence, not a seed;
- `remote_join-c3-closure.txt`: its closure checks (the input alone, the whole-corpus replays), in `f1-closure.txt`'s
  shape, with the second replay unit's sha1 name (discarded with the container, not archived).
The record is `tests/evidence/m08-fuzz-campaign.json`.

**The campaign for T (2026-12-06 to 12-07, added at X).** `c5-h4/` holds the campaign of record for T `34bd8f06`. It ran
at its per-platform run commit (h4) `9d4f5058` on the NucBox's WSL2 Docker (x86_64), on build `113c034dd6955c40` (lock
`50a28453…`). Every target started from its seeds on a fresh volume `hm-m08-fuzz-c5h3`, with the default schedule
7200:1800:28800 and three targets at a time. The directory holds:
- `report.txt`, from the harness's `report)` script run with the volume read-only;
- `results.txt`, the campaign log, the guard log and the build identity;
- the corpus digests and every target's closing extract;
- the (h4) harness and the verbatim report script.

Its README gives each file's source and digest, and the ruled result: 17 targets met the stopping rule, and 7 reached
the 8 CPU-hour ceiling as residuals. There were 0 findings and 0 artifacts. The C3 campaign above is superseded by it.
The record is `tests/evidence/m08-fuzz-campaign.json`.

**The campaign for T2 (from 2026-12-17, added at C6's X).** `c6-t2/` holds the campaign of record for T2 `89ac7ffc`
on the NucBox's WSL2 Docker (x86_64), on a fresh volume `hm-m08-fuzz-c6t2`: full campaigns for `sshconf_eval`,
`registry_script` and `registry_hm1`, and a 30 CPU-minute campaign from seeds for the other 21 targets (C5's corpora no
longer exist). It ran at the run commit H `fda98c54` (T2..H changes no fuzz input), on build `c527f0ece3d2f478`
(lock `f37e340b…`), 2026-12-17T07:48:24Z to 19:19:54Z. `registry_hm1` and `registry_script` met the stopping rule at
9,000 s; `sshconf_eval` reached the 28,800 s ceiling as a residual (post-1.0 obligation 13); each of the 21 ran 1,800 s.
There were 0 findings and 0 artifacts on all 24 targets. Its README gives each file's source and digest. The C5 campaign
above is superseded by it. The record is `tests/evidence/m08-fuzz-campaign.json`.
