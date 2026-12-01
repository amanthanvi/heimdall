# T's build records and reproducibility: the candidate C3 `e2349a2c`

T, the tested commit, is C3 `e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39` (version `1.0.0-rc.1`). This directory holds T's
build record for each release target. The candidate flow's **check B** reads them (`tools/packaging/README.md`, "The
candidate flow"): a regular file `tests/evidence/artifacts/<directory>/<target>.BUILD-RECORD.json` whose `commit` is T
and `target` is the target. Each is added once, by one commit that descends from T, and is never changed afterwards.
No archive, SBOM or executable is committed here; their digests are in the files below.

## The build records

| File | sha256 | Where it comes from | `outputs` |
|---|---|---|---|
| `aarch64-apple-darwin.BUILD-RECORD.json` | `bcbe00b11b3fca61d120feacc9b7e91e70e3ee71d521b6d11d275d4db04679e3` | the Mac's C3 build, `heimdall-1.0.0-rc.1-aarch64-apple-darwin.build-record.json`, renamed, byte-identical | `heimdall` `1b83b6c244374352a3306b9f73b996cd0c1e501fb2b778a2dd1eef9735c48642` |
| `aarch64-unknown-linux-gnu.BUILD-RECORD.json` | `b885dcff50f7ca114cc3deb670676bc1209631e63f48a8c207e8709e001a6241` | the Mac's C3 build (zig), renamed, byte-identical | `heimdall` `d23abc93d72261c45571856debad200affa39274de46504dc7002b96a55c6f4b` |
| `x86_64-unknown-linux-gnu.BUILD-RECORD.json` | `eec768b6863e76a1af123554c536e1bbe3cc17e40f577f4133c4da10bf917839` | the Mac's C3 build (zig), renamed, byte-identical | `heimdall` `e89e5a6837346e7b61884e9eb7789d1035066c39cf3358ff41dd8015a6c16e5f` |
| `x86_64-pc-windows-msvc.BUILD-RECORD.json` | `0ed26fb43aa9822dfa596e8bb54dd3bbfd873e392bfe9b760dbeb4f61c97ca61` | PC job 81, checkout `c1`, `heimdall-1.0.0-rc.1-x86_64-pc-windows-msvc.build-record.json`, renamed, byte-identical | `heimdall.exe` `fffea68c0f9f3b147fd4ed91457673ef3cd8c610c30ef1d56b60b81c1165d560`; `linux-x86_64/heimdall` `e89e5a68…` (the WSL helper: the Mac-built Linux x86-64 executable, from archive `3eac4948…`) |

Each record names `commit` C3, `tree_clean` true, profile `release`, `--no-default-features`, rustc 1.99.1 and cargo
1.99.1. The Mac's three were built with `tools/packaging/build-release.sh` in a clean checkout at C3 (2026-11-30, 18:25Z
to 18:50Z; `archives-run.log`). Each build printed `tree clean: yes`, `verify_artifact: PASS (0 failure(s))` twice, and
"not yet in the tree, so not packaged: LICENSE SECURITY.md", which is expected at C3.

**The external index.** `SHA256SUMS` is the Mac builds' index (sha256 `20daa9ea…c727`): the three archives, SBOMs and
build records. `SHA256SUMS.x86_64-pc-windows-msvc` is job 81 `c1`'s (sha256 `65f533f5…7d73`).

| Archive | sha256 |
|---|---|
| `heimdall-1.0.0-rc.1-aarch64-apple-darwin.tar.gz` | `cde191a172fc77805f9989c1510e41962600ebee949019fb188a01f56619186e` |
| `heimdall-1.0.0-rc.1-aarch64-unknown-linux-gnu.tar.gz` | `dc81f041d0e6cda5edec97e92f086e773594b67e9bab152cc776580ddc5da26d` |
| `heimdall-1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz` | `3eac4948b27590a193a6da737fe6c923f41d0623dd076dd6bcef18648271e972` |
| `heimdall-1.0.0-rc.1-x86_64-pc-windows-msvc.zip` | `e1745ce096d1cd2d785c991e75874c4dad24f2f525aa45314c22c3d1461d2c26` |

## Reproducibility at C3

| Target | How | Result |
|---|---|---|
| `aarch64-apple-darwin` | `tools/packaging/rebuild-compare.sh` on the Mac: two builds from two checkout paths, 18:52Z to 19:11Z | **identical**: both `cde191a1…` (10,722,989 bytes), both builds exit 0; the tool's record says `verified` |
| `aarch64-unknown-linux-gnu` | the same, 19:13Z to 19:44Z | **identical**: both `dc81f041…`, exit 0 and 0; `verified` |
| `x86_64-unknown-linux-gnu` | the same, 19:44Z to 20:05Z | **identical**: both `3eac4948…`, exit 0 and 0; `verified` |
| `x86_64-pc-windows-msvc` | PC job 81: `tools/packaging/build-release.ps1` in two checkouts at C3 on the PC (`c1` and `c2`, at another path), then `fc /b` on the two zips | **identical**: `FC: no differences encountered` (`s2-fc.txt`, exit 0); both zips `e1745ce0…`, and the build record packed inside each zip is the same (`s2-packed-record-{1,2}.txt`) |

- **The Mac's three** are `rebuild/<target>-<C3>.json`, the tool's own records, byte-identical copies (`rebuild/run.log`
  has the windows and the host load). Their limitations, as the tool states them: two checkout paths on one host; a
  static archive comparison, no release executable ran.
- **Windows.** The two `.build-record.json` sidecars differ only in `started_at` and `finished_at`, the build's wall
  clock, as intended (`windows-job81/c2.build-record.json`, sha256 `746472af…7e`); so the two `SHA256SUMS` differ in
  that line only. The zip, and the record inside it, are the same. Job 81's steps all exited 0
  (`windows-job81/step-exits.txt`: toolchain, cargo-cyclonedx in both checkouts, the WSL helper check, both builds, the
  comparison). The WSL helper check (`s1-helper-check.txt`) names the helper's commit C3, target
  `x86_64-unknown-linux-gnu` and features `--no-default-features`.
- **Not claimed:** reproducibility across hosts. Every pair here is one host, two checkout paths.

## Files

| Path | What it is |
|---|---|
| `<target>.BUILD-RECORD.json` | T's build record per target (check B reads these) |
| `SHA256SUMS`, `SHA256SUMS.x86_64-pc-windows-msvc` | the external indexes of the Mac builds and of job 81's `c1` |
| `archives-run.log` | the Mac builds' start and end times, load and exits |
| `rebuild/` | the Mac rebuild comparisons (the tool's records and its run log) |
| `windows-job81/` | job 81's comparison (`s2-fc.txt`, `s2-fc.exit`), both checkouts' listings and packed records, `c2`'s build record and index, the tool versions, the helper check and the step exits |

**Scanned before commit:** no home path, account name, canary prefix or private-key armour in any file here.

**Added at C4 (round 3):** `build-logs/` (the Mac builds' logs, the home directory prefix replaced by `<home>`; original
and committed digests in the lead's report) and `c4-checks/checks.txt`: the release-artifacts record's four checks on
C3's files (verify_artifact over the Windows zip: PASS; no CycloneDX schema validation in the repository, not run;
codesign on the macOS executable: valid, ad-hoc, linker-signed; the Windows zip's notices member and manifest line).

**Added at C4 (round 4):** check 2 ran, by the orchestrator's ruling (option (a)): the four C3 SBOMs validate against
CycloneDX 1.5 (tag 1.5 = `c320fc0f`; schema URLs and sha256s in `c4-checks/checks.txt`) under hash-pinned `jsonschema`
4.26.0, offline, 0 errors each. `c4-checks/cdx-validate.py`, `cdx-controls.py` and `cdx-requirements.txt` are the script,
its negative controls and the hash-pinned requirements; the venv and the downloads were removed afterwards.
