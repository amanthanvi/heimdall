# T's build records and reproducibility: the tested commit T `34bd8f06`

T is `34bd8f061f64fccc4d158eafaee02a196c829e66` ((h7), version `1.0.0-rc.1`; the orchestrator's rulings 42 and 44).
This directory holds T's build record for each release target. The candidate flow's **check B** reads them
(`tools/packaging/README.md`, "The candidate flow"): a regular file
`tests/evidence/artifacts/<directory>/<target>.BUILD-RECORD.json` whose `commit` is T and whose `target` is the
target. Each is added once, by the records commit X (which descends from T), and is never changed afterwards. C3's
records stay in `../m08-archives-c3/`; check B reads only T's (W-RC1 RC-06). No archive, SBOM or executable is
committed here; their digests are below.

## The build records

| File | sha256 | Where it comes from | `outputs` |
|---|---|---|---|
| `aarch64-apple-darwin.BUILD-RECORD.json` | `b8046f12698b19158cf98d290575faa3655ee96b4332fa009ed801294050ad12` | the Mac's T build, `heimdall-1.0.0-rc.1-aarch64-apple-darwin.build-record.json`, renamed, byte-identical | `heimdall` `126b8a25288d98de9c62ac08373e1e31e8a8c0266142188d545eccb9aa65ec21` |
| `aarch64-unknown-linux-gnu.BUILD-RECORD.json` | `4856ae7e75147f7fa0e3547b226ada4e1242318f57628dfb3386a986da5f5612` | the Mac's T build (zig), renamed, byte-identical | `heimdall` `30b79d7fc66653b5e3074efc9b0839f3456eeee23980132f78c422c30fd56873` |
| `x86_64-unknown-linux-gnu.BUILD-RECORD.json` | `1a28b9919c9fd367771854d6f25888ef438b7945dd7b0fd7cdae56c17fa85111` | the Mac's T build (zig), renamed, byte-identical | `heimdall` `e18447f21d75d0d60da42aef505945d71192fd532a6b1a9747796c090a29b018` |
| `x86_64-pc-windows-msvc.BUILD-RECORD.json` | `089882e230a0a94c0ab3f60cc043a42c57fb43575ae29d489434ffe6430ec70b` | PC job C5-T, step s2c (`tools/packaging/build-release.ps1`), renamed, byte-identical | `heimdall.exe` `ef5e2ec993d171dd57fd472dc8ff15a844d3d1c89a84fc916e55fefa50c94e46`; `linux-x86_64/heimdall` `e18447f2…` (the WSL helper, from T's x86_64 Linux archive `d9240172…`; s2d's helper receipt matches it) |

**Each record names:**
- `commit` T and `tree_clean` true;
- profile `release` and `--no-default-features`;
- rustc 1.99.1 and cargo 1.99.1.

**How they were built:**
- **The Mac's three:** `tools/packaging/build-release.sh` in a clean worktree at T, 2026-12-06 07:10:07Z–07:21:05Z
  (`archives-run.log`). Each exited 0, and each build's executable equals (h3)'s ("executables equal: yes"). The build
  logs are in `build-logs/`, with the home directory written as `<home>` and nothing else changed.
- **The candidate-flow attempt** (`build-logs/build-x86_64-unknown-linux-gnu-candidate.log`) exited 1. This is the
  expected refusal at T: the compatibility matrix is still a placeholder and the release notes a skeleton (ruling
  32(a)). The PC's s2b refusal (exit 2) is the same.
- **The Windows zip:** C5-T s2c, exit 0, `verify_artifact: PASS (0 failure(s))` twice
  (`../m08/exit-34bd8f06/windows-steps/s2c-build-release.txt`). s2e re-verified it: PASS, exit 0. s2d's facts
  confirm the record names T, the tree was clean, and the executables equal (h3)'s (`executables_equal_h3=True`).

**The external index:**
- `SHA256SUMS` is the Mac builds' index (sha256 `9335694d3ba6d26506b6c5e08f36c750995f94687735faac73b17b23da0aea5d`):
  the three archives, their SBOMs and their build records.
- `SHA256SUMS.x86_64-pc-windows-msvc` is C5-T's (sha256
  `c684d0b3352a0db3304ba2d0080cd2920b8fee762ce8eae74e9fbd2704ca34e1`).

| Archive | sha256 | bytes |
|---|---|---|
| `heimdall-1.0.0-rc.1-aarch64-apple-darwin.tar.gz` | `306197840c91eefee90beebd64ba2e4602cc6bbcb360d01de39660e687c7d74b` | 10,757,449 |
| `heimdall-1.0.0-rc.1-aarch64-unknown-linux-gnu.tar.gz` | `ce463b1530fab8e70dc91a965cfd590824571cadc96e76f81f96058345249219` | 12,465,963 |
| `heimdall-1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz` | `d92401723df3413c8b0c90db44a2c5c4522113658da11fc4459004682ec67307` | 12,705,912 |
| `heimdall-1.0.0-rc.1-x86_64-pc-windows-msvc.zip` | `b5cd9c0d7bae7a535a59bfe1af0d29ed0e958add29e6394ce76ded5f45dd2ac6` | 25,391,633 |

**What each archive contains**, read on the Mac with `tarfile` and `zipfile`, without extracting anything:
- `LICENSE` and `SECURITY.md` (the owner's B17 and B18 decisions of 2026-12-03, committed at `4f86ce65`).
- `THIRD-PARTY-NOTICES.txt`, with the same digest as C3's for each target.
- A packed `.cdx.json` byte-identical to the sidecar SBOM (CycloneDX 1.5). The component counts:
  - darwin 214;
  - linux arm64 260;
  - linux x86_64 261;
  - windows 210.

## Reproducibility at T

| Target | How | Result |
|---|---|---|
| `aarch64-apple-darwin` | `tools/packaging/rebuild-compare.sh` on the Mac: two builds from two checkout paths, 07:35:28Z to 07:42:04Z | **identical**: both `30619784…` (10,757,449 bytes), both builds exit 0; the tool's record (`rebuild/`) says `verified` |
| `aarch64-unknown-linux-gnu` | the same, 07:28:13Z to 07:35:22Z | **identical**: both `ce463b15…`, exit 0 and 0; `verified` |
| `x86_64-unknown-linux-gnu` | the same, 07:21:12Z to 07:28:07Z | **identical**: both `d9240172…`, exit 0 and 0; `verified` |
| `x86_64-pc-windows-msvc` | **not repeated at T**: C5-T built the zip once | its executables equal (h3)'s build, `heimdall.exe` `ef5e2ec9…` (`executables_equal_h3=True`). The two-checkout comparison was C3's (`../m08-archives-c3/windows-job81/`). |

`rebuild/run.log` is the driver's log. It exited 0 overall. Each target's `.log` is its rebuild output.
