# The candidate archives: Heimdall 1.0.0-rc.1, packaged at X+1 `9a1609ad`

The candidate flow (`tools/packaging/README.md`, "The candidate flow"; the orchestrator's ruling 73) has three commits:
- **T** `34bd8f061f64fccc4d158eafaee02a196c829e66`: the tested commit.
- **X** `e4b782d0729e61d7fd3be02d9d92ad3535c21fbc`: the release base, T plus records, documents and harness files. Check
  A from T is empty.
- **X+1** `9a1609adff4d130e5f272851c150067b43d94e3b`: X's child, `matrix.py --write --candidate 34bd8f06…` only.

This directory records the four candidate archives built from X+1. The archives themselves are not committed.
`SHA256SUMS` here is the release's external index.

The build records here keep their external names (`heimdall-1.0.0-rc.1-<target>.build-record.json`). Check B reads
only `<target>.BUILD-RECORD.json` files whose `commit` is T (`../m08-archives-t-34bd8f06/`). These records name commit
X+1, so check B would read them and skip them in any case.

## The index

`SHA256SUMS` (sha256 `aca505e1cada2567066e6e3585164418e1d54058231ad974d053b5f89ddc6025`) lists four archives, four build
records and four SBOMs. It was written by `python3 -I tools/packaging/provenance.py index --dir` over the twelve files
(the packagers' own writer). `shasum -a 256 -c` gave 12 of 12 OK.

| Archive | sha256 | bytes | Built |
|---|---|---|---|
| `heimdall-1.0.0-rc.1-aarch64-apple-darwin.tar.gz` | `6d9c01e3db566f0562beee394dcd0cc357ec15142fa18ff14cbc7a6dec10796a` | 10,755,776 | the Mac, 2026-12-09 11:48:43Z–11:51:29Z |
| `heimdall-1.0.0-rc.1-aarch64-unknown-linux-gnu.tar.gz` | `5106126fa1321f310cb31aa4c7aac5c09ef32ed85c6ded37979842abaadb5793` | 12,464,194 | the Mac (zig), 11:45:44Z–11:48:43Z |
| `heimdall-1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz` | `7a0d7b9c6b50403671751ece83d2891db88c3522240d0f0faab7e6fe673bef96` | 12,704,236 | the Mac (zig), 11:42:44Z–11:45:44Z |
| `heimdall-1.0.0-rc.1-x86_64-pc-windows-msvc.zip` | `616944eaf4071ae18f95886d1efda5e2266f6b90bf5a546c30e7545823f32ffb` | 25,389,872 | the PC, job C5-X1 s2c, 2026-12-09 (job 11:47Z–12:05Z) |

## How they were built and checked

**The Mac:** `tools/packaging/build-release.sh <target> --candidate`, one target at a time, through heavy-gate in a
clean worktree at X+1. Each exited 0 with two `verify_artifact: PASS (0 failure(s))` lines (`build-logs/`, home
directory written as `<home>`; `run.log`). After each build, the driver checked the build record:
- `commit` is X+1, `tested_commit` is T, and `tree_clean` is true;
- `outputs[]` equal T's committed build record (check B).

**The PC:** job C5-X1. It ran §0, s0t, s2 and s6 only: no test, and no `heimdall.exe` was started.
- s2c ran `build-release.ps1 -Candidate`, with X+1's Linux x86-64 archive (`7a0d7b9c…`) as the WSL helper. It exited
  0 with two PASS lines.
- s2d recorded `executables_equal_t=True`, commit X+1 and tested commit T.
- s2e reran `verify_artifact --candidate --index`, exit 0.
- Every step exited 0, and the canary and leak scans were 0.

The returned files are in `windows/`. The orchestrator copied the zip, its record, SBOM and index to the Mac and
verified them again there.

**Check B, all four** (the build records here against `../m08-archives-t-34bd8f06/<target>.BUILD-RECORD.json`). Each
`outputs[]` is equal to T's build:
- darwin `heimdall` `126b8a25…`;
- Linux aarch64 `30b79d7f…`;
- Linux x86-64 `e18447f2…`;
- Windows `heimdall.exe` `ef5e2ec9…` and the helper `linux-x86_64/heimdall` `e18447f2…`.

**The final verify** (`verify/final-verify-<target>.log`): `python3 -I tools/packaging/verify_artifact.py <archive>
--target <target> --candidate --index SHA256SUMS`, run on the Mac from a clean X+1 checkout. It used a forbid file (the
home directory, both worktrees, the cargo and rustup homes and the user name, deleted afterwards) and the two exact
allowances that `build-release.sh` uses. All four exit 0, `PASS (0 failure(s))`. The candidate checks they include:
- the slot names T, X is X+1's first parent, and X to X+1 touches only the slot;
- check A and check B;
- the "This build" section of the release notes, and no skeleton marker.

The Windows zip also passed against the PC's own index (`verify/verify-pc-index-x86_64-pc-windows-msvc.log`).

## Reproducibility at X+1

`tools/packaging/rebuild-compare.sh <target> --commit 9a1609ad… --candidate` built each target twice, from two clean
checkouts (`rebuild/`, 2026-12-09 11:51:38Z–12:11:19Z):

| Target | Result |
|---|---|
| `x86_64-unknown-linux-gnu` | exit 0; the tool's record says `verified` (identical archives) |
| `aarch64-unknown-linux-gnu` | exit 0; `verified` |
| `aarch64-apple-darwin` | exit 0; `verified` |
| `x86_64-pc-windows-msvc` | not repeated at X+1. Its executables equal T's build (check B), and the two-checkout comparison was C3's (`../m08-archives-c3/windows-job81/`) |

## Signatures, as produced

- macOS: ad-hoc, not notarized.
- Windows: unsigned.
- Linux: none.
- `SHA256SUMS`: no signature.

B13 and B16 stay open.
