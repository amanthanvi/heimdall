# The candidate archives: Heimdall 1.0.0-rc.2, packaged at X+1 `3d1f3426`

The candidate flow (`tools/packaging/README.md`, "The candidate flow"; rulings 103(3), 119 and 121):
- **T2** `89ac7ffc23052fd560471ab88340e43fc613a676`: the tested commit.
- **X** `70ac770bb33a3515ce2d1f902c94833c488d2d88`: the release base, T2 plus records, documents and harness files.
- **`02a452d9034dfb3d58a5ba0d14e7c7e3cc7b2f2f`: a superseded build attempt** (below). It changed the slot and three
  record files: the C6 review copies and one worksheet line.
- **X+1a** `20049118b2d1b97c1d752b09d991b33c4fa0d745`: records only. It restores X's draft slot, so the slot at X+1a is
  byte for byte X's. Check A from T2 to X+1a: 843 files, 0 executable inputs.
- **X+1** `3d1f34261830984dbc861bfbdb21527b4ad47317`: X+1a's child, `matrix.py --write --candidate 89ac7ffc…` only.
  `git diff --name-only 20049118 3d1f3426` is exactly `tools/packaging/compatibility-matrix.md`, and X+1's whole tree
  equals `02a452d9`'s.

This directory records the four candidate archives built from X+1. The archives themselves are not committed.
`SHA256SUMS` here is the release's external index.

The build records here keep their external names (`heimdall-1.0.0-rc.2-<target>.build-record.json`). Check B reads
only `<target>.BUILD-RECORD.json` files whose `commit` is T2 (`../m08-archives-t2-89ac7ffc/`). These records name commit
X+1, so check B would read them and skip them in any case.

## The index

`SHA256SUMS` (sha256 `fe4341a57852e2814af51517a06166c6af229406402cd780f9ba07906392a945`) lists four archives, four build
records and four SBOMs. It was written by `python3 -I tools/packaging/provenance.py index --dir` over exactly the twelve
files (the packagers' own writer). `shasum -a 256 -c` gave 12 of 12 OK.
- Its nine Mac lines equal the Mac lane's index at X+1 (`2e8f0383…`) byte for byte.
- Its three Windows lines equal the PC's own index (`d7f8c968…`); the zip's line is `0caa81a0…`.

| Archive | sha256 | bytes | Built |
|---|---|---|---|
| `heimdall-1.0.0-rc.2-aarch64-apple-darwin.tar.gz` | `ccff991158196b6ebb9cc8fd3696c2c0e7a4261edc502aee85df8a7fbb8220f0` | 10,685,444 | the Mac, 2026-12-20 09:50:24Z–09:53:01Z |
| `heimdall-1.0.0-rc.2-aarch64-unknown-linux-gnu.tar.gz` | `7dc8b9f08797220785f120ab176f4a97f6efddd594b6fdf5de4b8602ba80e870` | 12,395,972 | the Mac (zig), 09:47:40Z–09:50:24Z |
| `heimdall-1.0.0-rc.2-x86_64-unknown-linux-gnu.tar.gz` | `ba3c9825fc281b2e86c3dd96d38f8cd353b7ada65d3f453f32ef3fc5c1e8f3a1` | 12,651,139 | the Mac (zig), 09:45:06Z–09:47:40Z |
| `heimdall-1.0.0-rc.2-x86_64-pc-windows-msvc.zip` | `0caa81a05b12c6435990372319f3852c307b3562829872fa32399f13c23b9616` | 25,194,265 | the PC, job C6-X1 s2c, 2026-12-20 (job 10:16Z–10:34Z) |

## How they were built and checked

**The Mac:** `tools/packaging/build-release.sh <target> --candidate`, one target at a time, through heavy-gate in the
clean worktree at X+1. Each exited 0 with two `verify_artifact: PASS (0 failure(s))` lines (`build-logs/`, home
directory written as `<home>`; `run.log`). After each build, the driver checked the build record:
- `commit` is X+1, `tested_commit` is T2, and `tree_clean` is true;
- `outputs[]` equal T2's committed build record (check B).

**The PC:** job C6-X1 (ruling 123). It ran §0, s0t, s2 and s6 only: no test, and no `heimdall.exe` was started.
- s2c ran `build-release.ps1 -Candidate`, with X+1's Linux x86-64 archive (`ba3c9825…`) as the WSL helper and the Mac
  lane's index (`2e8f0383…`) as its external index. It exited 0 with two PASS lines.
- s2d recorded `executables_equal_t=True` and `check_B=True`, commit X+1 and tested commit T2; the helper receipt's
  `archive_sha256` is the staged archive's.
- s2e reran `verify_artifact --candidate --index`, exit 0.
- Every step exited 0, and the canary and leak scans were 0.

The returned files are in `windows/`. The orchestrator copied the zip, its record, SBOM and index to the Mac and
verified them again there.

**Check B, all four** (the build records here against `../m08-archives-t2-89ac7ffc/<target>.BUILD-RECORD.json`). Each
`outputs[]` is equal to T2's build:
- darwin `heimdall` `48c063f0…`;
- Linux aarch64 `2be4262a…`;
- Linux x86-64 `46446163…`;
- Windows `heimdall.exe` `2d0b9895…` and the helper `linux-x86_64/heimdall` `46446163…`.

**The final verify** (`verify/final-verify-<target>.log`): `python3 -I tools/packaging/verify_artifact.py <archive>
--target <target> --candidate --index SHA256SUMS`, run on the Mac from the clean X+1 worktree (2026-12-20, ended
10:41:48Z). It used a forbid file (the home directory, the worktree, the cargo and rustup homes and the user name,
deleted afterwards) and the two exact allowances that `build-release.sh` uses. All four exit 0, `PASS (0 failure(s))`.
The candidate checks they include:
- the slot names T2, X+1a is X+1's first parent, and X+1a to X+1 touches only the slot;
- check A and check B;
- the "This build" section of the release notes, and no skeleton marker.

The Windows zip also passed against the PC's own index (`verify/verify-pc-index-x86_64-pc-windows-msvc.log`).

## Reproducibility at X+1

`tools/packaging/rebuild-compare.sh <target> --commit 3d1f3426… --candidate` built each target twice, from two clean
checkouts (`rebuild/`, 2026-12-20 09:53:08Z–10:11:18Z):

| Target | Result |
|---|---|
| `x86_64-unknown-linux-gnu` | exit 0; the tool's record says `verified` (identical archives) |
| `aarch64-unknown-linux-gnu` | exit 0; `verified` |
| `aarch64-apple-darwin` | exit 0; `verified` |
| `x86_64-pc-windows-msvc` | **reproduced** (ruling 107's criterion; R-DI-05; ruling 123): the PC's X+1 zip holds `heimdall.exe` `2d0b9895…` and the helper `46446163…`, equal to T2's zip from PC job C6-T s2c. These are two independent builds of T2's executable inputs, in separate clones. The two-checkout comparison on one host was not repeated; C3's (`../m08-archives-c3/windows-job81/`) is history only |

## The superseded attempt at `02a452d9` (ruling 121)

- **What happened.** The Mac lane at `02a452d9` stopped at its first target. `build-release.sh
  x86_64-unknown-linux-gnu --candidate` compiled (the staged executable was `46446163…`, T2's), then the staged tree
  failed verification: "the build commit 02a452d9… changes more than the matrix slot
  (tools/packaging/compatibility-matrix.md) since its first parent". It exited 1 (2026-12-20 09:39:59Z–09:42:45Z), and no
  archive was written. The other targets, the verifies and `rebuild-compare` did not run (`attempt1/`).
- **The cause.** Binding rule 1 (`tools/packaging/release_payload.py`, `candidate_binding`) requires the diff from a
  build commit's first parent to touch only the matrix slot. `02a452d9` also carried the C6 review copies and one
  worksheet line. The miss was shared: ruling 119 asked for the review fill "at X+1, with the matrix commit", and the
  lead committed it that way; C5's X+1 (`9a1609ad`) had changed only the slot.
- **The fix**, with no history rewritten: X+1a restores X's draft slot, and X+1 writes the candidate slot again,
  byte-equal to `02a452d9`'s. Nothing from the attempt is reused; the rerun replaced `target/release-artifacts`.

## The gate at X+1

`tools/validation/check.sh` at X+1 `3d1f3426` under heavy-gate, 2026-12-20 10:11:51Z–10:41:01Z: every step and the
overall line exit 0 (23 steps), head unchanged and 0 dirty paths at both ends.

## Signatures, as produced

- macOS: ad-hoc, not notarized.
- Windows: unsigned.
- Linux: none.
- `SHA256SUMS`: no signature.

B13 and B16 stay open.
