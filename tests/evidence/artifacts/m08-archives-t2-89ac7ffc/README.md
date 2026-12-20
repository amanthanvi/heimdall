# T2's build records: the tested commit T2 `89ac7ffc`

T2 is `89ac7ffc23052fd560471ab88340e43fc613a676` (version `1.0.0-rc.2`; rulings 84 and 86). This directory holds T2's
build record for each release target, added once by the records commit X and never changed afterwards. C5's records
stay in `../m08-archives-t-34bd8f06/`. No archive, SBOM or executable is committed here; their digests are below.

These are the **rehearsal builds at T2**: the inputs of the T2 rows (A32's image, the release container, the NucBox
probe, bench and soak, the PC's Windows zip). The candidate archives are built at X+1 by the candidate flow.

## The build records

| File | sha256 | Where it comes from | `outputs` |
|---|---|---|---|
| `aarch64-apple-darwin.BUILD-RECORD.json` | `8bfb134f3b7e4ad350e0c6cf42ddb3e9d1820df253ea541f48a0b2b34bf38df4` | the Mac's T2 build (2026-12-17 13:35:02Z–13:38:06Z, the worktree detached at T2, clean), `heimdall-1.0.0-rc.2-aarch64-apple-darwin.build-record.json`, renamed, byte-identical | `heimdall` `48c063f0be458666f84ac7a6bd1e1d66bdc07b9156fbf39f4247cd529fb59a9d` |
| `aarch64-unknown-linux-gnu.BUILD-RECORD.json` | `10d661239ef5c607e8f69ebd4778f6e3ac549af516cfbd4700c664b9a1ab1bd2` | the Mac's T2 build (zig), 2026-12-16 16:13:02Z–16:16:11Z, renamed, byte-identical | `heimdall` `2be4262ac0ee035f92610f3591cbff89c8e54a4a7bbb5f002658b8c966f9ab1a` |
| `x86_64-unknown-linux-gnu.BUILD-RECORD.json` | `138112cb9368c655628cf626351c2b6032a334ee5c9375f33c9f2c13927681c3` | the Mac's T2 build (zig), 2026-12-16 15:19:59Z–15:25:16Z, renamed, byte-identical | `heimdall` `4644616346c610e607fbd7ddefce3c062e8507c55388f485b5692e524bb5a4b1` |
| `x86_64-pc-windows-msvc.BUILD-RECORD.json` | `858792f70f2b02cacd290d8fbc1f000cd0c25137a09e9b82a5cdf35147973107` | PC job C6-T, step s2c (`tools/packaging/build-release.ps1`), renamed, byte-identical | `heimdall.exe` `2d0b9895ac2ada34d10b3659384e97a0082768e2667824c91e73b7326690790e`; `linux-x86_64/heimdall` `46446163…` (the WSL helper, equal to T2's x86_64 Linux executable: s2's `helper_equals_t2_linux=True`) |

**Each record names** `commit` T2, `tree_clean` true, profile `release`, rustc 1.99.1 and cargo 1.99.1, and
`tested_commit` `34bd8f061f64fccc4d158eafaee02a196c829e66`. That is expected at T2: `release_payload` reads the
committed compatibility-matrix slot, which still names C5's T until C6's X+1 writes it
(`tools/packaging/README.md`, "The candidate flow", item 5). Read for this draft: all four records say so.

**How they were built:** `tools/packaging/build-release.sh` on the Mac in a clean worktree at T2, each exit 0, each
`verify_artifact: PASS (0 failure(s))` (`build-logs/`, the home directory written as `<home>`, nothing else changed;
`archives-run.log`). The Windows zip: C6-T s2c exit 0; s2e re-verified it (PASS).

**The external index:**
- `SHA256SUMS` is the Mac's index at the darwin build (sha256 `2bd422e4a1c42e101bb9529a1093686b60998a7b587b544371e3effa09aa371b`):
  the three archives, their SBOMs and their build records. Its x86_64 and aarch64 lines equal the earlier indexes of
  those builds (`0f387e50…` and `f5c8442d…`).
- `SHA256SUMS.x86_64-pc-windows-msvc` is C6-T's (sha256 `05f4eece87eb41e769aaca31a1d5553c1269bd89a2cc45650d57dc37f60a61fc`).

| Archive | sha256 | bytes |
|---|---|---|
| `heimdall-1.0.0-rc.2-aarch64-apple-darwin.tar.gz` | `1e289fe094776c22e2e42a43fcf42548dfef1484135417f7620b1a59942f2624` | 10,683,865 |
| `heimdall-1.0.0-rc.2-aarch64-unknown-linux-gnu.tar.gz` | `925459208009eb4427b969aaf415731a4a94302b067fee91e6d2e83e167836ce` | 12,394,247 |
| `heimdall-1.0.0-rc.2-x86_64-unknown-linux-gnu.tar.gz` | `a14b976265c1c411ddbee4a2e8c7ec60077eb8b6f9984b2978e2f88fce7caeff` | 12,649,309 |
| `heimdall-1.0.0-rc.2-x86_64-pc-windows-msvc.zip` | `82c17a11ef54f1cf0f777fb1f5770a2e5dfcb9b17ecdeeb1e4dc239886bd2bf9` | 25,192,498 |

**`rebuild-compare.sh`** ran at T2 for the three Mac targets before X (rulings 106 and 107; "Reproducibility at T2"
below), as C5 ran it at T.

## Reproducibility at T2

`tools/packaging/rebuild-compare.sh <target> --commit 89ac7ffc…` ran on the Mac with the lead worktree detached at T2 and
clean, one target at a time through heavy-gate. Each target was admitted first (ruling 74; load5 ≤4.10, memory free 89%,
492 GiB free). The tool builds T2 twice, from two clean checkouts in its own scratch directory, which it removes
afterwards.

| Target | When (2026-12-17) | Result |
|---|---|---|
| `x86_64-unknown-linux-gnu` | 14:50:22Z to 14:57:08Z | **identical**: both `a14b9762…caeff` (12,649,309 bytes), both builds exit 0; the tool's record (`rebuild/`) says `verified` |
| `aarch64-unknown-linux-gnu` | 14:57:08Z to 15:04:11Z | **identical**: both `92545920…36ce` (12,394,247 bytes), exit 0 and 0; `verified` |
| `aarch64-apple-darwin` | 15:04:11Z to 15:10:31Z | **identical**: both `1e289fe0…2624` (10,683,865 bytes), exit 0 and 0; `verified` |
| `x86_64-pc-windows-msvc` | not run on the Mac | **reproduced**: the PC's X+1 zip (job C6-X1, ruling 123) holds `heimdall.exe` `2d0b9895…` and the helper `46446163…`, equal to `windows_exe_t2` (two independent builds of T2's inputs; `../m08-archives-x1-3d1f3426/README.md`). C3's two-checkout comparison (`../m08-archives-c3/windows-job81/`) is history only. |

Each rebuild also equals T2's rehearsal archive in `SHA256SUMS` above. That is a separate statement, not the pass
condition.

`rebuild/run.log` is the driver's log. It exited 0 overall, and the worktree returned to `m09/c6` at H2 with porcelain
0. Each target's `.log` is its rebuild output, with `<home>` redacted.
