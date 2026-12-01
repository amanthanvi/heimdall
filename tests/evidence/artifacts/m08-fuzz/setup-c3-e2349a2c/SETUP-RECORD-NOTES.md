# Fuzz setup at C3 (e2349a2c): notes for the C4 fuzz setup record

## Defect 1: missing CA certificates (fix after X, under fuzz/**)
- `ca-certificates` is installed only in the toolchain step's `--rm` container (in its root filesystem, not in the volume).
- In later containers (the build-identity step and `cargo fuzz build`, both online), cargo downloads fail with TLS error [60] "unable to get local issuer certificate (20)".
- `2>/dev/null` on `cargo tree` in BUILD_ID_SCRIPT hides the error; with `set -e` an empty result can exit 1 with no message (attempt 4).
- Earlier campaigns passed only because they had a warm registry cache.
- The same defect also hides a stale cache after any lock change (attempts 3/4).
- Fix after X: keep a certificate bundle in the volume plus `CARGO_HTTP_CAINFO`, and stop discarding the `cargo tree` error.

## Defect 2: stale fuzz/Cargo.lock (fix after X, under fuzz/**)
- `heimdall-stategen` arrived with aaafd1ec (W3 U2b-1); `fuzz/Cargo.lock` was last touched at 8ea666d7. So the committed harness can't build with `--locked`.
- Drift: 32 shared crates were newer in the fuzz lock than in the root lock.
- Fix after X: regenerate the fuzz lock from the root lock.

## Sequence
1. Attempts 1 and 2 (setup-attempt{1,2}.log): exit 1 at the build-identity step. Traced in setup-trace.log.
2. Diagnostic: a one-off `cargo tree` in a container with `ca-certificates` installed. It exited 0 with 18 linked crates. Side effect: it filled the registry cache (volume 715.9 MB).
3. Pre-step 1 (prestep-fetch.{info,log}): `cargo fetch --locked` exited 101, "cannot update the lock file" (the stale lock). This is how defect 2 was found.
4. Relock (relock.{info,log,diff}, relock-table.tsv, relock-deps.tsv), in the throwaway worktree m08-fuzz-c3:
   - a minimal resolve, exit 0;
   - lock 30ea551d → 61d9be67;
   - adds the `heimdall-stategen` entry and updates the app and store entries; all equal to the root lock.
5. Pins (pins.txt, pins.log, pins-pass2.log): all 32 drifted crates pinned to the root version.
   - Final lock: f370fe209434abef8dada8924b5adcf7a5f4ec816ae0fbce53cb4c324071969b. Diff against C3's fuzz lock: final-vs-c3.diff.
   - Check (final-check.txt): 230 shared names, 245 entries, all in the root lock (version and checksum).
   - The 4 fuzz-only crates are unchanged.
   - 17 other entries changed only in their dependency strings.
6. Attempt 3 (setup3.info, setup-attempt3.log) and attempt 4 (setup-attempt4-trace.log, under bash -x):
   - exit 1 at the build-identity step;
   - the pinned versions were not in the cache, and the online container lacks certificates (defect 1);
   - offline proof: `cargo tree --offline` over the volume's copy exited 101, "failed to download `aes v0.9.3`".
7. Pre-step 2 (prestep-fetch2.{info,log}): `cargo fetch --locked` on f370fe20 exited 0. Volume 763.8 MB → 794.3 MB.
   - An offline `cargo tree --locked` then exited 0, with 18 linked crates.
8. Attempt 5 (setup5.info, setup-attempt5.log): `HM_FUZZ_RELOCK=1 fuzz/run-campaign.sh setup`, unchanged, with a lock check before and after.

## Campaign record line
Built from C3's sources with C3's fuzz lock, plus the missing stategen entries and 32 pins to the root lock; every shared crate equals the product's.

## Attempt 5 result: a third failure (stop at the limit)
- Pre-step 2 and the offline proof passed. Then setup ran: the identity step passed (`build-id.pending` 546f7b07…, never recorded); the build step reported "built: 0 of 24", every target failing with "error: linker `cc` not found".
- So the gaps line widens to: apt packages (ca-certificates, build-essential, lld) exist only in the toolchain step's `--rm` container, and every later step lacks them. The C3 harness cannot complete setup on a fresh volume.

## Ruling (b): a patched scratch harness copy
- Derived image: harness/image/Dockerfile (sha 9c13111e…), which is `FROM` the pinned debian image plus the same one-line apt install (ca-certificates curl build-essential lld).
  - Local image ID: sha256:404db6bb61bcecd70bdb989ba8ff5e5e95698598e4efcbd3572d4affc88ab0a5. Every step uses it as IMAGE, and the identity line carries it.
- The copy: harness/run-campaign.sh (sha 6eb21704…), against C3's run-campaign.sh (fae770b9…). Diff: harness/run-campaign.diff. Two lines change:
  - IMAGE, which is the functional change;
  - `repo`, which now names the m08-fuzz-c3 checkout, because the copy lives outside the checkout. This changes location only, not function.
- Campaign record line: "C3 sources and fuzz targets; fuzz lock = C3's plus the stategen entries and 32 pins to the root lock (f370fe20); harness = C3's run-campaign.sh plus the package provisioning (sha and diff)."
- Post-X fix: the committed change, and the record states whether it is byte-identical to this copy.

## Orchestrator's notes for the C4 records (setup 6 accepted)
- Home path: the copy and harness/run-campaign.diff carry `repo="<absolute checkout path>"`. Commit redacted copies with a placeholder; record the original's sha (6eb21704…) and the committed copy's sha, with one line saying what was replaced, as for the devbox runner. The Dockerfile has no path, so it is committed as it is.
- The post-X harness fix must not hardcode `repo`; that hunk exists only because the copy lives outside the checkout. The fix equals the copy's IMAGE provisioning in substance, not byte for byte. Say so in the record.
- During the fuzz run, keep sampling memory as during setup, with the same 1 GiB stop.
