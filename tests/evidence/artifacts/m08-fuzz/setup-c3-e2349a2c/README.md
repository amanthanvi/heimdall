# The fuzz campaign's setup at the candidate C3 `e2349a2c` (2026-11-30 to 12-01)

**Scope: the setup only.** The campaign itself (`fuzz/run-campaign.sh run`, all 24 targets from zero on C3's build) was
running when this was written; it ended on 2026-12-02 and its run is in `../c3-e2349a2c/`. Its result goes into `tests/evidence/m08-fuzz-campaign.json` from its own run, and nothing here sets that
record's status. This directory records how the campaign's build was set up, the two defects the C3 harness showed on a
fresh volume, the ruled scratch harness copy, and the launch incident.

**The campaign's record line** (ruling (b)): "C3 sources and fuzz targets; fuzz lock = C3's plus the stategen entries and
32 pins to the root lock (`f370fe20`); harness = C3's `run-campaign.sh` plus the package provisioning (sha and diff)."

## The two harness defects (both to be fixed after X, under `fuzz/**`)

1. **A stale `fuzz/Cargo.lock`.** `heimdall-stategen` arrived with `aaafd1ec` (W3 U2b-1), but `fuzz/Cargo.lock` was last
   touched at `8ea666d7` (C1). So the committed harness cannot build with `--locked`: `cargo fetch --locked` exited 101,
   "cannot update the lock file" (`prestep-fetch.{info,log}`). 32 shared crates were also newer in the fuzz lock than in
   the root lock. C3's fuzz lock is `30ea551d…032a` (the same at this commit).
2. **Packages only in a `--rm` container.** The apt packages, `ca-certificates`, `build-essential` and `lld` among them, are
   installed only in the toolchain step's `--rm` container. Every later step lacks them:
   - the online steps fail TLS with error 60 ("unable to get local issuer certificate"); `2>/dev/null` on `cargo tree`
     in the build-identity script hid it (attempts 1, 2 and 4: `setup-attempt{1,2}.log`, `setup-trace.log.redacted`,
     `setup-attempt4-trace.log.redacted`);
   - the build step fails with "linker `cc` not found", "built: 0 of 24" (attempt 5, `setup-attempt5.log`);
   - and it hides a stale registry cache after any lock change. Earlier campaigns passed only because they had a warm
     cache.

## The sequence (`SETUP-RECORD-NOTES.md` has every step)

1. Attempts 1 and 2: exit 1 at the build-identity step (traced in `setup-trace.log.redacted`).
2. A diagnostic `cargo tree` in a container with `ca-certificates`: exit 0, 18 linked crates; it filled the registry
   cache.
3. Pre-step 1: `cargo fetch --locked` exit 101 (defect 1 found).
4. **The relock** (`relock.{info,log,diff}`, `relock-table.tsv`, `relock-deps.tsv`), in a throwaway worktree: a minimal
   resolve, exit 0, lock `30ea551d` → `61d9be67` (`relocked-fuzz-Cargo.lock`); it adds the `heimdall-stategen` entry and
   updates the app and store entries, all equal to the root lock.
5. **The pins** (`pins.txt`, `pins.log`, `pins-pass2.log`): all 32 drifted crates pinned to the root lock's version. The
   final lock is `f370fe209434abef8dada8924b5adcf7a5f4ec816ae0fbce53cb4c324071969b` (`final-fuzz-Cargo.lock`,
   `final-lock.sha256`; its diff against C3's: `final-vs-c3.diff`). **The check** (`final-check.txt`): 230 shared names,
   245 entries, all in the root lock (version and checksum); the 4 fuzz-only crates (`arbitrary`, `heimdall-fuzz`,
   `jobserver`, `libfuzzer-sys`) unchanged; 17 other entries changed only in their dependency strings.
6. Attempts 3 and 4: exit 1 at the build-identity step (the pinned versions not cached, and no certificates online).
7. Pre-step 2 (`prestep-fetch2.{info,log}`): `cargo fetch --locked` on `f370fe20` exit 0; an offline `cargo tree --locked`
   then exit 0.
8. Attempt 5 (`setup5.info`, `setup-attempt5.log`): the identity step passed; the build step built 0 of 24 (defect 2).
9. **Ruling (b): a patched scratch harness copy** (below). Attempt 6 (`setup6.info`, `setup-attempt6.log`,
   `setup6-guard.ndjson`): exit 0, 2026-12-01 02:42:26Z to 03:20:09Z, "built: 24 of 24", build identity
   `6ecb0473ed8eca49`, the lock `f370fe20` before and after (equal), the lowest available memory 1,238,592 KiB under the
   1 GiB stop; the volume 5.229 GB afterwards.
10. **The smoke run** (`smoke.info`, `smoke-run.log`): `frame_codec`, 60 s, exit 0 at 03:21:51Z, build `6ecb0473ed8eca49`,
    0 findings; libFuzzer's corpus line reads `corp: 73/10046b`. Its results line is recorded, so its 60 s count.
11. **The stop line** (`stopline.txt`): min(25 GiB, the VM's free disk − 10 GB) = 26,214,400 KiB (25 GiB) at each of the
    three readings (after the clean, before the soak, before the fuzz run).

## The scratch harness copy (ruling (b))

- **The image:** `harness/image/Dockerfile` (byte-identical, sha256 `9c13111ebbcd3050449eb44287d4ceb407479b48c3fdcef8b777b342e31cb71f`):
  `FROM` the pinned Debian image (`debian@sha256:8aa5a7bf…44a0`) plus the toolchain step's one apt line
  (`ca-certificates curl build-essential lld`). The local image ID is
  `sha256:404db6bb61bcecd70bdb989ba8ff5e5e95698598e4efcbd3572d4affc88ab0a5` (`harness/image-id.txt`). Every step uses it
  as `IMAGE`, and the build identity carries it.
- **The copy:** C3's `fuzz/run-campaign.sh` (`harness/run-campaign.c3.sh`, byte-identical, sha256
  `fae770b9e5971380b5039f32dfef97465a21ea26fdca8722d48546dbd48514e6`, equal to `git show e2349a2c:fuzz/run-campaign.sh`)
  with two lines changed (`harness/run-campaign.diff.redacted`):
  - `IMAGE`, the functional change;
  - `repo`, which names the checkout because the copy lives outside it. That changes location only, not function.
- **The post-X fix** must not hardcode `repo`: that hunk exists only because the copy lives outside the checkout. The fix
  will equal the copy's `IMAGE` provisioning in substance, not byte for byte.

## The launch incident (`campaign-launch-incident.txt`, the first three lines of the campaign's progress file)

The first launch (round r1, 2026-12-01 04:53:51Z) ran its driver under the agent's 2-hour background limit. It was stopped,
and then its orphaned container (image `404db6bb`), by exact name, after about 15 s. It wrote no results line and no
artifact. In those seconds the `gitedit_scan` and `sshconf_parse` corpora gained entries (1,040 and 744 files). The round
restarted at 04:54:14Z. So:
- "from zero" holds for 21 targets;
- `gitedit_scan` and `sshconf_parse` got about 15 s of unrecorded fuzzing (their corpora kept those entries);
- `frame_codec` holds the smoke run's corpus;
- the stopping rule counts only recorded runs, so neither the 15 s nor anything unrecorded counts.

## Redaction

The redacted copies (`.redacted`) replace the home directory prefix in a path with `<home>`; nothing else changes.

| File | Original sha256 | Committed copy sha256 |
|---|---|---|
| `harness/run-campaign.sh.redacted` | `6eb217044a7d25c2c53dc717f8455c547f3d8a60a9b7697cc98d7ac347e671ee` | `9cca7aaec838cd8e3d4d007f2768ae3c2104d6866cc0ec1bfa2d7d5f1c77fff1` |
| `harness/run-campaign.diff.redacted` | `159f1ab96d0c9160171e217a729f2bb7978efa5e0de76e3291205944c3b3ed2f` | `a0ee00c2f2fc6fcef4ecddf44ec6791880cca984efe3c47cf03a085c5dab5f51` |
| `harness/setup-guarded.sh.redacted` | `6f94343d37918c425b20e7f4b5ce6c8a0074a3a58700484e3693ac80e955cbda` | `3db35c4b25e9cae801746cd9397a070a21d54a8f851ff8a0d1ac4ecacb1e99d8` |
| `setup-trace.log.redacted` | `e3b51fe1bf4bafa4d0fa726a9569e5c9fd87c55c0cdfdd113ff5ac492cd5780d` | `fbc4dbeda9b7a75525480ad2c5c586cc71cab0e8a2207a2a30546ba7c6d68785` |
| `setup-attempt4-trace.log.redacted` | `b097c749b985c7477b0f1642f61336bd3af7fdc7178c5a88b50117ad31c2b5aa` | `94f20a0625e0495f6781be91f5dad381fdf39fdf6c245e38edc29f88b346d78e` |

Every other file is a byte-identical copy, scanned first (no home path, account name, canary prefix or key armour); the
key digests are above (`run-campaign.c3.sh`, the Dockerfile, the two locks). `harness/sha256.txt` is the lead's digest
list of the copy, the original and the Dockerfile.
