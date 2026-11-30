# A33R: the update journey and A33H's scan and audit on main `af88b1a4`'s archives (2026-11-30)

**Standing: supplementary, pre-candidate.** This was a rehearsal before the code freeze, on main `af88b1a4` (M07 wave 10
merged), not on the candidate. It sets no status in any record (the orchestrator's ruling of 2026-11-30). A31's and A33's
evidence is the candidate's own runs at C3.

It is cited, as `supplementary_pre_candidate`, from:
- `tests/evidence/m08-a31-lifecycle.json` (the journeys);
- `tests/evidence/m08-a33-secrets.json` (the scan and the audit);
- `tests/evidence/m08-a34-soak.json` (lane L's previous build, whose digest this rebuild confirmed);
- `docs/release/candidate-worksheet.md` §12.

**Why it ran.** A33H's rehearsal (on `3716ae1f` → an earlier main) failed the first `connect` after a migrating update
(`STATE_UNAVAILABLE`). M07 wave 10 fixed that (A33H finding 1). This rerun shows the update path end to end on main's
archives. It also checks `a31_a_pre_migration_backup_exists`, which that rehearsal failed.

**How it ran.** A worker for the M08 lead ran it.
- **Harnesses:** the scripts of a checkout of `m08/rc` at `8ea666d7` (C1), unchanged.
- **Where the release binaries ran:** only in the Mac's Docker containers (linux/arm64), as the disposable account
  `soaks`.
- **ssh:** none from the host account. The journeys' `ssh` ran only inside the containers.
- **Afterwards:** no commit, no harness edit. The build worktrees, scratch, containers and network were removed by
  exact name.

## Docker's figures (13:35–13:36Z)

- Docker Desktop's `desktop-linux` endpoint was down, so the worker started Docker Desktop. **Its settings were not
  changed.**
- **`docker info`:** ServerVersion 29.9.3, Docker Desktop, aarch64, kernel 7.0.14-linuxkit, **NCPU 8, MemTotal
  10,379,169,792 bytes** (9.67 GiB).
- **The VM's disk** (`docker run --rm --network none hm-m08-soak:1 df -k /`): 61,202,244 KiB in total, 25,322,716
  used and **32,738,204 KiB available** (44% used). The host's `df` doesn't show the VM's disk.
- **`docker system df`:**
  - images 20 (2.902 GB);
  - containers 1;
  - local volumes 18 (13.79 GB);
  - build cache 2.219 GB.
- **The image:** `hm-m08-soak:1` = `sha256:880a926048ff776c1fe2281ddbdb8ca37539bd24b91da62b1637a17803fd946b`, A33H's
  (not rebuilt; `audit/run*/image-id.txt`).

## The archives (Linux arm64)

| | Commit | Archive sha256 | `heimdall` sha256 | Files |
|---|---|---|---|---|
| Older | `3716ae1fb916c92b099af0161bb506843f0ded84` (schema 14) | `09336a4a6b47a75874514b9da7c9c5d1b65b989d0212be88135d0d6fc436e3df` | `c547026e253660b5d7138e2e200f6d12ef2448eeb8aa0e2d2aa1d3f375fafbed` | 6 |
| Newer | `af88b1a49525388f59ea31e36d8834319e9e54d9` | `936c3f57e9ff9e5b1dc9fe3e704239b26bd5c5bd101bcf7d9bbec759a5c63b7d` | `29c4dc7bf8bbfc92533ba4dc6646cc89411d7d985e24a7d83cbc0eaf0834c1ec` | 215 |

**How they were built.**
- `tools/packaging/build-release.sh aarch64-unknown-linux-gnu`, each in its own clean detached worktree.
- Through `/tmp/hm-tools/heavy-gate.sh` with `CARGO_BUILD_JOBS=4`.
- Each printed `tree clean: yes` and `verify_artifact: PASS` twice, and exited 0 (`inputs/build-*.summary.txt`).
- Each also printed "not yet in the tree, so not packaged: LICENSE SECURITY.md", which is expected at these commits.

**The older archive is byte-identical to A33H's build** of the same commit: it was rebuilt from another checkout path
on another day, with the same digest. This archive is lane L's previous build for the candidate's soak (m08-rc-order
§3 row 5).

**Naming.** Both commits carry the workspace version `0.1.0-m01`, so both archives have the same file name.
- **The journeys** used copies named `older-3716ae1f-…` and `newer-af88b1a4-…`. `archives/pair/SHA256SUMS` indexes
  them, and it was checked against each build's own `SHA256SUMS` before any run.
- **The defaults audit** used the newer archive under its own name, with its build's `SHA256SUMS`.

**What's here:** each build's `SHA256SUMS` and build record (`archives/<commit>/`), and the pair index. The tarballs
and the SBOMs are not in the repository; their digests are in each `SHA256SUMS`.

## Results

| Run | What | Window (UTC), 1-minute load at start | Exit | ok / FAILED / skipped | Files |
|---|---|---|---|---|---|
| Journey 1 | `tests/native/m08/lifecycle/run-journey.sh --keep <empty dir> --canaries <fresh file>`, older → newer | 14:07:55–14:08:05, 32.16 | **0** | 35 / 0 / 0, `journey: PASS` | `journey-j1/` |
| Journey 2 | the same with `--kill-before-update` | 14:08:29–14:08:38, 20.91 | **0** | 35 / 0 / 0, `journey: PASS` | `journey-j2/` |
| Scan of journey 2's kept output | `tests/native/m08/a33/artifact-scan.py` over both archives, the kept directory and PC job 57's `install.ps1` output (`tests/evidence/artifacts/m08/pc-job57-7905a671/logs/step7{a..e}.out`) | 14:09:08–14:09:09 | **0** | 10 / 0 / 0, `artifact-scan: PASS` | `scan-j2/` |
| Scan of journey 1's kept output | the same, over journey 1's kept directory | 14:09:09–14:09:10 | **0** | 10 / 0 / 0, `artifact-scan: PASS` | `scan-j1/` |
| Defaults audit | `tests/native/m08/a33/defaults-audit.sh` on the newer archive | 14:09:36–14:10:32, 12.15 | **0** | 28 / 0 / 0, `defaults-audit: PASS` | `audit/` |

Each canary file was fresh (`a33lib.py make`: nine canaries, plan `session,run,connect`). None is here, and no canary
value is here.

**The journeys.**
- **Every A31 step was ok in both runs.** That includes the seven A33H's rehearsal failed:
  - `a31_connect_after_update` and `a31_a_pre_migration_backup_exists`;
  - `a31_update_keeps_the_environment_identity`;
  - `a31_the_pre_migration_backup_holds_the_work_done_before_the_stop`;
  - `a31_connect_after_roll_forward`;
  - `a31_the_refused_rollback_changed_nothing`;
  - `a31_uninstall_restores_the_users_ssh_config_byte_for_byte`.
- **The A33 hook steps were ok too:** `a33_fixture_session_through_the_alias`, `a33_heimdall_run_session`,
  `a33_connect_session_with_keystrokes` and `a33_kept_for_the_scan`.
- **The pre-migration backup:**
  - **Where:** `~/.local/state/heimdall/generations/g-<id>/state.db.v14.backup`, inside the container.
  - **What it held:** 749,568 bytes in both runs, `integrity ok`, `user_version 14`, 17 rows naming the destination.
- **Journey 2, before the kill:**
  - The destination was only in the 2,533,832-byte write-ahead log; the main file was 4,096 bytes.
  - The runtime was ended with `SIGKILL`.
  - The newer build's backup held the work done before the kill.
- **Uninstall's list of what remains** names `backup`, `state_store`, `migration_backup`, `log` and
  `previous_binary`, each with its sensitivity.
- **Processes:** none of the three runtime processes recorded per run was left alive.

**The older build on the newer store (the rollback rows).** After the rollback, `3716ae1f` ran on the store the newer
build had migrated. The journey allows this outcome, and its steps passed:
- `connect` answered `STATE_UNAVAILABLE` (exit 5): "this installation's kind cannot be read; nothing was launched";
- `status` answered `SERVICE_UNAVAILABLE`;
- `doctor` answered `OK`.

The environment's identity never changed, and the roll forward served the same identity. The older build still does
not say that the store is newer than the executable (H4, `tests/native/m08/lifecycle/README.md`). That build can't be
changed, so rolling back across a state format change gets a generic message from the older build. This is the A31
residual (the orchestrator's ruling of 2026-11-30; `docs/release/candidate-worksheet.md` §8).

**The scans** read every category with no hit and nothing unread:

| Category | Files | Bytes |
|---|---|---|
| the archives | 221 | 46,453,285 |
| the previous binary | 1 | 20,809,752 |
| the migration backups | 1 | 749,568 |
| other residue | 3 | 804,435 |
| the `install.sh` output | 5 | 1,497 |
| the `install.ps1` output | 5 | 15,230 |

- The previous binary is byte-identical to an archive executable, per its step.
- The only expected finding was the config canary in the `secret_material` SSH-config snapshot.
- The control, the provider key's public blob, was found in 2 files.

**The defaults audit: 28 of 28 ok.** In both runs the product and the observer exited 0.
- **Run 1** (`--network none`):
  - 446 packets, all on loopback, and 0 kernel drops;
  - the only listener was the fixture sshd on 127.0.0.1;
  - Heimdall held no network socket.
- **Run 2** (an `--internal` bridge network):
  - 0 packets sent or received off loopback inside the window;
  - the listeners were the fixture sshd and Docker's resolver on 127.0.0.11, held by no process in the container;
  - Heimdall held no network socket.
- **The containers,** as Docker's inspect reports them (`audit/run*/containers.jsonl`, `caps.txt`):
  - **Product:** `--init`, 2 CPUs, 2 GiB, 512 processes, Docker's default capabilities (none added), not privileged,
    no port binding.
  - **Observer:** `cap_drop ALL`; `cap_add` `CAP_DAC_READ_SEARCH`, `CAP_NET_RAW` and `CAP_SYS_PTRACE`;
    `no-new-privileges`; a read-only root; 1 CPU, 512 MiB, 64 processes; the product's network and pid namespaces.

  That is the accepted set (2026-11-30).

## Leak checks

- **By the worker:** the canary prefix appears 0 times in the journey logs, the scans' and the audit's output, and
  both audit runs' `journey.log`.
- **On this directory, before it was committed** (M08 U8): no canary prefix, no private-key armour, no
  `openssh-key-v1` magic outside the scan's own needle description, no home path, user name or host name. It holds no
  binary file.

## Files

- `inputs/build-<commit>.summary.txt`: the build summaries.
- `archives/<commit>/SHA256SUMS` and `*.build-record.json`: each build's index and build record.
- `archives/pair/SHA256SUMS`: the journeys' pair index.
- `journey-j{1,2}/`: `journey.log`, `journey.exit` and `run.meta` (window and load).
- `scan-j{1,2}/`: `result.json`, `artifact-scan.log`, stdout, stderr and exit.
- `audit/`: `result.json`, `defaults-audit.log`, `network.json`, stdout, stderr, exit and `audit.meta`.
- `audit/run{1,2}/`: `containers.jsonl`, `caps.txt`, `settle.txt`, `image-id.txt`, `journey.log` and the exits.
