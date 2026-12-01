# C2: the claims record's runs at C1 `8ea666d7` (case M08-CLAIMS)

**The record.** `tests/native/m08/m08-evidence.py --write` wrote `tests/evidence/m08-claims-a07-a23.json` from these
files.
- **Scope:** a claims-only import at C1 (m08-rc-order §1, C2), not the M08 exit suite. The full suite runs at the
  candidate, C3.
- **The section:** CLAIMS-A07-A23, which is M03's A07 and A23 groups by reference: 213 tests in 20 targets, on macOS,
  the devbox and the PC.
- **What C3 does with it:** C3's `crates/domain/src/claims.rs` cites this record and pins each claims-table entry to
  `1.0.0-rc.1`, with the host facts below as the bounds (`tools/validation/claims_table.py`).

## The runs

Every run is at C1 `8ea666d728baa52aa0a8ac3b588a227af61d8bc8`, version `1.0.0-rc.1`.

| Platform | Run | Files | What it observed |
|---|---|---|---|
| macOS, the build host | `tests/native/m02/run-macos.sh`, artifact root `c1-8ea666d7-r2` | `macos/` | `check.sh` exit 1: its `test` step 101 (4,689 passed, 4 failed, 205 ignored, over 175 binaries), every other step 0. The observation pass: 645 passed, 0 failed (20 binaries). The iroh-feature pass: 16 passed, 0 failed (2 binaries) |
| The devbox | `tests/native/m06/run-linux.sh` with `HM_ONLY`, in three groups | `linux-g1/`, `linux-g2/`, `linux-g3/` | g1: 292 passed, 1 failed (7 binaries; `heimdall_domain-unit` exit 101). g2: 743 passed, 3 failed, 6 ignored (9 binaries; `integration_managed_adapter` exit 101). g3: 33 passed, 0 failed, 7 ignored (4 binaries) |
| The PC | RC-1 (job 79), `tests/native/m02/run-windows-local.ps1`, every test binary | `windows/` | 4,003 passed, 4 failed, 53 ignored, over 151 binaries; exit 101 (`heimdall_domain-unit` and `integration_managed_adapter`) |

**Each run's own guards passed:**
- the home `.ssh` and Git configuration metadata were unchanged;
- the canary-prefix scan and the leak scan found 0;
- the run's scratch was removed and checked absent.

**The host facts the claims table's bounds take:**

| Platform | OS | OpenSSH client |
|---|---|---|
| macOS | `macOS 27.2.1 (26B131) arm64` | `ssh-V`: `OpenSSH_10.5p1, LibreSSL 3.3.6` |
| Linux | `Linux 6.8.0-151-generic x86_64` | `ssh-V`: `OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024` |
| Windows | `Microsoft Windows [Version 10.0.26300.10075]` | `ssh-V-inbox`: `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` |

## C1's gate is red by construction

This is the orchestrator's ruling (A) of 2026-11-30: "C1's gate red by construction; C3's gate is the gate of record".

**The four tests.** In every run above, exactly these four failed, and no other test:
- `heimdall_domain-unit`: `claims::tests::real_table_applies_only_within_its_ranges`;
- `integration_managed_adapter`:
  - `report_with_the_real_claim_table_reports_verified_with_record`;
  - `container_binding_reads_every_claim_field_unknown_on_a_qualifying_linux_host`;
  - `wsl_mode_b_binding_reads_every_claim_field_unknown_on_a_qualifying_windows_host`.

**The cause.** C1 compiles `SIGNER_BUILD` `1.0.0-rc.1`, but the claims table's entries still name `0.1.0-m01`. So no
claim applies, and the product correctly reports `Unknown`. This record is what lets C3 pin the entries to
`1.0.0-rc.1`. None of the four is a required test of the section.

**How the record handles them.**
- **The problem:** a failed command keeps a row below `verified`, so the record would otherwise come out
  `in_progress`.
- **The declaration:** `runs.json` declares the four in `failures_by_construction`, together with the commands that ran
  them:
  - macOS's `check.sh` (1);
  - the devbox's test-binary step (101);
  - the PC's test-binary step (101).
- **The generator:** `tests/native/m08/m08-evidence.py` as of `5843be82`, which is `87f395fa` plus its review fixes.
  Both are harness-only commits on M07's `acdc26d8`, allowed by the ruling. It pins, per platform, the one command a
  declaration may excuse (the three above, by their exact recorded text and exit). It accepts the declaration for C1
  alone, and only when:
  - each platform's `run_commit` is C1;
  - the four, and nothing else, failed on each platform;
  - every other recorded command exited 0, including the canary scan, the leak scan and the owner `.ssh`/Git check;
  - no other binary exit or `check.sh` step was nonzero;
  - no section requires any of the four.
- **On record:** each row carries `failed_commands_by_construction`, with the commands and their exits, the failing
  binaries, the four tests, the cause and the ruling.
- **Not covered:** C3's own gate must pass in full, and the declaration cannot cover any other build.

## How the files were made

- **`case-index.json`** (sha256 `4001cc79…c1fb`). The CLAIMS-A07-A23 section of C1's `tests/native/m08/case-index.json`,
  unchanged. Its own guard entries (`platform_only` and the like) are kept only for the targets the section pulls in,
  derived with the generator's expansion.
- **`required-inventory.json`** (sha256 `0847e41c…1096`). Generated at C1 by `tests/native/m02/refresh-inventory.sh`
  through heavy-gate, with the M08 wrapper's settings (`HM_EVIDENCE=m08-evidence.py`, `HM_FEATURE=iroh`,
  `HM_FEATURE_UNIT=heimdall-transport-iroh`). The run included the Linux and Windows cross-builds and scans.
  - The harness directory named this index. Its `m08-evidence.py` was U8's phase B working copy, not C1's. That
    copy's expansion of this index is equal to C1's generator's (checked).
  - The inventory's `sources_sha256` (`151252ad…a200`) is the digest of C1's `.rs` files.
- **`macos/observation-case-index.json`** (sha256 `cf557452…beb`). The index the macOS observation pass read
  (`HM_HARNESS_DIR`).
  - It is C1's `tests/native/m08/case-index.json` with `observation_targets` filled in: the 20 targets its references
    pull in. Every other field is equal to C1's (checked).
  - C1's own list is empty, a phase A defect that the index fixes after C3.
- **`macos/`.** The lead's run outputs, copied unchanged.
  - The run's `target/debug/heimdall` had sha256 `9d669330c77f9d8c7a9a7e3f4008bb053fbab914505c28d69793a01725b1af5c`.
    The lead and U8 each computed it, and the two values agree.
  - That is the file at the end of the run. `run-macos.sh` runs the iroh-feature pass last, so it is most likely that
    pass's build (an inference: the run did not record which step built it). The claims tests are unit and integration
    test binaries, which don't run the CLI. (Added at C4; the value is unchanged.)
- **`linux-g1/`, `linux-g2/`, `linux-g3/`.** The lead's group outputs, copied unchanged.
  - The groups ran with `HM_STAGE_MAX_KB=1258291`, as their `commands.txt` record.
  - **`linux-groups.txt`** is the groups' runner log, with the devbox's free space before and after each group:
    5,239,140 KiB at the start, 5,230,296 KiB at the end. It is not a commands log of the record.
  - Its group 1 line has no exit. The lead stopped the first runner by its exact PID during group 1, to add those
    checks. Group 1's harness ran to completion, and its exits are in `linux-g1/commands.txt`.
- **`windows/`.** Imported from RC-1's bundle by `tests/native/m02/import-windows-bundle.py --commit
  8ea666d728baa52aa0a8ac3b588a227af61d8bc8`.
  - The bundle: `bundle.b64`, sha256 `46fc7c91de3458ab94465434aa93d653dc32534d451c540ef5c878ef5625208d`, 193,025 bytes.
  - The importer's checks passed (canaries, SIDs, home paths, non-loopback addresses, each file's sha256). Its
    artifact digest is `609aa293…72c6`.
- **`runs.json`.** Built from C1's `tests/native/m08/runs.json` (the platforms' labels and the record entry).
  `tests/native/m06/fill-run-facts.py` then filled the facts on a clean C1 checkout (`--commit` C1; `digests.txt`).
- **The record.** After that, `5843be82`'s three `tests/native/m08` files were placed on the same C1 checkout, and
  `m08-evidence.py --write` ran there.
  - **Why on C1:** `acdc26d8` adds `tests/e2e/cli_m07.rs`. That changes the `.rs` digest the inventory is bound to, so
    the generator cannot run on `acdc26d8`, `87f395fa` or `5843be82` against these files.
  - **How to reproduce it:** check out C1, copy `5843be82`'s (or this commit's) `tests/native/m08/m08-evidence.py`
    onto it, and run the same command.

## M07's commit between C1 and C2

`acdc26d8` changes only `tests/e2e/cli_m07.rs` (`git diff --name-only 8ea666d7 acdc26d8`). That is the `e2e_cli_m07`
test target, which is not one of the section's targets. It enters no executable that these runs built or that the
release ships.

## Leak checks

Before commit, this directory and the record were checked for:
- a canary prefix;
- private-key armour;
- the OpenSSH private-key magic;
- a home path, user name or host name, other than the harnesses' `<home>`, `<user>` and `<linuxhost>` placeholders.

## Files

| Path | What it is |
|---|---|
| `runs.json`, `digests.txt` | The run configuration with its filled facts, and the binaries' digests |
| `case-index.json`, `required-inventory.json` | The claims-only index and its inventory, at C1 |
| `case-summary.json` | The generator's evaluation |
| `macos/check.txt`, `observations.txt`, `features.txt`, `commands.txt`, `host.txt`, `canary-scan.txt` | The macOS run |
| `macos/observation-case-index.json` | The index the macOS observation pass read |
| `linux-g{1,2,3}/tests.txt`, `commands.txt`, `host.txt`, `build.txt`, `skipped.txt`, `canary-scan.txt` | The devbox groups |
| `linux-groups.txt` | The groups' runner log |
| `windows/tests.txt`, `commands.txt`, `host.txt`, `build.txt`, `skipped.txt`, `canary-scan.txt` | RC-1, imported |
