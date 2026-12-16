# P+1: the rc.2 claims record's runs at P `4f907f80` (case M08-CLAIMS)

**The record.** `tests/native/m08/m08-evidence.py --write` wrote `tests/evidence/m08-claims-a07-a23.json` from these
files.
- **Scope:** a claims-only import at P, the C6 code freeze (rulings 84 and 86). It is not the M08 exit suite, which runs
  at the candidate.
- **The section:** CLAIMS-A07-A23, which is M03's A07 and A23 groups by reference: 213 tests in 20 targets, on macOS,
  the devbox and the PC.
- **What T2 does with it:** T2's `crates/domain/src/claims.rs` cites this record and pins each claims-table entry to
  `1.0.0-rc.2`, with the host facts below as the bounds (`tools/validation/claims_table.py`).
- **rc.1's record:** `m08-claims-a07-a23.json` as C2 `4b1cf159` committed it stays readable at that commit, which
  rc.1's claims table cites.

## The runs

Every run is at P `4f907f8046ae4686ca075a2ae82d67a86b549e64`, version `1.0.0-rc.2`.

| Platform | Run | Files | What it observed |
|---|---|---|---|
| macOS, the build host | `tests/native/m08/run-macos.sh` under heavy-gate, 13:38:38Z–14:26:22Z; cargo-audit 0.22.1 checked present first | `macos/` | `check.sh` exit 1: its `test` step 101, every other step 0 (`audit` included). The observation pass and both iroh-feature passes: exit 0 |
| The devbox | `tests/native/m08/run-linux.sh` with `HM_ONLY`, in four groups | `linux-g1/`, `linux-g2a/`, `linux-g2b/`, `linux-g3/` | g1: exit 101 (`heimdall_domain-unit`). g2a: exit 0. g2b: exit 101 (`integration_managed_adapter`). g3: exit 0 |
| The PC | job C6-CL (`PC-M09-C6-CLAIMS`), `tests/native/m02/run-windows-local.ps1 -Commit` P, every test binary, default features | `windows/` | The test-binary step: exit 101 (`heimdall_domain-unit` and `integration_managed_adapter`) |

**Results in the record:** macOS 213 passed; Linux 213 passed; Windows 179 passed, the rest excluded on that platform
with their rationale (as at C2). Every row is `verified`.

**Each run's own guards passed:**
- the home `.ssh` and Git configuration metadata were unchanged (and, on macOS, the keychain list);
- the canary-prefix scan and the leak scan found 0;
- the run's scratch was removed and checked absent.

**The host facts the claims table's bounds take:**

| Platform | OS | OpenSSH client |
|---|---|---|
| macOS | `macOS 27.2.1 (26B131) arm64` | `ssh-V`: `OpenSSH_10.5p1, LibreSSL 3.3.6` |
| Linux | `Linux 6.8.0-151-generic x86_64` | `ssh-V`: `OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024` |
| Windows | `Microsoft Windows [Version 10.0.26300.10253]` | `ssh-V-inbox`: `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` |

Since C2, only the Windows release moved (10.0.26300.10075 → 10.0.26300.10253). The macOS and Linux facts are unchanged.

## P's gate is red by construction

This follows ruling 84, which repeats rc.1's ruling (A) of 2026-11-30: "P's gate red by construction; T2's gate is the
gate of record".

**The four tests.** In every run above, exactly these four failed, and no other:
- `heimdall_domain-unit`: `claims::tests::real_table_applies_only_within_its_ranges`;
- `integration_managed_adapter`:
  - `report_with_the_real_claim_table_reports_verified_with_record`;
  - `container_binding_reads_every_claim_field_unknown_on_a_qualifying_linux_host`;
  - `wsl_mode_b_binding_reads_every_claim_field_unknown_on_a_qualifying_windows_host`.

**The cause.** P compiles `SIGNER_BUILD` `1.0.0-rc.2`, but the claims table's entries still name `1.0.0-rc.1`. So no
claim applies, and the product correctly reports `Unknown`. This record is what lets T2 pin the entries to
`1.0.0-rc.2`. None of the four is a required test of the section.

**How the record handles them.**
- `runs.json` declares the four in `failures_by_construction`, bound to P, with the one command per platform that ran
  them: macOS's `check.sh` (1), the devbox's test-binary step (101) and the PC's test-binary step (101).
- `tests/native/m08/m08-evidence.py` at P+1 is P's with exactly one change: a second `BY_CONSTRUCTION` entry, keyed by
  P, restating that ruling, cause, tests and commands. Each command text was checked against the run's own
  `commands.txt`. The checker accepts the declaration only when the four and nothing else failed on each platform and
  every other recorded command exited 0.
- Each row carries `failed_commands_by_construction`.
- **Not covered:** T2's own gate must pass in full (all steps 0), and T2's native runs are the A07–A23 confirmation, where
  all of A07 and A23 must pass, the four included.

## The devbox groups

The section's 20 Linux targets ran in four sequential groups (`linux-groups.txt`, the runner's log, with the devbox's
free space before and after each group; a 4 GiB stop line, the 1.2 GiB stage cap `HM_STAGE_MAX_KB=1258291` and a
0.2 GiB leak line per group):
- g1: `heimdall_domain-unit` and the six model targets;
- g2a: `heimdall-unit`, `heimdall_adapters-unit`, `integration_connections`, `integration_ipc_signing_m03`;
- g2b: `integration_issuer_store`, `integration_managed_adapter`, `integration_managed_signer`,
  `integration_projection_managed`, `integration_runtime_m03`;
- g3: the four e2e targets.

**The refused g2.** The first attempt ran g2a's and g2b's nine targets as one group, g2. `run-linux.sh` refused it before
anything was copied: its staged set was 1,258,324 KiB, over the 1,258,291 KiB cap (exit 7), and the devbox's free space
was unchanged. With the orchestrator's approval it was split into g2a and g2b, the same targets under the same cap. Its
output was deleted, so no command of the record comes from it. `linux-groups.txt` keeps the refusal line.

rc.1's C1 groups also named `wsl_managed_ssh`, a `wsl-distro` scenario target rather than a cargo target. It selected
nothing on Linux, and P's expansion of the section does not include it.

## How the files were made

- **`case-index.json`** (sha256 `7e577cc1…8f42`). The CLAIMS-A07-A23 section of P's `tests/native/m08/case-index.json`,
  unchanged, with the three claim platforms. The index's own guard entries (`platform_only` and the like) are kept only
  for the 20 targets the section pulls in, derived with the generator's expansion, as at C2.
- **`required-inventory.json`** (sha256 `b34ffbba…0cb8`). Generated at P by `tests/native/m02/refresh-inventory.sh`
  through heavy-gate, with the M08 wrapper's settings (`HM_EVIDENCE=m08-evidence.py`, `HM_FEATURE=iroh`,
  `HM_FEATURE_UNIT=heimdall-transport-iroh`), including the Linux and Windows cross-builds and scans.
  - The harness directory was a temporary untracked `tests/native/` directory holding P's `m08-evidence.py` and this
    `runs.json`, removed afterwards.
  - Its `sources_sha256` (`3915a2e0…eb21`) is the digest of P's `.rs` files. It lists 213 tests.
- **`macos/`.** The run's outputs, copied unchanged.
  - The observation pass read the observation targets of P's own `tests/native/m08/case-index.json`, which lists them.
    rc.1's C1 needed a filled-in copy; P does not.
  - The run's `target/debug/heimdall` had sha256 `ce45ecf76c607ef53ecd4b0a850671847d9840126af68d0b6b18dcdec5d22134` (its
    mtime falls in the run's iroh-feature pass, which runs last).
- **`linux-g1/`, `linux-g2a/`, `linux-g2b/`, `linux-g3/`, `linux-groups.txt`.** The groups' outputs and the runner's log,
  copied unchanged.
- **`windows/`.** Imported from job C6-CL's harness bundle by `tests/native/m02/import-windows-bundle.py --commit
  4f907f8046ae4686ca075a2ae82d67a86b549e64`.
  - The bundle: the harness's `s1-bundle.b64`, sha256
    `e6e0d271437c7c896b3273a3ca039895883edda023470fa682a393d3a1757231`, 211,298 bytes. The job's own returned
    `bundle.b64` is a zip of its output directory, which carries this file.
  - The importer's checks passed (canaries, SIDs, home paths, non-loopback addresses, each file's sha256). Its
    artifact digest is `09be130f…cf60`.
- **`runs.json`.** Built from C2's (the platforms' labels and the record entry), with P's commands, limitations and
  `failures_by_construction`. `tests/native/m06/fill-run-facts.py --commit` P then filled the facts with the tracked
  tree clean at P (`digests.txt`, 191 digests; `started_at` is the Mac run's start, the first of the three runs).
- **The record.** After that, the `BY_CONSTRUCTION` entry was added and `m08-evidence.py --config runs.json --write`
  ran. `tools/validation/validate-records.py` and `tools/validation/claims_table.py` then exited 0.

## Leak checks

Before commit, this directory and the record were checked for:
- a canary prefix;
- private-key armour;
- the OpenSSH private-key magic;
- a home path, user name or host name, other than the harnesses' placeholders.

## Files

| Path | What it is |
|---|---|
| `runs.json`, `digests.txt` | The run configuration with its filled facts, and the binaries' digests |
| `case-index.json`, `required-inventory.json` | The claims-only index and its inventory, at P |
| `case-summary.json` | The generator's evaluation |
| `macos/check.txt`, `observations.txt`, `features.txt`, `commands.txt`, `host.txt`, `canary-scan.txt` | The macOS run |
| `linux-g*/build.txt`, `tests.txt`, `skipped.txt`, `commands.txt`, `host.txt`, `canary-scan.txt` | The devbox groups |
| `linux-groups.txt` | The devbox groups' runner log |
| `windows/build.txt`, `tests.txt`, `skipped.txt`, `commands.txt`, `host.txt`, `canary-scan.txt` | The PC run, imported |
