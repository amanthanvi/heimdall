# Heimdall 1.0.0 release candidate: notes

> Release candidate `1.0.0-rc.1`. Each statement below is read from an evidence record in `tests/evidence/`, named
> beside it. A statement with no record behind it was left out.

## What this is
- Heimdall `1.0.0-rc.1`, a release candidate. It is not a stable release.
- Whether it ships as stable, as a named preview or not at all is the owner's go, preview-only or no-go decision at M09; these notes do not make it.
- The tested commit is `34bd8f061f64fccc4d158eafaee02a196c829e66`, and its runs took place from 2026-12-06 to 2026-12-09 (`tests/evidence/m08-exit-claims.json`, `tests/evidence/m08-a34-benchmarks.json`).
- Three commits: the archive's, which changes only the compatibility matrix; its parent, the release base, which is the tested commit plus records, documents and harness files, with no executable input changed (check A); and the tested commit the evidence was recorded at.
- Packaging adds them to the archive's copy of these notes, in a closing "This build" section.

## Artifacts and how to verify them
- One archive per platform: macOS arm64, Linux x86-64, Linux arm64 and Windows x86-64 (`tests/evidence/m08-release-artifacts.json`).
- Each archive holds `LICENSE`, `SECURITY.md`, `THIRD-PARTY-NOTICES.txt`, its build record and a CycloneDX SBOM (`tests/evidence/m08-release-artifacts.json`).
- Install and verification steps: `docs/operations/install.md`.
- **Signatures, exactly as produced:** macOS: ad-hoc signed, not notarized. Windows:
  unsigned. Linux: none. Checksums: recorded in the repository history; no signature.
  (Each line changes only if the owner supplies the key.)
- The owner inputs for those keys, B13 (an Apple Developer ID) and B16 (a Windows and `SHA256SUMS` signing key), are open (`tests/evidence/m08-release-artifacts.json`).

## What was run, and where
- Support labels: the compatibility matrix packaged with this archive.
- macOS arm64 (the build host, a developer account): the exit suite ran at the tested commit and passed (`tests/evidence/m08-exit-claims.json`).
- Linux x86-64 (a headless developer host): the exit suite ran at the tested commit and passed (`tests/evidence/m08-exit-claims.json`).
- A macOS arm64 controller with a Linux x86-64 runner on another host: the cross-host journey passed (`tests/evidence/m08-exit-claims.json`).
- Windows 11 x86-64 (a developer account, local mode): the suite passed; three sections stay `in_progress` because one test needs a second Windows account (B2) and did not run (`tests/evidence/m08-exit-claims.json`).
- The Windows controller journey passed (`tests/evidence/m08-exit-claims.json`).
- Linux arm64: its release archive ran only in a capped container on the Mac, which is supplementary evidence; it was not run on a native arm64 host (B9) (`tests/evidence/m08-exit-claims.json`).
- Each of these runs used a developer machine; no archive was run on a clean machine or in a fresh account (see "Not run before this release").

## Performance, soak and fuzzing
- Benchmarks: seven of the eight checks pass on the Linux x86-64 release executable in a capped container in WSL2 on a GMKtec NucBox K10 (`tests/evidence/m08-a34-benchmarks.json`).
- The eighth, key-to-frame latency, is recorded as unmeasured: it was measured only under fast concurrent operations, not under the slow key-provider work its budget requires (`tests/evidence/m08-a34-benchmarks.json`).
- The benchmark record is therefore `implemented_unverified`.
- Soak: the steady lane (S) and the fault lane (L) each ran for 72 hours on the same release executable, in a capped container on the same host, with 0 unexpected failures and 0 unrequested attempts (`tests/evidence/m08-a34-soak.json`).
- That is the whole soak: no long run took place natively on macOS, Windows or Linux.
- Lane M and the soak's preconditions were not run, lane R is blocked on M06's containers, the 6-hour PC cross-check on the owner's idle window, and the release-managed row on B3 or B11 (`tests/evidence/m08-a34-soak.json`).
- Fuzzing: all 24 targets ran from their seeds, with 0 findings (`tests/evidence/m08-fuzz-campaign.json`).
- The campaign ran at `9d4f5058`, an ancestor of the tested commit; the one executable input that differs, `crates/registry/src/keys_file.rs`, changes only inside a Unix test module that the fuzz targets do not compile (`tests/evidence/m08-fuzz-campaign.json`).
- 17 met the stopping rule; 7 reached the 8 CPU-hour ceiling without meeting it, and their coverage curves are recorded as residuals: `control_frame`, `project_manifest`, `runtime_config`, `sshconf_eval`, `remote_bridge`, `remote_join` and `route_ssh_g` (`tests/evidence/m08-fuzz-campaign.json`).

## Known limitations
- `docs/user/limitations.md`.
- macOS without a Developer ID signature: `docs/release-notes/m03-macos-ca-key-access.md`.
- A runtime start is refused while `heimdall doctor` or `heimdall support bundle` reads a stopped
  home's state (they hold the instance lock briefly); retry when the read finishes.

## Known dependency residuals
- Three `serde_json` 1.0.154 advisories are accepted for this candidate, to be fixed by `serde_json` 1.0.157 or later at the first lock change after it: RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659 (`docs/architecture/dependencies.md`, `tools/validation/audit-ignore.txt`).
- RUSTSEC-2026-0649 and RUSTSEC-2026-0650 concern `serde_json`'s `raw_value` feature, which no crate in this build enables (`docs/architecture/dependencies.md`).
- RUSTSEC-2026-0659 concerns a map keyed by `bool` read from JSON text; a search of Heimdall's sources and of `schemars`, the only dependency that uses `serde_json`, found no such key type (`docs/architecture/dependencies.md`).
- The audit also warns that `chrono` 0.4.45 is unmaintained (RUSTSEC-2026-0543) and that `serde`, `serde_core` and `serde_derive` 1.0.229 and `pin-project-lite` 0.2.17 are yanked; that lock change is to address them too (`docs/architecture/dependencies.md`).

## Not run before this release
- These rows are recorded `blocked` in `tests/evidence/m08-exit-claims.json`, each with the input it needs.
- Clean machines: a fresh WSL2 distribution (the owner's idle window on the PC), and clean Windows and macOS VMs (B15).
- Fresh accounts on Windows and macOS (B2, B3).
- WSL distributions, Mode B, containers and the login entry on Windows (the owner's idle window on the PC).
- The lock procedures on macOS and Windows and the Mode B lock row (the owner at a lockable console).
- Linux arm64 on a native host (B9).
- A Linux desktop with a secret service (B11), and logout, reboot and sleep cycles (B12).
- 1Password (B1), a hardware security key (B6), and the Windows system ssh-agent as a provider (B4).
- Cross-user rows with a second OS account (B2, B3).
- The human walkthrough against the baseline worksheet (B7).

## Updating, rolling back, recovering, removing
- `docs/operations/`.

## Reporting a vulnerability
- `SECURITY.md`.
