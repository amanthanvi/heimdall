# Heimdall 1.0.0 release candidate: notes

> Release candidate `1.0.0-rc.2`. Each statement below is read from an evidence record in `tests/evidence/`, named
> beside it. A statement with no record behind it was left out.

## What this is
- Heimdall `1.0.0-rc.2`, a release candidate. It is not a stable release.
- Whether it ships as stable, as a named preview or not at all is the owner's go, preview-only or no-go decision at M09; these notes do not make it.
- The tested commit is `89ac7ffc23052fd560471ab88340e43fc613a676`, and its runs took place from 2026-12-16 to 2026-12-20 (`tests/evidence/m08-exit-claims.json`, `tests/evidence/m08-a34-soak.json`).
- Three commits: the archive's, which changes only the compatibility matrix; its parent, the release base, which is the tested commit plus records, documents and harness files, with no executable input changed (check A); and the tested commit the evidence was recorded at.
- Packaging adds them to the archive's copy of these notes, in a closing "This build" section.

## Since 1.0.0-rc.1
- `1.0.0-rc.1` was not released: its decision was revised to `no-go` as built on 2026-12-16, after a defect in how a confirmation was displayed, WINT-R01, was found in it (`docs/release/candidate-worksheet.md` at `f6562dbb`, §16).
- WINT-R01, fixed: a confirmation counted its rows as read under a key that did not include the wrap width, so a widening resize that kept the row count could let a `yes` act while part of a line had never been on screen; the width is now part of the key (`tests/evidence/m08-exit-claims.json`: its regression tests `tui::view::tests::a_widening_resize_does_not_carry_rows_read_at_the_old_width` and `tui::view::tests::a_widening_resize_does_not_send_a_decision_read_at_the_old_width` passed in the macOS, Linux and Windows runs at the tested commit).
- A change to a pending decision's content after it was read is now read again before it can be confirmed; the age line alone does not reset reading (`tests/evidence/m08-exit-claims.json`: its tests `tui::view::tests::a_catalog_label_change_under_an_open_decision_is_read_again` and `tui::view::tests::the_age_line_alone_does_not_change_what_was_read` passed in the macOS, Linux and Windows runs at the tested commit).
- C6R-01, found after rc.1 and fixed in rc.2: on macOS, a registry directory with an access control list was accepted when it also carried an extended attribute, because `ls` then shows `@` instead of `+`; such an ACL could have let another account replace `authorized_keys`, and the directory check now reads the ACL entries themselves (`integration_enroll_registry::native_sh::directory_acl_behind_an_attribute_refused` in `tests/evidence/m08-exit-claims.json`; ADR-0005 §3.3, revision 2026-12-16).
- On macOS, an `authorized_keys` file whose only extended attribute is `com.apple.provenance` is now accepted; removing Heimdall's line does not keep that attribute, and Heimdall says so; any other attribute, or an ACL, is refused with manual steps (`docs/user/limitations.md`; ADR-0005 §3.3).
- The native macOS rows set the attribute with `xattr -w com.apple.provenance` on a scratch file. The observation that Homebrew python3 3.15.3 tags the files it writes is an observation, not a test.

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
- Windows 11 x86-64 (a developer account, local mode): the suite passed (`tests/evidence/m08-exit-claims.json`).
- The Windows local-mode sections of A29, A31 and M04-A14 are `in_progress` because one built test is ignored there: `heimdall_ipc-unit::windows::tests::connect_with_owner_verified_refuses_a_foreign_server` (`crates/ipc/src/windows.rs:1622`), which needs a second Windows account (B2); every other indexed test passed, 1175, 378 and 27, with 0 failed, and the input it needs is recorded as `blocked` on B2 in each claim's cross-user row, unchanged since rc.1 (`tests/evidence/m08-exit-claims.json`).
- The Windows controller journey passed (`tests/evidence/m08-exit-claims.json`).
- Linux arm64: its release archive ran only in a capped container on the Mac, which is supplementary evidence; it was not run on a native arm64 host (B9) (`tests/evidence/m08-exit-claims.json`).
- Each of these runs used a developer machine; no archive was run on a clean machine or in a fresh account (see "Not run before this release").
- The claims rows A07–A23 are the rc.2 claims record from the code-freeze commit's runs on macOS, the devbox and the PC; the tested commit's native runs confirm them on all three (`tests/evidence/m08-claims-a07-a23.json`).

## Performance, soak and fuzzing
- Benchmarks: all eight checks pass on the Linux x86-64 release executable in a capped container in WSL2 on a GMKtec NucBox K10 (`tests/evidence/m08-a34-benchmarks.json`).
- Key-to-frame latency is measured while the runtime's issuer reloads its CA from a slow Secret Service (50 ms per bus request): its 95th percentile is 0.67 ms against a 100 ms budget, with the slow path confirmed by the bus request count, two background unlocks during the samples and an unlock latency 49 times the same run's baseline (`tests/evidence/m08-a34-benchmarks.json`).
- Signing latency from a slow agent has no product path: the runtime never waits on an adopted agent.
- The host's load could not be read during the benchmark's measurement windows; the result stands, because extra load can only make latency worse (`tests/evidence/m08-a34-benchmarks.json`).
- Soak: lanes S and L each ran for 72 hours (4,320 one-minute ticks) with 0 unexpected login failures and 0 unrequested attempts, and the analyzer passed both, on the same release executable, in a capped container on the same host (`tests/evidence/m08-a34-soak.json`).
- That is the whole soak: no long run took place natively on macOS, Windows or Linux.
- The soak's preconditions passed at the tested commit; lane M has no harness at this commit; lane R is blocked on M06's containers, the 6-hour PC cross-check on the owner's idle window, and the release-managed row on B3 or B11 (`tests/evidence/m08-a34-soak.json`).
- Fuzzing: `sshconf_eval`, `registry_script` and `registry_hm1` ran full campaigns from their seeds, and the other 21 targets ran 30 CPU-minute campaigns from their seeds, because the corpora of the earlier campaign no longer exist (`tests/evidence/m08-fuzz-campaign.json`).
- There were 0 findings and 0 artifacts on all 24 targets; `registry_hm1` and `registry_script` met the stopping rule, and `sshconf_eval` reached the 8 CPU-hour ceiling still gaining coverage, a residual for continued fuzzing after 1.0 (`tests/evidence/m08-fuzz-campaign.json`).

## Known limitations
- `docs/user/limitations.md`.
- macOS without a Developer ID signature: `docs/release-notes/m03-macos-ca-key-access.md`.
- A runtime start is refused while `heimdall doctor` or `heimdall support bundle` reads a stopped
  home's state (they hold the instance lock briefly); retry when the read finishes.
- An open item: one test of the runtime's stale-socket check failed once at rc.1 and has not recurred in 560 stress runs; it fails closed. rc.2 reports what the check saw, so a recurrence is diagnosable; a bounded retry is the planned change if it recurs with a transient error (`docs/release/candidate-worksheet.md`, §8).
- An open item: when `heimdall run --non-interactive` is refused before launch because an identity may need interaction (exit 3), its guidance names `--allow-provider-interaction` but not that the retry needs a fresh request ID; retrying with the same ID is refused as `CREDENTIAL_EXPIRED` (`binding_released`). Nothing is launched either way (`tests/evidence/m09-a32-llm-harness-metrics.json`).

## Agent-harness evaluation (A32)
- A32 is not verified at this candidate: it needs two independent agent-harness styles, and only one passed (`tests/evidence/m09-a32-llm-harness-metrics.json`).
- The scripted baseline passed 7 of 7 tasks, and the Antigravity harness passed 7 of 7 with its audit and checker clean (`tests/evidence/m09-a32-llm-harness-metrics.json`).
- The Codex CLI harness completed 7 of 7 tasks in its second attempt, but the run is invalid: the agent added a shell redirect to a `run --meta-fd` call that the evaluation gateway refused, so the transcript could not be reconciled with the refusal (`tests/evidence/m09-a32-llm-harness-metrics.json`).
- Its capture also missed two non-shell tool calls that `codex exec --json` does not report; neither reached Heimdall (`tests/evidence/m09-a32-llm-harness-metrics.json`).

## Known dependency residuals
- `serde_json` is 1.0.157, so RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659 no longer apply (`Cargo.lock`, `tools/validation/audit-ignore.txt`).
- The accepted advisories are RUSTSEC-2023-0071 (`rsa` 0.9.10), RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5) and RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3), each with its reason in `tools/validation/audit-ignore.txt`.
- The audit also warns that `chrono` 0.4.45, `zbus_names` 4.3.5, `zvariant` 5.15.1 and `zvariant_derive` 5.15.1 are unmaintained and that `serde`, `serde_core` and `serde_derive` 1.0.229 and `pin-project-lite` 0.2.17 are yanked (the audit step of the macOS run, `tests/evidence/m08-exit-claims.json`).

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
