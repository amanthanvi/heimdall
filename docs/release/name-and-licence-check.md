# The name and licence check (m08-plan U4a; owner input B17)

This is the input to the owner's naming and licensing decision (B17). It doesn't make that decision.

**Status at the release candidate** (C3 `e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39`, `1.0.0-rc.1`):
- The licence table and the identifier list are complete for the three archives built on the Mac at C3.
- **The Windows x86-64 column is open** (§3). The Windows archive exists: PC job 81 built it at C3, with its SBOM
  (`m08-release-artifacts.json`). Its SBOM is not in the repository, so its per-crate licences are not tabulated here.
- **The Apache-2.0 `NOTICE` check is open** for all four archives (§3.3).
- **The owner decided B17 on 2026-12-03** (§5): the licence is `MIT OR Apache-2.0`; the name "Heimdall" and the macOS
  label prefix stay. The registry lookups were **dropped**: none was made.

## 1. Scope

m08-plan §2 (U4a) asks for three things:
1. **Registry lookups:** read-only lookups of the project name in the registries a release might use (§2).
2. **A licence table:** the dependency licences checked against the candidate project licences (§3).
3. **An identifier list:** the product identifiers that embed the repository owner's account name, and those that embed the project name, which a rename would touch (§4).

This page uses only material in the repository and the C3 build outputs. The owner's choices weren't decided here; §5 records them (2026-12-03):
- the project licence (`Cargo.toml` `license = "UNLICENSED"` today);
- `LICENSE`;
- `SECURITY.md` (B18);
- the name.

## 2. Registry lookups: dropped

The lookups send the project name to outside services. They waited for the owner's approval, which was part of the B17 question. On 2026-12-03 the owner confirmed the name "Heimdall" and the lookups were dropped: **none was made**, and this release publishes nothing to any of the registries below.

**The lookups that were proposed:** unauthenticated, read-only requests for the name `heimdall`. Each one's HTTP status and any match would be recorded here, with the date. The registries:
- crates.io;
- PyPI;
- npm;
- Homebrew formulae and casks;
- winget-pkgs;
- a GitHub repository search.

## 3. The dependency licences

**The source:** the CycloneDX SBOMs of the three C3 archives built on the Mac. Each was built by `tools/packaging/build-release.sh` from the package-, target- and feature-selected graph, and checked by `provenance.py`.

**Windows x86-64 (open).** The C3 Windows archive exists: `heimdall-1.0.0-rc.1-x86_64-pc-windows-msvc.zip`, built by
`build-release.ps1` in PC job 81 (sha256 `e1745ce0…`). What is recorded about its SBOM and notices
(`tests/evidence/m08-release-artifacts.json`; `tests/evidence/artifacts/m08-archives-c3/c4-checks/checks.txt`):
- the SBOM `heimdall-1.0.0-rc.1-x86_64-pc-windows-msvc.cdx.json`, sha256 `47c97954…`, 210 components, valid
  CycloneDX 1.5 (0 errors at C4 round 4);
- `THIRD-PARTY-NOTICES.txt` in the zip, 404,492 bytes, sha256 `900bcde4…`, listed in its `MANIFEST.sha256` with a
  matching digest.

The SBOM file itself was checked from job 81's outputs outside the repository (`<job 81 c1>` in `checks.txt`) and is
not committed, so this page can't tabulate it. The Windows column of §3.1 and the Windows-only crates (`windows-sys`, `windows-targets` and their kin) are
open until the SBOM is read from the archive (or its committed copy) and tabulated here.

**The 20 workspace crates** carried the placeholder `UNLICENSED` at C3, so the C3 SBOMs below declare it. B17 (§5) sets `MIT OR Apache-2.0` at X; the candidate flow allows that one `Cargo.toml` line to change after T. `deny.toml` keeps `[licenses.private] ignore = true` for them: they are not published.

### 3.1 The licence expressions, by number of components

| Licence expression (as declared) | macOS arm64 | Linux arm64 | Linux x86-64 |
|---|---|---|---|
| `MIT OR Apache-2.0` / `Apache-2.0 OR MIT` | 144 | 180 | 181 |
| `MIT` | 37 | 46 | 46 |
| `Unlicense OR MIT` | 4 | 4 | 4 |
| `BSD-3-Clause` | 3 | 3 | 3 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 1 | 2 | 2 |
| `Zlib` | 1 | 1 | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 | 1 | 1 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 | 1 | 1 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 1 | 1 | 1 |
| Public domain (the SQLite blessing; bundled C) | 1 | 1 | 1 |
| `UNLICENSED` (this workspace) | 20 | 20 | 20 |
| **Components** | **214** | **260** | **261** |

### 3.2 The less common licences

These are the components whose licence isn't simply MIT and/or Apache-2.0. All three targets have each of them unless the row says otherwise.

| Component | Licence |
|---|---|
| `curve25519-dalek` 4.1.3, `ed25519-dalek` 2.2.0, `subtle` 2.6.1 | `BSD-3-Clause` |
| `foldhash` 0.2.0 | `Zlib` |
| `byteorder` 1.5.0, `jiff` 0.2.38, `jiff-core` 0.1.1, `memchr` 2.8.3 | `Unlicense OR MIT` |
| `ryu` 1.0.23 | `Apache-2.0 OR BSL-1.0` |
| `unicode-ident` 1.0.27 | `(MIT OR Apache-2.0) AND Unicode-3.0` |
| `zerocopy` 0.8.63 | `BSD-2-Clause OR Apache-2.0 OR MIT` |
| `rustix` 1.1.6 (all three); `linux-raw-sys` 0.12.1 (Linux only) | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` |
| `sqlite` 3.54.1 (bundled C source) | public domain (the SQLite blessing) |

### 3.3 Against the candidate project licences

`deny.toml`'s allow-list holds only permissive licences:
- MIT;
- Apache-2.0, and Apache-2.0 WITH LLVM-exception;
- BSD-2-Clause and BSD-3-Clause;
- ISC;
- Zlib;
- Unicode-3.0;
- BSL-1.0;
- Unlicense;
- CC0-1.0.

The one recorded exception is `webpki-roots` (CDLA-Permissive-2.0), which only the `iroh` source build uses; release archives are built without it.

No dependency licence is copyleft or carries a field-of-use restriction. So any of the usual project licences can take these dependencies:
- **MIT;**
- **Apache-2.0;**
- **MIT OR Apache-2.0,** the Rust ecosystem's convention;
- **BSD-2-Clause and BSD-3-Clause;**
- **a proprietary licence.**

Under each, the dependencies' conditions are met by shipping `THIRD-PARTY-NOTICES.txt`, which every archive already carries with each crate's licence text. Notes on particular dependencies:
- **BSD-3-Clause (`*-dalek`, `subtle`):** its non-endorsement clause limits promotion only.
- **Unicode-3.0:** it requires its notice, which is in the notices file.
- **The SQLite blessing:** it imposes no conditions.
- **Missing licence texts:** `provenance.py` fails a build when a crate's licence text is missing.
- **Apache-2.0 `NOTICE` files:** whether any dependency ships one that would have to be redistributed hasn't been checked yet, for any of the four archives. That check is open, for the archives packaged at X+1.

**How the choice is checked at packaging** (`tools/packaging/README.md`, the candidate flow):
- The `Cargo.toml` `license` value must be a valid SPDX expression accepted by `deny.toml`'s allow-list.
- It must equal the licence `LICENSE` names on its `SPDX-License-Identifier:` line.

## 4. Identifiers a naming decision touches

### 4.1 The repository owner's account name

**One product identifier embeds it:** `LAUNCH_AGENT_LABEL_PREFIX = "io.github.amanthanvi.heimdall."`, at `crates/runtime/src/autostart/render.rs:22`. That's the macOS login entry's label prefix.
- It is compiled into the macOS executable. In the C3 darwin archive, it's the only member that contains the account name.
- `build-release.sh` allows exactly that label in the artifact scan (`--allow-exact`), and drops the allowance if the label is renamed.
- **Renaming it changes the binary,** which makes a new candidate (m08-plan §6.5). Existing installations keep a login entry under the old label, so a rename also needs an upgrade path that removes the old entry.

**Outside the product,** the account name appears only in tests and native harnesses, none of which ships:
- `tests/e2e/service_login_m04.rs`;
- `tests/integration/login_entry_m04.rs`;
- the `run-windows-local.ps1` scripts' default repository URL.

### 4.2 Identifiers built on the project name

A different project name would touch these. Several are persisted on users' machines, so renaming after a release needs migration. Before 1.0 there are no installations to migrate.
- **Credential store items:**
  - `heimdall-mgmt`, `heimdall-iroh`, `heimdall-issuer/…` (`crates/credential/src/{mgmt.rs:76,iroh.rs:79,lib.rs:58}`);
  - the Secret Service attributes `heimdall_application`, `heimdall_environment_id` and `heimdall_endpoint_id` (`crates/credential/src/{mgmt/linux.rs,iroh_linux.rs}`);
  - the DPAPI entropy and key-file magic strings (`heimdall-mgmt/1 …`, `heimdall-iroh/1 …`).
- **Local endpoints and paths:**
  - the Windows pipe prefix `//./pipe/heimdall-` (`crates/credential/src/endpoints/mod.rs:87`);
  - the agent directory prefix `heimdall-mgmt-`;
  - the container mount `/run/heimdall` (`crates/app/src/environments.rs:27`).
- **Service registration:**
  - the systemd unit `heimdall.service` (`crates/runtime/src/autostart/render.rs:25`);
  - the macOS label in §4.1.
- **Formats:** `heimdall-recovery-bundle/1`, `heimdall-portable/1`, `heimdall-support-bundle` (`crates/contract/src/`), and the `heimdall-page-token/1` MAC context.
- **Interfaces:**
  - the executable name `heimdall`;
  - the `HEIMDALL_*` environment variables;
  - the user-visible command text throughout the CLI and TUI.

## 5. The owner's decisions (B17, 2026-12-03)

- **Licence:** `MIT OR Apache-2.0`, the Rust ecosystem's convention, one of the candidates in §3.3. `LICENSE` names it
  on its one `SPDX-License-Identifier:` line and carries both texts: the MIT licence ("Copyright (c) 2026 The Heimdall
  contributors") and the Apache License 2.0, appended byte for byte from the dependency `zeroize` 1.9.2's
  `LICENSE-APACHE` (sha256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`, the same file
  `tinyvec` and `zeroize_derive` ship). The root `Cargo.toml` `license` line
  carries the same expression. `fuzz/Cargo.toml` still says `UNLICENSED`: `fuzz/**` is an executable input under the
  candidate flow's check A, and the fuzz crate is not shipped.
- **A stale comment, kept on purpose:** the two comment lines above the root `Cargo.toml` `license` line still call
  `UNLICENSED` a placeholder. Check A allows only the `license` line itself to differ from T, so the comment is
  corrected after the release, with the fuzz manifest's licence.
- **Name:** "Heimdall" stays, and so do the identifiers in §4.2.
- **The macOS label prefix:** `io.github.amanthanvi.heimdall.` (§4.1) stays.
- **Registry lookups:** dropped (§2).
- **Reporting route (B18):** GitHub private vulnerability reporting, in `SECURITY.md`.
