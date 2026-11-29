# PC job 75: the W4 candidate run of record on Windows, at `894288fb` (2026-11-29)

**PASS.** This is the run of record because job 74 (at `b986c486`) failed. The orchestrator staged
the job and checked its outputs. They are redacted and scanned: no user, host, home, SID, canary or
token strings. The harness bundle (`s1-bundle.json`, 721 KB) is not copied here. Its counts are below,
and its named rows were checked from `tests.txt`.

| Step | Result |
|---|---|
| s0 | All three job hashes match. Medium integrity, `pwsh` 7.6.10. The J74-1 guard counts are 6, 2 and 1, so the `e2e_run_m02` hold was lifted. The owner's ssh/git digest is unchanged from job 74. |
| s1, the m02 harness | exit 0: 152 binaries, 3,872 passed, 0 failed, 52 ignored. No canary prefix. `windows_launch` skipped (its `argvdump` needs Go), as in earlier jobs. |
| s1, named W4 rows | All `ok` (see the list below). |
| s2 | exit 0. |
| s3, the link walk | exit 0, 1 passed, with Developer Mode on (`AllowDevelopmentWithoutDevLicense=1`) and no `blocked` line. |
| s3, the installer self-test | 86 ok and 0 FAIL from both Windows PowerShell 5.1 and `pwsh`. Both include "the refusal names the stop preview". |
| s4, the SEC-2 rows | All eight passed. The two owner-only rows ran with TEMP at `<R>\tmp-owner`. |
| s5, the payload test | exit 0 from both parents. |
| s6 | The digest is unchanged. Credential Manager: 173 entries at both ends. No `HKCU\Software\HeimdallTest` and no `%LOCALAPPDATA%\Heimdall`. No test residue (J74-5 closed). The only TEMP changes are GUID `.tmp` files that a system or owner process creates and deletes about once a minute. |

**The named W4, RF4 and RF4b rows, all `ok`:**
- `connect_refuses_the_in_box_client_without_the_pinned_redirect`;
- all 25 `a11::` tests and both `t01` tests, through the pinned redirect;
- J74-2's `e2e_request_epoch` tests;
- `e5` and `u5`;
- `executable_moved_…`;
- the W4A-1, W4A-2, W4A-3, W4B-2, restore-permission, W4B-11 and H5 WSL-helper tests;
- both log-purge tests, including the link/junction refusal;
- `windows_a_link_to_a_share_…`.

**A coverage gap:** `purge_sweep::tests::the_purge_deletes_the_state_logs_and_flat_migration_backups`
is `#[cfg(unix)]` (`purge_sweep.rs:4153`). So Windows' `remove_flat_backups` has no native test. On
Windows it is compiled and linted only, not verified.

**The bundle's digests:**
- **The bundle itself:** `s1-harness.txt` carries the redacted bundle, base64-encoded, between its
  `-----BEGIN HEIMDALL M02 WINDOWS BUNDLE-----` and `-----END …-----` markers. Its own line is
  `sha256-gzip: 4d04786e9f06d5573e13019135118430fe69e1ab812a28a20a89a30ee875dc9c`.
- **`s1-bundle.json`** (not copied here): sha256
  `d14ab77960ae1dcef09ff680902a68e7a95a869bdbabd5ed8386d292817095cf`.
- **The re-import:** the bundle can be re-imported from `s1-harness.txt` with
  `tests/native/m02/import-windows-bundle.py --bundle s1-harness.txt --label exit-894288fb --commit 894288fb1b6143b55f7e3d3cceb3da9717d745ec --artifacts-root <scratch>`.
  A dry run into a scratch root exited 0: 6 files and 3,923 test results, with no canary, SID or
  non-loopback-IP refusal. The artifact digest is
  `eba932dd5eb84fbc4b8dd3a8baadb4fe5252c4512e8cd62cf3099ba5247d1825`.
