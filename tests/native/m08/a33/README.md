# M08 A33: the update-artifact scan and the defaults audit

Two harnesses for rows of m08-plan §7.3 (A33, secrets and data minimization) that had none:
**update artifacts** and **the defaults audit (`defaults_audit`)**. They are harnesses only. The
runs that count are at the release candidate; the runs below are rehearsals. No evidence record
is created or edited here (U8 owns `tests/evidence/m08-a33-secrets.json`).

Both harnesses use only the standard library, run Python under `python3 -I`, and execute nothing
they read. Canaries and fixture keys are made per run and never committed or printed. A hit names
the file and the needle (the canary's *name*, or "fixture private key journey-k0"), never a value
or a key byte. Each harness refuses its own output (exit 2, nothing kept) if that output would
hold a needle form, the canary prefix, an input's absolute path or the host account's home path.

## Files

| File | What it is |
|---|---|
| `artifact-scan.py` | The update-artifact scan (host; reads archives and a kept journey) |
| `defaults-audit.sh` | The defaults audit's driver (host): two container runs, then `audit-analyze.py` |
| `audit-entry.sh` | The product container's entry: settle, window, the journey as `soaks`, the listings |
| `auditor.py` | The observer (sidecar container): capture, sockets, processes, maps |
| `audit-analyze.py` | The defaults audit's judgement (host); one step per §7.3 part and per privacy-defaults row |
| `journey-hooks.sh` | Sourced by `tests/native/m08/lifecycle/journey.sh` only with `--keep`/`--canaries` (release builds only) |
| `pty-session.py` | Types one line into `heimdall connect` on a pseudo-terminal (the keystroke canary) |
| `a33lib.py` | Shared: canaries, needles (M03's), byte and SQLite scans, residue table, step lines, leak guard |
| `a33-selftest.py`, `selftest.sh` | Self-tests on synthetic inputs, safe on any host |

The lifecycle journey got two additive options (`journey.sh --keep DIR --canaries FILE`, and the
same on `run-journey.sh`). Without them nothing changes; with them `journey.sh` sources
`journey-hooks.sh`, which plants the canaries, runs the fixture sessions the canary file's plan
names (one `a33_*` step each) and, as its last act, keeps in `DIR` what the harnesses read.

## The canaries

`a33lib.py make FILE NAMES PLAN` writes a fresh canary file (mode 0600). Each value is the canary
prefix, a kind tag and 24 random hex digits. Nothing prints a value; the journey hooks read them
into shell variables inside the disposable container only.

| Name | Planted in | Allowed where |
|---|---|---|
| `env_value` | an unrelated environment variable (`HM_A33_UNRELATED`) of every process the journey starts (M03's environment canary) | nowhere |
| `key_comment` | the comment of the provider agent's fixture key (M03's key comments) | nowhere |
| `config_comment` | a comment line of the user's own `~/.ssh/config` | the user's own file, and residue the product states as `secret_material` (its snapshots of that file) |
| `session_command`, `session_output` | an ordinary `ssh hmjourney '<command>'` through the managed alias, its command line and its output (built on the remote side, so the whole value only exists in the output) | nowhere |
| `run_argv`, `run_output` | `heimdall run --profile hma33 -- ssh hmjourney '<command>'`, its argument vector and output | nowhere |
| `connect_keystrokes`, `connect_output` | an interactive `heimdall connect hmjourney` on a pseudo-terminal: the typed line and its output | nowhere |

Plus, as needles: the fixture private keys the journey made (the provider key `journey-k0` and the
fixture sshd's host key), by M03's K_ca rule (`tests/e2e/exit_m03/scan.rs`: the armoured text, each
base64 body line carrying private-seed bytes, the 32-byte seed and the 64-byte private field), and
the bare canary prefix (data files only: the product's redactor carries it as a constant). Every
canary and key form is looked for raw, in UTF-16 (both byte orders), hex and HEX, and base64 and
base64url at each of the three alignments. The generic rules: any other canary-shaped value
(`tools/packaging/verify_artifact.py`'s shape); private-key armour normalized (any casing, spacing
or dashes, also split over two lines), the PuTTY and PEM-encryption headers, and the
openssh-key-v1 magic raw and base64. Executables get the per-run canaries, the canary shape, the
keys and `verify_artifact.py`'s strict armour rule only. SQLite files are also read through SQLite
(a copy, with its write-ahead log): every text and blob cell.

The control: the provider key's **public** blob, which the store keeps by design. Finding it shows
the scan reads the store; not finding it fails the scan.

Not planted, and why: canaries in host names, user names and paths. The store keeps those
identifiers by design (the catalog), so they would be by-design hits here; the support bundle rows
of §7.3 (pseudonyms only) are where they are tested. M03's store canary (a secret-store item) needs
a Secret Service, which the M08 container lacks (see Blocked).

## The update-artifact scan

```
python3 -I tests/native/m08/a33/artifact-scan.py --archive <older archive> --archive <candidate archive> \
    --journey <kept dir> [--install-ps1-output <file>]... --out <new dir>
```

- `--archive`: each archive is read member by member in memory (2 GiB cap), never unpacked to disk.
- `--journey`: a directory kept by `journey.sh --keep` (via `run-journey.sh --keep DIR --canaries FILE`):
  `KEPT`, `facts.txt`, `installer/*.out` (install.sh's stdout and stderr for install, refused
  update, update, rollback, roll forward), `product/uninstall.txt` (the uninstall answer),
  `product/json/` (every JSON answer the journey kept), `home/` (the account's home after the
  journey, the journey's scratch left out, links not followed, sockets skipped, `modes.txt`),
  `needles/` (the canary file and the fixture keys).
- `--install-ps1-output`: install.ps1's captured output from a PC run (UTF-8 or UTF-16), repeatable.

It lists the residue uninstall reports, each with the sensitivity the product states, the
product's description and the source line of that statement (`crates/heimdall/src/uninstall_cmd.rs`
`RESIDUE`, and the class's meaning from `crates/contract/src/setup.rs` `RemainingArtifactSensitivity`).
A backup-like file on disk that uninstall does not list (`state.db.v*.backup`, a file under a
`backups/` directory, `heimdall.previous*`) is still scanned, and fails the listing step.

Output: `<out>/result.json`, `<out>/artifact-scan.log` (redacted), and on stdout a
`### a33-artifact-scan` header with these steps. Exit 0 when no step failed, 1 when one did, 2 on a
usage error, an input it cannot use, an internal error, or the leak guard.

| Step | Passes when |
|---|---|
| `a33_scan_inputs_complete` | every file was read, install.sh output was kept, and uninstall listed its residue |
| `a33_archives_hold_no_canary_or_private_key` | no hit in any archive member |
| `a33_previous_binary_holds_no_canary_or_private_key` | a previous-binary copy exists and holds no hit |
| `a33_previous_binary_is_an_archive_executable` | it is byte-identical to a scanned archive's executable (or the journey's older one) |
| `a33_migration_backups_hold_no_canary_or_private_key` | a migration backup or earlier store generation exists and holds no hit |
| `a33_other_residue_matches_its_stated_sensitivity` | the rest of the residue holds no hit (the config canary only in `secret_material` residue) |
| `a33_install_sh_output_holds_no_canary_or_private_key` | no hit in install.sh's captured output |
| `a33_install_ps1_output_holds_no_canary_or_private_key` | no hit in the given install.ps1 output; `skipped` without one, never passed |
| `a33_backups_listed_as_residue_with_their_sensitivity` | uninstall lists a migration backup; every item has a sensitivity equal to the product's table; nothing backup-like on disk is unlisted |
| `a33_scan_controls` | the public-blob control is found in the listed residue, and the config canary in a `secret_material` snapshot |

The journey hooks add these steps to the lifecycle journey's own output (`### lifecycle-journey-release`):
`a33_fixture_session_through_the_alias`, `a33_heimdall_run_session`,
`a33_connect_session_with_keystrokes`, `a33_kept_for_the_scan`, and with plan item `preview` (the
defaults audit's) `a33_runtime_view_recorded` and `a33_support_bundle_preview_writes_nothing`.

## The defaults audit

```
bash tests/native/m08/a33/defaults-audit.sh --dir <dir with the archive and SHA256SUMS> --archive <name> --out <new dir>
```

It refuses when any `HEIMDALL_TEST_*` variable is set (before any Docker call), and the product
container's entry refuses outside a container, as `journey.sh --build release` does. Each run:

1. **The product container** has run-journey.sh's settings: image `hm-m08-soak:1`, `--init`, 2 CPUs,
   2 GiB, 512 processes, the repository and the archive read-only, Docker's default capabilities
   (none added), not privileged, no published port. Run 1 has `--network none`. Run 2 is on a new
   `docker network create --internal` network: no route out, no published port.
2. **The observer** is a second container that joins the product container's network and process
   namespaces (`--network container:<p> --pid container:<p>`) with every capability dropped except
   `NET_RAW` (the AF_PACKET capture), `SYS_PTRACE` (the executables, memory maps and open sockets of
   processes, which the runtime's non-dumpable flag hides even from root) and `DAC_READ_SEARCH`
   (listing `/proc/<pid>/fd` of the account's processes; without it a socket of an ordinary,
   dumpable process cannot be tied to its process, and the "no Heimdall socket" check would pass
   without evidence). It also has `no-new-privileges`, a read-only root file system, 1 CPU, 512 MiB
   and 64 processes. It reads `/proc` only and writes only its output directory.
   **Why a sidecar and not a capture inside the container:** the product container keeps exactly the
   journey's capabilities (giving it `NET_RAW` would change what is audited), and a sidecar on the
   same internal network would see neither the product's loopback nor its unicast traffic. Sharing
   the namespace lets the observer see every interface of it, loopback included.
3. `audit-entry.sh` (as the container's root) waits for the observer, waits until no interface but
   loopback has sent for 5 s (the interface's bring-up), marks the window start, lists `/tmp`,
   `/var/tmp`, `/dev/shm` and `/run`, runs the **lifecycle journey with one archive** as the
   disposable account `soaks` (`journey.sh --build release --keep --canaries`, plan
   `session,run,connect,preview`: a default install from the archive alone, setup, a login,
   `heimdall connect`, the runtime's view, the three fixture sessions, the support bundle preview, a
   held session, uninstall), lists the directories again and copies each new file for the scan, and
   marks the window end.
4. `audit-analyze.py` judges both runs.

| Step | Passes when |
|---|---|
| `a33_defaults_run1_no_network_containers_unprivileged_no_published_port` | neither container is privileged, has a published port or the host's network; the product is on `none` with no capability added; the observer's capabilities are exactly the three; no interface but loopback is up |
| `a33_defaults_run1_no_network_first_journey_completes` | the journey exited 0, no step failed, and its install, setup, login, connect, runtime view, fixture sessions, preview and keep steps passed |
| `a33_defaults_run1_no_network_observer_complete` | the observer ran across the whole window, stopped at its end, dropped no packet, saw a Heimdall process and read its maps |
| `a33_defaults_run2_internal_network_*` (the same three) | the same, on the internal network (`network.json` says `internal: true`; an interface to it is up) |
| `a33_defaults_run2_no_packet_leaves_loopback` | no packet on any interface but loopback inside the window, and the kernel's own counters show none sent |
| `a33_defaults_no_listening_tcp_or_udp_socket` | no TCP socket listening, no UDP socket bound and no raw socket, in either run, beyond the named fixture endpoints: the journey's fixture sshd (127.0.0.1) and, in run 2, Docker's embedded resolver (127.0.0.11, held by no process in the container) |
| `a33_defaults_no_heimdall_network_socket` | no Heimdall process held an IPv4 or IPv6 socket in any state, and every open socket is tied to its process (or explained by its addresses: Docker's resolver, the fixture sshd and its clients) |
| `a33_defaults_loopback_traffic_explained` | every loopback flow is the journey's ssh to its fixture sshd, or a lookup through Docker's resolver by a program that is not Heimdall |
| `a33_defaults_control_endpoint_is_per_user` | each listening Unix socket Heimdall holds is a path under the account home, owned by the account, owner-only (itself or a directory above it) |
| `a33_defaults_store_and_logs_hold_no_session_content` | no hit in Heimdall's directories (store, also through SQLite, logs, configuration, runtime); the control is found in the store; the sessions ran |
| `a33_defaults_account_files_hold_no_canary` | no hit in the rest of the account's files, the new files in the world-writable directories, or the product's kept outputs (support bundle preview, stop preview, uninstall answer) |
| `a33_defaults_transport_off_until_asked_for` | no row in `transport_keys`, `route_consents`, `remote_clients`, `remote_invitations`, `remote_client_endpoints`; no route names the Iroh transport; the stop preview (taken while the runtime served) lists no transport or runner; no Heimdall UDP socket |
| `a33_defaults_no_bundle_until_asked_for` | no support bundle, inverse map, recovery bundle or export bundle anywhere (by the format constants in the product's source), and the preview wrote nothing and showed the bundle |
| `a33_defaults_no_extension_loads` | every executable mapping of a Heimdall process is a Heimdall executable or a library `verify_artifact.py`'s `LINUX_ALLOWED` names (or the C library's name-service modules); every data mapping is under the system's or Heimdall's own directories; every child, and every program a Heimdall process became, is a system program; no skill file, agent directory, archive file copy or other executable in the account's files |
| `a33_defaults_no_self_update` | the installed executable, while the runtime served, is the archive's executable |
| `a33_defaults_local_history_is_owner_only` | Heimdall's directories are 0700 and the account's (`crates/runtime/src/paths.rs`: "Every directory is created 0700"); the store is there; the log keeps at most `heimdall.log` and one previous file below the rotation size |
| `a33_privacy_<row>` (9) | one per row of `docs/security/privacy-defaults.md`, read from the document (table below) |
| `a33_privacy_rows_all_mapped` | every row of the document has a check, and no check names a row the document no longer has |

### The privacy-defaults rows

The rows are read from the document at run time; a new or renamed row fails
`a33_privacy_rows_all_mapped` until it has a check.

| Row | Step | Checked | Not checked, and why |
|---|---|---|---|
| Usage data, telemetry | `a33_privacy_usage_data_telemetry` | run 2: nothing left loopback; no Heimdall network socket; loopback flows explained; the archive's configuration schema has no setting named like telemetry, analytics, usage data, crash reports or metrics ("nothing to turn off") | data kept locally for a later upload is not looked for as such (the store and log scans look for this run's canaries) |
| Network connections made by Heimdall itself | `a33_privacy_network_connections_made_by_heimdall_itself` | no Heimdall IPv4/IPv6 socket in either run; run 2 nothing left loopback and the kernel counted nothing sent; loopback flows are the user's ssh; the user's ssh works (journey steps) | a socket opened and closed between two 0.1 s samples is not tied to its process; the capture still sees every packet it sends, and an attempt off the internal network fails in the kernel without a packet, which a name lookup (visible on loopback) precedes |
| Listening network ports | `a33_privacy_listening_network_ports` | no TCP or UDP listener beyond the named fixture endpoints; the control endpoints (`control.sock`, `signing.sock`) are Unix sockets under the account home, owner-only | none |
| Recording of commands, output or keystrokes | `a33_privacy_recording_of_commands_output_or_keystrokes` | the session, `run` and `connect` canaries are in none of Heimdall's files, the account's other files, new files in the world-writable directories, or the product's outputs; the control shows the store is read | memory is not inspected |
| Reachability through a relay or peer-to-peer transport | `a33_privacy_reachability_through_a_relay_or_peer_to_peer_transport` | the transport tables are empty, no route names the transport, the stop preview serves none, no Heimdall UDP socket; run 2 nothing left loopback | the platform key store is not inspected (no Secret Service in the container); `transport_keys` is the product's record of each endpoint key it made |
| Plug-ins, helpers or skills installed or loaded automatically | `a33_privacy_plug_ins_helpers_or_skills_installed_or_loaded_automatically` | the mappings, children and programs-became of Heimdall processes; no skill, agent directory, archive copy or other executable in the account's files | a child that exits before its executable is read is listed by name, not judged (any file it would run is still covered by the executable check); macOS and Windows installs are not audited here |
| Update checks and self-update | `a33_privacy_update_checks_and_self_update` | nothing left loopback; no Heimdall network socket; the installed executable is the archive's; no other executable appeared | a check made only on a network with a route out is not exercised (the audit has no route out by design); it would first show as a name lookup or a packet |
| Local history | `a33_privacy_local_history` | owner-only directories, the store on this machine, the log's rotation bound; nothing left the machine | the retention periods (seven days, 30 or 37 days, the ledger trim) need days of trusted time: the unit tests the document's Local retention section links |
| Support bundles | `a33_privacy_support_bundles` | no bundle of any kind without the command; the preview wrote nothing, showed the bundle and holds no canary; nothing was sent | "kept as local files, with the map beside it" is the written bundle's behaviour, which the first journey never asks for: A33's support bundle rows (`e2e_support_bundle`, `adversarial_support_bundle_redaction`) |

## How §7.3's rows map

| §7.3 row | Where |
|---|---|
| M03's rows, by reference | not here: rerun at the exit build (U8's `M03-A33` group) |
| the support bundle rows | not here: the bundle tests (U8's A33 tests); the audit adds that the preview writes nothing and holds none of its canaries |
| update artifacts: the archives | `a33_archives_hold_no_canary_or_private_key` |
| update artifacts: the previous-binary copy | `a33_previous_binary_holds_no_canary_or_private_key`, `a33_previous_binary_is_an_archive_executable` |
| update artifacts: the migration backups | `a33_migration_backups_hold_no_canary_or_private_key` |
| update artifacts: the install scripts' output | `a33_install_sh_output_holds_no_canary_or_private_key`, `a33_install_ps1_output_holds_no_canary_or_private_key` |
| the backups listed as residue with their sensitivity | `a33_backups_listed_as_residue_with_their_sensitivity` (plus the log's residue list with source lines) |
| defaults audit: a default install, setup and first journey with no network completes | `a33_defaults_run1_no_network_first_journey_completes` (and its container and observer steps) |
| a second run on an internal network with a capture: no packet leaves loopback | `a33_defaults_run2_no_packet_leaves_loopback` |
| ... and no listening TCP or UDP socket | `a33_defaults_no_listening_tcp_or_udp_socket` (both runs; each fixture endpoint named) |
| the store and the logs hold none of the fixture session's content | `a33_defaults_store_and_logs_hold_no_session_content` |
| the transport feature and every bundle are off until asked for | `a33_defaults_transport_off_until_asked_for`, `a33_defaults_no_bundle_until_asked_for` |
| nothing loads an extension | `a33_defaults_no_extension_loads` |
| the cross-user rows | not here: B2 |

## At the candidate

1. Build or take the candidate's Linux arm64 archive and the previous build's archive, with the
   external `SHA256SUMS` listing both, in one directory. (An older build whose store predates the
   generation layout is what journey 2 of §7.2 expects.)
2. The lifecycle journey with the update, kept for the scan:
   ```
   python3 -I tests/native/m08/a33/a33lib.py make <scratch>/canaries.env \
       env_value,key_comment,config_comment,session_command,session_output,run_argv,run_output,connect_keystrokes,connect_output \
       session,run,connect
   mkdir -m 700 <scratch>/keep
   bash tests/native/m08/lifecycle/run-journey.sh --dir <dir> --old <previous archive> --new <candidate archive> \
       --keep <scratch>/keep --canaries <scratch>/canaries.env
   ```
3. A PC run of the candidate's install.ps1 with its stdout and stderr captured to files.
4. The scan: `python3 -I tests/native/m08/a33/artifact-scan.py --archive <previous> --archive <candidate>
   [--archive <the other candidate archives>] --journey <scratch>/keep --install-ps1-output <file>... --out <new dir>`.
5. The audit: `bash tests/native/m08/a33/defaults-audit.sh --dir <dir> --archive <candidate archive> --out <new dir>`.
6. Keep `result.json`, the `.log` and the stdout of each; remove the scratch and output directories
   afterwards (they hold the run's canary file and fixture keys).

## Self-tests

`bash tests/native/m08/a33/selftest.sh`: no Heimdall executable, container, network or Docker call.
`a33-selftest.py` builds per-run canaries and a synthetic OpenSSH ed25519 key (random bytes in the
format), fake executables, archives, kept journeys and observer output, runs both harnesses on a
clean case and on planted ones, and checks the exit code, the failing step, and that no output holds
a canary value, the prefix or a key form. Planted cases include: a canary in a migration backup
(a SQLite cell, and base64-encoded), the config canary in a backup that is not `secret_material`,
the fixture key (whole, and one seed-carrying body line) in install.sh output, split armour in
another casing, an unknown key's armour, a canary in UTF-16LE install.ps1 output, a canary in the
previous binary, a previous binary not from an archive, an unlisted backup, a missing or wrong
sensitivity, a refused uninstall, the bare prefix in an archive's data file, a file named after a
canary (withheld); and for the audit: a TCP socket Heimdall listens on, a bound UDP socket, a packet
to 192.0.2.1:443 (captured, and only counted by the kernel), an unattributed lookup, capture drops,
session content in the store and (hex) in the log, the config canary in the log, a store without the
control, a canary in a new `/tmp` file, a plug-in mapping, a data mapping in `/tmp`, a helper child,
a Heimdall process that becomes a non-system program (and one that becomes ssh, which passes), a
skill copy, a socket no process holds, an interface up in the no-network run, a transport key, a
served transport, a support bundle and an export bundle written without their commands, a replaced
executable, an open state directory, an abstract control socket, a privileged container, a failed
journey step, a telemetry setting in the schema, and a document row without a check. Then
`auditor.py --self-test` (parsers on synthetic `/proc` text) and the refusals of `defaults-audit.sh`,
`audit-entry.sh`, `journey.sh --keep` and the hooks.

## Blocked, and why

| What | Status | Missing input |
|---|---|---|
| install.ps1's output at the candidate | `blocked` | a PC run of the candidate archive's install.ps1 with its output captured (the rehearsal used PC job 57's outputs of `7905a671`) |
| the update-dependent scan steps (previous binary, migration backups, residue listing) at the candidate | `blocked` | a lifecycle journey whose update completes: in the rehearsal it does not (below) |
| M03's store canary (a secret-store item) | `blocked` | a Secret Service (D-Bus session and keyring) in the M08 image; M03's own rows cover it by reference |
| canaries in host names, user names and paths | not planted | by design here (the store keeps identifiers); the support bundle rows test them |
| the cross-user rows | `blocked` | B2: the disposable second Windows account |
| retention periods; "kept as local files" for a written bundle | not checked here | the unit tests and the bundle tests named above |

## Runs

| Date | Inputs | Result |
|---|---|---|
| 2026-11-30 (rehearsal, not candidate evidence) | Linux arm64 release archives built with `tools/packaging/build-release.sh aarch64-unknown-linux-gnu`, tree clean: older `main` at `3716ae1f` (the commit before the generation layout; flat store, newest migration `0014`), sha256 `09336a4a…36e3df`; newer `main` at `5fefa88d`, sha256 `6f0d7e0e…5f6826` (executable `e637c168…52a0`). Image `hm-m08-soak:1` (`880a9260…`), Docker 29.9.3 on a macOS arm64 host | **Lifecycle journey with `--keep`/`--canaries`** (plan `session,run,connect`): 28 ok, 7 failed. The A33 steps passed (`a33_fixture_session_through_the_alias`, `a33_heimdall_run_session`, `a33_connect_session_with_keystrokes`, `a33_kept_for_the_scan`). The 7 failures are the update path's, and the same 7 fail without the A33 options (24 ok, 7 failed): see "The update path" below |
| 2026-11-30 (rehearsal, not candidate evidence) | that kept journey, both archives, install.ps1 output of PC job 57 (`step7a`–`step7e`) | **Scan: exit 1.** No canary or key in the archives (217 files), the previous-binary copy (byte-identical to the older archive's executable), the migration backup the update left (`generations/g-…/state.db.v14.backup`, 749,568 bytes, also read through SQLite; found as unlisted residue), install.sh's output (5 files) or install.ps1's (5 files). Failed: `a33_scan_inputs_complete` and `a33_backups_listed_as_residue_with_their_sensitivity` (uninstall was refused, so nothing was listed), `a33_other_residue_matches_its_stated_sensitivity` (the config canary in the user's SSH-configuration snapshot, which no listing marked `secret_material`), `a33_scan_controls` (no listed residue) |
| 2026-11-30 (rehearsal, not candidate evidence) | the defaults audit's kept one-archive journey (run 1, below), the newer archive, two install.ps1 outputs | **Scan: exit 1, as expected for one archive.** Uninstall's residue listed with its sensitivities and source lines (`backup` `secret_material` `uninstall_cmd.rs:2220`; `state_store` `authority_records` `:2215`; `log` `identifiers` `:2245`); the controls found; no hit. Failed only what needs an update: the two previous-binary steps, the migration-backup step, and the listing step (no migration backup listed) |
| 2026-11-30 (rehearsal, not candidate evidence) | the newer archive | **Defaults audit: exit 0, 28 steps ok.** Run 1: only loopback up (the kernel's fallback tunnel devices down), 446 packets all on loopback, 6 flows all the journey's ssh to its fixture sshd, the only listener the fixture sshd, 0 drops, 114 samples. Run 2: 465 packets, none off loopback in the window (17 before it, the interface's bring-up), `eth0` counters 0 sent and 0 received in the window; listeners the fixture sshd and Docker's resolver; 13 sockets tied to their processes, 2 explained by address. Both: control endpoints `control.sock` and `signing.sock` (0600, in 0700 directories); store and logs 10 files, no hit, control found; transport tables empty, the stop preview serving nothing; no bundle; mappings: the executable, allowed libraries, and the store's `state.db-shm` (data); installed executable = the archive's; 0700 directories, one log file. Capabilities: product root Docker's default 14, the account none effective; observer `NET_RAW`, `SYS_PTRACE`, `DAC_READ_SEARCH` |

The first two defaults-audit attempts of that day failed on the harness, not the product, and the
harness was fixed: Docker 29's inspect has no `HostConfig.Init` key (settings are now selected from
the inspect JSON in Python); interfaces were judged by name (now by their up flag); the store's
`state.db-shm` mapping was judged as code (mappings are now judged by permission); sockets of the
account's ordinary processes could not be tied to a process (the observer now has
`DAC_READ_SEARCH`, and an unheld socket fails); and a Heimdall process that became `ssh` (`connect`)
kept its Heimdall identity (the observer now records the exec).

### The update path (a finding for A31, not fixed here)

With either older build (`3716ae1f`, flat store; or `e7fdb6d5`, the W3 merge, generation layout,
sha256 `42610861…80f5d8`) updating to `5fefa88d`, the journey's first `heimdall connect` after the
update answers `STATE_UNAVAILABLE` "this installation's kind cannot be read; nothing was launched"
(`crates/heimdall/src/launch_flow.rs:735`, `installation_is_runner` opening the not yet migrated
store read-only), and no runtime is serving afterwards. Then
`a31_update_keeps_the_environment_identity`, `a31_a_pre_migration_backup_exists` (the backup does
exist, but under `generations/g-…/`, where the step does not look),
`a31_the_pre_migration_backup_holds_the_work_done_before_the_stop`, `a31_connect_after_roll_forward`
and `a31_the_refused_rollback_changed_nothing` fail, and uninstall is refused
(`CAPABILITY_UNAVAILABLE`: "the outstanding remote obligations changed since you confirmed them"),
so `a31_uninstall_restores_the_users_ssh_config_byte_for_byte` fails too. Each archive alone passes
the one-archive journey (exit 0). Not investigated further: product code is outside this unit.

### Other observations

- In run 1 a Heimdall process started `git` and `systemctl` (system programs; both exited before
  their executables could be read, so they are listed by name).
- The agent sockets the journey's fixture `ssh-agent`s listen on are listed and not judged (not
  Heimdall's).

## Limits

- The observer samples `/proc` every 0.1 s: a socket or process that lives less than that may not be
  tied to its process. The capture still sees every packet on every interface of the namespace.
- On the internal network, a connection to an address off its subnet fails in the kernel without a
  packet; a name lookup, which would come first, is visible on loopback.
- With `SYS_PTRACE` and `DAC_READ_SEARCH` the observer could read the product container's files
  through `/proc/<pid>/root`; it reads only `/proc/<pid>/{stat,status,exe,fd,maps}` and `/proc/net`.
- The defaults audit is the Linux container's (m08-plan §7.3: "the Mac container for the defaults
  audit and the archive scan"); it says nothing about macOS or Windows installs.
