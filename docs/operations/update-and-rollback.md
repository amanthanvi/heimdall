# Update and roll back

> **Final text for the candidate (M08 U7b, 2026-11-29),** on the command names of main `954a1512`; `tools/validation/docs_commands_check.py` checks them. Nothing here is a release claim until the candidate's claim audit (m08-plan U8).

Heimdall never updates itself. An update is you running a newer archive's install script.

## Before you update

```
heimdall service stop --preview
```

Run this first: an update starts with the stop preview. The install script does not show it
for you; it only asks whether a runtime is running and refuses while one is. The preview lists
what stopping the runtime interrupts and changes nothing. In short:

- **New connections and signatures** through Heimdall wait until the runtime starts again.
- **Shared connections Heimdall manages are closed.** Stopping closes each SSH multiplexing
  master Heimdall owns, and every session running over one of them ends with it. A connection
  that `heimdall connect` or `heimdall run` started is left to its client, and a shell you
  opened any other way keeps running. The preview lists each connection Heimdall owns with
  what stopping does to it: `closed` or `left_to_client`.
- **Working keys held only in memory are gone.** Access you already approved is re-issued
  within its unchanged terms after the restart. Nothing that had ended comes back.
- **WSL and container endpoints** are unavailable until the restart.
- **On macOS, with a build that has no Developer ID signature,** the issuer may lose access
  to its CA key after the update. Have your offline backup and its passphrase at hand; see
  `docs/release-notes/m03-macos-ca-key-access.md`.

## Update

1. Verify the new archive against `SHA256SUMS` from the repository (see `install.md`).
2. Read the stop preview above, then stop the runtime: `heimdall service stop`.
   The install script refuses while a Heimdall process started from the installed
   executable is running, and asks the installed executable whether a runtime is running.
   `-AssumeStopped` (Windows) or `--assume-stopped` (macOS, Linux) skips that question and
   trusts you that nothing is running. A process started through a `subst` drive letter, an
   8.3 short name, or a relative or PATH-found name is not matched by the process check and is
   caught only by that question; use the flag only when you have checked yourself.
3. Run the new archive's install script. It keeps your current executable as
   `heimdall.previous`. If it is interrupted, run it again: it finishes the update. Until then
   the install path still holds a complete executable, the old one or the new one (macOS and
   Linux). On Windows a running program cannot be replaced in one step, so for an instant
   the install path has no `heimdall.exe`; if the install stops exactly there, your previous
   executable is under its `.previous` name and its WSL helper may still be at the current
   name, and running the same archive's script again finishes the update. On every platform the executable and its helper are
   replaced together, never one without the other. On Windows the previous executable and
   its WSL helper are kept as one pair, `heimdall.previous.exe` and
   `linux-x86_64.previous`: an update replaces that whole pair with the one that was in
   place, even when the helper did not change, so the previous pair always matches. When
   only the helper is missing or damaged under an executable that is already this version,
   the script repairs the helper in place and leaves the previous pair as it was. If it
   cannot keep your current executable (for example, the disk is full), it stops before
   replacing anything and says so.
4. `heimdall status`, then `heimdall doctor`.

An update keeps your environment's identity, your profiles, your stops and pauses, your
revocations and your enrollments. If the state needs a new format, Heimdall writes a backup
first.

## Roll back

- **Same state format:** put `heimdall.previous` back. It serves the same state. On macOS and
  Linux, run `./install.sh --rollback` (with the same `--prefix`, if you gave one). It swaps
  the two executables: the previous one goes back in place, and the one it replaces becomes
  `heimdall.previous`. Like an update, it refuses while a runtime is running, and it first
  finishes or undoes a rollback that was interrupted. With no `heimdall.previous` it refuses
  and changes nothing. Running the older archive's install script again also puts the older
  executable back. On Windows, see the next item.
- **Windows:** `install.ps1 -Rollback` swaps the current pair with the previous pair. It
  first finishes or undoes a rollback that was interrupted. Then it refuses, and changes
  nothing, unless the previous pair is complete: the previous
  executable and, whenever the current install has a WSL helper, the previous helper with
  every helper file the archive's manifest names. When it refuses it names what is missing.
  If an update was interrupted, run that archive's `install.ps1` again to finish it; to go
  back to the older version, install the older archive again with its own `install.ps1`.
  A repair of a damaged helper that fails part-way leaves the executable unchanged and the
  helper possibly missing; running the script again repairs it.
- **The state format changed:** the older executable refuses the newer state and changes
  nothing: `heimdall status` answers `STATE_UNAVAILABLE` (`state_newer_than_build`, exit 5)
  and tells you to run the newer build, and the runtime does not start. Install the newer
  archive again. No way of running the older executable on that state again is tested for
  this release, so this runbook gives none.
- **One boundary is one-way:** a pre-release build that predates store generations cannot
  be rolled back to once the newer build has started adopting its state. Every released
  build is on the newer side of that boundary.
