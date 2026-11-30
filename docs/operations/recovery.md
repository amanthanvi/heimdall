# Recovery

> **Final text for the candidate (M08 U7b, 2026-11-29),** on the command names of main `954a1512`; `tools/validation/docs_commands_check.py` checks them. Nothing here is a release claim until the candidate's claim audit (m08-plan U8).

## Heimdall says its state is damaged

Heimdall stops granting access and tells you so. It never starts over silently, because
starting over would create a new identity and strand what you enrolled.

```
heimdall doctor
heimdall status
heimdall state status
heimdall state restore --backup <file>
heimdall state reset
heimdall state repair
```

- **Status** shows the store's health, its current generation, the earlier generations and
  the backups. It changes nothing.
- **Restore** rebuilds the state from one of this installation's own backups. It keeps your
  identity, destinations, profiles and enrollments. **It restores no access:** every grant
  is ended, every standing permission is paused with a cutoff at the restore time,
  invitations are void and Iroh exposure is disabled. Every paired management client is
  quarantined, and 1.0 cannot approve it again: revoke it and invite the device again (for a
  remote runner, from a fresh owner controller; see `docs/user/limitations.md`). A request
  you made before the restore never runs twice: retried, it gets the answer already recorded
  for it, or is refused (`REQUEST_STALE`).
  A backup from another installation is refused, and so is a backup file another account can
  write: on Linux and macOS one owned by another account, or group- or world-writable; on
  Windows one whose permissions let another account write it. The refusal names the file and
  how to fix it.
- **Reset** starts a new installation with a new identity. It first lists what that leaves
  behind on remote hosts. If it cannot list it, it says so, and you must confirm that
  sentence. Reset never runs unattended. It is also how you recover from a purge that
  stopped part-way through removing the state store.
- **Repair** is for a damaged request ledger (`ledger_damaged`). It turns every readable
  request after the damage into a fence, so none of them runs again, raises the restore
  epoch, and cuts the ledger at the first damaged record. What it cannot cover, and says: a
  request among the dropped records, retried without its epoch, could run again.
- Restore, reset and repair each show what they will do and ask you to type a confirmation
  at this terminal. Every earlier generation is kept beside the new one until you remove it.

Your ordinary `ssh` configuration is not affected by any of them.

If Heimdall says the state was written by a newer Heimdall (`state_newer_than_build`), an
older executable is running on a state a newer one changed. It refuses that state and changes
nothing. Run the newer build again (see `update-and-rollback.md`).

## The issuer cannot read its CA key

```
heimdall issuer status
heimdall issuer restore --backup <file>
```

Use the offline backup made when the issuer was created. The restored key is the same CA,
so remote hosts that trust it need no change.

## A device is lost

On another device that manages the same remote hosts, remove the lost device's enrollments
(see `unenrollment.md`). If the lost device was paired with a remote runner, revoke its
client from an owner controller: `heimdall environment revoke-client <environment> <client>`.
A replacement device gets a new identity: copying a state directory to it does not make it
the lost one.

## Asking for help

```
heimdall support bundle --preview
heimdall support bundle --out <file>
```

A bundle is made only when you ask. `--preview` shows its exact bytes and writes nothing;
scripts and agents use it. `--out` shows the same bytes and writes them, to a new owner-only
file, only after you type `yes` at a terminal. Without a terminal, or with
`--non-interactive`, it writes nothing.

Beside the bundle, Heimdall writes `<file>.inverse-map.json`, also owner-only. It maps the
bundle's placeholders back to the real names. It is not part of the bundle: keep both off
shared storage, and never send the inverse map.

A bundle holds codes, counts and placeholders, never free text, keys or session content.
With `--include-identifiers`, user and host names, aliases, paths, key fingerprints and
Heimdall IDs are written as themselves; labels and key comments stay placeholders.
