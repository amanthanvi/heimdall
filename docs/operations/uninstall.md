# Uninstall

> **Final text for the candidate (M08 U7b, 2026-11-29),** on the command names of main `954a1512`; `tools/validation/docs_commands_check.py` checks them. Nothing here is a release claim until the candidate's claim audit (m08-plan U8).

```
heimdall uninstall
```

Uninstall puts your SSH and Git configuration back as it was before `heimdall setup`,
removes the login entry if you enabled one, stops the runtime, and lists what remains.

- **Remote enrollments are listed first,** each with `heimdall enroll remove <enrollment>`.
  Remove them (`unenrollment.md`), or acknowledge leaving them: type `yes` when asked, or pass
  `--keep-remote-enrollments` (the only way without a terminal). The state is then kept.
- **The CA key of each issuer is accounted for.** While an enrollment under its CA is not
  final, its key's store item is kept and the report says why. Otherwise uninstall offers to
  retire the CA, which deletes the item after a typed `yes`; without a terminal it names
  `heimdall issuer retire <fingerprint>` instead. Destroy the CA's offline backup yourself.
- **On a controller, each paired runner environment is listed** with
  `heimdall environment remove <environment>`. Removal is never promised for a runner that is
  offline.
- **On a remote runner, each paired client is listed** with the command that revokes it, which
  you run on a controller: `heimdall environment revoke-client <ENVIRONMENT> <CLIENT>`, with
  both values filled in. Uninstall also names the management lines it leaves in the runner
  account's `~/.ssh/authorized_keys`: the file, each line's number and its key's fingerprint.
  It never edits that file. A line's key can still log in to run its forced command until you
  remove the line by hand; each one ends `heimdall-mgmt:<client>`.
- **Your own SSH setup is preserved.** Lines Heimdall did not write are never changed. If
  you edited a file Heimdall manages, uninstall keeps your version and reports the conflict.
- **The state is kept by default.** `heimdall uninstall --purge-state` deletes it after
  showing what will be discarded and asking. It refuses while the rollback is incomplete (a
  conflict, or a copy or block left for you). It also refuses while remote enrollments remain,
  unless you add `--keep-remote-enrollments` and `--bundle <file>`: a recovery bundle this
  installation wrote with `heimdall issuer bundle --out <file>`, not redacted, after the last
  enrollment or CA change. The purge also deletes the state's migration backups and earlier
  generations, the snapshots of your original SSH and Git files, and Heimdall's logs, in the
  state directory or beside it (on Windows and under `HEIMDALL_HOME`). A log directory that
  fails the purge's checks stays; the report lists it and says why. In the Linux and macOS
  default layout the log directory, `$XDG_STATE_HOME/heimdall/log` (by default
  `~/.local/state/heimdall/log`), is inside the state directory and goes with the rest. Beside
  the state directory, `<HEIMDALL_HOME>/log` and `%LOCALAPPDATA%\heimdall\log` on Windows, the
  emptied log directory itself remains.
- **What can remain, and is listed:** the state database, its migration backups and earlier
  generations, the snapshots of your original SSH and Git files, the previous executable,
  conflict and quarantine copies, a Heimdall include block left in your SSH or Git
  configuration, logs, and on macOS a keychain item Heimdall cannot delete without a system
  prompt (`heimdall issuer status` lists it; delete it in Keychain Access).

Then delete what the install script placed: the executable and `heimdall.previous` (on
Windows `heimdall.exe`, `heimdall.previous.exe` and the `linux-x86_64` and
`linux-x86_64.previous` helper directories). Remove the `PATH` line if you added one, and the
`heimdall shell init` line if you added one to your shell profile. Heimdall's configuration
directory, with your `config.toml` if you wrote one, is not removed.
