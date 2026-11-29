# Uninstall

> **Draft (M08 U7a, 2026-11-22), provisional.** Written on today's command names; M06 and M07 will rename some, and `tools/validation/docs_commands_check.py` fails this file until it follows. Commands in blocks marked `planned` do not exist yet (ADR-0014 §7 names their contract delta). Nothing here is a release claim.

```
heimdall uninstall
```

Uninstall puts your SSH and Git configuration back as it was before `heimdall setup`,
removes the login entry if you enabled one, stops the runtime, and lists what remains.

- **Remote enrollments are listed first.** Remove them (`unenrollment.md`), or acknowledge
  leaving them with `--keep-remote-enrollments`.
- **On a remote runner, each paired client is listed** with the command that revokes it, which
  you run on a controller: `heimdall environment revoke-client <ENVIRONMENT> <CLIENT>`, with
  both values filled in. Uninstall also names the management lines it leaves in the runner
  account's `~/.ssh/authorized_keys`: the file, each line's number and its key's fingerprint.
  It never edits that file. A line's key can still log in to run its forced command until you
  remove the line by hand; each one ends `heimdall-mgmt:<client>`.
- **Your own SSH setup is preserved.** Lines Heimdall did not write are never changed. If
  you edited a file Heimdall manages, uninstall keeps your version and reports the conflict.
- **The state is kept by default.** `heimdall uninstall --purge-state` deletes it after
  showing what will be discarded and asking. It refuses while remote enrollments remain,
  unless you supply a current recovery bundle with `--bundle <file>`. The purge also deletes
  the state's migration backups and Heimdall's logs, in the state directory or beside it (on
  Windows and under `HEIMDALL_HOME`). A log directory that fails the purge's checks stays; the
  report lists it and says why. The emptied log directory itself remains:
  `$XDG_STATE_HOME/heimdall/log` (by default `~/.local/state/heimdall/log`) on Linux and macOS,
  `<HEIMDALL_HOME>/log` under `HEIMDALL_HOME`, and `%LOCALAPPDATA%\heimdall\log` on Windows.
- **What can remain, and is listed:** state backups, earlier state generations, the previous
  executable, conflict copies, logs, and on macOS a keychain item Heimdall cannot delete
  without a system prompt.

Then delete the executable from the install location, and the `PATH` line if you added one.
