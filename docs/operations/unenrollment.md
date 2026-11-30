# Remove Heimdall's access from a remote host

> **Final text for the candidate (M08 U7b, 2026-11-29),** on the command names of main `954a1512`; `tools/validation/docs_commands_check.py` checks them. Nothing here is a release claim until the candidate's claim audit (m08-plan U8).

Enrolling a destination in the account form (the default) adds one marked line to that
account's `authorized_keys` on the host, or to the file `--registry-path` named. The system
form (`--form system`) writes nothing remote: you install the lines Heimdall shows, in the
server's `TrustedUserCAKeys` and `AuthorizedPrincipalsFile` files and its `sshd_config`.
Uninstalling Heimdall locally removes neither. Remove them first, while the host is
reachable.

```
heimdall enroll status
heimdall enroll remove <enrollment>
```

- Heimdall removes only the line it added, identified by its marker. Lines you or anyone
  else added, before or since, are left byte for byte.
- A system-form enrollment changes nothing remote: `heimdall enroll remove` shows the lines
  to delete. Once they are gone, `heimdall enroll verify <enrollment> --absence` checks it,
  and the enrollment is not called removed before that check passes.
- If the host is unreachable, Heimdall cannot remove the line and says so, and the enrollment
  stays listed. `heimdall enroll status` shows its state and the next step:
  `heimdall enroll reconcile <operation>` for a removal whose outcome is unknown. Run it, or
  `heimdall enroll remove <enrollment>` when no removal is open, once the host is reachable.
  If you deleted the line by hand meanwhile, the removal finds it gone and records it.
- To remove it by hand, delete the line carrying the marker shown by `heimdall enroll status`.
- To give up an enrollment whose removal cannot finish, run
  `heimdall enroll abandon <enrollment>`: Heimdall stops managing it. Its line may still trust
  the CA, so it stays listed (`pending_until_line_removed`) by `heimdall enroll status` and
  uninstall, and in the recovery bundle.
- When every enrollment under a CA is removed or abandoned,
  `heimdall issuer retire <fingerprint>` retires that CA, which deletes its key from this
  device; the retirement lists each abandoned line that still trusts it. Destroy the CA's
  offline backup afterwards.

An already-issued certificate stays valid at a host until it expires, even after the line
is removed from another host or the device is gone. `heimdall enroll remove` shows the latest
such expiry for the destination and account before you confirm, and
`heimdall --json enroll status` gives it as each enrollment's `pair_residual_until`.

## From another device

When the device that enrolled a host is lost, remove its line from another device whose own
alias reaches the same account, with the lost device's recovery bundle (made there with
`heimdall issuer bundle --out <file>`, without `--redact`):

```
heimdall enroll remove --from-bundle <file> --marker <marker> --alias <alias>
```

- The marker is the enrollment's, as the bundle lists it. The alias must resolve to exactly
  the host name and port the bundle records; otherwise nothing is sent. A redacted bundle is
  refused.
- Heimdall rebuilds the line from the bundle, checks it against the bundle's digest of it, and
  removes only that line.
- A system-form entry is never removed by Heimdall: the server's administrator removes its
  lines. This device cannot check that they are gone, because it does not hold that CA, so the
  entry stays listed (`pending_until_line_removed`).
