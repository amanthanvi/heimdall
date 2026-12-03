# Privacy defaults

> **Final text for the candidate (M08 U7b, 2026-11-29),** on the command names of main `954a1512`; `tools/validation/docs_commands_check.py` checks them. Nothing here is a release claim until the candidate's claim audit (m08-plan U8).

After a default install, setup and first use:

| | Default |
|---|---|
| Usage data, telemetry | None. There is nothing to turn off |
| Network connections made by Heimdall itself | None. Your `ssh` connects to your hosts as before |
| Listening network ports | None. Local control uses a per-user socket or named pipe |
| Recording of commands, output or keystrokes | None |
| Reachability through a relay or peer-to-peer transport | Off until you enable it |
| Plug-ins, helpers or skills installed or loaded automatically | Heimdall does not fetch or install extensions or skills. The Windows archive includes and installs the WSL helper |
| Update checks and self-update | None |
| Local history | Kept on this machine. Retention depends on the record type |
| Support bundles | Made only when you run the command, shown to you first, kept as local files: the bundle, and beside it the map that resolves its placeholders, which you never send. The bundle pseudonymizes identifiers by default. Identifier inclusion can reveal values that look like ordinary names or paths. Review the preview before sharing and keep the inverse map private |

## Local retention

- Eligible settled operations, their results and their idempotency records age out seven days
  after settlement by default. `retention.operations` can change that period, with a 24-hour
  minimum. Pending and unresolved operations keep their records and receipts. Structured events
  age out after seven days by default (`retention.events`). The runtime also keeps at most
  100,000 event rows per environment. Cleanup runs when time is trusted.
  [Configuration](../../crates/runtime/src/config.rs) · [Cleanup](../../crates/app/src/operations.rs) · [Store rules](../../crates/store/src/lib.rs)
- Diagnostic files rotate by size. The detached runtime keeps `heimdall.log` and one previous
  file, with an 8 MiB rotation threshold. The files have no age-based expiry. The foreground
  runtime sends its diagnostics to stderr by default.
  [Diagnostic sinks](../../crates/heimdall/src/service_cmd.rs) · [Rotation](../../crates/runtime/src/telemetry.rs)
- An expired request can leave a hashed SQLite marker for 30 days from operation expiry, or
  37 days from settlement at the default setting. A retry during that window returns
  `REQUEST_EXPIRED`. Use fresh request IDs for new work. The separate restore request ledger
  records a digest and restore epoch before a request can take effect. The runtime trims the
  ledger (at most every ten minutes): an entry is dropped once its settled key's marker window
  has ended, as the retention pass found on trusted time. An entry whose settlement is unknown
  is kept.
  [Marker rule](../../crates/domain/src/idempotency.rs) · [Request fence](../../crates/runtime/src/request_fence.rs) · [Ledger](../../crates/stategen/src/ledger.rs)
- Ordinary history cleanup leaves authority and recovery records in place, including pauses,
  cutoffs, revocation tombstones, enrollment and identity records, snapshots and backups.
  Unresolved work keeps its recovery records. Earlier generations and migration backups follow
  the state lifecycle and uninstall rules.
  [Store cleanup](../../crates/store/src/lib.rs) · [State lifecycle](../decisions/0014-hardening-and-release-artifacts.md)
- One exception: a remote runner prunes the authority history its controllers delivered
  (revocations, pauses and cutoffs, and their acknowledgements) once it no longer has an effect
  there, on trusted time, after `retention.operations` (a revocation of a grant the runner never
  held lasts 30 days more). A pause or cutoff in force is never pruned.
  [Runner history](../../crates/store/src/ext_effects.rs) · [Limits](../user/limitations.md)

Each row is a check in the release's defaults audit (m08-plan §7.3).
