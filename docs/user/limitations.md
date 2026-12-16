# What Heimdall does not do

> **Final text for the candidate (M08 U7b, 2026-11-29),** on the command names of main `954a1512`; `tools/validation/docs_commands_check.py` checks them. Nothing here is a release claim until the candidate's claim audit (m08-plan U8).

Short, and meant to be read once.

- **Heimdall 1.0 uses the platform-default SSH client.** Client path overrides are deferred to post-1.0.
- **Programs running as you can use what you can use.** A project's access is separate from
  another project's, but Heimdall does not sandbox programs running under your own account
  from each other. Where real isolation exists, the matrix says which mechanism provides it.
- **Some prompts are not Heimdall's to remove.** A password manager, a hardware key or a
  provider that insists on a touch or an unlock will still ask.
- **Stopping access, or a certificate expiring, closes only what Heimdall controls.** New
  connections stop at once. Heimdall closes the connections it controls, which
  `heimdall connections` lists (`heimdall connections close <id>` closes one):
  - a shared SSH connection it manages, with every session over it, when its access ends or
    expires;
  - a connection that `heimdall connect` or `heimdall run` started, when its access is stopped
    or revoked, and at expiry too under the `strict` connection policy
    (`heimdall access connection-policy`, or `--strict` on `heimdall access ensure`).

  Any other shell or forward that is already open keeps working until it ends.
- **With OpenSSH connection sharing (`ControlMaster`), "already open" includes the shared
  connection.** A program already attached to a shared master connection can open new
  sessions and forwards over it after access stops or a certificate expires, until that
  master connection exits (`ssh -O exit`, or the master process ending). `ssh -O stop` alone
  does not end them. This is OpenSSH's behaviour, observed in a gate probe
  (`g04-exp-g09-prelim-mux-preconnected-after-stop`), not something Heimdall can refuse.
- **A certificate already issued stays valid until it expires,** including at a host that
  is offline when you revoke. Heimdall shows the latest such expiry.
- **A grant can end up to 65 seconds before its displayed expiry time when Heimdall cannot
  confirm the system clock (up to 60 seconds when the clock is not synchronized, and up to 5
  more if it was set back since the system started); it never ends late.**
- **A sleeping or powered-off machine does no work.** By default, locking the screen does not
  stop approved background work. With `session.lock_behavior = "revoke"` in `config.toml`, or a
  policy set to `revoke-on-lock` (`heimdall access lock-behavior`), a lock Heimdall observes
  ends approved managed work. Sleep, logout and reboot each behave as the status view says.
- **Uninstalling does not remove lines on remote hosts.** Remove enrollments first.
- **Heimdall asks the remote host to flush an enrollment's change to `authorized_keys` before
  it reports the change done.** After it adds the line, and after it replaces the file on
  removal, it runs the remote `sync` (`fsync` on FreeBSD) where that command exists, and a
  failed flush is reported as a failed write. The flush is a request: remote durability of an
  acknowledged registry change depends on the remote OS flushing it. On macOS, OpenBSD and
  NetBSD `sync` does not promise to wait, on a network file system the server decides, and
  where the host has no `sync` command nothing is flushed. An I/O error while Heimdall checks
  which form of `sync` the host supports is taken as no support: Heimdall then runs the
  whole-system `sync`, hides its messages, and still fails the change (`write_failed`) when it
  fails. On FreeBSD, when that check of `fsync` fails and the host has no `sync`, nothing is
  flushed.
- **A remote registry path, or an install prefix, reached through a symbolic link inside a
  directory another account can write is not protected.** For a registry path you name
  (`--registry-path`) and for an install prefix, Heimdall checks the directories above it as
  written and as resolved, not the directory of every link on the way. For the default registry
  (`~/.ssh/authorized_keys`), it checks the `.ssh` directory itself and not the directories
  above it. Heimdall refuses a registry directory that shows an access control list; the
  directories above it are checked by owner and mode only, as sshd's `StrictModes` does.
- **On macOS, removing Heimdall's line from `authorized_keys` does not keep the file's `com.apple.provenance` attribute.** Heimdall accepts that one attribute, which macOS adds to files that some programs write, and refuses a file with any other extended attribute or an access control list, with manual instructions.
- **A Heimdall line in `authorized_keys` that has lost its marker is held for repair, never
  removed.** If a write to `authorized_keys` is cut short (disk full, quota, or a network file
  system error), the file can keep Heimdall's `cert-authority` line without its
  `heimdall:enr_…` marker. Heimdall recognizes the line by its exact options and CA key. It
  holds the enrollment for repair (`registry_line_damaged`) instead of treating the line as
  absent. A removal or a rollback removes only Heimdall's marked line and keeps every
  identical line without the marker, which still grants the same access. The removal's result,
  a rollback's error and `heimdall doctor` (`enrollment_unmarked_line_remains`) name each such
  line by file and line number; delete it by hand if it is not yours. The doctor's finding is
  what the removal saw on that date: `heimdall doctor` does not check the server for the line
  again. A removal holds
  (`registry_line_damaged`) when Heimdall's marked line is missing and an unmarked copy is
  there, because Heimdall cannot tell its own cut line from yours. It also holds, and leaves the
  line as it is, when a line still carries Heimdall's marker but was edited, for example its
  options. If the copy is a cut copy of
  Heimdall's line, delete it and run `heimdall enroll remove <enrollment>`; if it is your own
  line, keep it and run `heimdall enroll abandon <enrollment>`. A removal that finds the file
  over its 128 KiB limit is held the same way (`registry_not_rewritable`), and an enrollment
  that would grow the file past that limit is refused. A management line cut the same way stops the
  runner from writing that client's line again until the copy is deleted by hand.
- **Uninstalling a remote runner leaves its management lines in the account's
  `~/.ssh/authorized_keys`.** Uninstall names each one (the line's number and its key's
  fingerprint) and never edits the file; remove the lines by hand. Removing them automatically
  is planned for after 1.0.
- **On a runner, Heimdall rewrites `authorized_keys` only when the new file can keep the old
  one's owner, group, mode and extended attributes.** It refuses a file that group or other
  accounts can write, and a file with any extended attribute the rewrite cannot reproduce (a
  POSIX ACL, an SELinux label the new file would not get, a `user.*` attribute or any other),
  and the runner logs manual instructions. Attributes in namespaces the runner's account
  cannot list (Linux `trusted.*`) are neither seen nor kept by a rewrite. On macOS, where no
  runner runs, ACLs are not detected.
- **Direct aliases using your fixed identity use the catalog key when one is
  approved.** Until then, your own `known_hosts` verifies the host, and doctor
  identifies that trust source. Managed credentials and required jump hops need
  an approved catalog key before access is ready.
- **Windows checks state-file permissions before opening its database.** A process with
  permission to replace entries or change their permissions can still race startup between
  the check and the open.
- **A custom Heimdall home (`--home` or `HEIMDALL_HOME`) must be a local directory that only
  your account can access.** On Windows, Heimdall checks the access list of the home's state
  directory only; the default home, in your local application data, is protected by your
  profile's own permissions.
  Its configuration, runtime and log directories inherit those permissions, so a tool that
  widens your local application data's access list (a sandbox's user group, for example)
  widens theirs too. The state directory is created with an owner-only access list of its
  own; an existing one with a wider list is refused, except the list older builds gave it,
  which is narrowed once.
- **An `issuer init` still at its `written` prompt when its decision expires (15 minutes
  after the registration is shown) leaves an orphan CA key.** The key is in the store, but no
  registration names it. `heimdall issuer status` shows its fingerprint. Recover with
  `heimdall issuer init --backup-out <path> --replace-orphan <fingerprint> --bundle <file>`
  (or `--no-bundle-available` in place of `--bundle <file>` when you have no recovery bundle),
  or with `heimdall issuer restore --backup <file> --not-stolen`.
- **A test build from before this release candidate cannot be run on a home this release
  installed.** This release keeps its state in a new layout (ADR-0014 §3.6). A pre-release
  build that predates that layout, started on a home that this release installed fresh, finds
  no store it recognises and starts a new installation with a new identity, beside the one
  this release keeps. An earlier home that this release adopted is safe: the old build refuses
  it and changes nothing. Every released build knows the layout, so this concerns only
  pre-release builds against the first candidate (ADR-0014 §3.2 item 8).
  - A pre-release runner's bridge checks the store's schema before its write transaction and
    does not check it again inside the transaction. So a pre-release build can lose a runner's
    switch to owner-only, but only if it handles a paired session while this release is
    adopting that home's store for the first time. To avoid it, do not run a pre-release build
    on a home that this release will adopt.
- **After `heimdall state restore` on a remote runner, re-pair to recover management access.**
  Restore quarantines all previous clients, including owners (ADR-0014 §3.6). Use a fresh
  controller with its own management key and verified SSH access to the runner account.
  `reauthorize_client` is planned for after 1.0.

  1. On the fresh controller, run `heimdall environment add --destination <destination> --account <account> --runner-program <path> --runner-home <path> --runner-sha256 <sha256>`.
     Confirm the new owner at the runner's prompt and start the runner if prompted.
  2. On that owner controller, run `heimdall environment revoke-client <environment> <old-client>`
     for each quarantined client you are replacing.
  3. On the replacement device, use a fresh management key. Run `heimdall environment join --show-key`
     to get its public key. On the owner controller, run `heimdall environment invite <environment> --role <owner|requester|viewer> --public-key '<key>'`.
  4. At the runner's terminal, run `heimdall decision approve <decision>` and confirm it.
     On the owner controller, repeat the invite with `--request-id <id> --request-epoch <epoch>`
     from the pending response. Save the returned invitation bundle as a JSON file and give it
     to the replacement device.
  5. On the replacement device, run `heimdall environment join <bundle>` and confirm the
     runner's host key and environment ID. The revoked identity stays refused.

  Restore also ends every grant, pauses standing policies with a cutoff, and disables Iroh
  exposure. Afterwards, `heimdall state status` lists what the restore holds back, such as each
  paired runner environment and the Iroh exposure.

  A controller does not record a runner's report entries for grants it has no delivery record
  of (a restored controller can lack them), and the recovery is the one above: run
  `heimdall environment add` as a fresh owner, then revoke the old client and re-invite.
- **A certificate request reserved just before the runtime restarts can be signed again within
  60 s of the restart,** for the same key and with the same limits. The second certificate is
  never published, and it is still counted as issued.
- **Per-caller request-ID shares reset when the runtime restarts.** The share of the request
  ledger of each caller other than the local owner (paired owner clients included) is counted
  in memory per runtime lifetime, so a principal that floods across restarts can exceed its own
  share, though never the reserve: the ledger's last 65,536 entries are the local owner's alone,
  and every paired client, a paired owner too, stops at that line (and a paired client cannot
  restart a runner remotely).
- **A `Host` line of yours that names a managed alias is reported only when it names it
  exactly.** `heimdall doctor` and `heimdall setup` report a user `Host` line naming a managed
  alias as a literal (letter case aside). A wildcard pattern (`Host web*`) or a `Match` block
  that would also cover the alias is not reported.
- **A managed SSH file another program edits while `setup apply` updates it is not taken
  over.** The update is refused, and later applies refuse with `managed_file_edited`. Run the
  rollback the message names: it keeps the edited file as `ssh_config.hm-conflict-<generation>`.
  Then apply again.
- **A key file an update no longer uses stays until a rollback or uninstall.** It stays on disk
  and in Heimdall's record of the files it manages until `heimdall setup rollback` (without
  `--keep-key-files`) or `heimdall uninstall` removes it.
- **The code table lists exit 0 for `ACCEPTED`, which holds only when you asked for an
  asynchronous answer.** Otherwise the CLI waits, and if the operation is still pending when
  the wait ends it exits 5 with `ACCEPTED`. Scripts and agents read the code from the JSON
  envelope, not only the exit status.
- **A few views still come from one answer of at most 768 KiB.** The list commands read in
  pages, but a few views read one list whole. Past its threshold each refuses with
  `response_too_large` (exit 2), and nothing changes:
  - `status` (its operation counts) refuses at about 2,000 unfinished operations; finished
    ones are counted, never listed. Operations stay unfinished as `outcome_unknown` while
    something they need to reconcile, such as a provider, is unreachable. Make it
    reachable again, then run `heimdall service stop` and any command: the restarted runtime
    reconciles each one from its own records.
  - `access default-profile` and the TUI's Settings read every policy, and refuse at about
    1,300 policies; setup then stops offering a personal default. Remove the saved policies you
    no longer use: run `heimdall project untrust` in each workspace you no longer trust.
  - A harness or script that runs `heimdall inspect bindings` reads every live binding, and
    refuses at about 1,200 of them. Release the bindings you are done with.
  - `setup status`, `connect` and `run`'s pre-launch check, uninstall and the TUI's
    projection state read the record of every file Heimdall projects. A key file's record is
    deleted once a rollback or uninstall has retired the file and cleanup has finished with it
    (removed, or left in place because it changed). A key file an update stopped using keeps
    its record until then (above), so replacing keys through updates grows this read until a
    rollback. Records of files whose removal keeps failing also stay, and about 360 of them
    beside the largest set of live files make the read refuse. Past 768 KiB, `setup status`,
    the pre-launch check of `connect`, `run` and `delegate`, `uninstall` and the TUI's
    projection state are refused with `response_too_large` (exit 2), and nothing is launched
    or removed. `heimdall setup rollback` does not read the record whole, so it still runs,
    and once cleanup has removed the key files it retires, the read fits again. It undoes the
    whole setup, not just the last apply: it removes the lines Heimdall added to your SSH and
    Git configuration, the SSH file it manages with every alias in it, and the key files
    unless you add `--keep-key-files`; run `heimdall setup apply` again afterwards to get the
    aliases back. Fix what blocks a failing removal, then run `heimdall service stop` and any
    command: the restarted runtime tries each removal again.
  - A limited runner's `environment status` reads that runner's one environment record, which
    is under 2 KiB.

  These counts are estimates from record sizes; the 768 KiB limit is what is tested.
- **Only a policy's newest 32 applied revisions are shown.** `heimdall inspect policies` and
  the TUI's policy history list the newest 32 revisions of each policy. `inspect policies` gives
  the total (`history_total`) and says when older ones are left out (`history_truncated`); the
  TUI's policy history pane does not say that the list is cut. Heimdall keeps the older
  revisions in its records, but no command shows them in 1.0.
- **Writing a support bundle needs you present.** `heimdall support bundle --out <file>`
  needs a terminal on standard input, shows the bundle on standard output (standard error
  with `--json`), and writes only after you type yes at its prompt on standard error; there is
  no way to write one without a terminal in 1.0. Scripts and agents use
  `heimdall support bundle --preview`, which shows the same bytes. A preview writes no bundle
  and changes nothing in the store. A preview that races a runtime's clean stop can leave the
  store's `-wal` and `-shm` files, which can hold an initialized write-ahead-log index but no
  application data; SQLite removes them on a later clean close.
- **A support bundle's inverse map is written beside the bundle, and only where Heimdall can
  confirm it is owner-only.** On macOS and Linux, Heimdall confirms that you own the map and
  that its mode gives other accounts nothing; on Windows, that its access list grants only
  you. On macOS it does not read the file's access control list, so a map written into a
  directory whose inherited access list lets another account read new files can be read by
  that account. The map resolves the bundle's placeholders, so keep both files off
  shared storage, and never send the map. A write that Heimdall cannot confirm, as on a volume
  that keeps no per-file permissions (exFAT, some network shares), is refused before anything
  is written.
- **A support bundle is written only where its two files can be put at their names without
  replacing anything.** On a filesystem with no such rename (some network shares), the write is
  refused and nothing is written: write the bundle to a local disk, then copy it.
- **`heimdall doctor` and `heimdall support bundle` hold the runtime's instance lock briefly
  while they read a stopped home's state,** so that no runtime starts under the read. A runtime
  start in that moment is refused: `heimdall service run` says so, a command that starts the
  runtime on demand says so as soon as the runtime it started stops, and the login entry's start
  writes one line saying it yielded. Retry when the read finishes. Neither command holds the lock
  while it waits for your answer.
- **Only the combinations in the compatibility matrix were tested.** Others may work.
- **The Iroh transport is not in this release.** It is a preview you can build from source
  (`cargo build --features iroh`), with no support claim. Direct and jump routes work without it.
  A route can still list an Iroh leg; this release skips that leg and tries the route's others.
- **The shell hook runs the `heimdall` that printed it, by its full path.** If you move,
  reinstall or upgrade `heimdall` to another path (a package manager's versioned directory, for
  example), already-open shells' hooks run the old `heimdall` while it is still there, and stay
  silent once it is gone; open a new shell, or run `heimdall shell init` again.
- **A bare `heimdall` in your shell's startup line is found through `PATH` once, when the shell
  starts.** Use the line `heimdall shell init --help` prints: it names `heimdall` by its full
  path.
- **The TUI runs only as the foreground job of its terminal.** On Linux and macOS, `heimdall
  tui` (and a bare `heimdall` on a terminal) refuses to start, with a usage error (exit 2), when
  that terminal is not the controlling terminal of its session or when it is started in the
  background. One exception, on Linux: started on the controlling side (the master) of a
  pseudo-terminal, it is not refused, because Linux reports the foreground job of the paired
  terminal there; that terminal's resizes still reach that job. It does not use keys read while
  it is not the foreground job. Only the foreground
  job is told about a resize, and the TUI must see every resize to know what is on the screen.
  Keys still waiting to be read when the TUI draws a new page of a confirmation, or its first
  frame after a resize or after it was stopped and continued, count as typed before that frame.
  A confirmation answer among them is refused, and the prompt asks you to answer again.
  After the TUI is stopped from outside and brought back with `fg`, it may need a key or a resize
  before it redraws.
- **An Iroh endpoint cannot bind a zoned IPv6 address.** An interface bind address takes no
  zone (`%…`), so `fe80::1%2` is refused when you set it. A route's direct addresses can still
  name a link-local address with a numeric zone.
- **A remote runner you cannot reach hears about a revoke, pause or cutoff when it reconnects.**
  Until then its certificates already issued stay valid until they expire; the status view
  shows the latest such expiry.
- **A cutoff on a profile or workspace scope, fired from another controller, blocks all of the
  runner's remote issuance until the attended lift.** Because a runner's authority report does not
  carry per-policy profile or workspace membership in 1.0, this controller fails closed for every
  policy on that runner until an attended lift clears the cutoff at the runner. Post-1.0,
  `ReportedPolicy` membership will narrow this.
- **A runner value that fits its field's grammar is relayed as reported.** Heimdall screens a
  paired runner's answers to each field's grammar and replaces free text, but a value that fits
  its field's grammar (for example a token-shaped string or a path-shaped string) is relayed as
  reported.
- **A remote runner's authority report has a size limit (768 KiB), and no paging in this
  release.** The runner keeps its revocations, delivered pauses and cutoffs, and requests for
  approval only as long as they matter, then prunes them (`retention.operations`; 30 days more
  for a revoke of a grant ID it never held), and it limits what has no effect on it: 256 such
  revokes per controller and 1,024 in all, 256 pauses or cutoffs per controller of scopes that
  match nothing on it, and 32 pending approval requests per controller and 128 in all. A revoke
  of a grant the runner holds, and a pause or cutoff of its own policies, are never refused. The
  report is proved within its limit for this envelope: up to 1,024 revokes of grant IDs it never
  held; up to 500 grants revoked within their window plus the retention, each with up to 2
  delegated grants; up to 400 delivered pauses and cutoffs of every controller together (in
  force, or lifted and not yet pruned); up to 64 standing policies; up to 96 installed
  certificates; up to 16 grants waiting for their issuer, of up to 8 destination accounts each;
  and up to 128 pending approval requests (these are not in the report). Past the limit the
  runner refuses the report whole and every controller's remote issuance for it stays closed;
  `heimdall environment status` and `heimdall doctor` say the runner's authority report is over
  its size limit and that remote issuance stays closed until history ages out. It reopens by
  itself at the first resynchronization under the limit. To reopen sooner, revoke the controller
  that flooded the runner (`heimdall environment revoke-client`), then lift its pauses and
  cutoffs at the runner.
- **The Iroh serve child does not limit its connections.** Like the rest of the Iroh transport it
  is a preview (above): it admits only the clients on its allowlist, but an enrolled client can
  hold many connections open, each with its own connection to the local SSH server, and the
  serve child has no cap or idle timeout for them. Revoking the client ends them.
- **A Windows computer can control runners only as their owner,** not as a limited (viewer or
  requester) client. Limited roles also need a runner whose SSH server settings Heimdall can
  verify; anywhere else the runner stays owner-only.
- **Encrypted backups can hold management and transport keys** (Time Machine, account backups).
  Heimdall keeps them in this device's key store: the macOS login keychain, Windows DPAPI in the
  local (non-roaming) application data, or the Secret Service login collection (ADR-0012 §2.4).
  These stores were chosen because they keep a key on the device, but no Heimdall test checks
  that a key is never synced. To replace a device, retire it and revoke it on each runner;
  do not restore it. Revoking a client closes its sessions and admission, but work it started
  keeps its grants until they end; to end them now, revoke those grants
  (`heimdall access revoke`) or set a cutoff (`heimdall access cutoff`).
- **On Windows, start Heimdall from a normal session.** Started without the system's
  `ProgramData` variable, Heimdall gives each `ssh` it starts the folder Windows reports. When
  Windows reports none, or `ProgramData` is set to anything but a drive path such as
  `C:\ProgramData` (a network share, for example), Heimdall starts no `ssh`: route checks report
  the route unreadable, and other commands say why. If `SystemDrive` is also set to a network
  share, Heimdall's request to Windows for that folder can reach the share before Heimdall
  rejects the answer.
- **On Windows, a linked Git worktree is recognized only when its pointers pass through no
  link.** If the path in a worktree's `.git` file, or in the back-link Git keeps for it, passes
  through a symbolic link or a junction, Heimdall does not follow it, because a link can lead to
  a network share. That worktree is then not treated as part of its main checkout's workspace.
- **Git reads the system Git file, and the files it includes, itself.** Before `doctor` or a
  setup preview asks Git anything, Heimdall reads your global Git files and the files they
  include. When one of them is on a remote path, or on Windows is reached through a link that
  leads to one, Heimdall reads nothing there and runs no Git at all. The same holds when
  Heimdall cannot read all of them (more than 64 files, a file over 1 MiB, includes nested
  more than 10 deep, or an include path it cannot resolve, such as `~otheruser/...`): it runs
  no Git, and reports the Git item as unreadable. The system Git file (the
  one your Git installation or your administrator keeps) is different: Git reads it, and every
  file it includes, each time it starts, as it does for every Git command you run. So if that
  file includes a file on a network share, Heimdall's first Git query reaches the share.
- **What was not run before this release:** see the release notes. Rows that needed
  machines or accounts that were not available are listed there as not run, not as passed.
- **A restore stops when the state it would replace holds a record it cannot read.** If a
  delivered pause or cutoff, a runner's acknowledgement of one, or the latest accepted time in
  the current state is damaged, `heimdall state restore` says which, changes nothing (the
  earlier generation is untouched), and every later restore over that state stops the same
  way: skipping the record could lose a stricter cutoff, pause or clock floor. For a remote
  runner, recover with a fresh owner through `heimdall environment add`, as in the re-pairing
  steps above.
- **When a runner will not edit its `authorized_keys`, the owner's command reports only a
  generic failure, and the details stay on the runner.** This happens when the runner refuses
  to rewrite the file (see the entry on owner, group, mode and extended attributes above), and
  when it holds a management line cut short (see the entry on lines that lost their marker).
  Nothing is changed on the runner in either case. For a refused rewrite, the exact manual
  steps are in the runner's Heimdall log: `heimdall.log` in its log directory
  (`~/.local/state/heimdall/log` by default, `<HEIMDALL_HOME>/log` under a custom home), or
  standard error when the runner runs in the foreground. For a held line, the same log names
  the file; delete the copy without the marker from `authorized_keys` by hand.
- **Revoking a management client removes only the lines marked for it.** An unmarked copy of
  a management line left by a manual edit is not removed by revocation; the owner removes it
  by hand.
