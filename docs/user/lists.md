# Reading lists

The list commands read their whole list one page at a time and show it as one list:
`heimdall destination list`, `profile list`, `identity list`, `decision list`,
`connections`, `enroll status`, `status` and `wsl status`. So does the TUI. Each
command shows the same fields and order as before. Its `--json` answer carries no
page fields (`more`, `next_page_token`). A catalog too large for one answer still
lists completely.

A list read this way:

- shows every item that exists for the whole read exactly once;
- may or may not show an item that is added or removed while it is being read.

If the read is refused partway, for example because the runtime restarted, the
command starts it once more from the first page. If that fails too, the command
shows the refusal and no list. It never shows part of a list as the whole list.

`heimdall inspect <subject>` stays one whole read. A list too large for one answer
is refused with `response_too_large` (exit 2), and nothing changes. Use the list
command instead. A client of the local protocol reads such a list in pages (`page`)
or asks for the items it knows (`select`); see the
[local protocol](../api/local-protocol.md).

Some answers still come from one whole read. They carry details that no page
carries: the operation counts in `status`, the projection record in `setup status`
and uninstall, this environment's default profile in `access default-profile` and
the setup offer (and wherever else a command looks it up), and the TUI's Settings
and projection state. A list too large for one answer refuses these reads with
`response_too_large`.

The operation counts in `status` count every operation, but that read lists only
the operations that are not finished. Finished operations are counted, never
listed, so a long history does not make `status` larger or refuse it.
