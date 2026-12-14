# Reading lists

## Find a machine in the terminal

Press `/` on Overview or Destinations and type part of an alias, host name, label
or definition. In Profiles, `/` searches profile IDs and labels. Search ignores
case and filters the list already on screen. It never starts a probe.

Press Enter to keep the filter, then use the arrow keys to select a result.
Press Enter again to see the full name and details. Esc goes back to the list.
On the list, Esc clears the filter. The same machine or profile stays selected
when the list refreshes or you clear a filter, as long as it still appears.
If you opened a group of findings, Esc while typing clears the query within
that group. A second Esc shows all destinations.

Press `c` to connect to the selected machine. When the alias is too long for
the list, `c` opens its details first. Check the full alias, scrolling down
if needed, then press `c` again to connect. Esc goes back without connecting.

Press `?` outside the search field for keyboard help. Use Page Up and Page Down
to read it. Esc returns to the same place.

On macOS and Linux, run the TUI in the foreground of its own terminal.
Use `fg` to bring a suspended session back. If the terminal changes size
or a prompt is still appearing, Heimdall may ask you to answer again.
Read the current prompt before retyping your answer.

## How Heimdall reads a list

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
