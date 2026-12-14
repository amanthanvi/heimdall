# Read performance and terminal review

The independent reviewer, GPT-6.2 Sol at xhigh, reviewed the change against
`af88b1a4` on 2026-12-14. The first pass covered the full diff, including
57 snapshots and the sensitive boundaries in plan §6.7. It ran seven focused
tests with existing macOS binaries. The reviewer requested three fixes.
We accepted all three.

| Finding | Change and regression |
| --- | --- |
| S1. Disconnecting during a cancellation could leave an observer asleep until its deadline. | The blocking transaction now owns the wakeup, including after an uncertain commit. Only a confirmed write announces events. `a_committed_cancel_wakes_observers_even_if_its_client_disconnects` drops a caller at the post-commit fault point. The observer timed out before the fix and saw the cancellation after it. |
| S2. Aliases differing in the middle could look identical at 40 columns. | The alias takes precedence over the source and target columns. When the row must shorten it, the connect key opens the full detail first. `narrow_search_keeps_the_filter_and_distinguishes_long_names` exercises the collision, two keys in one batch and a name spanning several frames. |
| S3. An insertion in a background tab could move the selection to another machine or profile. | Both lists now track their selection by ID across a refresh. `a_refresh_or_cleared_filter_keeps_the_selected_machine` reorders both while Overview is visible, then checks each selection. |

The scoped recheck passed the three tests and closed S1 and S3. It found a
remaining case for S2. After a user skipped part of the name, a wider frame
could allow a connection with the name still above the viewport.

We simplified the detail view under ADR-0009 §2.1. Every visit tracks the
rows of the name actually displayed. The detail always checks this record.
The list still connects directly when the full alias fits. Adding Page Down
and a resize to the regression reproduced the problem before the change and
passed after it. The integrator also exercised this sequence in a real
no-color PTY at 40×12, 20×3 and 40×3 with an isolated client stub. No
connection started before Home brought the name back into view.

The final product review covered that simplification and ran the exact resize
regression. Sol approved it with no open findings. The reviewer did not run
the full platform gates. No usage figures were returned.

## Native test runners

The platform checks exposed two problems with staging test fixtures. The
fourth review covered only the three affected shell scripts. The product
code and terminal snapshots were unchanged.

Sol reproduced the binary Rust sidecar in a macOS tar archive. The corrected
command preserved the file bytes and executable mode and omitted the
sidecar. In both the C and US English UTF-8 locales, all 33 distribution
name cases and 20 remote directory cases passed. The reviewer also checked
that only the documented isolated mode bypasses the distribution check and
that cleanup still requires exclusive creation of the scratch directory.
Sol approved the runner changes with no findings.

The fifth review covered the Unix fixture correction from `33fad997`.
Sol ran the five alias-collision tests under both 0002 and 0022 and the
unsafe-permissions refusal under 0002. All passed. The reviewer confirmed
that the fixture still checks for a conflict, one commit and preservation
of the user's lines. We clarified the comment about the two permission
checks in ADR-0007 §5.3. Sol approved the change.

## Confirmations across a redraw

During the full macOS run at `75bf504f`, a queued answer to a stop
prompt took effect after the terminal shrank and grew back to its old
size. The fix checks for terminal changes on the input thread. It also
ties each answer to the prompt and choice shown on the last completed
frame.

In round six Sol checked the terminal changes against plan §6.7 and ran
four PTY tests and two unit tests. We accepted all three findings.

| Finding | Change and regression |
| --- | --- |
| R1. Text typed before the prompt appeared could remain in the answer field until a fresh Enter. | Clear the partial word when a new disclosure or a resize invalidates it. The blocked-output PTY test separates `yes` from Enter across a redraw and checks that only fresh input can approve. |
| R2. Windows could deliver Enter before the resize events queued behind it. | Look for pending resize records before acting on a guarded key. A full peek buffer also invalidates the answer. The ConPTY walkthrough queues Enter and two resizes together, starting with window events disabled, and checks the exact input mode on exit. |
| R3. A normal CLI payload could lose its caller's signal mask. | Only the TUI prepares terminal signals. It releases them for a foreground SSH handoff and in a detached service child. Ordinary commands inherit the caller's mask. |

Round seven checked the updated callers and all three fixes. Sol ran
seven focused macOS tests, including foreground SSH resize delivery, and
approved the changes. The reviewer checked Windows queue ordering and
the two other Unix launch paths by inspection. We added direct tests for
those launch paths after the review. One runs a child with both signals
already blocked. The other starts the service from the TUI on Linux and
compares their live signal masks. No production code changed after
approval. Usage figures were unavailable for all seven reviews.

## Review scope

Each comparison uses the same base before and after the review. Counts
include tests, terminal snapshots and the records present at each commit.

| Change | Initial review | Published candidate |
| --- | ---: | ---: |
| Read paths and terminal, from `af88b1a4` | 104 files, +3,795 / −1,992 | `75bf504f`, 109 files, +4,059 / −2,018 |
| Confirmations, from `75bf504f` | 17 files, +593 / −171 | `0f02ec73`, 23 files, +1,014 / −210 |

Both changes together at `0f02ec73` touched 120 files, including 57
terminal snapshots. Sol requested fixes and reviewed them. The integrator
made all code changes. No findings were declined.
