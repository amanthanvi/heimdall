# Urgent fixes

> **Final text for the candidate (M08 U7b, 2026-11-29),** on the command names of main `954a1512`; `tools/validation/docs_commands_check.py` checks them. Nothing here is a release claim until the candidate's claim audit (m08-plan U8).

**What exists.** A security or data-loss fix is announced in two places in the Heimdall
repository: the release notes of the fixed version, and `SECURITY.md`. The notes say what
is affected, since which version, and what to do.

**What does not exist.** No mailing list, no in-product notice, no automatic update and no
monitoring service. Heimdall does not contact the network to check for versions. If you
depend on Heimdall, watch the repository's releases.

**Taking an urgent fix.** It is an ordinary update (`update-and-rollback.md`). A restart
that cannot wait interrupts the same things as any stop, and the stop preview
(`heimdall service stop --preview`, which changes nothing) lists them.

**Reporting a problem.** See `SECURITY.md` for the private reporting route. Please do not
open a public issue for a vulnerability.
