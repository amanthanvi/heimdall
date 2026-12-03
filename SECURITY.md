# Security policy

## Reporting a vulnerability

Report a vulnerability privately, through GitHub's private vulnerability reporting for this
repository:

<https://github.com/amanthanvi/heimdall/security/advisories/new>

Please do not open a public issue, discussion or pull request for a vulnerability. A private
report is visible only to you and the repository's maintainers until an advisory is published.

## What to include

- the Heimdall version (as `heimdall --version` prints it) and the platform: the operating
  system and its version, and the architecture;
- what you did, what happened, and what you expected instead;
- the smallest steps or input that reproduce it, if you have them;
- what you think an attacker gains, and what access the attacker needs first.

Please leave out real private keys, passwords, tokens and other secrets, including in logs
and support bundles. Use throwaway keys and accounts to reproduce a problem.

## Supported versions

Only the latest release gets fixes. A fix ships in a new release; earlier versions, including
earlier release candidates, are not patched.

## How a fix is disclosed

A security or data-loss fix ships in a new release, and is disclosed in two places:

- the release notes of the fixed version, which say what is affected, since which version,
  and what to do;
- a GitHub security advisory on this repository:
  <https://github.com/amanthanvi/heimdall/security/advisories>.

Taking the fix is an ordinary update. `docs/operations/urgent-fix-disclosure.md` and
`docs/operations/update-and-rollback.md` describe what an update or an urgent restart
interrupts.

## What is not promised

- **No response time.** Reports are read when a maintainer reviews the repository. There is
  no on-call rota and no deadline for a reply, a fix or an advisory.
- **No monitoring.** Nobody watches for new vulnerabilities in Heimdall or its dependencies
  between releases, and no service watches running installations.
- **No notifications.** There is no mailing list, no in-product notice and no automatic
  update. Heimdall does not contact the network to check for versions. If you depend on
  Heimdall, watch this repository's releases and security advisories.
- **No bug bounty.**
