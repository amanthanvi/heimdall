#!/usr/bin/env bash
# Leave the closed G02 prototype evidence out of this checkout's files.
#
#   bash tools/validation/slim-checkout.sh            slim this checkout
#   bash tools/validation/slim-checkout.sh --full     write every tracked file again
#
# About 47,000 of the repository's 56,600 tracked files are G02 run artifacts (ADR-0002,
# closed 2026-10-31). Each worktree writes all of them, and file watchers and indexers read
# them. Nothing leaves git: this sets a sparse checkout, so `git show`, `git log` and
# `git grep <commit>` still see the files. A worktree added from a slim checkout is slim too
# (git copies the patterns), so run it once in each host's main checkout.
#
# No check.sh step reads these files. Work on prototypes/, tools/benchmarks/g02 or the G02
# records needs --full. Git keeps a file here that has uncommitted changes, and says so.
#
# Exit: git's own exit code; 2 for a usage error.

set -u
cd "$(dirname "$0")/../.." || exit 2

case "$#:${1:-}" in
    0:)
        git sparse-checkout set --no-cone '/*' \
            '!/tests/evidence/artifacts/g02-*' \
            '!/tests/evidence/artifacts/review-g02-*' || exit ;;
    1:--full) git sparse-checkout disable || exit ;;
    *) echo "usage: $0 [--full]" >&2; exit 2 ;;
esac
git ls-files -t | awk '$1 == "S" { s++ } END { printf "slim-checkout: %d files here, %d in git only\n", NR - s, s }'
