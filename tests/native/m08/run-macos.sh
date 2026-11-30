#!/usr/bin/env bash
# M08-U8 (m08-plan §2 U8, §7): the macOS arm64 row on the build host, at the candidate commit. As
# tests/native/m06/run-macos.sh, over the M08 case index: the M02 harness (tests/native/m02/run-macos.sh:
# check.sh with every workspace test, the observation pass, facts, owner digests, redaction, leak and
# canary scans; documented there) with HM_FEATURE=iroh, because the suite reuses M06's A26 and its
# feature targets (features.txt). The packaging steps (m08-packaging-macos) are not this script's: each
# runs on its own, and steps-to-log.py writes macos/packaging.txt from their exit codes (README.md).
#
# Usage: tests/native/m08/run-macos.sh <artifact-root>
#   writes <artifact-root>/macos/{check,observations,features,host,commands,canary-scan}.txt.
set -euo pipefail
root=${1:?usage: run-macos.sh <artifact-root>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$root/macos"
out=$(cd "$root/macos" && pwd)
unset CARGO_TARGET_DIR
TMPDIR=/tmp HM_HARNESS_DIR="$here" HM_FEATURE=iroh exec bash "$here/../m02/run-macos.sh" "$out"
