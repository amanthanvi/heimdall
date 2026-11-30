#!/usr/bin/env bash
# M08-U8 (m08-plan §2 U8, §7): the Linux x86-64 row on the devbox, at the candidate commit. As
# tests/native/m06/run-linux.sh, over the M08 case index and generator: the M02 harness
# (tests/native/m02/run-linux.sh, documented there) with HM_FEATURE=iroh and
# HM_FEATURE_UNIT=heimdall-transport-iroh, because the suite reuses M06's A26 and its feature targets.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export HM_HARNESS_DIR="$here" HM_EVIDENCE=m08-evidence.py HM_RUN_PREFIX=hm-m08 HM_FEATURE=iroh HM_FEATURE_UNIT=heimdall-transport-iroh
exec bash "$here/../m02/run-linux.sh" "$@"
