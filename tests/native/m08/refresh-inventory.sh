#!/usr/bin/env bash
# M08-U8: regenerate tests/native/m08/required-inventory.json at the candidate commit, right
# before the native runs (tests/native/m02/refresh-inventory.sh, documented there: the build
# host's `--list` names, the Linux and Windows cross-builds scanned by platform-tests.py, then
# m08-evidence.py --generate-inventory with both scans). As M06's wrapper, HM_FEATURE=iroh and
# HM_FEATURE_UNIT=heimdall-transport-iroh: the exit suite reuses M06's A26, whose targets need
# the feature (m08-plan rule 7).
#
# The guard (hand-off 5 of the U8 brief): with HM_FEATURE_UNIT set, the M02 script filters the
# Windows scan's default-feature unit build out of build.json with jq. On main 872921c2 that
# filter errors (`.target.name` is read inside the `$units | split(",")` pipe, where `.` is the
# array) and, inside `&&`, the error only skips the filter, so the Windows scan reports every
# feature-only test as absent on Windows. This wrapper refuses to run while the M02 script
# still has that filter; the fix is one expression there:
#     (.target.name as $n | ($units | split(",")) | index($n)) != null
#
# HM_SKIP_TARGETS=<target>,<target>... (m08-evidence.py, as m05-evidence.py) resolves the case
# index without those Cargo test targets, for a commit that does not contain them yet. The
# inventory it writes then lacks them and the check without the variable fails until it is
# regenerated at the candidate; never use it at the commit the native runs build.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
m02="$here/../m02/refresh-inventory.sh"
if grep -qF '| index(.target.name)) != null' "$m02"; then
    echo "tests/native/m02/refresh-inventory.sh still has the jq filter that errors on the Windows scan" >&2
    echo "(hand-off 5): fix it first; see this script's header for the expression" >&2
    exit 2
fi
export HM_HARNESS_DIR="$here" HM_EVIDENCE=m08-evidence.py HM_FEATURE=iroh HM_FEATURE_UNIT=heimdall-transport-iroh
exec bash "$m02" "$@"
