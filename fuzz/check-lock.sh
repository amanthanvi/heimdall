#!/usr/bin/env bash
# Check that fuzz/Cargo.lock resolves every crate it shares with the workspace's Cargo.lock to
# the same package (ruled list section 6; the C3 setup's defect 2, a stale fuzz lock).
#
# Usage: bash fuzz/check-lock.sh [ROOT_LOCK FUZZ_LOCK]   (default: this checkout's two locks)
# For each [[package]] entry of the fuzz lock whose name the root lock also has, the root lock
# must hold an entry with the same name, version, source and checksum. Crates only the fuzz
# lock has (libfuzzer-sys and its own dependencies, the fuzz crate) are listed, not checked.
# Exit code: 0 when every shared entry is equal; 1 when one is not (each named on stderr);
# 2 on a usage error or an unreadable lock.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=${1:-$here/../Cargo.lock}; fuzz=${2:-$here/Cargo.lock}
[ $# = 0 ] || [ $# = 2 ] || { echo "check-lock: usage: check-lock.sh [ROOT_LOCK FUZZ_LOCK]" >&2; exit 2; }
for f in "$root" "$fuzz"; do [ -r "$f" ] || { echo "check-lock: cannot read $f" >&2; exit 2; }; done

# One line per [[package]]: name version source checksum ("-" where a field is absent).
entries() {
    awk '
        function flush() { if (n != "") print n, v, (s == "" ? "-" : s), (c == "" ? "-" : c); n = v = s = c = "" }
        /^\[\[package\]\]/ { flush(); next }
        /^\[/ { flush(); next }
        /^name = /     { n = $3; gsub(/"/, "", n) }
        /^version = /  { v = $3; gsub(/"/, "", v) }
        /^source = /   { s = $3; gsub(/"/, "", s) }
        /^checksum = / { c = $3; gsub(/"/, "", c) }
        END { flush() }
    ' "$1"
}

awk '
    FNR == 1 { file++ }
    file == 1 { have[$0] = 1; names[$1] = 1; next }
    {
        if (!($1 in names)) { only[$1] = 1; next }
        shared[$1] = 1; checked++
        if (!($0 in have)) { bad++; printf "check-lock: %s %s (source %s, checksum %s) is not in the root lock\n", $1, $2, $3, $4 > "/dev/stderr" }
    }
    END {
        ns = 0; for (k in shared) ns++
        no = 0; list = ""; for (k in only) { no++; list = list " " k }
        printf "check-lock: %d shared names, %d entries checked, %d not equal to the root lock; fuzz-only names (%d):%s\n", ns, checked, bad + 0, no, list
        exit (bad > 0)
    }
' <(entries "$root") <(entries "$fuzz") || { echo "check-lock: FAIL: fuzz/Cargo.lock differs from the root Cargo.lock on a shared crate; regenerate it from the root lock (fuzz/README.md)" >&2; exit 1; }
