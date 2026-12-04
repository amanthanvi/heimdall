#!/usr/bin/env bash
# shellcheck disable=SC2034  # rc and id1 are read inside the eval strings of check()
# Self-test of run-campaign.sh's setup accounting (review M08-W2-RC03). No container, no
# network, no toolchain: run-campaign.sh runs its own setup and build-id scripts on this host
# (HM_FUZZ_LOCAL_ROOT) over a scratch copy of a tiny fake repository, with shims for cargo and
# rustc. It checks that only a setup that completes records a build identity, that a campaign
# refuses an unidentified build or a volume with no copied sources, and the per-target corpus
# stamps (review W-RC1 N1, ruling 17): a refusal touches no stamp or corpus, a changed build
# starts each target from the seeds, HM_FUZZ_KEEP_CORPUS=<target> keeps that target's corpus
# only, a run with no identity uses a scratch corpus and stamps nothing, and each stamp is one
# record.
#
# Usage: bash fuzz/run-campaign-selftest.sh
# Exit code: 0 when every case passes; 1 otherwise. Everything lives in one mktemp directory,
# removed at the end.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
T=$(mktemp -d "${TMPDIR:-/tmp}/hm-fuzz-selftest.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
fails=0; n=0
check() { n=$((n + 1)); if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }

# --- a fake repository: the files setup copies, one linked crate, the campaign script
R=$T/repo
mkdir -p "$R/fuzz/fuzz_targets" "$R/crates/linked/src" "$R/crates/unlinked/src"
cp "$here/run-campaign.sh" "$R/fuzz/run-campaign.sh"
printf '[workspace]\nmembers = ["crates/*"]\n' >"$R/Cargo.toml"
printf '# fake root lock\n' >"$R/Cargo.lock"
printf '[toolchain]\nchannel = "1.0.0"\n' >"$R/rust-toolchain.toml"
printf '[package]\nname = "fuzz"\n' >"$R/fuzz/Cargo.toml"
printf '# fake fuzz lock\n' >"$R/fuzz/Cargo.lock"
printf 'fn main() {}\n' >"$R/fuzz/fuzz_targets/t.rs"
printf 'pub fn a() {}\n' >"$R/crates/linked/src/lib.rs"
printf 'pub fn b() {}\n' >"$R/crates/unlinked/src/lib.rs"
mkdir -p "$R/fuzz/seeds/sshconf_parse"; printf 'seed\n' >"$R/fuzz/seeds/sshconf_parse/s1"

# --- shims, where run-campaign.sh puts the volume's cargo home on PATH
L=$T/root
mkdir -p "$L/vol/cargo/bin"
cat >"$L/vol/cargo/bin/cargo" <<'EOF'
#!/usr/bin/env bash
# cargo shim: `+nightly tree` lists the one linked crate; `+nightly fuzz build` succeeds, or
# fails (SHIM_BUILD=fail), or rewrites the lock file (SHIM_BUILD=relock), or waits to be
# killed (SHIM_BUILD=hang, after touching $SHIM_HANG_FLAG).
shift  # +nightly
case "$1" in
    tree) echo "fuzz v0.0.0 ($V/work/src/fuzz)"; echo "linked v0.0.0 ($V/work/src/crates/linked)" ;;
    fuzz)
        [ "$2" = --version ] && { echo "cargo-fuzz 0.0.0 (shim)"; exit 0; }
        case "${SHIM_BUILD:-ok}" in
            ok) exit 0 ;;
            fail) echo "error: shim build failure"; exit 1 ;;
            relock) echo "# rewritten by the build" >>Cargo.lock; exit 0 ;;
            hang) : >"$SHIM_HANG_FLAG"; sleep 60; exit 0 ;;
        esac ;;
    *) exit 3 ;;
esac
EOF
printf '#!/bin/sh\necho "rustc 1.0.0-nightly (shim)"\n' >"$L/vol/cargo/bin/rustc"
# cp shim: the container's GNU `cp -f -t DIR FILE...` (the seed copy) on a host whose cp may
# be BSD's; SHIM_CP=fail makes that copy fail. Any other use goes to the host's cp.
cat >"$L/vol/cargo/bin/cp" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = -f ] && [ "${2:-}" = -t ]; then
    [ "${SHIM_CP:-}" != fail ] || { echo "cp: shim copy failure" >&2; exit 1; }
    d=$3; shift 3
    for f in "$@"; do /bin/cp -f "$f" "$d/" || exit 1; done
    exit 0
fi
exec /bin/cp "$@"
EOF
chmod 0755 "$L/vol/cargo/bin/cargo" "$L/vol/cargo/bin/rustc" "$L/vol/cargo/bin/cp"

camp() { env HM_FUZZ_LOCAL_ROOT="$L" bash "$R/fuzz/run-campaign.sh" "$@"; }
out=$L/vol/work/out
reset_lock() { printf '# fake fuzz lock\n' >"$R/fuzz/Cargo.lock"; }

# 1. A setup that completes records an identity, and it covers the toolchain inputs.
camp setup >"$T/o1" 2>&1; rc=$?
check "a completed setup exits 0 and records an identity" '[ "$rc" = 0 ] && [ -s "$out/build-id" ] && [ ! -e "$out/build-id.pending" ]'
check "the identity names the linked crate, the toolchain file, the pinned base image and the toolchain line" \
    'grep -q " linked-crates=crates/linked toolchain-file=product-rust-toolchain.toml image=debian@sha256:[0-9a-f]\{64\} nightly=" "$out/build-id" && grep -q "cargo-fuzz=" "$out/build-id" && grep -q "rustflags=-Clink-arg=-fuse-ld=lld" "$out/build-id"'
id1=$(cut -d" " -f1 "$out/build-id")
check "build-id show prints the same identity and writes nothing" '[ "$(camp build-id show 2>/dev/null | cut -d" " -f1)" = "$id1" ] && [ "$(cut -d" " -f1 "$out/build-id")" = "$id1" ]'
check "build-id refuses while an identity exists" 'camp build-id >/dev/null 2>&1; [ $? = 2 ]'

# 2. The identity changes with each input the ruling lists.
for f in Cargo.toml Cargo.lock rust-toolchain.toml; do
    cp "$R/$f" "$T/keep"; echo "# changed" >>"$R/$f"
    camp setup >/dev/null 2>&1
    check "changing $f changes the identity" '[ "$(cut -d" " -f1 "$out/build-id" 2>/dev/null)" != "$id1" ]'
    cp "$T/keep" "$R/$f"
done
camp setup >/dev/null 2>&1
check "with the inputs restored, the identity is the first one again" '[ "$(cut -d" " -f1 "$out/build-id")" = "$id1" ]'

# 3. A setup stopped after its identity step leaves no identity, and build-id will not record one.
HM_FUZZ_TEST_STOP_AFTER=identity camp setup >"$T/o3" 2>&1; rc=$?
check "a setup stopped after the identity step exits 1 and leaves no identity" '[ "$rc" = 1 ] && [ ! -e "$out/build-id" ] && [ -s "$out/build-id.pending" ]'
camp build-id >"$T/o3b" 2>&1; rc=$?
check "build-id then refuses: a setup started and did not finish" '[ "$rc" = 2 ] && grep -q "a setup started and did not finish" "$T/o3b" && [ ! -e "$out/build-id" ]'

# 4. A setup whose build fails leaves no identity.
SHIM_BUILD=fail camp setup >"$T/o4" 2>&1; rc=$?
check "a setup whose every target fails to build exits non-zero and leaves no identity" '[ "$rc" != 0 ] && [ ! -e "$out/build-id" ]'

# 5. A setup whose build rewrites the lock file leaves no identity.
SHIM_BUILD=relock camp setup >"$T/o5" 2>&1; rc=$?
check "a setup whose build rewrites the fuzz lock refuses and leaves no identity" '[ "$rc" != 0 ] && [ ! -e "$out/build-id" ] && grep -q "Cargo.lock changed during setup" "$T/o5"'
rm -f "$R/fuzz/Cargo.lock.new"; reset_lock

# 6. A setup killed during its build leaves no identity, though one was recorded before.
camp setup >/dev/null 2>&1
check "(a completed setup recorded an identity before the kill)" '[ -s "$out/build-id" ]'
set -m
SHIM_BUILD=hang SHIM_HANG_FLAG="$T/hang" camp setup >"$T/o6" 2>&1 &
job=$!
set +m
i=0; while [ $i -lt 100 ] && [ ! -e "$T/hang" ]; do sleep 0.1; i=$((i + 1)); done
# The setup's own process group (job control gave it one), by its exact id.
kill -KILL -- "-$job" 2>/dev/null; wait "$job" 2>/dev/null
check "a setup killed during its build leaves no identity" '[ -e "$T/hang" ] && [ ! -e "$out/build-id" ]'
check "and build-id refuses after the kill" 'camp build-id >/dev/null 2>&1; [ $? = 2 ] && [ ! -e "$out/build-id" ]'

# 7. The local mode covers setup, build-id and campaign's preamble only.
check "run refuses in the local mode" 'camp run 1 >/dev/null 2>&1; [ $? = 2 ]'
check "a whole campaign refuses in the local mode" 'camp campaign >/dev/null 2>&1; [ $? = 2 ]'

# 8. The campaign needs an identified build and the copied sources (review W-RC1 N1 and its
# re-check). The kill in case 6 left no identity.
pre() { HM_FUZZ_TEST_STOP_AFTER=preamble camp campaign; }
cor() { HM_FUZZ_TEST_STOP_AFTER=corpus camp campaign "$@"; }
A=sshconf_parse; B=gitedit_scan
corpus=$L/vol/work/corpus; meta=$L/vol/work/corpus-meta
mkdir -p "$corpus/$A" "$meta"; echo old >"$corpus/$A/old"; echo "build=0000000000000000 origin=seed" >"$meta/$A"
mv "$L/vol/work/src" "$T/src-aside"
pre >"$T/o8a" 2>&1; rc=$?
check "with no copied sources the campaign refuses (exit 2) with the missing-identity message" '[ "$rc" = 2 ] && grep -q "no copied sources in the volume and no recorded build identity (build=unknown); run setup to completion first" "$T/o8a"'
mv "$T/src-aside" "$L/vol/work/src"
pre >"$T/o8b" 2>&1; rc=$?
check "with no recorded identity the campaign refuses (exit 2), runs nothing and touches no stamp or corpus" '[ "$rc" = 2 ] && grep -q "build=unknown" "$T/o8b" && [ ! -e "$out/campaign.txt" ] && [ "$(cat "$meta/$A")" = "build=0000000000000000 origin=seed" ] && [ -e "$corpus/$A/old" ]'

# 9. Per-target stamps on an identified build.
camp setup >/dev/null 2>&1; id1=$(cut -d" " -f1 "$out/build-id")
cor "$A" "$B" >"$T/o9a" 2>&1; rc=$?
check "on another build (A) and with no stamp (B) each target starts from the seeds, stamped build=$id1 origin=seed" '[ "$rc" = 0 ] && [ ! -e "$corpus/$A/old" ] && [ -e "$corpus/$A/s1" ] && [ -d "$corpus/$B" ] && [ "$(cat "$meta/$A")" = "build=$id1 origin=seed" ] && [ "$(cat "$meta/$B")" = "build=$id1 origin=seed" ] && grep -qx "run-campaign: $A: corpus origin: seed" "$T/o9a" && grep -qx "run-campaign: $B: corpus origin: seed" "$T/o9a"'
echo kept >"$corpus/$A/kept"
# The blocking finding 6 scenario: a setup interrupted on the same inputs, a refused campaign,
# then the same setup completed: the saved corpus is still this build's.
HM_FUZZ_TEST_STOP_AFTER=identity camp setup >/dev/null 2>&1
pre >"$T/o9b" 2>&1; rc=$?
check "after an interrupted setup the campaign refuses and leaves the stamps and the corpus" '[ "$rc" = 2 ] && [ ! -e "$out/build-id" ] && [ "$(cat "$meta/$A")" = "build=$id1 origin=seed" ] && [ -e "$corpus/$A/kept" ]'
# A manual run with no identity: a scratch corpus from the seeds, no stamp.
HM_FUZZ_TEST_STOP_AFTER=corpus camp run 1 "$A" >"$T/o9c" 2>&1; rc=$?
check "a run with build=unknown uses a scratch corpus from the seeds (origin seed) and touches no stamp or saved corpus" '[ "$rc" = 0 ] && grep -qx "run-campaign: $A: corpus origin: seed" "$T/o9c" && [ -e "$L/vol/work/corpus-unstamped/$A/s1" ] && [ ! -e "$L/vol/work/corpus-unstamped/$A/kept" ] && [ "$(cat "$meta/$A")" = "build=$id1 origin=seed" ] && [ -e "$corpus/$A/kept" ]'
camp setup >/dev/null 2>&1
cor "$A" >"$T/o9d" 2>&1; rc=$?
check "the same setup completed: the corpus is kept with its origin (seed)" '[ "$rc" = 0 ] && [ "$(cut -d" " -f1 "$out/build-id")" = "$id1" ] && [ -e "$corpus/$A/kept" ] && [ "$(cat "$meta/$A")" = "build=$id1 origin=seed" ] && grep -qx "run-campaign: $A: corpus origin: seed" "$T/o9d"'

# 10. HM_FUZZ_KEEP_CORPUS names one target.
cp -R "$meta" "$T/meta-before"
HM_FUZZ_KEEP_CORPUS=1 cor "$A" >"$T/o10a" 2>&1; rc=$?
check "HM_FUZZ_KEEP_CORPUS=1 refuses (exit 2) and touches nothing" '[ "$rc" = 2 ] && grep -q "HM_FUZZ_KEEP_CORPUS names one target" "$T/o10a" && diff -r "$T/meta-before" "$meta" >/dev/null && [ -e "$corpus/$A/kept" ]'
HM_FUZZ_KEEP_CORPUS=no_such_target cor "$A" >"$T/o10b" 2>&1; rc=$?
check "HM_FUZZ_KEEP_CORPUS=<unknown target> refuses (exit 2) and touches nothing" '[ "$rc" = 2 ] && grep -q "\"no_such_target\" is not a target name" "$T/o10b" && diff -r "$T/meta-before" "$meta" >/dev/null'
cp "$R/Cargo.toml" "$T/keep"; echo "# changed" >>"$R/Cargo.toml"
camp setup >/dev/null 2>&1; id2=$(cut -d" " -f1 "$out/build-id")
echo kept >"$corpus/$B/kept"
HM_FUZZ_KEEP_CORPUS=$A cor "$A" "$B" >"$T/o10c" 2>&1; rc=$?
check "HM_FUZZ_KEEP_CORPUS=$A on a changed build keeps $A's corpus (kept-from:$id1) only" '[ "$rc" = 0 ] && [ "$id2" != "$id1" ] && [ -e "$corpus/$A/kept" ] && [ "$(cat "$meta/$A")" = "build=$id2 origin=kept-from:$id1" ] && grep -qx "run-campaign: $A: corpus origin: kept-from:$id1" "$T/o10c"'
check "and $B, not named, starts from the seeds on the changed build" '[ ! -e "$corpus/$B/kept" ] && [ "$(cat "$meta/$B")" = "build=$id2 origin=seed" ] && grep -qx "run-campaign: $B: corpus origin: seed" "$T/o10c"'
cor "$A" >"$T/o10d" 2>&1; rc=$?
check "a later run of $A on that build keeps the stamped origin (kept-from:$id1)" '[ "$rc" = 0 ] && [ -e "$corpus/$A/kept" ] && grep -qx "run-campaign: $A: corpus origin: kept-from:$id1" "$T/o10d"'

# 11. Each stamp is one record; an interruption leaves no stamp, and no stamp means seeds.
check "every stamp is one line build=<id> origin=<seed|kept-from:id>, and no temporary file is left" \
    '[ -z "$(find "$meta" -name ".*")" ] && ( for f in "$meta"/*; do [ "$(wc -l <"$f" | tr -d " ")" = 1 ] && grep -Eqx "build=[0-9a-f]{16} origin=(seed|kept-from:[0-9a-f]{16})" "$f" || exit 1; done )'
rm -f "$meta/$A"
HM_FUZZ_KEEP_CORPUS=$A cor "$A" >"$T/o11" 2>&1; rc=$?
check "with no stamp (an interrupted reset) the target starts from the seeds, even with HM_FUZZ_KEEP_CORPUS" '[ "$rc" = 0 ] && [ ! -e "$corpus/$A/kept" ] && [ -e "$corpus/$A/s1" ] && [ "$(cat "$meta/$A")" = "build=$id2 origin=seed" ]'
cp "$T/keep" "$R/Cargo.toml"
camp setup >/dev/null 2>&1
echo kept >"$corpus/$A/kept"; echo kept >"$corpus/$B/kept"
cor "$A" "$B" >"$T/o11b" 2>&1; rc=$?
check "back on the first build, each target starts from the seeds" '[ "$rc" = 0 ] && [ ! -e "$corpus/$A/kept" ] && [ ! -e "$corpus/$B/kept" ] && [ "$(cat "$meta/$A")" = "build=$id1 origin=seed" ] && [ "$(cat "$meta/$B")" = "build=$id1 origin=seed" ]'

# 12. A reset that cannot finish fails closed (review W-RC1 E3): exit 2, the target is not run,
# no results line and no new stamp. Each step is checked on its own.
results() { cat "$out/results.txt" 2>/dev/null || true; }
r0=$(results)
# (a) The stamp cannot be removed (its directory is read-only): the old stamp and the old
# corpus are left exactly as they were.
echo "build=0000000000000000 origin=seed" >"$meta/$A"; echo old >"$corpus/$A/old"
chmod a-w "$meta"
cor "$A" >"$T/o12a" 2>&1; rc=$?
chmod u+w "$meta"
check "E3: a stamp that cannot be removed ends the target with exit 2; stamp and corpus unchanged; one corpus-reset-failed results line" '[ "$rc" = 2 ] && grep -q "$A: could not remove the stamp; the target is not run" "$T/o12a" && ! grep -q "corpus origin" "$T/o12a" && [ "$(cat "$meta/$A")" = "build=0000000000000000 origin=seed" ] && [ -e "$corpus/$A/old" ] && [ "$(results | sed "\$d")" = "$r0" ] && results | tail -1 | grep -Eq "^$A corpus-reset-failed [0-9TZ:-]+ build=$id1\$"'
r0=$(results)
# (b) The old corpus cannot be removed (its parent is read-only): exit 2, no new stamp is
# written, and nothing runs on what is left.
echo "build=0000000000000000 origin=seed" >"$meta/$A"
chmod a-w "$corpus"
cor "$A" >"$T/o12b" 2>&1; rc=$?
chmod u+w "$corpus"
check "E3: an old corpus that cannot be removed ends the target with exit 2; no new stamp; one corpus-reset-failed results line" '[ "$rc" = 2 ] && grep -q "$A: could not remove the old corpus; the target is not run" "$T/o12b" && ! grep -q "corpus origin" "$T/o12b" && ! grep -qs "build=$id1" "$meta/$A" && [ -d "$corpus/$A" ] && [ "$(results | sed "\$d")" = "$r0" ] && results | tail -1 | grep -Eq "^$A corpus-reset-failed [0-9TZ:-]+ build=$id1\$"'
cor "$A" >"$T/o12c" 2>&1; rc=$?
check "E3: once writable again, the next run starts from the seeds" '[ "$rc" = 0 ] && [ ! -e "$corpus/$A/old" ] && [ -e "$corpus/$A/s1" ] && [ "$(cat "$meta/$A")" = "build=$id1 origin=seed" ]'
# 13. W-RC1 ruling 25 (R7): the seed copy is part of the reset. (a) A partial seed file left by
# an earlier copy is overwritten on the next run of the same build.
echo partial >"$corpus/$A/s1"
cor "$A" >"$T/o13a" 2>&1; rc=$?
check "R7: a retry overwrites a partial seed file" '[ "$rc" = 0 ] && cmp -s "$corpus/$A/s1" "$R/fuzz/seeds/$A/s1"'
# (b) A seed copy that fails is a failed reset: exit 2 and one corpus-reset-failed line.
r0=$(results)
SHIM_CP=fail cor "$A" >"$T/o13b" 2>&1; rc=$?
check "R7: a failed seed copy ends the target with exit 2 and one corpus-reset-failed results line" '[ "$rc" = 2 ] && grep -q "$A: could not copy the seeds; the target is not run" "$T/o13b" && [ "$(results | sed "\$d")" = "$r0" ] && results | tail -1 | grep -Eq "^$A corpus-reset-failed [0-9TZ:-]+ build=$id1\$"'
# (c) A failed reset whose marker cannot be appended (results.txt read-only) still exits 2, and
# says the marker is missing.
r0=$(results); chmod a-w "$out/results.txt"
SHIM_CP=fail cor "$A" >"$T/o13c" 2>&1; rc=$?
chmod u+w "$out/results.txt"
check "R7: a failed reset whose marker cannot be written still exits 2 and says so" '[ "$rc" = 2 ] && grep -q "could not record the failed reset in results.txt either" "$T/o13c" && [ "$(results)" = "$r0" ]'

if [ "$fails" = 0 ]; then echo "run-campaign-selftest: PASS ($n checks)"; exit 0; fi
echo "run-campaign-selftest: FAIL ($fails of $n)"; exit 1
