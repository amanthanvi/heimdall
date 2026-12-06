#!/usr/bin/env bash
# Self-test of tools/packaging/install.sh with fake archives (m08-plan U2a:
# `install_refuses_a_tree_that_differs_from_its_manifest`,
# `install_interrupted_at_each_step_leaves_a_complete_pair`, update, rollback, a running
# runtime). No real Heimdall executable is used or run: the "executable" is a tiny script
# that prints its version and answers `service status`, so this is safe on any host.
#
# Usage: bash tests/native/m08/lifecycle/install-selftest.sh
#   HM_INSTALL_UNDER_TEST=<file>  test that copy of install.sh instead (for a revert proof)
# Exit code: 0 when every case passes; 1 otherwise. Everything lives in one mktemp
# directory, removed on exit (the exact path, never a glob).
set -u
# ⟨ruling 37 follow-up⟩ The fixtures are made with a fixed umask, so a case's scratch directories
# have the modes it states on every host (the C5 devbox runs with umask 002). The case that
# checks the installer under umask 002 sets that umask itself.
umask 022
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd -P)
T=$(mktemp -d "${TMPDIR:-/tmp}/hm-install-selftest.XXXXXX")
# A second directory directly under /tmp, for the root-owned sticky directory case (T03C-01).
ST=$(mktemp -d /tmp/hm-install-sticky.XXXXXX)
trap 'rm -rf -- "$T" "$ST"' EXIT
bad=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1"; bad=1; }
check() { if eval "$2"; then ok "$1"; else no "$1"; fi; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

# The script under test. HM_INSTALL_UNDER_TEST lets a revert proof point this self-test at a
# copy of install.sh with one fix taken out.
SUT=${HM_INSTALL_UNDER_TEST:-$repo/tools/packaging/install.sh}
NONE='{"schema_version":"1","state":"failed","code":"SERVICE_UNAVAILABLE","data":{"error":{"code":"SERVICE_UNAVAILABLE","effect_status":"none","message":"no runtime is running","retryable":true}}}'
RUNNING='{"schema_version":"1","state":"succeeded","code":"OK","data":{"running":true,"pid":4242}}'
UNREACHABLE='{"schema_version":"1","state":"failed","code":"SERVICE_UNAVAILABLE","data":{"error":{"code":"SERVICE_UNAVAILABLE","message":"the runtime did not answer"}}}'
archive() { # archive NAME VERSION [none|running|unreachable|silent]: a fake unpacked archive at $T/NAME
    local d=$T/$1 answer
    case "${3:-none}" in none) answer=$NONE ;; running) answer=$RUNNING ;; unreachable) answer=$UNREACHABLE ;; silent) answer="" ;; esac
    mkdir -p "$d"
    printf '#!/bin/sh\n# fake heimdall %s\ncase "$*" in *"service status"*) echo %s ;; *) echo "heimdall %s" ;; esac\n' \
        "$2" "'$answer'" "$2" >"$d/heimdall"
    chmod 0755 "$d/heimdall"
    echo "notes for $2" >"$d/README"
    cp "$SUT" "$d/install.sh"
    (cd "$d" && for f in README heimdall install.sh; do printf '%s  %s\n' "$(sha "$f")" "$f"; done >MANIFEST.sha256)
}
archive a1 1.0.0
archive a2 2.0.0
archive a2run 2.0.0
archive a1run 1.0.0 running
archive a3 3.0.0
archive a1unreach 1.0.0 unreachable
archive a1silent 1.0.0 silent
P=$T/prefix

sh "$T/a1/install.sh" --prefix "$P" >"$T/o1" 2>&1
check "a fresh install puts the executable in place" '[ "$("$P/heimdall")" = "heimdall 1.0.0" ] && [ ! -e "$P/heimdall.previous" ]'
check "it prints the PATH line and does not edit a profile" 'grep -q "add this line to your shell profile yourself" "$T/o1"'
sh "$T/a1/install.sh" --prefix "$P" >"$T/o1b" 2>&1
check "installing the same version again changes nothing" 'grep -q "already installed" "$T/o1b" && [ ! -e "$P/heimdall.previous" ]'
sh "$T/a2/install.sh" --prefix "$P" >/dev/null 2>&1
check "an update keeps the previous executable" '[ "$("$P/heimdall")" = "heimdall 2.0.0" ] && [ "$("$P/heimdall.previous")" = "heimdall 1.0.0" ]'
sh "$T/a2/install.sh" --prefix "$P" --rollback >/dev/null 2>&1
check "a rollback swaps the two" '[ "$("$P/heimdall")" = "heimdall 1.0.0" ] && [ "$("$P/heimdall.previous")" = "heimdall 2.0.0" ]'

# A tree that differs from its manifest is refused and nothing changes.
cp -R "$T/a2" "$T/bad"; echo tampered >>"$T/bad/heimdall"
before=$(sha "$P/heimdall")
sh "$T/bad/install.sh" --prefix "$P" >"$T/ob" 2>&1; rc=$?
check "a damaged tree is refused (exit 1) and nothing changes" '[ "$rc" = 1 ] && grep -q "does not match MANIFEST" "$T/ob" && [ "$(sha "$P/heimdall")" = "$before" ]'
cp -R "$T/a2" "$T/short"; rm "$T/short/README"
sh "$T/short/install.sh" --prefix "$P" >"$T/os" 2>&1; rc=$?
check "an incomplete tree is refused" '[ "$rc" = 1 ] && grep -q "incomplete" "$T/os"'

# A running runtime refuses the update; nothing changes.
Q=$T/prefix-run
sh "$T/a1run/install.sh" --prefix "$Q" >/dev/null 2>&1
sh "$T/a2run/install.sh" --prefix "$Q" >"$T/or" 2>&1; rc=$?
check "an update is refused while a runtime runs, and says how to stop it" '[ "$rc" = 1 ] && grep -q "heimdall service stop" "$T/or" && [ "$("$Q/heimdall" x)" = "heimdall 1.0.0" ] && [ ! -e "$Q/.heimdall.new" ]'
# ⟨W4B-7; ADR-0014 §4.3⟩ The refusal names the stop preview, which shows what stopping interrupts.
check "the refusal names the stop preview" 'grep -q "heimdall service stop --preview" "$T/or"'

# Interrupted after each step: the install path itself always holds a complete executable
# (the old one through step 3, the new one after step 4), and rerunning finishes the update.
for n in 1 2 3 4; do
    R=$T/prefix-int$n
    sh "$T/a1/install.sh" --prefix "$R" >/dev/null 2>&1
    HM_INSTALL_TEST_STOP_AFTER=$n sh "$T/a2/install.sh" --prefix "$R" >/dev/null 2>&1
    want="heimdall 1.0.0"; [ "$n" = 4 ] && want="heimdall 2.0.0"
    check "interrupted after step $n: the install path holds the complete $want" '[ -x "$R/heimdall" ] && [ "$("$R/heimdall")" = "$want" ]'
    sh "$T/a2/install.sh" --prefix "$R" >"$T/oi$n" 2>&1
    check "interrupted after step $n: rerunning finishes the update" '[ "$("$R/heimdall")" = "heimdall 2.0.0" ] && [ "$("$R/heimdall.previous")" = "heimdall 1.0.0" ] && [ ! -e "$R/.heimdall.new" ]'
done
# The previous copy is a second name or a copy, never the moved original: changing one
# does not empty the other, and a rollback leaves the install path populated throughout.
check "after an update both names hold complete, different executables" '[ "$("$P/heimdall")" != "$("$P/heimdall.previous")" ]'
sh "$T/a2/install.sh" --prefix "$P" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$P" --rollback >/dev/null 2>&1
check "update then rollback: the install path holds the older executable, the newer is kept" '[ "$("$P/heimdall")" = "heimdall 1.0.0" ] && [ "$("$P/heimdall.previous")" = "heimdall 2.0.0" ] && [ ! -e "$P/.heimdall.swap" ] && [ ! -e "$P/.heimdall.new" ]'

# --- Review M08-W0-R01: the current executable could not be kept (the hard link is refused
# and the copy fails, as on a full disk). The update must stop BEFORE the replace.
SH=$T/shims; mkdir -p "$SH"
printf '#!/bin/sh\nexit 1\n' >"$SH/ln"
printf '#!/bin/sh\n# fails for a destination ending in .tmp, as a full disk would\nfor a in "$@"; do last=$a; done\ncase "$last" in *.tmp) echo "cp: simulated ENOSPC" >&2; exit 1 ;; esac\nexec /bin/cp "$@"\n' >"$SH/cp"
chmod 0755 "$SH/ln" "$SH/cp"
K=$T/prefix-keep
sh "$T/a1/install.sh" --prefix "$K" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$K" >/dev/null 2>&1
PATH="$SH:$PATH" sh "$T/a3/install.sh" --prefix "$K" >"$T/ok" 2>&1; rc=$?
echo "     R01 case observed: exit $rc, cur=$("$K/heimdall"), prev=$("$K/heimdall.previous")"
check "R01: a failed backup stops the update before the replace (exit 1, cur 2.0.0, prev 1.0.0, nothing staged)" \
    '[ "$rc" = 1 ] && [ "$("$K/heimdall")" = "heimdall 2.0.0" ] && [ "$("$K/heimdall.previous")" = "heimdall 1.0.0" ] && grep -q "could not keep" "$T/ok" && ! grep -q "is kept as" "$T/ok" && [ ! -e "$K/.heimdall.new" ] && [ ! -e "$K/heimdall.previous.tmp" ]'

# --- R02: staging names that are not ordinary files.
L=$T/prefix-link
sh "$T/a1/install.sh" --prefix "$L" >/dev/null 2>&1
ln -s "$T/victim" "$L/.heimdall.new"
sh "$T/a2/install.sh" --prefix "$L" >"$T/ol" 2>&1; rc=$?
check "R02: a dangling symlink at the staging name is removed, never written through" \
    '[ "$rc" = 0 ] && [ ! -e "$T/victim" ] && [ ! -L "$L/heimdall" ] && [ -f "$L/heimdall" ] && [ "$("$L/heimdall")" = "heimdall 2.0.0" ]'
L2=$T/prefix-link2
sh "$T/a1/install.sh" --prefix "$L2" >/dev/null 2>&1
echo untouched >"$T/victim2"; ln -s "$T/victim2" "$L2/heimdall.previous.tmp"; ln -s "$T/victim2" "$L2/.heimdall.swap"
sh "$T/a2/install.sh" --prefix "$L2" >/dev/null 2>&1
check "R02: symlinks at the other staging names leave their target untouched" '[ "$(cat "$T/victim2")" = untouched ] && [ ! -L "$L2/heimdall.previous" ]'
L3=$T/prefix-link3
mkdir -p "$L3"; echo real >"$T/elsewhere"; ln -s "$T/elsewhere" "$L3/heimdall"
sh "$T/a2/install.sh" --prefix "$L3" >"$T/ol3" 2>&1; rc=$?
check "R02: a symbolic link at the install path is refused and left alone" '[ "$rc" = 1 ] && grep -q "symbolic link" "$T/ol3" && [ "$(cat "$T/elsewhere")" = real ]'
L4=$T/prefix-dir
sh "$T/a1/install.sh" --prefix "$L4" >/dev/null 2>&1
mkdir "$L4/heimdall.previous"
sh "$T/a2/install.sh" --prefix "$L4" >"$T/ol4" 2>&1; rc=$?
check "R10: a directory at heimdall.previous is refused, and nothing is claimed kept" '[ "$rc" = 1 ] && grep -q "is a directory" "$T/ol4" && [ "$("$L4/heimdall")" = "heimdall 1.0.0" ]'

# --- R03: a manifest whose last line has no newline still has that line checked.
cp -R "$T/a2" "$T/nonl"
printf '%s  %s\n%s  %s' "$(sha "$T/nonl/heimdall")" heimdall "$(sha "$T/nonl/README")" README >"$T/nonl/MANIFEST.sha256"
echo tampered >>"$T/nonl/README"
sh "$T/nonl/install.sh" --prefix "$T/prefix-nonl" >"$T/on" 2>&1; rc=$?
check "R03: a tampered file named on an unterminated last manifest line is refused" '[ "$rc" = 1 ] && grep -q "README does not match" "$T/on" && [ ! -e "$T/prefix-nonl/heimdall" ]'

# --- R04: the runtime guard fails closed when it cannot tell.
U=$T/prefix-unreach
sh "$T/a1unreach/install.sh" --prefix "$U" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$U" >"$T/ou" 2>&1; rc=$?
check "R04: an advertised runtime that does not answer refuses the update, with a next action" '[ "$rc" = 1 ] && grep -q "cannot tell whether a Heimdall runtime is running" "$T/ou" && grep -q "heimdall service stop" "$T/ou" && [ "$("$U/heimdall")" = "heimdall 1.0.0" ] && [ ! -e "$U/.heimdall.new" ]'
V=$T/prefix-silent
sh "$T/a1silent/install.sh" --prefix "$V" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$V" >"$T/ov" 2>&1; rc=$?
check "R04: an installed executable that says nothing refuses the update too" '[ "$rc" = 1 ] && [ "$("$V/heimdall")" = "heimdall 1.0.0" ]'
sh "$T/a2/install.sh" --prefix "$V" --assume-stopped >"$T/ov2" 2>&1; rc=$?
check "R04: --assume-stopped is the stated way past a broken executable" '[ "$rc" = 0 ] && [ "$("$V/heimdall")" = "heimdall 2.0.0" ] && grep -q "assume-stopped" "$T/ov2"'
check "R04: the plain not-running answer (also given for a stale advertisement after a crash) lets the update proceed" '[ "$("$P/heimdall")" = "heimdall 1.0.0" ] && sh "$T/a2/install.sh" --prefix "$P" >/dev/null 2>&1 && [ "$("$P/heimdall")" = "heimdall 2.0.0" ]'

# --- R09: a rollback interrupted between its rename and its last step loses nothing.
B=$T/prefix-rb
sh "$T/a1/install.sh" --prefix "$B" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$B" >/dev/null 2>&1
HM_INSTALL_TEST_STOP_AFTER=r2 sh "$T/a2/install.sh" --prefix "$B" --rollback >/dev/null 2>&1
check "an interrupted rollback: the install path holds the older executable" '[ "$("$B/heimdall")" = "heimdall 1.0.0" ]'
sh "$T/a1/install.sh" --prefix "$B" >"$T/orb" 2>&1
check "an interrupted rollback: the next run keeps the newer executable as the previous one" '[ "$("$B/heimdall.previous")" = "heimdall 2.0.0" ] && [ ! -e "$B/.heimdall.swap" ] && grep -q "finished an interrupted rollback" "$T/orb"'

# --- Re-check M08-W01-R04: a rollback interrupted BEFORE its replace loses nothing either.
B1=$T/prefix-rb1
sh "$T/a1/install.sh" --prefix "$B1" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$B1" >/dev/null 2>&1
HM_INSTALL_TEST_STOP_AFTER=r1 sh "$T/a2/install.sh" --prefix "$B1" --rollback >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$B1" >"$T/orb1" 2>&1
check "a rollback interrupted before its replace: the rerun keeps v2 current and v1 as the previous one" '[ "$("$B1/heimdall")" = "heimdall 2.0.0" ] && [ "$("$B1/heimdall.previous")" = "heimdall 1.0.0" ] && [ ! -e "$B1/.heimdall.swap" ] && [ ! -e "$B1/.heimdall.new" ] && grep -q "had not replaced anything yet" "$T/orb1"'

# --- Re-check on R04: "no runtime is running" is not believed while a process started from
# the installed executable is alive (the product says that for an unreachable endpoint too).
A=$T/prefix-alive
sh "$T/a1/install.sh" --prefix "$A" >/dev/null 2>&1
printf '#!/bin/sh\n# fake heimdall 1.0.0 that also stays alive\ncase "$*" in *"service status"*) echo %s ;; *stay*) sleep 600 ;; *) echo "heimdall 1.0.0" ;; esac\n' "'$NONE'" >"$A/heimdall"
# (It stays alive until it is stopped below: the cases between take longer on a loaded host.)
"$A/heimdall" stay &
alive=$!
sleep 1
sh "$T/a2/install.sh" --prefix "$A" >"$T/oa" 2>&1; rc=$?
check "a live process from the installed path refuses the update although status says none" '[ "$rc" = 1 ] && grep -q "a process started from" "$T/oa" && [ ! -e "$A/.heimdall.new" ] && [ ! -e "$A/heimdall.previous" ]'
sh "$T/a2/install.sh" --prefix "$A" --assume-stopped >"$T/oa2" 2>&1; rc=$?
check "--assume-stopped does not override a live process" '[ "$rc" = 1 ] && grep -q "does not override" "$T/oa2"'
# Review M08-W1-R06: the same process is found through a relative --prefix and through a
# prefix that is a symbolic link to the install directory.
(cd "$T" && sh "$T/a2/install.sh" --prefix "prefix-alive" --assume-stopped) >"$T/oa3" 2>&1; rc=$?
check "R06: a relative --prefix still finds the live process" '[ "$rc" = 1 ] && grep -q "a process started from" "$T/oa3" && [ ! -e "$A/heimdall.previous" ]'
# (A link above the prefix: a prefix that is itself a link is refused, review M09-T03C-01.)
ln -s "$T" "$T/up-link"
sh "$T/a2/install.sh" --prefix "$T/up-link/prefix-alive" --assume-stopped >"$T/oa4" 2>&1; rc=$?
check "R06: a --prefix through a symbolic link still finds the live process" '[ "$rc" = 1 ] && grep -q "a process started from" "$T/oa4" && [ ! -e "$A/heimdall.previous" ]'
rm -f "$T/up-link"
# Review M08-W2-R04: the installed file moved away (or deleted) while the process it started
# still runs. `-ef` has nothing to compare; the path the process shows still matches.
mv "$A/heimdall" "$A/heimdall.moved"
sh "$T/a2/install.sh" --prefix "$A" --assume-stopped >"$T/oa5" 2>&1; rc=$?
check "W2-R04: with the installed file moved away, its live process still refuses the install" '[ "$rc" = 1 ] && grep -q "a process started from" "$T/oa5" && [ ! -e "$A/heimdall" ] && [ ! -e "$A/.heimdall.new" ]'
(cd "$T" && sh "$T/a2/install.sh" --prefix "prefix-alive" --assume-stopped) >"$T/oa6" 2>&1; rc=$?
check "W2-R04: and so does a relative --prefix to the same directory" '[ "$rc" = 1 ] && grep -q "a process started from" "$T/oa6" && [ ! -e "$A/heimdall" ]'
mv "$A/heimdall.moved" "$A/heimdall"
pkill -P "$alive" 2>/dev/null; kill "$alive" 2>/dev/null; wait "$alive" 2>/dev/null
sh "$T/a2/install.sh" --prefix "$A" >/dev/null 2>&1; rc=$?
check "once that process has ended, the update proceeds" '[ "$rc" = 0 ] && [ "$("$A/heimdall")" = "heimdall 2.0.0" ]'

# --- W0.3: a manifest name that is not a plain relative path is refused before any write.
echo outside >"$T/outside.txt"
for badname in "../outside.txt" "/etc/hosts" "sub//x" "./README" 'a\\b' "c:x"; do
    cp -R "$T/a2" "$T/mn"; printf '%s  %s\n' "$(sha "$T/outside.txt")" "$badname" >>"$T/mn/MANIFEST.sha256"
    sh "$T/mn/install.sh" --prefix "$T/prefix-mn" >"$T/omn" 2>&1; rc=$?
    check "a manifest naming '$badname' is refused, nothing written" '[ "$rc" = 1 ] && grep -q "will not use" "$T/omn" && [ ! -e "$T/prefix-mn/heimdall" ] && [ "$(cat "$T/outside.txt")" = outside ]'
    rm -rf "$T/mn"
done

# --- R10: a prefix that looks like an option.
(cd "$T" && mkdir dash && cd dash && sh "$T/a1/install.sh" --prefix -x >"$T/od" 2>&1); rc=$?
check "R10: a prefix beginning with a dash is a directory, not an option" '[ "$rc" = 0 ] && [ "$("$T/dash/-x/heimdall")" = "heimdall 1.0.0" ]'

# --- M09-T03C-01: a prefix that another account could write is refused before anything in it
# runs or is written. This host has no second account, so "another account" is the mode bits
# (group or others may write); ownership by another account is not exercised here.
# The installed "executable" records that it was run.
unsafe_case() { # unsafe_case NAME PREFIX [ARGS]: install a2 into PREFIX, whose heimdall records a run
    local name=$1 pfx=$2; shift 2
    printf '#!/bin/sh\ntouch "%s"\necho %s\n' "$T/ran-$name" "'$NONE'" >"$pfx/heimdall"; chmod 0755 "$pfx/heimdall"
    before=$(cd "$pfx" && ls -A | sort | tr '\n' ' ')
    sh "$T/a2/install.sh" --prefix "$pfx" "$@" >"$T/ou-$name" 2>&1; rc=$?
    after=$(cd "$pfx" && ls -A | sort | tr '\n' ' ')
}
S1=$T/prefix-o+w; mkdir -p "$S1"; chmod 0757 "$S1"
unsafe_case ow "$S1"
check "T03C-01: a prefix writable by others is refused; its executable never runs and nothing is written" '[ "$rc" = 1 ] && grep -q "can be written by other accounts" "$T/ou-ow" && [ ! -e "$T/ran-ow" ] && [ "$before" = "$after" ]'
S3=$T/prefix-exe-o+w; mkdir -p "$S3"
printf '#!/bin/sh\ntouch "%s"\necho %s\n' "$T/ran-exe" "'$NONE'" >"$S3/heimdall"; chmod 0757 "$S3/heimdall"
sh "$T/a2/install.sh" --prefix "$S3" >"$T/ou-exe" 2>&1; rc=$?
check "T03C-01: an installed executable writable by others is refused before it is run" '[ "$rc" = 1 ] && grep -q "heimdall can be written by other accounts" "$T/ou-exe" && [ ! -e "$T/ran-exe" ] && [ ! -e "$S3/.heimdall.new" ] && [ ! -e "$S3/heimdall.previous" ]'
S4=$T/prefix-o+w-rb; mkdir -p "$S4"; echo old >"$S4/heimdall.previous"; chmod 0757 "$S4"
unsafe_case rb "$S4" --rollback
check "T03C-01: a rollback into such a prefix is refused too, and runs nothing" '[ "$rc" = 1 ] && grep -q "can be written by other accounts" "$T/ou-rb" && [ ! -e "$T/ran-rb" ] && [ "$before" = "$after" ]'
ln -s "$T/prefix" "$T/prefix-is-link"
sh "$T/a2/install.sh" --prefix "$T/prefix-is-link" >"$T/ou-ln" 2>&1; rc=$?
check "T03C-01: a prefix that is itself a symbolic link is refused" '[ "$rc" = 1 ] && grep -q "prefix-is-link is a symbolic link" "$T/ou-ln"'
rm -f "$T/prefix-is-link"
sh "$T/a1/install.sh" --prefix "$ST/p" >"$T/ou-st" 2>&1; rc=$?
check "T03C-01: the root-owned sticky /tmp above the prefix is accepted (through its link on macOS)" '[ "$rc" = 0 ] && [ "$("$ST/p/heimdall")" = "heimdall 1.0.0" ]'
S5=$T/sticky; mkdir -p "$S5"; chmod 1777 "$S5"
sh "$T/a1/install.sh" --prefix "$S5/p" >"$T/ou-st2" 2>&1; rc=$?
check "T03C-01: a sticky directory writable by all that is NOT root's is refused" '[ "$rc" = 1 ] && grep -q "sticky can be written by other accounts" "$T/ou-st2" && [ ! -e "$S5/p" ]'
# Group-writable directories on Linux: accepted only when the group's one member is this user
# (OpenSSH's user-group-modes rule; ruling Q1). The script finds uname and getent on PATH, so
# shims stand in for Linux and its account database: uname -s says Linux, and getent prints
# the group and passwd lines the case writes. Other uname calls go to the real one.
GS=$T/gshim; mkdir -p "$GS"
printf '#!/bin/sh\ncase "$1" in -s) echo Linux ;; *) exec /usr/bin/uname "$@" ;; esac\n' >"$GS/uname"
printf '#!/bin/sh\ncase "$1" in group) cat "%s/group" ;; passwd) cat "%s/passwd" ;; *) exit 2 ;; esac\n' "$GS" "$GS" >"$GS/getent"
chmod 0755 "$GS/uname" "$GS/getent"
# The directory's group is set to this user's primary group explicitly: under /tmp on macOS a
# new directory takes its parent's group (wheel, gid 0), which the passwd shim also gives root
# (ruling 22: the case then saw a second member and failed under TMPDIR=/tmp).
G1=$T/grp-ok; mkdir -p "$G1"; chgrp "$(id -g)" "$G1"; chmod 0775 "$G1"; ggid=$(ls -ldn "$G1" | awk '{ print $4 }')
printf 'mygroup:*:%s:\n' "$ggid" >"$GS/group"
printf '%s:*:%s:%s::/nonexistent:/bin/sh\nroot:*:0:0::/root:/bin/sh\n' "$(id -un)" "$(id -u)" "$ggid" >"$GS/passwd"
PATH="$GS:$PATH" sh "$T/a1/install.sh" --prefix "$G1/p" >"$T/ou-g1" 2>&1; rc=$?
check "T03C-01 (Linux rule): a group-writable directory whose group has you as its one member is accepted" '[ "$rc" = 0 ] && [ "$("$G1/p/heimdall")" = "heimdall 1.0.0" ]'
G2=$T/grp-two; mkdir -p "$G2"; chmod 0775 "$G2"; ggid=$(ls -ldn "$G2" | awk '{ print $4 }')
printf 'mygroup:*:%s:%s,another\n' "$ggid" "$(id -un)" >"$GS/group"
PATH="$GS:$PATH" sh "$T/a1/install.sh" --prefix "$G2/p" >"$T/ou-g2" 2>&1; rc=$?
check "T03C-01 (Linux rule): the same with a second member is refused, naming chmod g-w" '[ "$rc" = 1 ] && grep -q "chmod g-w" "$T/ou-g2" && [ ! -e "$G2/p" ]'
# A group-writable directory ABOVE an existing prefix, refused before its executable runs. Under
# the shims with a second member in the directory's group (ruling 37): on a Linux host whose
# primary group has you as its only member, the real rule would accept it (the case above).
S2=$T/shared-g+w; mkdir -p "$S2/prefix"; chmod 0755 "$S2/prefix"; chmod 0775 "$S2"; ggid=$(ls -ldn "$S2" | awk '{ print $4 }')
printf 'mygroup:*:%s:%s,another\n' "$ggid" "$(id -un)" >"$GS/group"
OPATH=$PATH; PATH="$GS:$PATH"; unsafe_case gw "$S2/prefix"; PATH=$OPATH
check "T03C-01: a directory above the prefix that the group may write is refused the same way" '[ "$rc" = 1 ] && grep -q "shared-g+w can be written by its group" "$T/ou-gw" && grep -q "chmod g-w"  "$T/ou-gw" && [ ! -e "$T/ran-gw" ] && [ "$before" = "$after" ]'
S6=$T/umask; (umask 002 && sh "$T/a1/install.sh" --prefix "$S6/a/b") >"$T/ou-um" 2>&1; rc=$?
check "T03C-01: directories it creates are not group-writable under umask 002, and the install succeeds" '[ "$rc" = 0 ] && [ "$(ls -ld "$S6/a" | cut -c6)" = - ] && [ "$("$S6/a/b/heimdall")" = "heimdall 1.0.0" ]'

# --- Review M09-W-RC1 B2: an ACL can let another account write whatever the mode bits say,
# so a prefix, a directory above it or an installed executable with one is refused. The ACL
# is made on this case's own scratch files: on macOS with chmod +a (an entry for everyone),
# on Linux with setfacl (a named entry for this account, which is still an ACL). Skipped,
# saying why, where neither tool works.
skip() { echo "skip $1"; }
acl_kind=none
if [ "$(uname -s)" = Darwin ]; then acl_kind=darwin
elif command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then acl_kind=posix; fi
add_acl() { # add_acl PATH: give PATH an ACL that grants write
    case "$acl_kind" in
        darwin) if [ -d "$1" ]; then chmod +a "everyone allow add_file,add_subdirectory" "$1"; else chmod +a "everyone allow write" "$1"; fi ;;
        posix) setfacl -m "u:$(id -un):rwx" "$1" ;;
    esac
}
AP=$T/acl-probe; mkdir -p "$AP"
if [ "$acl_kind" != none ] && ! add_acl "$AP" 2>/dev/null; then acl_kind=none; acl_why="this file system refuses ACLs"; fi
[ "$acl_kind" != none ] || [ -n "${acl_why:-}" ] || acl_why="no chmod +a (macOS) and no setfacl/getfacl here"
if [ "$acl_kind" != none ]; then
    C1=$T/prefix-acl; mkdir -p "$C1"; add_acl "$C1"
    unsafe_case acl "$C1"
    check "W-RC1 B2: a prefix with an ACL is refused, naming the remedy; its executable never runs and nothing is written" '[ "$rc" = 1 ] && grep -q "prefix-acl has an access control list" "$T/ou-acl" && grep -Eq "chmod -N|setfacl -b" "$T/ou-acl" && [ ! -e "$T/ran-acl" ] && [ "$before" = "$after" ]'
    # Above the prefix, with an extended attribute too: macOS then shows @, not +, in ls -l.
    C2=$T/shared-acl; mkdir -p "$C2"; add_acl "$C2"
    [ "$acl_kind" != darwin ] || xattr -w com.example.heimdall-selftest 1 "$C2"
    sh "$T/a1/install.sh" --prefix "$C2/p" >"$T/ou-acl2" 2>&1; rc=$?
    check "W-RC1 B2: a directory above the prefix with an ACL (and an extended attribute) is refused before the prefix is made" '[ "$rc" = 1 ] && grep -q "shared-acl has an access control list" "$T/ou-acl2" && [ ! -e "$C2/p" ]'
    C3=$T/prefix-exe-acl; mkdir -p "$C3"
    printf '#!/bin/sh\ntouch "%s"\necho %s\n' "$T/ran-exeacl" "'$NONE'" >"$C3/heimdall"; chmod 0755 "$C3/heimdall"; add_acl "$C3/heimdall"
    sh "$T/a2/install.sh" --prefix "$C3" >"$T/ou-acl3" 2>&1; rc=$?
    check "W-RC1 B2: an installed executable with an ACL is refused before it is run" '[ "$rc" = 1 ] && grep -q "heimdall has an access control list" "$T/ou-acl3" && [ ! -e "$T/ran-exeacl" ] && [ ! -e "$C3/.heimdall.new" ] && [ ! -e "$C3/heimdall.previous" ]'
else
    skip "W-RC1 B2: the ACL cases ($acl_why)"
fi
if [ "$(uname -s)" = Darwin ]; then
    C4=$T/xattr-only; mkdir -p "$C4"; xattr -w com.example.heimdall-selftest 1 "$C4"
    sh "$T/a1/install.sh" --prefix "$C4/p" >"$T/ou-xa" 2>&1; rc=$?
    check "W-RC1 B2: an extended attribute alone (@ in ls -l, no ACL) is not refused" '[ "$rc" = 0 ] && [ "$("$C4/p/heimdall")" = "heimdall 1.0.0" ]'
fi

# --- Review M09-W-RC1 B7: a spare copy an interrupted rollback left behind is checked like an
# installed executable before it takes the heimdall.previous name; refused, nothing moves.
B7=$T/prefix-b7
sh "$T/a1/install.sh" --prefix "$B7" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$B7" >/dev/null 2>&1
HM_INSTALL_TEST_STOP_AFTER=r2 sh "$T/a2/install.sh" --prefix "$B7" --rollback >/dev/null 2>&1
chmod 0757 "$B7/.heimdall.swap"
b7before=$(cd "$B7" && for f in $(ls -A | sort); do printf '%s=%s ' "$f" "$(sha "$f")"; done)
sh "$T/a1/install.sh" --prefix "$B7" >"$T/ou-b7" 2>&1; rc=$?
b7after=$(cd "$B7" && for f in $(ls -A | sort); do printf '%s=%s ' "$f" "$(sha "$f")"; done)
check "W-RC1 B7: a spare copy other accounts may write is refused before it becomes heimdall.previous; names unchanged" '[ "$rc" = 1 ] && grep -q "heimdall.swap can be written by other accounts" "$T/ou-b7" && [ "$b7before" = "$b7after" ] && [ -e "$B7/.heimdall.swap" ]'
if [ "$acl_kind" != none ]; then
    chmod 0755 "$B7/.heimdall.swap"; add_acl "$B7/.heimdall.swap"
    sh "$T/a1/install.sh" --prefix "$B7" >"$T/ou-b7a" 2>&1; rc=$?
    b7after=$(cd "$B7" && for f in $(ls -A | sort); do printf '%s=%s ' "$f" "$(sha "$f")"; done)
    check "W-RC1 B7: the same with an ACL on the spare copy" '[ "$rc" = 1 ] && grep -q "heimdall.swap has an access control list" "$T/ou-b7a" && [ "$b7before" = "$b7after" ]'
fi

# --- W-RC1 ruling 17 (R1): a path with a newline or another control character is refused
# before anything in it is inspected, run or written. A trailing newline once shifted the
# macOS ACL listing so that an ACL went unseen (re-check finding 1).
NL='
'
for c in nl ctl del; do
    case $c in nl) ch=$NL ;; ctl) ch=$(printf '\001') ;; del) ch=$(printf '\177') ;; esac
    sh "$T/a1/install.sh" --prefix "$T/cc-$c${ch}x/p" >"$T/ou-cc-$c" 2>&1; rc=$?
    check "R17 R1: a prefix path with a control character ($c) is refused and nothing is made" '[ "$rc" = 1 ] && grep -q "control character" "$T/ou-cc-$c" && grep -q "Nothing was changed" "$T/ou-cc-$c" && [ ! -e "$T/cc-$c${ch}x" ]'
done
# An existing prefix whose name ends in a newline, with an installed executable in it: refused
# before the executable is run, nothing written.
E1="$T/exe-nl$NL"; mkdir -p "$E1"
unsafe_case exenl "$E1"
check "R17 R1: an installed executable under a path ending in a newline is never run; nothing is written" '[ "$rc" = 1 ] && grep -q "control character" "$T/ou-exenl" && [ ! -e "$T/ran-exenl" ] && [ "$before" = "$after" ]'
# The re-check's case: a directory above the prefix whose name ends in a newline, with an ACL
# and an extended attribute (macOS then shows @, and the newline put an empty line before the
# ACL entries).
if [ "$acl_kind" != none ]; then
    C5="$T/acl-nl$NL"; mkdir -p "$C5"; add_acl "$C5"
    [ "$acl_kind" != darwin ] || xattr -w com.example.heimdall-selftest 1 "$C5"
    sh "$T/a1/install.sh" --prefix "$C5/p" >"$T/ou-aclnl" 2>&1; rc=$?
    check "R17 R1: a directory above the prefix named with a trailing newline (with an ACL) is refused before the prefix is made" '[ "$rc" = 1 ] && grep -q "control character" "$T/ou-aclnl" && [ ! -e "$C5/p" ]'
else
    skip "R17 R1: the trailing-newline ACL case ($acl_why)"
fi
# A prefix through a link whose target ends in a newline: the resolved path keeps it (command
# substitution would drop it) and is refused.
mkdir -p "$T/tgt-nl$NL"; ln -s "$T/tgt-nl$NL" "$T/lnk-nl"
sh "$T/a1/install.sh" --prefix "$T/lnk-nl/p" >"$T/ou-lnknl" 2>&1; rc=$?
check "R17 R1: a prefix whose resolved path ends in a newline is refused, nothing made" '[ "$rc" = 1 ] && grep -q "control character" "$T/ou-lnknl" && [ ! -e "$T/tgt-nl$NL/p" ] && [ ! -e "$T/tgt-nl/p" ]'
rm -f "$T/lnk-nl"

# --- W-RC1 ruling 17 (R2): on Linux the + after the mode bits is authoritative. An NFSv4 ACL
# shows + while POSIX getfacl --skip-base lists nothing (re-check finding 2). Shims stand in
# for Linux: uname -s says Linux, ls adds + to the mode of one marked directory, and getfacl
# succeeds with no output (or, in the second case, lists one named entry).
NS=$T/nshim; mkdir -p "$NS"
printf '#!/bin/sh\ncase "$1" in -s) echo Linux ;; *) exec /usr/bin/uname "$@" ;; esac\n' >"$NS/uname"
printf '#!/bin/sh\nout=$(/bin/ls "$@") || exit $?\nfor a; do last=$a; done\ncase "$last" in */nfs4-acl*) printf "%%s\\n" "$out" | awk '"'"'NR == 1 { $1 = $1 "+" } { print }'"'"' ;; *) printf "%%s\\n" "$out" ;; esac\n' >"$NS/ls"
printf '#!/bin/sh\n[ -z "${HM_FAKE_GETFACL:-}" ] || echo "$HM_FAKE_GETFACL"\nexit 0\n' >"$NS/getfacl"
chmod 0755 "$NS/uname" "$NS/ls" "$NS/getfacl"
N1=$T/nfs4-acl; mkdir -p "$N1"
PATH="$NS:$PATH" sh "$T/a1/install.sh" --prefix "$N1/p" >"$T/ou-nfs" 2>&1; rc=$?
check "R17 R2 (Linux shims): a + in the mode with an empty getfacl is refused, naming setfacl -b; nothing made" '[ "$rc" = 1 ] && grep -q "nfs4-acl has an access control list" "$T/ou-nfs" && grep -q "setfacl -b" "$T/ou-nfs" && [ ! -e "$N1/p" ]'
N2=$T/nfs4-acl-exe; mkdir -p "$N2"
printf '#!/bin/sh\ntouch "%s"\necho %s\n' "$T/ran-nfs" "'$NONE'" >"$N2/heimdall"; chmod 0755 "$N2/heimdall"
HM_FAKE_GETFACL="user:4242:rwx" PATH="$NS:$PATH" sh "$T/a2/install.sh" --prefix "$N2" >"$T/ou-nfs2" 2>&1; rc=$?
check "R17 R2 (Linux shims): getfacl only adds the entries to the refusal" '[ "$rc" = 1 ] && grep -q "nfs4-acl-exe has an access control list" "$T/ou-nfs2" && grep -q "entries: user:4242:rwx" "$T/ou-nfs2" && [ ! -e "$T/ran-nfs" ] && [ ! -e "$N2/.heimdall.new" ]'
N3=$T/plain-linux; mkdir -p "$N3"
PATH="$NS:$PATH" sh "$T/a1/install.sh" --prefix "$N3/p" >"$T/ou-nfs3" 2>&1; rc=$?
check "R17 R2 (Linux shims): without a + the same install proceeds" '[ "$rc" = 0 ] && [ "$("$N3/p/heimdall")" = "heimdall 1.0.0" ]'

# --- B7 ordering: a spare refusal comes before any staging link is removed, so its "Nothing
# was changed." is true.
B8=$T/prefix-b7o
sh "$T/a1/install.sh" --prefix "$B8" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$B8" >/dev/null 2>&1
HM_INSTALL_TEST_STOP_AFTER=r2 sh "$T/a2/install.sh" --prefix "$B8" --rollback >/dev/null 2>&1
chmod 0757 "$B8/.heimdall.swap"; ln -s "$T/victim3" "$B8/heimdall.previous.tmp"
sh "$T/a1/install.sh" --prefix "$B8" >"$T/ou-b7o" 2>&1; rc=$?
check "B7 ordering: the spare refusal leaves a staging link in place too" '[ "$rc" = 1 ] && grep -q "heimdall.swap can be written by other accounts" "$T/ou-b7o" && [ -L "$B8/heimdall.previous.tmp" ] && ! grep -q "removed a symbolic link" "$T/ou-b7o"'

# --- W-RC1 E2: the spare copy is always checked, even when it equals the installed
# executable, and it is hashed once: that one value decides discard or promotion.
# (a) The spare is a separate copy equal to heimdall (a rollback stopped before its replace,
# its hard link replaced by a copy) and others may write it: refused before anything moves.
E2=$T/prefix-e2
sh "$T/a1/install.sh" --prefix "$E2" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$E2" >/dev/null 2>&1
HM_INSTALL_TEST_STOP_AFTER=r1 sh "$T/a2/install.sh" --prefix "$E2" --rollback >/dev/null 2>&1
rm -f "$E2/.heimdall.swap"; cp -p "$E2/heimdall" "$E2/.heimdall.swap"; chmod 0757 "$E2/.heimdall.swap"
# shellcheck disable=SC2034  # read inside check's eval
e2before=$(cd "$E2" && for f in $(ls -A | sort); do printf '%s=%s ' "$f" "$(sha "$f")"; done)
sh "$T/a2/install.sh" --prefix "$E2" >"$T/ou-e2" 2>&1; rc=$?
# shellcheck disable=SC2034  # read inside check's eval
e2after=$(cd "$E2" && for f in $(ls -A | sort); do printf '%s=%s ' "$f" "$(sha "$f")"; done)
check "W-RC1 E2: a spare equal to heimdall that others may write is refused; nothing moves" '[ "$rc" = 1 ] && grep -q "heimdall.swap can be written by other accounts" "$T/ou-e2" && [ "$e2before" = "$e2after" ] && [ -e "$E2/.heimdall.swap" ]'
# (b) A sha256sum shim answers the real digest for the spare's first read and a different one
# for any later read. With one hash, the equal spare is discarded and heimdall.previous keeps
# v1; a second read would promote the spare over it.
E2S=$T/e2shim; mkdir -p "$E2S"
if command -v sha256sum >/dev/null 2>&1; then e2real=$(command -v sha256sum); else e2real="$(command -v shasum) -a 256"; fi
printf '#!/bin/sh\nfor f in "$@"; do :; done\ncase "$f" in */.heimdall.swap) if [ -e "%s/seen" ]; then echo "%s  $f"; exit 0; fi; : >"%s/seen" ;; esac\nexec %s "$f"\n' \
    "$E2S" "$(printf '0%.0s' $(seq 64))" "$E2S" "$e2real" >"$E2S/sha256sum"
chmod 0755 "$E2S/sha256sum"
E2B=$T/prefix-e2b
sh "$T/a1/install.sh" --prefix "$E2B" >/dev/null 2>&1
sh "$T/a2/install.sh" --prefix "$E2B" >/dev/null 2>&1
HM_INSTALL_TEST_STOP_AFTER=r1 sh "$T/a2/install.sh" --prefix "$E2B" --rollback >/dev/null 2>&1
PATH="$E2S:$PATH" sh "$T/a2/install.sh" --prefix "$E2B" >"$T/ou-e2b" 2>&1; rc=$?
check "W-RC1 E2: one digest of the spare drives both decisions (a later read cannot turn discard into promotion)" '[ "$rc" = 0 ] && [ "$("$E2B/heimdall")" = "heimdall 2.0.0" ] && [ "$("$E2B/heimdall.previous")" = "heimdall 1.0.0" ] && [ ! -e "$E2B/.heimdall.swap" ] && grep -q "had not replaced anything yet" "$T/ou-e2b"'

echo "install-selftest: $([ $bad = 0 ] && echo PASS || echo FAIL)"
exit $bad
