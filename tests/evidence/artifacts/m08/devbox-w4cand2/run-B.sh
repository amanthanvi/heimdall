#!/usr/bin/env bash
# M08 W4 candidate devbox batch B at 894288fb. Everything in this scratch dir; HOME and TMPDIR are scratch.
D=$(cd "$(dirname "$0")" && pwd -P)
mkdir -p "$D/home" "$D/tmp" "$D/repo"
tar -xzf "$D/schemas.tgz" -C "$D/repo"
export HOME="$D/home" TMPDIR="$D/tmp" HEIMDALL_E2E_BIN="$D/heimdall" HM_REPO_ROOT="$D/repo"
unset SSH_AUTH_SOCK
for f in "$D"/*; do [ -f "$f" ] && [ "${f##*.}" != tgz ] && [ "${f##*.}" != sh ] && chmod +x "$f"; done
cd "$D"
step() { name=$1; shift; echo "== $name"; nice -n 10 "$@" >"$D/$name.log" 2>&1; rc=$?; echo "== $name: exit $rc"; grep -E "^test result|panicked|FAILED|blocked" "$D/$name.log" | sed "s#$D#<scratch>#g" | head -20; }
step d11-e2e-epoch "$D/e2e_request_epoch"
step d12-e2e-generations "$D/e2e_store_generations"
step d13-e2e-bundle "$D/e2e_support_bundle"
step d14-a20 "$D/e2e_tui_m07" pty::a20 --test-threads=1
step d15a-purge-unit "$D/heimdall_bintest" purge_sweep::
step d15b-uninstall-unit "$D/heimdall_bintest" uninstall_cmd::
echo "== done"
