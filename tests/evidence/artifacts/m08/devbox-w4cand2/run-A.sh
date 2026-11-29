#!/usr/bin/env bash
# M08 W4 candidate devbox batch A at 894288fb. Everything in this scratch dir; HOME and TMPDIR are scratch.
D=$(cd "$(dirname "$0")" && pwd -P)
mkdir -p "$D/home" "$D/tmp" "$D/repo"
tar -xzf "$D/schemas.tgz" -C "$D/repo"
export HOME="$D/home" TMPDIR="$D/tmp" HEIMDALL_E2E_BIN="$D/heimdall" HM_REPO_ROOT="$D/repo"
unset SSH_AUTH_SOCK
for f in "$D"/*; do [ -f "$f" ] && [ "${f##*.}" != tgz ] && [ "${f##*.}" != sh ] && chmod +x "$f"; done
cd "$D"
step() { name=$1; shift; echo "== $name"; nice -n 10 "$@" >"$D/$name.log" 2>&1; rc=$?; echo "== $name: exit $rc"; grep -E "^test result|panicked|FAILED|blocked" "$D/$name.log" | sed "s#$D#<scratch>#g" | head -20; }
step d1-store-restore "$D/heimdall_store_lib" restore
step d2-store-fence "$D/heimdall_store_lib" fence::
step d3-stategen "$D/heimdall_stategen_lib"
step d4-switch-faults "$D/adversarial_stategen_switch_faults"
step d5-runtime-state-store "$D/heimdall_runtime_lib" state_store::
step d6-runtime-fence "$D/heimdall_runtime_lib" request_fence
step d7-request-epoch "$D/integration_request_epoch"
step d8-runner-history "$D/integration_runner_history_m08"
step d9-controller-driver "$D/integration_controller_driver_m06"
step d10a-agent-cap "$D/heimdall_credential_lib" unix_connections_beyond_the_bound_are_closed_and_stop_ends_every_one
step d10b-serve-queue "$D/heimdall_runtime_lib" the_serve_childs_message_queue_is_bounded
step d16a-localenv-fs "$D/heimdall_localenv_lib" fs::
step d16b-localenv-git "$D/heimdall_localenv_lib" git::
echo "== done"
