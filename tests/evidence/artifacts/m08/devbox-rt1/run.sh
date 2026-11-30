#!/usr/bin/env bash
# M08 RT1 devbox rows at 7be04615. Everything in this scratch dir; HOME and TMPDIR are scratch.
D=$(cd "$(dirname "$0")" && pwd -P)
mkdir -p "$D/home" "$D/tmp" "$D/repo"
tar -xzf "$D/schemas.tgz" -C "$D/repo"
export HOME="$D/home" TMPDIR="$D/tmp" HEIMDALL_E2E_BIN="$D/heimdall" HM_REPO_ROOT="$D/repo"
unset SSH_AUTH_SOCK
chmod +x "$D"/heimdall "$D"/e2e_exit_m06 "$D"/integration_controller_driver_m06
cd "$D"
step() { name=$1; shift; echo "== $name"; nice -n 10 "$@" >"$D/$name.log" 2>&1; rc=$?; echo "== $name: exit $rc"; grep -E "^test result|panicked|FAILED|blocked" "$D/$name.log" | sed "s#$D#<scratch>#g" | head -20; }
step r1-moved-generation "$D/integration_controller_driver_m06" rt1_a_moved_authority_generation_never_reissues_a_live_grant
step r2-prepare-guard "$D/integration_controller_driver_m06" rt1_prepare_never_replaces_a_fully_installed_key_and_a_rekey_keeps_the_bindings
step r3-narrowing "$D/integration_controller_driver_m06" rt1_a_narrowing_still_ends_what_it_reaches_and_nothing_else
step r4-lifted-cutoff "$D/integration_controller_driver_m06" rt1_a_lifted_cutoff_and_resume_issuance_keep_a_live_grants_binding
step rq4-rekey-files "$D/integration_controller_driver_m06" rt1b_after_a_rekey_a_login_through_the_bindings_files_succeeds
step r5-two-jobs "$D/e2e_exit_m06" rt1_revoking_job_2_leaves_job_1_signing
step rcd-suite "$D/integration_controller_driver_m06"
echo "== done"
