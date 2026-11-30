#!/usr/bin/env bash
# Cross-build the W4 candidate devbox selection at b986c486 (clean checkout m08-w0).
cd <clean checkout> || exit 2
[ "$(git rev-parse HEAD)" = b986c486698cc35a803ca21f1b7e2ed5638771fe ] || { echo wrong-head; exit 2; }
[ -z "$(git status --porcelain)" ] || { echo dirty; exit 2; }
. tests/native/m02/lib.sh
W=target/hm-dvb; export CARGO_BUILD_JOBS=4
m02_write_shims "$PWD/target/hm-zig-shims" || exit 3
rc=0
b() { n=$1; shift; m02_cargo_build x86_64-unknown-linux-gnu "$W" "$W/$n.log" "$n.json" "$@"; r=$?; echo "build $n: exit $r"; [ $r = 0 ] || rc=$r; }
b runtime -p heimdall-runtime --lib --test integration_request_epoch --test integration_runner_history_m08 --test integration_controller_driver_m06
b store -p heimdall-store --lib
b credential -p heimdall-credential --lib
b stategen -p heimdall-stategen --lib --test adversarial_stategen_switch_faults
b heimdall -p heimdall --test e2e_request_epoch --test e2e_store_generations --test e2e_support_bundle --test e2e_tui_m07
exit $rc
