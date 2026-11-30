#!/usr/bin/env bash
# Cross-build RT1's devbox selection at 7be04615 (clean checkout m08-w0).
cd <clean checkout> || exit 2
[ "$(git rev-parse HEAD)" = 7be04615e3a34502f6b434249c302d1a1aef250e ] || { echo wrong-head; exit 2; }
[ -z "$(git status --porcelain)" ] || { echo dirty; exit 2; }
. tests/native/m02/lib.sh
W=target/hm-dvb; export CARGO_BUILD_JOBS=4
m02_write_shims "$PWD/target/hm-zig-shims" || exit 3
rc=0
b() { n=$1; shift; m02_cargo_build x86_64-unknown-linux-gnu "$W" "$W/$n.log" "$n.json" "$@"; r=$?; echo "build $n: exit $r"; [ $r = 0 ] || rc=$r; }
b runtime -p heimdall-runtime --test integration_controller_driver_m06
b heimdall -p heimdall --test e2e_exit_m06
exit $rc
