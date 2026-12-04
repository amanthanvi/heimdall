#!/usr/bin/env bash
# Build and run the fuzz targets inside one container (m08-plan U1a; ADR-0014 section 2.3).
#
# Usage: bash fuzz/run-campaign.sh setup              build the toolchain image state and every target
#        bash fuzz/run-campaign.sh run <seconds> [target...]   run targets (default: all), 3 at a time
#        bash fuzz/run-campaign.sh campaign [target...]   run each target to ADR-0014 section 2.3's rule
#        bash fuzz/run-campaign.sh report             print each target's last result lines
#        bash fuzz/run-campaign.sh build-id           record the build identity of an existing build
#        bash fuzz/run-campaign.sh build-id show      print the identity of the volume's sources, writing nothing
#        bash fuzz/run-campaign.sh crashes <dir>      copy crash inputs out (they may be hostile bytes)
#        bash fuzz/run-campaign.sh clean              remove the volume and the derived image, by exact name
# Exit code: 0 on success; 1 when a build fails, a target reports a crash, hang or memory
# blow-up, or fuzz/Cargo.lock differs from the root lock (fuzz/check-lock.sh); 2 on a usage or
# setup error.
#
# Image: every container runs the image built from fuzz/image/Dockerfile (the pinned base image
# plus ca-certificates, curl, build-essential and lld), tagged <volume>-image:<Dockerfile sha256,
# 12 hex>; setup builds it (online). No step relies on a package an earlier --rm container
# installed (the C3 setup's defect 1). Its image ID is in the build identity (fuzz-image=).
# Linker: lld. With M06's code the sanitizer-instrumented runtime binary is about 250 MB,
# and the default linker fails on arm64 with `relocation truncated to fit: R_AARCH64_CALL26`.
# What is pinned: the base image, the rustup installer (version and SHA-256), the nightly
# toolchain, cargo-fuzz and libfuzzer-sys (PINS
# below and fuzz/Cargo.toml). The product's own toolchain pin is not touched: the nightly
# exists only in the volume this script creates.
# Where things live: the repository is mounted READ-ONLY. Sources are copied into the volume
# `hm-m08-fuzz` (cargo home, rustup home, a work copy, the build directory, the corpus). The
# checkout gets no build output. `setup` needs the network (toolchain and crates); `run`
# has none (--network none).
# Limits per container: 2 CPUs, 4 GiB memory (8 GiB and one compile job for `setup`) (the Mac rule of 2026-11-22);
# `run` and `campaign`: 3 CPUs and 5 GiB, three single-process targets at a time (1 CPU each; a
# target's wall-clock second is one CPU-second). Per input: 10 s, 1 GiB (-rss_limit_mb=1024).
# remote_join runs with no ASan quarantine (ASAN_BY_TARGET below; fuzz/README.md says why). A capped container
# takes no heavy-gate slot; run one capped container (fuzz or soak) at a time.
set -euo pipefail

# The base image, pinned by its index digest (Debian 13 slim, 2026-11-24; review M08-W2 re-check:
# a mutable tag sat outside the build identity). It is part of the identity below.
IMAGE="debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
NIGHTLY="nightly-2026-11-15"
CARGO_FUZZ="0.13.2"
RUSTUP_VERSION="1.29.3"
RUSTUP_SHA_AARCH64="9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282"
RUSTUP_SHA_X86_64="b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55"
# HM_FUZZ_VOLUME names another volume (hm-m08-fuzz-<suffix>), for a scratch setup that
# must not touch the campaign's volume.
VOLUME="${HM_FUZZ_VOLUME:-hm-m08-fuzz}"
case "$VOLUME" in hm-m08-fuzz|hm-m08-fuzz-[a-z0-9]*|hm-[a-z0-9-]*-fuzz-[a-z0-9]*) ;; *) echo "run-campaign: HM_FUZZ_VOLUME must be hm-m08-fuzz, hm-m08-fuzz-<suffix> or hm-<wave>-fuzz-<suffix>" >&2; exit 2 ;; esac
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
# ASAN_OPTIONS per target, "<target>=<options>" (W-RC1; fuzz/README.md says why). ASan's
# quarantine (freed memory it holds back to catch use after free; 256 MB by default) made the
# load of remote_join's C3 corpus (25,568 files, 104 MB) reach the 1024 MB RSS limit in
# libFuzzer's own corpus-load allocations; with no quarantine the same load peaked at 115 MB
# (tests/evidence/artifacts/m08-fuzz/remote_join-c3-closure.txt). -rss_limit_mb=1024 stays for
# execution. Every other target keeps ASan's defaults.
ASAN_BY_TARGET="remote_join=quarantine_size_mb=0"
# The driver's schedule (ADR-0014 section 2.3): a first run of 7200 s, then 1800 s runs, to a
# ceiling of 28,800 s counted per target. HM_FUZZ_SCHEDULE=<first>:<next>:<ceiling> changes it
# for a harness test only; the report's stopping-rule column keeps 7200 and 1800.
SCHEDULE="${HM_FUZZ_SCHEDULE:-7200:1800:28800}"
case "$SCHEDULE" in [1-9]*:[1-9]*:[1-9]*) ;; *) echo "run-campaign: HM_FUZZ_SCHEDULE must be <first>:<next>:<ceiling> seconds" >&2; exit 2 ;; esac

# target:max_len (just above each boundary's own cap, ADR-0014 section 2.1). M08 U1b's seven
# (boundaries 12 to 15): remote_bridge a 16 KiB hello plus one 1 MiB frame; remote_join and
# page_select one control frame (1 MiB); sshd_policy sshd -T's 256 KiB; route_preident 8 KiB
# and 255 bytes of identification, plus the read-size byte; iroh_policy the 64 KiB item bound;
# route_ssh_g ssh -G's 1 MiB.
TARGETS="sshconf_parse:1052672 gitedit_scan:1052672 agent_reply:266240 control_frame:1052672
signing_request:266240 userauth_request:70000 registry_hm1:70000 project_manifest:1052672 runtime_config:1052672
sshconf_eval:1052672 frame_codec:1052672 registry_line:1052672 issuer_protocol:1052672 issuer_backup:70000
known_hosts_match:70000 runtime_instance:70000 registry_script:70000
remote_bridge:1069056 remote_join:1052672 sshd_policy:266240 route_preident:12288 iroh_policy:70000
page_select:1052672 route_ssh_g:1052672"

# HM_FUZZ_KEEP_CORPUS=<target> keeps that one target's saved corpus on a changed build, for an
# ADR-0014 section 2.3 item-4 restart only (a finding fixed; W-RC1 rulings 13 and 17). It names
# exactly one target; `1` or any other value refuses (exit 2) before anything runs.
keep=${HM_FUZZ_KEEP_CORPUS:-}
keep_check() {
    [ -n "$keep" ] || return 0
    local t
    for t in $TARGETS; do [ "${t%%:*}" != "$keep" ] || return 0; done
    echo "run-campaign: HM_FUZZ_KEEP_CORPUS names one target (HM_FUZZ_KEEP_CORPUS=<target>, an item-4 restart after a fixed finding); \"$keep\" is not a target name" >&2; exit 2
}

# HM_FUZZ_LOCAL_ROOT=<scratch dir> (fuzz/run-campaign-selftest.sh only, review M08-W2-RC03):
# setup and build-id run their in-container scripts on this host, with no container, the
# volume at <scratch dir>/vol and the sources at this script's repository (the self-test's
# scratch copy). The toolchain install is skipped; cargo and rustc are the self-test's shims.
# campaign runs only to the end of its preamble (HM_FUZZ_TEST_STOP_AFTER=preamble: the identity
# refusal), or to each named target's corpus step (HM_FUZZ_TEST_STOP_AFTER=corpus: run_one up to
# the fuzzer, which it does not start); run runs only to its targets' corpus step
# (HM_FUZZ_TEST_STOP_AFTER=corpus); report and crashes refuse in this mode. In the container, $V is /vol and $S is /src.
local_root=${HM_FUZZ_LOCAL_ROOT:-}
if [ -n "$local_root" ]; then
    [ -d "$local_root" ] && [ "$(cd "$local_root" && pwd -P)" != / ] || { echo "run-campaign: HM_FUZZ_LOCAL_ROOT must be an existing scratch directory" >&2; exit 2; }
    case "${1:-}:${HM_FUZZ_TEST_STOP_AFTER:-}" in setup:*|build-id:*|campaign:preamble|campaign:corpus|run:corpus) ;; *) echo "run-campaign: HM_FUZZ_LOCAL_ROOT covers setup, build-id, campaign's preamble (HM_FUZZ_TEST_STOP_AFTER=preamble) and the corpus step of campaign and run (HM_FUZZ_TEST_STOP_AFTER=corpus) only" >&2; exit 2 ;; esac
    in_container() { # NETWORK SCRIPT [ARGS...]: run locally (the self-test)
        local script=$2; shift 2
        env V="$local_root/vol" S="$repo" IMAGE="$IMAGE" FUZZ_IMAGE=local NIGHTLY="$NIGHTLY" CARGO_FUZZ="$CARGO_FUZZ" TARGETS="$TARGETS" \
            RUSTFLAGS="-Clink-arg=-fuse-ld=lld" HM_FUZZ_TEST_STOP_AFTER="${HM_FUZZ_TEST_STOP_AFTER:-}" \
            HM_FUZZ_KEEP_CORPUS="$keep" ASAN_BY_TARGET="$ASAN_BY_TARGET" SCHEDULE="$SCHEDULE" \
            bash -euo pipefail -c "$script" campaign "$@"
    }
    vol_cat() { cat "$local_root/vol/$1"; }
else
command -v docker >/dev/null || { echo "run-campaign: docker not found" >&2; exit 2; }
sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -c1-64; }
FUZZ_IMAGE_TAG="$VOLUME-image:$(sha256_of "$repo/fuzz/image/Dockerfile" | cut -c1-12)"
FUZZ_IMAGE=
fuzz_image() { # the derived image's ID; setup builds it
    [ -z "$FUZZ_IMAGE" ] || return 0
    FUZZ_IMAGE=$(docker image inspect -f '{{.Id}}' "$FUZZ_IMAGE_TAG") \
        || { echo "run-campaign: no image $FUZZ_IMAGE_TAG (fuzz/image/Dockerfile); run setup" >&2; exit 2; }
}
step=0
vol_cat() { fuzz_image; docker run --rm --name "$VOLUME-cat-$$" --network none -v "$VOLUME":/vol:ro "$FUZZ_IMAGE" cat "/vol/$1"; }
in_container() { # NETWORK SCRIPT [ARGS...]
    local net=$1 script=$2; shift 2
    fuzz_image; step=$((step + 1))
    docker run --rm --name "$VOLUME-$$-$step" --network "$net" --cpus "${HM_FUZZ_CPUS:-2}" --memory "${HM_FUZZ_MEMORY:-4g}" --pids-limit 512 \
        -v "$repo":/src:ro -v "$VOLUME":/vol -e V=/vol -e S=/src \
        -e CARGO_HOME=/vol/cargo -e RUSTUP_HOME=/vol/rustup -e CARGO_BUILD_JOBS="${HM_FUZZ_JOBS:-2}" \
        -e RUSTFLAGS="-Clink-arg=-fuse-ld=lld" -e RUSTUP_VERSION="$RUSTUP_VERSION" -e RUSTUP_SHA_AARCH64="$RUSTUP_SHA_AARCH64" -e RUSTUP_SHA_X86_64="$RUSTUP_SHA_X86_64" -e NIGHTLY="$NIGHTLY" -e CARGO_FUZZ="$CARGO_FUZZ" -e TARGETS="$TARGETS" -e IMAGE="$IMAGE" \
        -e FUZZ_IMAGE="$FUZZ_IMAGE" -e ASAN_BY_TARGET="$ASAN_BY_TARGET" -e SCHEDULE="$SCHEDULE" -e HM_FUZZ_KEEP_CORPUS="$keep" \
        "$FUZZ_IMAGE" bash -euo pipefail -c "$script" campaign "$@"
}
fi
# Every crate fuzz/Cargo.lock shares with the root Cargo.lock must resolve to the same version
# and checksum (the C3 setup's defect 2). The self-test's fake locks carry no packages and its
# fake repository has no check script, so the local mode skips it.
lock_check() { [ -n "$local_root" ] || bash "$repo/fuzz/check-lock.sh" "$repo/Cargo.lock" "$repo/fuzz/Cargo.lock"; }

# The build identity (review M08-W1-R08(a), widened by M08-W2-R03): a SHA-256 over every
# file of the workspace crates the fuzz crate links (from `cargo tree`), the fuzz crate's
# manifest, lock file and targets, the workspace's root Cargo.toml and Cargo.lock, the
# product's rust-toolchain.toml (copied into the volume under another name, so it selects
# nothing), and one line naming the nightly (its pin and `rustc --version`), cargo-fuzz and
# RUSTFLAGS, and the derived image's ID (fuzz-image=), all as copied into the volume and built. Each run line carries it, and the
# report sums time per build.
# Arguments: the name to write under $V/work/out (`-` prints only) and `offline` or `online`
# (setup computes the identity before the build, when the dependencies may not be fetched yet).
BUILD_ID_SCRIPT='
    export PATH=$V/cargo/bin:$PATH
    out=$1; net=$2
    cd $V/work/src
    off=--offline; [ "$net" = offline ] || off=
    # --locked: a fuzz lock cargo would have to change fails here, and the error cargo prints is shown.
    tree=$(cargo "+$NIGHTLY" tree $off --locked --manifest-path fuzz/Cargo.toml --prefix none -e normal,build) \
        || { echo "run-campaign: cargo tree failed (exit $?); its error is above" >&2; exit 1; }
    dirs=$(printf "%s\n" "$tree" | grep -o "($V/work/src/crates/[^)]*)" | tr -d "()" | sed "s#^$V/work/src/##" | sort -u || true)
    [ -n "$dirs" ] || { echo "run-campaign: cannot list the crates the fuzz crate links" >&2; exit 1; }
    toolfile=absent; [ ! -f product-rust-toolchain.toml ] || toolfile=product-rust-toolchain.toml
    inputs="image=$IMAGE nightly=$NIGHTLY rustc=$(rustc "+$NIGHTLY" --version | tr " " "_") cargo-fuzz=$CARGO_FUZZ rustflags=$RUSTFLAGS fuzz-image=$FUZZ_IMAGE"
    id=$( { { find $dirs -type f ! -path "*/target/*"; find fuzz/fuzz_targets -type f; echo fuzz/Cargo.toml; echo fuzz/Cargo.lock
              echo Cargo.toml; echo Cargo.lock; [ "$toolfile" = absent ] || echo "$toolfile"; } \
            | LC_ALL=C sort | xargs sha256sum; echo "$inputs"; } | sha256sum | cut -c1-16)
    line=$(printf "%s linked-crates=%s toolchain-file=%s %s" "$id" "$(echo $dirs | tr " " ",")" "$toolfile" "$inputs")
    if [ "$out" = - ]; then echo "$line"; else printf "%s\n" "$line" >"$V/work/out/$out"; echo "build-id: $id"; fi
'

# The run and campaign scripts' shared part (in the container): the build identity, the image
# check and run_one. run_one TARGET:MAX_LEN SECONDS runs one target once, single-process
# libFuzzer with the target's ASAN_OPTIONS (ASAN_BY_TARGET), appends its results line, keeps a copy of its log
# under out/history/ and sets rc to its exit code.
RUN_LIB='
    export PATH=$V/cargo/bin:$PATH
    out=$V/work/out
    # A volume whose setup stopped before it copied the sources has no build to run and no
    # recorded identity: the same refusal as campaign'"'"'s below (review W-RC1 re-check).
    [ -d $V/work/src/fuzz ] || { echo "run-campaign: no copied sources in the volume and no recorded build identity (build=unknown); run setup to completion first" >&2; exit 2; }
    cd $V/work/src/fuzz
    # A build made before setup recorded its identity runs as "unknown", which the report
    # never counts; run-campaign.sh build-id records it.
    build=$(cut -d" " -f1 $out/build-id 2>/dev/null || true)
    [ -n "$build" ] || build=unknown
    # The targets run in the image setup built them in; a rebuilt image refuses.
    if [ -f $out/build-id ]; then
        rec=$(grep -o "fuzz-image=[^ ]*" $out/build-id || true)
        [ -z "$rec" ] || [ "$rec" = "fuzz-image=$FUZZ_IMAGE" ] || { echo "run-campaign: this image ($FUZZ_IMAGE) is not the one setup built with ($rec); run setup" >&2; exit 2; }
    fi
    mkdir -p $out/history
    # Each target'"'"'s corpus belongs to one build (review W-RC1 N1, ruling 17; ADR-0014 section 2.3
    # item 1). Its stamp, work/corpus-meta/<target>, is one line "build=<id> origin=<origin>"
    # (origin "seed" or "kept-from:<build>"), written whole to a temporary file in the same
    # directory and renamed over the stamp, so the build and the origin never disagree. Only
    # prepare_corpus, called by run_one after every refusal, reads or writes stamps and corpora.
    # - stamp of this build: the corpus is kept, with the stamp'"'"'s origin;
    # - another build, and HM_FUZZ_KEEP_CORPUS names this target: the corpus is kept and the
    #   stamp becomes "build=<this> origin=kept-from:<stamped build>" (item 4 only);
    # - otherwise (another build, no stamp, an unreadable stamp): the stamp is removed first,
    #   then the corpus, then "build=<this> origin=seed" is written, and the seeds are copied
    #   in. An interruption before the rename leaves no stamp, so the next run seeds again; one
    #   after it leaves a seed corpus, which every run completes from the seeds.
    # - build=unknown (a manual run with no recorded identity): the target runs on a scratch
    #   corpus, work/corpus-unstamped/<target>, made afresh from the seeds (origin seed); the
    #   saved corpus and its stamp are not touched, and no build is stamped.
    # Every step of a reset is checked on its own (review W-RC1 E3; errexit does not cover the
    # left side of && or ||): a step that fails ends the job with exit 2 before the target
    # runs, with no new stamp. ⟨ruling 24⟩ It appends one results line,
    # "<target> corpus-reset-failed <time> build=<id>", which no count reads as a run and which
    # the report shows as not run, never converged.
    reset_fail() {
        echo "run-campaign: $name: could not $1; the target is not run" >&2
        echo "$name corpus-reset-failed $(date -u +%Y-%m-%dT%H:%M:%SZ) build=$build" >>$out/results.txt ||
            { echo "run-campaign: $name: could not record the failed reset in results.txt either; the target is not run" >&2; exit 2; }
        exit 2
    }
    # prepare_corpus NAME sets cdir (the corpus directory) and origin.
    prepare_corpus() {
        local name=$1 meta=$V/work/corpus-meta line sb= so=
        if [ "$build" = unknown ]; then
            cdir=$V/work/corpus-unstamped/$name; origin=seed
            rm -rf "$cdir" || reset_fail "remove the scratch corpus"
            mkdir -p "$cdir" || reset_fail "make the scratch corpus"
            echo "run-campaign: $name: build=unknown: a scratch corpus from the seeds; the saved corpus and its stamp are not touched"
        else
            cdir=$V/work/corpus/$name
            line=$(cat "$meta/$name" 2>/dev/null || true)
            case "$line" in
                "build="*" origin="*) sb=${line%% *}; sb=${sb#build=}; so=${line#* origin=} ;;
            esac
            case "$sb:$so" in *[!0-9a-z:-]*|:*|*:) sb=; so= ;; esac
            if [ -n "$sb" ] && [ "$sb" = "$build" ]; then
                origin=$so
            elif [ -n "$sb" ] && [ -d "$cdir" ] && [ "${HM_FUZZ_KEEP_CORPUS:-}" = "$name" ]; then
                origin=kept-from:$sb
                printf "build=%s origin=%s\n" "$build" "$origin" >"$meta/.$name.tmp" || reset_fail "write the stamp"
                mv -f "$meta/.$name.tmp" "$meta/$name" || reset_fail "write the stamp"
                echo "run-campaign: $name: HM_FUZZ_KEEP_CORPUS=$name: build $build keeps the corpus of build $sb (item-4 restart only)"
            else
                [ "${HM_FUZZ_KEEP_CORPUS:-}" != "$name" ] || echo "run-campaign: $name: HM_FUZZ_KEEP_CORPUS=$name: no stamped corpus to keep"
                rm -f "$meta/$name" || reset_fail "remove the stamp"
                rm -rf "$cdir" || reset_fail "remove the old corpus"
                mkdir -p "$cdir" "$meta" || reset_fail "make the corpus directory"
                origin=seed
                printf "build=%s origin=%s\n" "$build" "$origin" >"$meta/.$name.tmp" || reset_fail "write the stamp"
                mv -f "$meta/.$name.tmp" "$meta/$name" || reset_fail "write the stamp"
                echo "run-campaign: $name: build $build: no corpus of this build; it starts from the seeds"
            fi
            mkdir -p "$cdir" || reset_fail "make the corpus directory"
        fi
        # New seeds join a kept corpus too. ⟨ruling 25, R7⟩ A file with a seed name is overwritten, so a
        # retry replaces a partial copy, and a failed copy is a failed reset.
        if [ -d "$S/fuzz/seeds/$name" ]; then
            find "$S/fuzz/seeds/$name" -maxdepth 1 -type f -exec cp -f -t "$cdir/" {} + || reset_fail "copy the seeds"
        fi
        echo "run-campaign: $name: corpus origin: $origin"
    }
    # run_one TARGET:MAX_LEN SECONDS (the self-test'"'"'s HM_FUZZ_TEST_STOP_AFTER=corpus stops it
    # before the fuzzer starts, with no results line).
    run_one() {
        local name=${1%%:*} max=${1##*:} secs=$2 end asan= pair
        for pair in $ASAN_BY_TARGET; do [ "${pair%%=*}" != "$name" ] || asan=${pair#*=}; done
        prepare_corpus "$name"
        mkdir -p "$V/work/artifacts/$name"
        rc=0
        [ "${HM_FUZZ_TEST_STOP_AFTER:-}" != corpus ] || return 0
        ASAN_OPTIONS="$asan" cargo "+$NIGHTLY" fuzz run "$name" "$cdir" -- \
            -max_total_time="$secs" -timeout=10 -rss_limit_mb=1024 -max_len="$max" \
            -artifact_prefix="$V/work/artifacts/$name/" -print_final_stats=1 \
            >"$out/$name.log" 2>&1 || rc=$?
        end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
        echo "$name exit $rc $end secs=$secs corpus=$origin build=$build" >>$out/results.txt
        cp "$out/$name.log" "$out/history/$name.$end.log"
    }
'

case "${1:-}" in
setup)
    lock_check
    if [ -z "$local_root" ]; then
        docker build --network default -t "$FUZZ_IMAGE_TAG" "$repo/fuzz/image"
        docker volume create "$VOLUME" >/dev/null
    fi
    # The sanitizer build of the runtime crate was killed at 4 GiB: build with 8 GiB and one job.
    HM_FUZZ_MEMORY=8g; HM_FUZZ_JOBS=1
    # Until this setup completes, no run counts toward any build (review M08-W2-R03): the
    # recorded identity is removed first, so a setup that fails or is killed part-way leaves
    # none, and every run line reads "unknown", which the report never counts. The identity
    # is computed from the copied sources before the build and recorded only at the end.
    in_container none 'mkdir -p $V/work/out && rm -f $V/work/out/build-id $V/work/out/build-id.pending'
    # The image carries the packages (ca-certificates, curl, build-essential, lld).
    [ -n "$local_root" ] || in_container bridge '
        export PATH=$V/cargo/bin:$PATH
        if ! command -v rustup >/dev/null; then
            # The installer is pinned by version and digest and checked before it runs;
            # nothing is piped from the network into a shell.
            case "$(uname -m)" in
                aarch64) ru_arch=aarch64-unknown-linux-gnu; ru_sha=$RUSTUP_SHA_AARCH64 ;;
                x86_64) ru_arch=x86_64-unknown-linux-gnu; ru_sha=$RUSTUP_SHA_X86_64 ;;
                *) echo "run-campaign: no pinned rustup installer for $(uname -m)" >&2; exit 2 ;;
            esac
            curl -fsS -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$ru_arch/rustup-init"
            echo "$ru_sha  /tmp/rustup-init" | sha256sum -c - >/dev/null || { echo "run-campaign: the rustup installer does not match its pinned digest" >&2; exit 1; }
            chmod 0755 /tmp/rustup-init
            /tmp/rustup-init -y --profile minimal --default-toolchain none >/dev/null
            rm -f /tmp/rustup-init
        fi
        rustup toolchain install "$NIGHTLY" --profile minimal >/dev/null
        cargo "+$NIGHTLY" install --quiet --locked --version "=$CARGO_FUZZ" cargo-fuzz
    '
    in_container none '
        rm -rf $V/work/src && mkdir -p $V/work/src $V/work/corpus $V/work/out
        # The product toolchain file is copied under another name: as rust-toolchain.toml it
        # would select stable. It is hashed into the build identity.
        cp -R $S/Cargo.toml $S/Cargo.lock $S/crates $S/fuzz $V/work/src/
        cp $S/rust-toolchain.toml $V/work/src/product-rust-toolchain.toml
    '
    in_container bridge "$BUILD_ID_SCRIPT" build-id.pending online
    # (The self-test stops here, as a setup killed after its identity step would.)
    [ "${HM_FUZZ_TEST_STOP_AFTER:-}" != identity ] || [ -z "$local_root" ] || { echo "run-campaign: stopped after the identity step (self-test)" >&2; exit 1; }
    in_container bridge '
        export PATH=$V/cargo/bin:$PATH
        cd $V/work/src/fuzz
        rm -rf target && ln -s $V/work/target target && mkdir -p $V/work/target
        cp $S/fuzz/Cargo.lock Cargo.lock
        # Each target is built on its own, so one that does not link is named and the rest
        # still build. A target that is not built is never reported as run.
        : >$V/work/out/built.txt; : >$V/work/out/build-failures.txt
        for t in $TARGETS; do
            name=${t%%:*}
            if cargo "+$NIGHTLY" fuzz build "$name" >"$V/work/out/build-$name.log" 2>&1; then
                echo "$name" >>$V/work/out/built.txt
            else
                echo "$name: $(grep -m1 -E "^error" "$V/work/out/build-$name.log" | cut -c1-160)" >>$V/work/out/build-failures.txt
            fi
        done
        echo "built: $(wc -l <$V/work/out/built.txt) of $(echo $TARGETS | wc -w)"
        sed "s/^/NOT BUILT: /" $V/work/out/build-failures.txt
        [ -s $V/work/out/built.txt ]
        echo "rustc: $(rustc "+$NIGHTLY" --version)"; echo "cargo-fuzz: $(cargo "+$NIGHTLY" fuzz --version)"
        sha256sum Cargo.lock | cut -d" " -f1 > $V/work/out/fuzz-lock.sha256
    '
    # The lock file cargo wrote is brought back so the dependency set is pinned in the tree.
    vol_cat work/src/fuzz/Cargo.lock >"$repo/fuzz/Cargo.lock.new"
    # HM_FUZZ_RELOCK=1 accepts a changed lock file, for a deliberate dependency change.
    if [ "${HM_FUZZ_RELOCK:-0}" != 1 ] && [ -f "$repo/fuzz/Cargo.lock" ] && ! cmp -s "$repo/fuzz/Cargo.lock" "$repo/fuzz/Cargo.lock.new"; then
        echo "run-campaign: fuzz/Cargo.lock changed during setup; review fuzz/Cargo.lock.new" >&2; exit 1
    fi
    mv "$repo/fuzz/Cargo.lock.new" "$repo/fuzz/Cargo.lock"
    lock_check
    # Recorded only when the identity of what was built equals the one computed before the
    # build (a lock file cargo rewrote, or any other input that changed, refuses).
    in_container none "$BUILD_ID_SCRIPT" build-id.final offline >/dev/null
    in_container none '
        cd $V/work/out
        if [ "$(cat build-id.pending)" != "$(cat build-id.final)" ]; then
            rm -f build-id.final; echo "run-campaign: the build inputs changed during setup; no identity recorded" >&2; exit 1
        fi
        rm -f build-id.final && mv build-id.pending build-id && cat build-id'
    ;;
run)
    secs=${2:-}; case "$secs" in ''|*[!0-9]*) echo "run-campaign: run <seconds> [target...]" >&2; exit 2 ;; esac
    shift 2
    keep_check
    lock_check
    HM_FUZZ_CPUS=3; HM_FUZZ_MEMORY=${HM_FUZZ_MEMORY:-5g}
    in_container none "$RUN_LIB"'
        secs=$1; shift
        want="$*"
        n=0
        for t in $TARGETS; do
            name=${t%%:*}
            if [ -n "$want" ] && ! echo " $want " | grep -q " $name "; then continue; fi
            if ! grep -qx "$name" $out/built.txt 2>/dev/null; then echo "$name: not built, skipped"; continue; fi
            run_one "$t" "$secs" &
            n=$((n + 1))
            if [ "$n" -ge 3 ]; then wait -n || true; n=$((n - 1)); fi
        done
        wait
    ' "$secs" "$@"
    [ -n "$local_root" ] || bash "${BASH_SOURCE[0]}" report
    ;;
campaign)
    # ADR-0014 section 2.3 per target, three targets at a time: a first run of 7200 s (less the
    # time already counted on this build), then 1800 s runs until one gains no edge coverage
    # (cov at INITED equals cov at the end) or the counted total reaches 28,800 s (the ceiling;
    # the last run is shortened to end there). A finding (any file in the target's artifact
    # directory) or a run that exits non-zero stops that target, which is reported and not
    # continued; the others go on. Rerunning `campaign` resumes from results.txt: a target that
    # met the rule or reached the ceiling is not run again. Each decision is a line in
    # out/campaign.txt; each run's log is kept in out/history/. Exit 1 when a target stopped.
    shift
    keep_check
    lock_check
    HM_FUZZ_CPUS=3; HM_FUZZ_MEMORY=${HM_FUZZ_MEMORY:-5g}
    code=0
    in_container none "$RUN_LIB"'
        want="$*"
        first=${SCHEDULE%%:*}; rest=${SCHEDULE#*:}; next=${rest%%:*}; ceil=${rest#*:}
        # No convergence without an identified build (review W-RC1 N1): with no recorded identity
        # (a setup that failed or was killed part-way, or none yet) the campaign refuses.
        [ "$build" != unknown ] || { echo "run-campaign: no recorded build identity (build=unknown); run setup to completion first" >&2; exit 2; }
        [ "${HM_FUZZ_TEST_STOP_AFTER:-}" != preamble ] || { echo "run-campaign: stopped after the preamble (self-test)"; exit 0; }
        if [ "${HM_FUZZ_TEST_STOP_AFTER:-}" = corpus ]; then
            for t in $TARGETS; do
                name=${t%%:*}
                if [ -n "$want" ] && ! echo " $want " | grep -q " $name "; then continue; fi
                grep -qx "$name" $out/built.txt 2>/dev/null || continue
                run_one "$t" 0
            done
            echo "run-campaign: stopped after the corpus step (self-test)"; exit 0
        fi
        rm -rf $out/campaign && mkdir -p $out/campaign
        note() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a $out/campaign.txt; }
        note "campaign start: build $build, corpus kept for: ${HM_FUZZ_KEEP_CORPUS:-none}, schedule ${first}:${next}:${ceil} s, ASAN_OPTIONS by target: $ASAN_BY_TARGET, targets: ${want:-all}"
        counted() { grep "^$1 exit 0 .* build=$build\$" $out/results.txt 2>/dev/null | sed -E "s/.*secs=([0-9]+).*/\\1/" | awk "{s+=\$1} END{print s+0}" || true; }
        cov_of() { grep -E "$2" "$out/$1.log" 2>/dev/null | tail -1 | sed -E "s/.*cov: ([0-9]+).*/\\1/" || true; }
        target_loop() { # TARGET:MAX_LEN, in its own background job
            local t=$1 name=${1%%:*} total nart last lastsecs ci ce secs
            mkdir -p "$V/work/artifacts/$name"
            while :; do
                nart=$(find "$V/work/artifacts/$name" -type f | wc -l)
                if [ "$nart" != 0 ]; then
                    note "$name: STOPPED: finding, $nart file(s) in its artifact directory; not continued"; echo finding >$out/campaign/$name; return 0
                fi
                total=$(counted "$name")
                last=$(grep "^$name exit " $out/results.txt 2>/dev/null | tail -1 || true)
                case "$last" in *" build=$build") ;; *) last= ;; esac
                if [ -n "$last" ] && [ "${last#"$name exit 0 "}" = "$last" ]; then
                    note "$name: STOPPED: its last run exited non-zero with no artifact ($last); not continued"; echo stopped >$out/campaign/$name; return 0
                fi
                if [ -n "$last" ]; then
                    lastsecs=$(echo "$last" | sed -E "s/.*secs=([0-9]+).*/\\1/")
                    ci=$(cov_of "$name" "^#[0-9]+[[:space:]]+INITED"); ce=$(cov_of "$name" "^#[0-9]+.*cov: ")
                    # Met: a run after the first, of at least the next-run length, that gained no edge.
                    if [ $((total - lastsecs)) -ge "$first" ] && [ "$lastsecs" -ge "$next" ] && [ -n "$ci" ] && [ "$ci" = "$ce" ]; then
                        note "$name: stopping rule met: ${total}s counted; last run ${lastsecs}s, cov $ci -> $ce"; echo met >$out/campaign/$name; return 0
                    fi
                fi
                if [ "$total" -ge "$ceil" ]; then
                    note "$name: ceiling: ${total}s counted; last run cov ${ci:-?} -> ${ce:-?}; stopping rule not met (a residual)"; echo ceiling >$out/campaign/$name; return 0
                fi
                if [ "$total" -lt "$first" ]; then secs=$((first - total)); [ "$secs" -ge "$next" ] || secs=$next; else secs=$next; fi
                [ $((total + secs)) -le "$ceil" ] || secs=$((ceil - total))
                note "$name: run ${secs}s (counted ${total}s)"
                run_one "$t" "$secs"
                note "$name: run ended: exit $rc, corpus=$origin, cov $(cov_of "$name" "^#[0-9]+[[:space:]]+INITED") -> $(cov_of "$name" "^#[0-9]+.*cov: ")"
            done
        }
        n=0; launched=
        for t in $TARGETS; do
            name=${t%%:*}
            if [ -n "$want" ] && ! echo " $want " | grep -q " $name "; then continue; fi
            if ! grep -qx "$name" $out/built.txt 2>/dev/null; then note "$name: not built, skipped"; echo "not built" >$out/campaign/$name; continue; fi
            launched="$launched $name"
            target_loop "$t" &
            n=$((n + 1))
            if [ "$n" -ge 3 ]; then wait -n || true; n=$((n - 1)); fi
        done
        wait
        # A target loop that ended with no decision (an error in the driver itself) is a stop.
        for name in $launched; do
            [ -s "$out/campaign/$name" ] || { note "$name: STOPPED: the driver ended it with no decision (see the output above)"; echo stopped >$out/campaign/$name; }
        done
        note "campaign end: $(cd $out/campaign && for f in *; do printf "%s=%s " "$f" "$(cat "$f")"; done)"
        ! grep -qx -e finding -e stopped -e "not built" $out/campaign/*
    ' "$@" || code=$?
    # A refusal (exit 2) has nothing to report; the local mode (self-test) has no report.
    [ "$code" != 2 ] && [ -z "$local_root" ] || exit "$code"
    bash "${BASH_SOURCE[0]}" report || code=1
    exit "$code"
    ;;
report)
    in_container none '
        bad=0
        for t in $TARGETS; do
            name=${t%%:*}
            if grep -q "^$name:" /vol/work/out/build-failures.txt 2>/dev/null; then echo "$name: NOT BUILT on this tree (its last result below is from an earlier tree)"; bad=1; fi
            # ⟨ruling 24⟩ The latest line for the target is a failed corpus reset: not run.
            case "$(grep "^$name " /vol/work/out/results.txt 2>/dev/null | tail -1)" in
                "$name corpus-reset-failed "*) echo "$name: NOT RUN: its corpus reset failed (results.txt corpus-reset-failed); not converged"; bad=1; continue ;;
            esac
            [ -f "/vol/work/out/$name.log" ] || { echo "$name: not run"; continue; }
            last=$(grep "^$name exit" /vol/work/out/results.txt | tail -1 || true)
            cov=$(grep -E "^#[0-9]+.*cov: " "/vol/work/out/$name.log" | tail -1 | sed -E "s/.*(cov: [0-9]+ ft: [0-9]+ corp: [^ ]+).*/\1/" || true)
            execs=$(grep "stat::number_of_executed_units" "/vol/work/out/$name.log" | tail -1 | awk "{print \$2}" || true)
            lastnew=$(grep -E "^#[0-9]+[[:space:]]+(NEW|REDUCE)" "/vol/work/out/$name.log" | tail -1 | awk "{print \$1}" || true)
            # Each extraction ends in "|| true": a log with no such line (a target stopped
            # before its first coverage line) must not end the report under pipefail.
            found=$(ls "/vol/work/artifacts/$name" 2>/dev/null | wc -l | tr -d " " || true)
            # Time counts per build (review M08-W1-R08(a)): runs of the current build, plus the
            # earlier runs /src/fuzz/accounting.txt declares equivalent to it (a line
            # "<build-id> <since-UTC> <reason>": unrecorded runs ending at or after that time).
            build=$(cut -d" " -f1 /vol/work/out/build-id 2>/dev/null || true)
            since=$(awk -v b="$build" "\$1 == b {print \$2}" /src/fuzz/accounting.txt 2>/dev/null | head -1)
            own=$(grep "^$name exit 0 .* build=$build\$" /vol/work/out/results.txt | sed -E "s/.*secs=([0-9]+).*/\\1/" | awk "{s+=\$1} END{print s+0}" || true)
            [ -n "$build" ] || own=0
            legacy=0
            if [ -n "$since" ]; then
                legacy=$(grep "^$name exit 0 " /vol/work/out/results.txt | grep -v " build=" | awk -v t="$since" "\$4 >= t" | sed -E "s/.*secs=([0-9]+).*/\\1/" | awk "{s+=\$1} END{print s+0}" || true)
            fi
            total=$((own + legacy))
            all=$(grep "^$name exit 0 " /vol/work/out/results.txt | sed -E "s/.*secs=([0-9]+).*/\\1/" | awk "{s+=\$1} END{print s+0}" || true)
            # Coverage (edges) when the last run had loaded its corpus, against its end: equal
            # means that run found no new coverage. The stopping rule is claimed only from a
            # last run of at least 1800 s with the two equal (ADR-0014 section 2.3).
            covinit=$(grep -E "^#[0-9]+[[:space:]]+INITED" "/vol/work/out/$name.log" | tail -1 | sed -E "s/.*cov: ([0-9]+).*/\\1/" || true)
            covend=$(grep -E "^#[0-9]+.*cov: " "/vol/work/out/$name.log" | tail -1 | sed -E "s/.*cov: ([0-9]+).*/\\1/" || true)
            # Features are recorded beside edges; the rule reads edges (ruled 2026-11-23).
            ftinit=$(grep -E "^#[0-9]+[[:space:]]+INITED" "/vol/work/out/$name.log" | tail -1 | sed -E "s/.* ft: ([0-9]+).*/\\1/" || true)
            ftend=$(grep -E "^#[0-9]+.*cov: " "/vol/work/out/$name.log" | tail -1 | sed -E "s/.* ft: ([0-9]+).*/\\1/" || true)
            newunits=$(grep "stat::new_units_added" "/vol/work/out/$name.log" | tail -1 | awk "{print \$2}" || true)
            lastsecs=$(echo "$last" | sed -E "s/.*secs=([0-9]+).*/\\1/")
            case "$lastsecs" in "" | *[!0-9]*) lastsecs=0 ;; esac
            rule="not met"
            if [ -n "$covinit" ] && [ "$covinit" = "$covend" ] && [ "${lastsecs:-0}" -ge 1800 ] && [ "${total:-0}" -ge 7200 ] && [ "$found" = 0 ]; then rule="met"; fi
            # The rule also needs the last run to be of the counted build.
            case "$last" in
                *" build=$build") ;;
                *" build="*) rule="not met" ;;
                *) echo "$last" | awk -v t="$since" "t == \"\" || \$4 < t {exit 1}" || rule="not met" ;;
            esac
            echo "$name: ${last#* } | counted ${total}s (this build ${own}s, declared earlier ${legacy}s; all runs ${all}s) | ${cov:-no coverage line} | execs ${execs:-?} | last new input at ${lastnew:-?} | last run cov ${covinit:-?} -> ${covend:-?}, ft ${ftinit:-?} -> ${ftend:-?}, new units ${newunits:-?} | findings $found | stopping rule: $rule"
            [ "$found" = 0 ] || bad=1
            case "$last" in *"exit 0 "*) ;; *) bad=1 ;; esac
        done
        [ ! -f /vol/work/out/fuzz-lock.sha256 ] || sed "s/^/fuzz lock sha256: /" /vol/work/out/fuzz-lock.sha256
        [ ! -f /vol/work/out/build-id ] || sed "s/^/build: /" /vol/work/out/build-id
        exit $bad
    '
    ;;
build-id)
    # For a build made before setup recorded its identity. The volume's copy of the sources
    # is the one that was built (setup is its only writer), so its digest is the build's.
    # An existing identity is never replaced, and none is recorded for a setup that started and
    # did not finish (its build-id.pending is still there; review M08-W2-RC03): only a setup
    # that completes records one. `build-id show` prints the identity of the volume's sources
    # under the current formula and writes nothing.
    if [ "${2:-}" = show ]; then in_container none "$BUILD_ID_SCRIPT" - offline; exit 0; fi
    in_container none '
        [ ! -s $V/work/out/build-id ] || { echo "run-campaign: build-id exists: $(cat $V/work/out/build-id)" >&2; exit 2; }
        [ ! -e $V/work/out/build-id.pending ] || { echo "run-campaign: a setup started and did not finish (build-id.pending is there); run setup again, no identity recorded" >&2; exit 2; }'
    in_container none "$BUILD_ID_SCRIPT" build-id offline
    ;;
crashes)
    out=${2:-}; [ -n "$out" ] || { echo "run-campaign: crashes <dir>" >&2; exit 2; }
    mkdir -p "$out"
    fuzz_image
    docker run --rm --name "$VOLUME-crashes-$$" --network none -v "$VOLUME":/vol:ro "$FUZZ_IMAGE" tar -C /vol/work -cf - artifacts | tar -C "$out" -xf -
    ;;
clean)
    # The volume, then the derived image, each by its exact name.
    docker volume rm "$VOLUME"
    if docker image inspect "$FUZZ_IMAGE_TAG" >/dev/null 2>&1; then docker image rm "$FUZZ_IMAGE_TAG"; fi
    ;;
*)
    sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
