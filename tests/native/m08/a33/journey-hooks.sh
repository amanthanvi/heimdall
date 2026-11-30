# shellcheck shell=bash
# The variables below come from journey.sh, which sources this file (the contract below).
# shellcheck disable=SC2154
# The A33 hooks of the lifecycle journey (tests/native/m08/lifecycle/journey.sh). journey.sh
# sources this file only when it is given --keep or --canaries, and only with --build release
# (which refuses outside a container). See tests/native/m08/a33/README.md.
#
# Contract with journey.sh, which defines these before it calls a hook: step(), jget(), hmcli(),
# on_pty(), SSH(), sha(), and the variables S (its scratch under the account home), HOME, CFG, HM,
# OLD, NEW, old, new, same, build, port, failed and repo.
#   a33_init KEEP CANARIES  check the two options; status 2 on a bad one (journey.sh exits 2)
#   a33_hook start          export the unrelated environment canary for every later process
#   a33_comment             print the provider key's comment: the key_comment canary, or the default
#   a33_hook user-config F  append the user-configuration canary to the user's SSH configuration F
#   a33_hook sessions       run the fixture sessions the canary file's plan names, one step each
#                           (plan item `preview`, the defaults audit's: first the runtime's view,
#                           a33_runtime_view, then the support bundle preview after the sessions)
#   a33_hook keep           copy what the A33 harnesses read into KEEP (the journey's last act)
#
# Canary values are read with a33lib.py into shell variables and are never printed. A session's
# output goes to a file under $S, which is never kept; the checks read those files through
# a33lib.py, which answers with its exit status only. Inside this disposable container a canary
# is on the command line of the fixture's own session commands (that is what the store and log
# checks are about); none is on any host command line, environment or output.

A33_LIB=$repo/tests/native/m08/a33/a33lib.py
A33_KEEP=""
A33_CANARIES=""
A33_PLAN=""
A33_INSTALLED_SHA=""

a33_init() {
    A33_KEEP=$1
    A33_CANARIES=$2
    if [ -n "$A33_KEEP" ]; then
        if [ ! -d "$A33_KEEP" ] || [ -L "$A33_KEEP" ] || [ ! -w "$A33_KEEP" ]; then
            echo "journey: --keep must name a writable directory" >&2
            return 2
        fi
        if [ -n "$(ls -A "$A33_KEEP")" ]; then
            echo "journey: --keep must name an empty directory" >&2
            return 2
        fi
    fi
    if [ -n "$A33_CANARIES" ]; then
        if [ ! -f "$A33_CANARIES" ] || [ ! -r "$A33_CANARIES" ]; then
            echo "journey: --canaries must name a readable file" >&2
            return 2
        fi
        A33_PLAN=$(python3 -I "$A33_LIB" plan "$A33_CANARIES") || {
            echo "journey: --canaries is not a canary file (tests/native/m08/a33/a33lib.py make)" >&2
            return 2
        }
    fi
    return 0
}

a33_value() { python3 -I "$A33_LIB" value "$A33_CANARIES" "$1"; }
a33_has() { [ -n "$A33_CANARIES" ] && python3 -I "$A33_LIB" has "$A33_CANARIES" "$1"; }
# a33_contains NAME FILE: FILE holds the canary NAME (exit status only).
a33_contains() { python3 -I "$A33_LIB" contains "$A33_CANARIES" "$1" "$2"; }
a33_in_plan() { case " $A33_PLAN " in *" $1 "*) return 0 ;; esac; return 1; }

a33_comment() {
    if a33_has key_comment; then a33_value key_comment; else echo hm-m08-journey-k0; fi
}

# a33_remote OUTPUT WORD: a remote command that prints the canary OUTPUT, built on the remote side
# from two parts (so the full value is only ever in the output), and carries the canary WORD as a
# no-op word of the command itself.
a33_remote() {
    local o w q="'"
    o=$(a33_value "$1") && w=$(a33_value "$2") || return 1
    printf '%s\n' "printf ${q}%s%s\\n${q} ${q}${o%_*}_${q} ${q}${o##*_}${q}; : $w"
}

# The account's files outside the journey's scratch, by name (no content).
a33_listing() { (cd "$HOME" && find . -path "./${S#"$HOME"/}" -prune -o -print | LC_ALL=C sort); }

# What the defaults audit reads while the runtime serves: the installed executable's digest (no
# self-update replaced it), the stop preview (read-only: whether a transport or runner is
# served), and the account's Unix sockets with their modes and owners and those of their
# directories (the control endpoint is per-user).
a33_runtime_view() {
    local rc
    A33_INSTALLED_SHA=$(sha "$HM")
    "$HM" --json --non-interactive service stop --preview </dev/null >"$S/a33-stop-preview.json" 2>"$S/a33-stop-preview.err"
    rc=$?
    echo "fact a33-stop-preview-exit=$rc code=$(jget "$S/a33-stop-preview.json" code)"
    python3 -I "$A33_LIB" sockets "$HOME" "$S" "$S/a33-sockets.jsonl"
    [ "$rc" = 0 ] && [ -n "$A33_INSTALLED_SHA" ]
    step a33_runtime_view_recorded "$?"
}

a33_sessions() {
    local remote rc
    [ -n "$A33_CANARIES" ] || return 0
    if a33_in_plan preview; then a33_runtime_view; fi
    if a33_in_plan session; then
        rc=1
        if remote=$(a33_remote session_output session_command); then
            SSH -o BatchMode=yes hmjourney "$remote" </dev/null >"$S/a33-session.out" 2>"$S/a33-session.err"
            rc=$?
        fi
        [ "$rc" = 0 ] && a33_contains session_output "$S/a33-session.out"
        step a33_fixture_session_through_the_alias "$?"
    fi
    if a33_in_plan run; then
        hmcli "$S/a33-profile.json" profile create hma33 --pair "hmjourney:$(id -un)"
        echo "fact a33-profile-create-code=$(jget "$S/a33-profile.json" code)"
        rc=1
        if remote=$(a33_remote run_output run_argv); then
            # A first `run` of a profile asks for a typed yes (its decision), as M03's scenario does.
            on_pty "$S/a33-run.out" run --profile hma33 --work-id a33-run --allow-provider-interaction -- \
                ssh -o BatchMode=yes hmjourney "$remote" </dev/null >/dev/null 2>&1
            rc=$?
        fi
        echo "fact a33-run-exit=$rc"
        [ "$rc" = 0 ] && a33_contains run_output "$S/a33-run.out"
        step a33_heimdall_run_session "$?"
    fi
    if a33_in_plan connect; then
        rc=1
        if remote=$(a33_remote connect_output connect_keystrokes); then
            # The sentinel's arithmetic is done by the remote shell, so the terminal's echo of the
            # typed line does not hold it.
            # shellcheck disable=SC2016  # expanded by the remote shell, on purpose
            (umask 077 && printf '%s; echo hm-a33-$((6*7))\n' "$remote" >"$S/a33-keys.txt")
            python3 -I "$repo/tests/native/m08/a33/pty-session.py" "$S/a33-connect.txt" 90 "$S/a33-keys.txt" hm-a33-42 -- \
                "$HM" connect hmjourney --allow-provider-interaction
            rc=$?
        fi
        echo "fact a33-connect-exit=$rc"
        [ "$rc" = 0 ] && a33_contains connect_output "$S/a33-connect.txt"
        step a33_connect_session_with_keystrokes "$?"
    fi
    if a33_in_plan preview; then
        a33_listing >"$S/a33-before.lst"
        "$HM" --json --non-interactive support bundle --preview </dev/null >"$S/a33-preview.json" 2>"$S/a33-preview.err"
        rc=$?
        a33_listing >"$S/a33-after.lst"
        echo "fact a33-preview-exit=$rc code=$(jget "$S/a33-preview.json" code)"
        [ "$rc" = 0 ] && cmp -s "$S/a33-before.lst" "$S/a33-after.lst"
        step a33_support_bundle_preview_writes_nothing "$?"
    fi
    return 0
}

a33_keep() {
    local k=$A33_KEEP f
    mkdir -m 700 "$k/installer" "$k/product" "$k/needles" "$k/needles/keys" || return 1
    for f in install update-refused update rollback forward; do
        if [ -f "$S/$f.out" ]; then cp -p -- "$S/$f.out" "$k/installer/$f.out" || return 1; fi
    done
    if [ -f "$S/uninstall.txt" ]; then cp -p -- "$S/uninstall.txt" "$k/product/uninstall.txt" || return 1; fi
    if [ -f "$S/a33-preview.json" ]; then cp -p -- "$S/a33-preview.json" "$k/product/support-bundle-preview.json" || return 1; fi
    if [ -f "$S/a33-stop-preview.json" ]; then cp -p -- "$S/a33-stop-preview.json" "$k/product/stop-preview.json" || return 1; fi
    if [ -f "$S/a33-sockets.jsonl" ]; then cp -p -- "$S/a33-sockets.jsonl" "$k/product/unix-sockets.jsonl" || return 1; fi
    # Every JSON answer the journey kept from Heimdall (the scans read them as product output; a
    # failed step can be read from them). The fixture sessions' own transcripts are not kept.
    mkdir -m 700 "$k/product/json" || return 1
    for f in "$S"/*.json; do
        [ -f "$f" ] || continue
        case "${f##*/}" in a33-preview.json | a33-stop-preview.json) continue ;; esac
        cp -p -- "$f" "$k/product/json/${f##*/}" || return 1
    done
    cp -p -- "$S/k0" "$k/needles/keys/journey-k0.key" && cp -p -- "$S/k0.pub" "$k/needles/keys/journey-k0.pub" || return 1
    if [ -f "$S/sshd/host_ed25519" ]; then
        cp -p -- "$S/sshd/host_ed25519" "$k/needles/keys/fixture-sshd-host.key" &&
            cp -p -- "$S/sshd/host_ed25519.pub" "$k/needles/keys/fixture-sshd-host.pub" || return 1
    fi
    if [ -n "$A33_CANARIES" ]; then cp -p -- "$A33_CANARIES" "$k/needles/canaries.env" || return 1; fi
    chmod -R go-rwx "$k/needles" || return 1
    python3 -I "$A33_LIB" keep-home "$HOME" "$S" "$k/home" "$k/modes.txt" "$k/keep-errors.txt" || return 1
    {
        echo "journey=lifecycle"
        echo "build=$build"
        echo "archives=$([ "$same" = yes ] && echo one || echo two)"
        echo "old_archive_sha256=$(sha "$old")"
        echo "new_archive_sha256=$(sha "$new")"
        echo "old_exe_sha256=$(sha "$OLD/heimdall")"
        echo "new_exe_sha256=$(sha "$NEW/heimdall")"
        echo "installed_exe_sha256_while_serving=$A33_INSTALLED_SHA"
        echo "home=$HOME"
        echo "heimdall_home=${HEIMDALL_HOME:-}"
        echo "uid=$(id -u)"
        echo "sshd_port=${port:-}"
        echo "failed_steps=$failed"
        echo "kept_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } >"$k/facts.txt" || return 1
    echo "heimdall-a33-journey-keep/1" >"$k/KEPT"
}

a33_hook() {
    case "$1" in
        start)
            if a33_has env_value; then
                HM_A33_UNRELATED=$(a33_value env_value)
                export HM_A33_UNRELATED
            fi ;;
        user-config)
            if a33_has config_comment; then printf '# %s\n' "$(a33_value config_comment)" >>"$2"; fi ;;
        sessions) a33_sessions ;;
        keep)
            if [ -n "$A33_KEEP" ]; then
                a33_keep
                step a33_kept_for_the_scan "$?"
            fi ;;
    esac
    return 0
}
