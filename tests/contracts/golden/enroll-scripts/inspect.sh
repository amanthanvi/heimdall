# Heimdall remote registry script: inspect (HM1 v=1; ADR-0008 D5 6.3).
# Every value is a validated literal in single quotes. /bin/sh -s reads this
# after the HM1 ready line; nothing runs before the call on the last line.
hm_main() {
  export LC_ALL=C
  umask 077
  export TZ=UTC0
  set -f
  HM_STAGE='inspect'
  HM_REG_ARG=''
  HM_MARKER='heimdall:enr_0123456789abcdef0123456789abcdef'
  HM_LOCKED=no
  HM_PRE_MADE=no
  HM_POST_MADE=no
  HM_REFUSAL=
  hm_out() {
    printf 'HM1 %s=%s\n' "$1" "$2"
  }
  hm_hex() {
    od -An -v -tx1 | awk '{ for (i = 1; i <= NF; i++) printf "%s", $i }'
  }
  hm_unlock() {
    if [ "$HM_LOCKED" = yes ]; then
      HM_LOCKED=no
      hm_lock_read
      if [ "$HM_LOCK_STATE" = held ] && [ "$HM_LOCK_REC" = "$HM_RECORD" ]; then
        rm -f "$HM_LOCK"
      fi
    fi
  }
  hm_cleanup() {
    if [ "$HM_PRE_MADE" = yes ]; then
      rm -f "$HM_PRE"
    fi
    if [ "$HM_POST_MADE" = yes ]; then
      rm -f "$HM_POST"
    fi
    hm_unlock
  }
  hm_end() {
    hm_unlock
    hm_out status "$2"
    if [ -n "$3" ]; then
      hm_out reason "$3"
    fi
    exit "$1"
  }
  hm_refuse() {
    if [ "$HM_STAGE" = inspect ]; then
      if [ -z "$HM_REFUSAL" ]; then
        HM_REFUSAL=$1
      fi
    else
      hm_end 30 refused "$1"
    fi
  }
  hm_clock() {
    HM_NOW=$(date -u '+%Y %m %d %H %M %S' 2>/dev/null | awk 'NF == 6 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ && $6 ~ /^[0-9]+$/ { y = $1 + 0; m = $2 + 0; if (m <= 2) { y = y - 1; m = m + 12 }; e = int(y / 400); a = y - e * 400; d = a * 365 + int(a / 4) - int(a / 100) + int((153 * (m - 3) + 2) / 5) + $3 - 1; printf "%d\n", (e * 146097 + d - 719468) * 86400 + $4 * 3600 + $5 * 60 + $6 }')
    case "$HM_NOW" in
      ''|*[!0-9]*) hm_end 30 refused clock_unavailable ;;
    esac
  }
  hm_resolve() {
    if [ -n "$HM_REG_ARG" ]; then
      HM_REG=$HM_REG_ARG
    else
      case "${HOME-}" in
        /*) HM_REG="$HOME/.ssh/authorized_keys" ;;
        *) hm_end 30 refused home_unset ;;
      esac
    fi
    HM_NAME=${HM_REG##*/}
    HM_DIR=${HM_REG%/*}
    if [ -z "$HM_DIR" ]; then
      HM_DIR=/
    fi
    HM_LOCK="$HM_DIR/.hm-lock.$HM_NAME"
    HM_PRE="$HM_DIR/.hm-pre.${HM_TOKEN-}"
    HM_POST="$HM_DIR/.hm-post.${HM_TOKEN-}"
    printf 'HM1 path_hex='
    printf '%s' "$HM_REG" | hm_hex
    printf '\n'
  }
  hm_uid() {
    HM_UID=$(id -u 2>/dev/null)
    case "$HM_UID" in
      ''|*[!0-9]*) hm_end 30 refused uid_unavailable ;;
    esac
  }
  hm_ls() {
    HM_LS_MODE=
    HM_LS_OUT=$(ls -ldn "$1" 2>/dev/null) || return 1
    set -- $HM_LS_OUT
    if [ "$#" -lt 5 ]; then
      return 1
    fi
    HM_LS_MODE=$1
    HM_LS_LINKS=$2
    HM_LS_UID=$3
    HM_LS_SIZE=$5
    case "$HM_LS_LINKS:$HM_LS_UID:$HM_LS_SIZE" in
      *[!0-9:]*|:*|*::*|*:) return 1 ;;
    esac
    case "$HM_LS_MODE" in
      ??????????) HM_MODE10=$HM_LS_MODE; HM_MODE_IND= ;;
      ??????????[+@.]) HM_MODE10=${HM_LS_MODE%?}; HM_MODE_IND=${HM_LS_MODE#??????????} ;;
      *) return 1 ;;
    esac
    case "$HM_MODE10" in
      *[!A-Za-z-]*) return 1 ;;
    esac
  }
  hm_lock_read() {
    HM_LOCK_REC=
    if [ -L "$HM_LOCK" ]; then
      HM_LOCK_STATE=held
      HM_LOCK_LS=$(ls -ld "$HM_LOCK" 2>/dev/null)
      case "$HM_LOCK_LS" in
        l*' -> '*) HM_LOCK_REC=${HM_LOCK_LS##* -> } ;;
      esac
    elif [ -e "$HM_LOCK" ]; then
      HM_LOCK_STATE=other
    else
      HM_LOCK_STATE=none
    fi
  }
  hm_record_ok() {
    case "$1" in
      hm1-*-*-*-*-*) ;;
      *) return 1 ;;
    esac
    case "$1" in
      *[!0-9a-z-]*|*--*|*-) return 1 ;;
    esac
    HM_R_IFS=$IFS
    IFS=-
    set -- $1
    IFS=$HM_R_IFS
    if [ "$#" -ne 6 ]; then
      return 1
    fi
    HM_R_TOKEN=$2
    HM_R_PID=$3
    HM_R_START=$4
    HM_R_BOOT=$5
    HM_R_NA=$6
    case "$HM_R_TOKEN" in
      ????????????????????????????????) ;;
      *) return 1 ;;
    esac
    case "$HM_R_TOKEN:$HM_R_START:$HM_R_BOOT" in
      *[!0-9a-f:]*) return 1 ;;
    esac
    case "$HM_R_PID" in
      0*|*[!0-9]*) return 1 ;;
    esac
    case "$HM_R_NA" in
      *[!0-9]*) return 1 ;;
    esac
  }
  hm_lock_report() {
    hm_lock_read
    if [ "$HM_LOCK_STATE" = none ]; then
      hm_out lock none
    else
      hm_out lock held
      if hm_record_ok "$HM_LOCK_REC"; then
        hm_out lock_holder "$HM_LOCK_REC"
      fi
    fi
  }
  hm_anc_ok() {
    if ! hm_ls "$1"; then
      return 1
    fi
    case "$HM_MODE10" in
      l*)
        [ "$HM_LS_UID" = 0 ] || [ "$HM_LS_UID" = "$HM_UID" ]
        return
        ;;
      d*) ;;
      *) return 1 ;;
    esac
    if [ "$HM_LS_UID" != 0 ] && [ "$HM_LS_UID" != "$HM_UID" ]; then
      return 1
    fi
    case "$HM_MODE10" in
      ?????w????|????????w?) ;;
      *) return 0 ;;
    esac
    case "$HM_LS_UID:$HM_MODE10" in
      0:?????????[tT]) return 0 ;;
    esac
    return 1
  }
  hm_ancestors() {
    if [ "$1" = / ]; then
      return 0
    fi
    hm_anc_ok / || return 1
    HM_A_REST=${1#/}
    HM_A_PATH=
    while :; do
      case "$HM_A_REST" in
        */*) ;;
        *) return 0 ;;
      esac
      HM_A_PATH="$HM_A_PATH/${HM_A_REST%%/*}"
      HM_A_REST=${HM_A_REST#*/}
      hm_anc_ok "$HM_A_PATH" || return 1
    done
  }
  hm_pin() {
    cd -P "$1" > /dev/null 2>&1 || return 1
    HM_PHYS=$(pwd -P 2>/dev/null) || return 1
    case "$HM_PHYS" in
      /*) ;;
      *) return 1 ;;
    esac
  }
  hm_xattr_rule() {
    HM_XATTRS=
    HM_XA_TAB=$(printf '\t')
    HM_XA_FIRST=yes
    HM_XA_BAD=
    while IFS= read -r HM_XA_LINE; do
      if [ "$HM_XA_FIRST" = yes ]; then
        HM_XA_FIRST=no
        continue
      fi
      if [ -z "$HM_XA_LINE" ]; then
        continue
      fi
      HM_XA_NAME=
      HM_XA_SIZE=
      case "$HM_XA_LINE" in
        "$HM_XA_TAB"*"$HM_XA_TAB"*)
          HM_XA_REST=${HM_XA_LINE#"$HM_XA_TAB"}
          HM_XA_NAME=${HM_XA_REST%%"$HM_XA_TAB"*}
          HM_XA_SIZE=${HM_XA_REST#*"$HM_XA_TAB"}
          ;;
      esac
      case "$HM_XA_SIZE" in
        *"$HM_XA_TAB"*) HM_XA_NAME= ;;
      esac
      HM_XA_SIZE=${HM_XA_SIZE#"${HM_XA_SIZE%%[! ]*}"}
      HM_XA_SIZE=${HM_XA_SIZE%"${HM_XA_SIZE##*[! ]}"}
      case "$HM_XA_SIZE" in
        ''|*[!0-9]*) HM_XA_NAME= ;;
      esac
      case "$HM_XA_NAME" in
        com.apple.provenance) HM_XATTRS=${HM_XATTRS:+$HM_XATTRS,}com.apple.provenance ;;
        *) HM_XA_BAD=yes ;;
      esac
    done <<HM_XA_EOF
$1
HM_XA_EOF
    if [ "$HM_XA_FIRST" = yes ] || [ -n "$HM_XA_BAD" ] || [ -z "$HM_XATTRS" ]; then
      HM_XATTRS=
      return 1
    fi
    return 0
  }
  hm_dir_acl_seen() {
    if [ -z "$1" ]; then
      return 0
    fi
    HM_DA_TAB=$(printf '\t')
    HM_DA_FIRST=yes
    HM_DA_SEEN=
    while IFS= read -r HM_DA_LINE; do
      if [ "$HM_DA_FIRST" = yes ]; then
        HM_DA_FIRST=no
        continue
      fi
      case "$HM_DA_LINE" in
        ''|"$HM_DA_TAB"*) ;;
        *) HM_DA_SEEN=yes ;;
      esac
    done <<HM_DA_EOF
$1
HM_DA_EOF
    if [ -n "$HM_DA_SEEN" ]; then
      return 0
    fi
    return 1
  }
  hm_check_dir() {
    if hm_ls "$HM_DIR"; then
      hm_out dir present
      hm_out dir_mode "$HM_LS_MODE"
      if [ "$HM_LS_UID" = "$HM_UID" ]; then
        hm_out dir_owner_self yes
      else
        hm_out dir_owner_self no
      fi
    else
      hm_out dir present
      hm_refuse dir_unreadable
      return 0
    fi
    hm_dir_rules "$HM_DIR"
  }
  hm_dir_rules() {
    case "$HM_MODE10" in
      d*) ;;
      *) hm_refuse dir_not_directory ;;
    esac
    if [ "$HM_LS_UID" != "$HM_UID" ]; then
      hm_refuse dir_owner_foreign
    fi
    case "$HM_MODE10" in
      ?????w????|????????w?) hm_refuse dir_writable_by_others ;;
    esac
    if [ "$HM_MODE_IND" = + ]; then
      hm_refuse dir_acl
    elif [ "$(uname -s 2>/dev/null)" = Darwin ] && hm_dir_acl_seen "$(ls -ld@e "$1" 2>/dev/null)"; then
      hm_refuse dir_acl
    fi
  }
  hm_pin_dir() {
    if [ -n "$HM_REG_ARG" ] && ! hm_ancestors "$HM_DIR"; then
      hm_refuse ancestor_unsafe
      return 0
    fi
    if ! hm_pin "$HM_DIR"; then
      hm_refuse dir_not_pinned
      return 0
    fi
    if [ -n "$HM_REG_ARG" ] && ! hm_ancestors "$HM_PHYS"; then
      hm_refuse ancestor_unsafe
      return 0
    fi
    if ! hm_ls .; then
      hm_refuse dir_unreadable
      return 0
    fi
    hm_dir_rules .
    HM_REG="./$HM_NAME"
    HM_LOCK="./.hm-lock.$HM_NAME"
    HM_PRE="./.hm-pre.${HM_TOKEN-}"
    HM_POST="./.hm-post.${HM_TOKEN-}"
  }
  hm_check_file() {
    HM_SIZE=0
    if [ -L "$HM_REG" ]; then
      HM_FILE=symlink
      hm_out file symlink
      hm_refuse registry_symlink
    elif [ ! -e "$HM_REG" ]; then
      HM_FILE=absent
      hm_out file absent
    elif [ ! -f "$HM_REG" ]; then
      HM_FILE=other
      hm_out file other
      hm_refuse registry_not_regular
    elif hm_ls "$HM_REG"; then
      HM_FILE=regular
      HM_SIZE=$HM_LS_SIZE
      hm_out file regular
      hm_out links "$HM_LS_LINKS"
      hm_out mode "$HM_LS_MODE"
      if [ "$HM_LS_UID" = "$HM_UID" ]; then
        hm_out owner_self yes
      else
        hm_out owner_self no
      fi
      hm_out size "$HM_LS_SIZE"
      if [ "$HM_LS_LINKS" != 1 ]; then
        hm_refuse registry_hardlinked
      fi
      if [ "$HM_LS_UID" != "$HM_UID" ]; then
        hm_refuse registry_owner_foreign
      fi
      HM_XATTRS=
      if [ "$HM_MODE_IND" = @ ]; then
        if ! hm_xattr_rule "$(ls -ld@e "$HM_REG" 2>/dev/null)"; then
          hm_refuse registry_acl_or_label
        fi
      elif [ -n "$HM_MODE_IND" ]; then
        hm_refuse registry_acl_or_label
      fi
    else
      HM_FILE=other
      hm_out file other
      hm_refuse registry_unreadable
    fi
  }
  hm_content() {
    if [ ! -r "$HM_REG" ]; then
      if [ "$1" = check ]; then
        hm_refuse registry_unreadable
      fi
      return 0
    fi
    HM_LAST=$(tail -c 1 "$HM_REG" 2>/dev/null | hm_hex)
    if [ "$HM_LAST" = 0a ]; then
      hm_out last_byte_newline yes
    else
      hm_out last_byte_newline no
    fi
    HM_COUNT=$(grep -c -F -e "$HM_MARKER" "$HM_REG" 2>/dev/null)
    case "$HM_COUNT" in
      ''|*[!0-9]*)
        if [ "$1" = check ]; then
          hm_refuse registry_unreadable
        fi
        return 0
        ;;
    esac
    hm_out marker_lines "$HM_COUNT"
    printf 'HM1 content_hex='
    hm_hex < "$HM_REG"
    printf '\n'
  }
  printf 'HM1 v=1\n'
  hm_resolve
  hm_clock
  hm_out remote_now "$HM_NOW"
  hm_uid
  if [ -L "$HM_DIR" ] || [ -e "$HM_DIR" ]; then
    hm_lock_report
    hm_check_dir
    hm_pin_dir
    hm_check_file
    if [ "$HM_FILE" = regular ]; then
      if [ "$HM_SIZE" -gt 131072 ]; then
        hm_end 31 too_large ''
      fi
      hm_content check
    fi
  else
    hm_out dir absent
    hm_out file absent
    hm_out lock none
  fi
  if [ -n "$HM_REFUSAL" ]; then
    hm_end 30 refused "$HM_REFUSAL"
  fi
  hm_end 0 ok ''
}
hm_main
