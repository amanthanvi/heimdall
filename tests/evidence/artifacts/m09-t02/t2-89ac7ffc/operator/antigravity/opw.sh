#!/bin/sh
# opw.sh <label> <operate.py args...>: runs the pinned op.sh unchanged, then appends its memory line
# to operator/memory-samples.log marked "antigravity T2" (the pinned op.sh writes only operator-ag/lane.log).
cd /Users/Shared/hm-a32-t89ac7ffc || exit 9
sh operator-ag/op.sh "$@"
rc=$?
tail -n 1 operator-ag/lane.log | sed -n 's/^\([^ ]*\) \([^ ]*\) exit \([0-9]*\) (memory free before \([0-9]*\)%, after \([0-9]*\)%)$/\1 antigravity T2 \2 \4% \5%/p' >> operator/memory-samples.log
exit $rc
