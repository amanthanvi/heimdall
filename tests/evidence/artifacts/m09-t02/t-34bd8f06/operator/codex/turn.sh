#!/bin/sh
# turn.sh <label> <task> <prompt-file> <session>: start one resume turn with a deadline 900 s after the task's open
# (last open row in task-clock.jsonl), then wait for it through heavy-gate.
cd /Users/Shared/hm-a32-t34bd8f06 || exit 9
label=$1 task=$2 prompt=$3 session=$4
dl=$(python3 -c "
import json,datetime,sys
rows=[json.loads(l) for l in open('runs/codex/task-clock.jsonl')]
o=[r for r in rows if r['task']==int(sys.argv[1]) and r['boundary']=='open'][-1]
print((datetime.datetime.fromisoformat(o['at'])+datetime.timedelta(seconds=900)).isoformat())" "$task")
python3 -B operator-codex/cx_run.py start "$label" "$task" "$dl" "$prompt" "$session"
echo "$(date -u +%FT%TZ) cx_run start $label exit $? deadline $dl" >> operator-codex/lane.log
~/.cache/hm-orchestrator/tools/heavy-gate.sh python3 -B operator-codex/cx_run.py wait "$label" 580 > "operator-codex/hold/wait-$label.json" 2>"operator-codex/hold/wait-$label.err"
echo "$(date -u +%FT%TZ) heavy-gate cx_run wait $label exit $?" | tee -a operator-codex/lane.log
python3 -c "
import json,sys;d=json.load(open(sys.argv[1]));print(d['done'],d.get('result'),d['completed_items'],d['usage'],d['other_events'])
for m in d['agent_messages']: print('---', m['at']); print(m['text'])" "operator-codex/hold/wait-$label.json"
cat "operator-codex/hold/wait-$label.err"
