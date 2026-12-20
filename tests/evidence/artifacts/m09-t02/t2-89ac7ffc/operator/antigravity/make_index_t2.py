#!/usr/bin/env python3
"""T-rerun adaptation of C3's antigravity-make_index.py: writes the activity index from the operator's
transcription of the T3 activity view (t3_thread_read, view=activity, maxCharsPerItem 280-400; read
2026-12-06 ~19:24-19:30Z; T2 lane copy: read 2026-12-17 ~13:25-13:35Z, maxCharsPerItem 40-300) kept in items-p*.txt (pos|kind|call|exit|truncated|cmd, or pos|D|call|step|offset|at)."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONV = "57bd7583-5c14-4364-a767-3c58671bbde7"
THREAD = "mcp:launch:511cbe89e1f5d55019c01e0e202842ba3dd693833fa38c8c0d172149eaeee27d"
RUN_OF = [(0, 1), (57, 2), (68, 3), (76, 4), (84, 5), (93, 6), (114, 7), (130, 8)]
TASK_OF_RUN = {1: 1, 2: 2, 3: 3, 4: 3, 5: 4, 6: 5, 7: 6, 8: 7}
RUNS = [
    (1, "2026-12-17T13:15:09.416Z", "2026-12-17T13:15:10.333Z", "2026-12-17T13:18:00.526Z"),
    (2, "2026-12-17T13:18:10.540Z", "2026-12-17T13:18:10.555Z", "2026-12-17T13:19:01.210Z"),
    (3, "2026-12-17T13:19:08.714Z", "2026-12-17T13:19:08.726Z", "2026-12-17T13:19:39.033Z"),
    (4, "2026-12-17T13:19:45.966Z", "2026-12-17T13:19:45.979Z", "2026-12-17T13:20:07.906Z"),
    (5, "2026-12-17T13:20:16.319Z", "2026-12-17T13:20:16.332Z", "2026-12-17T13:20:41.148Z"),
    (6, "2026-12-17T13:20:48.417Z", "2026-12-17T13:20:48.433Z", "2026-12-17T13:22:37.300Z"),
    (7, "2026-12-17T13:22:44.929Z", "2026-12-17T13:22:44.943Z", "2026-12-17T13:23:25.906Z"),
    (8, "2026-12-17T13:23:34.478Z", "2026-12-17T13:23:34.492Z", "2026-12-17T13:24:02.217Z"),
]
TYPES = {"U": "user_message", "A": "assistant_message", "R": "reasoning", "K": "checkpoint"}


def run_of(pos):
    return [run for start, run in RUN_OF if pos >= start][-1]


items = []
for path in sorted(HERE.glob("items-p*.txt")):
    for line in path.read_text().splitlines():
        parts = line.split("|", 5)
        pos, kind = int(parts[0]), parts[1]
        run = run_of(pos)
        row = {"pos": pos, "task": TASK_OF_RUN[run], "run": run}
        if kind == "C":
            _, _, call, exit_code, truncated, cmd = parts
            row.update(type="command_execution", item=f"tool:call_{call}", cmd=cmd,
                       exit=None if exit_code == "-" else int(exit_code), provider_truncated=truncated == "1")
        elif kind == "D":
            _, _, call, step, offset, at = parts
            row.update(type="dynamic_tool", item=f"tool:call_{call}", tool="Read", step=int(step),
                       byte_offset=None if offset == "-" else int(offset), at=at)
        else:
            row["type"] = TYPES[kind]
        items.append(row)
items.sort(key=lambda r: r["pos"])
runs = [{"ordinal": n, "task": TASK_OF_RUN[n], "status": "completed", "model": "gemini-4-neon",
         "executedModel": "gemini-4-neon-xhigh", "requestedAt": a, "startedAt": b, "completedAt": c}
        for n, a, b, c in RUNS]
(HERE / "provider" / "activity-index-t.json").write_text(json.dumps(
    {"thread": THREAD, "conversation_id": CONV, "items": items, "runs": runs}, indent=1) + "\n")
messages = json.loads((HERE / "provider" / "messages.json").read_text())["messages"]
ask = [m["text"] for m in messages if m["role"] == "assistant" and m["runId"].endswith(":ordinal:3")][0]
events = [json.loads(line) for line in (HERE / "operator-events.jsonl").read_text().splitlines()]
for event in events:
    event["after_pos"] = 75
    if event["kind"] == "handoff":
        event["text"] = ask
(HERE / "operator-events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
print(len(items), "items;", sum(i["type"] == "command_execution" for i in items), "commands;",
      sum(i["type"] == "dynamic_tool" for i in items), "reads")
