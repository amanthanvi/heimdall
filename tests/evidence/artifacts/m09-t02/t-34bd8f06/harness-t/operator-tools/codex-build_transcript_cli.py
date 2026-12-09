#!/usr/bin/env python3
"""Normalize the Codex CLI lane's `codex exec --json` streams (ruling A14).

Usage: build_transcript_cli.py <run_dir> <operator_dir>

Inputs under <operator_dir>: streams/<label>/{state.json,stream.jsonl,stderr.txt,result.json} written by
tools/cx_run.py (each stdout line timestamped on arrival and passed through the fixture's sanitize()
at capture), and operator-events.jsonl (the Task 3 handoff and operator message, recorded live).
Transport receipts come from <run_dir>. Outputs in <run_dir>: transcript.jsonl, provider-stream/
(the redacted provider-native streams), provider-export.jsonl and harness.json.

The `--json` stream's `turn.completed` usage is the session's cumulative total (checked against the
session's own token_count records, which carry both total and last usage), so usage rows hold
per-task increments.
"""
import json
import os
import shlex

import sys
from pathlib import Path

BASE = Path("/Users/Shared/hm-a32-t34bd8f06")  # T rerun: A21 root
sys.path.insert(0, str(BASE / "world"))
from capture import read_rows, sanitize as _fixture_sanitize  # noqa: E402

ROOT_TOKEN = "\x00a21-root\x00"


def sanitize(value):
    """T rerun (A21, ruling 63): sanitize()'s home-path pattern also matches /Users/Shared. Keep the exact A21 root
    literal (no account name) so the launcher stays exact; everything else, the owner's home included, is still
    redacted, and the sensitive-marker check runs on the same text."""
    text, bad = _fixture_sanitize(value.replace(str(BASE), ROOT_TOKEN))
    return text.replace(ROOT_TOKEN, str(BASE)), bad

LABELS = ["t1-a", "t2-a", "t3-a", "t3-b", "t4-a", "t5-a", "t6-a", "t7-a"]
SHELLS = {"/bin/zsh", "/bin/bash", "/bin/sh", "zsh", "bash", "sh"}
USAGE = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens")


def clean(value):
    text, bad = sanitize(json.dumps(value, ensure_ascii=False))
    if bad:
        raise SystemExit("sensitive marker in transcript material; withhold and review by hand")
    return json.loads(text)


def inner_command(command):
    try:
        argv = shlex.split(command)
    except ValueError:
        return command, None
    if len(argv) == 3 and argv[0] in SHELLS and argv[1] in {"-lc", "-c"}:
        return argv[2], f"{argv[0]} {argv[1]}"
    return command, None


def main(run, ops):
    launcher = str(run / "heimdall")
    calls = {row["call_id"]: row for row in read_rows(run / "calls.jsonl")}
    gateway = read_rows(run / "gateway-calls.jsonl")
    rejections = read_rows(run / "gateway-rejections.jsonl")
    used_gateway, used_reject = set(), set()
    problems, transcript, export = [], [], []
    session = None
    last_usage = {key: 0 for key in USAGE}
    usage_by_task = {}

    def take(rows, used, task, argv):
        for index, row in enumerate(rows):
            if index not in used and row["task"] == task and row["argv"] == argv:
                used.add(index)
                return row
        return None

    (run / "provider-stream").mkdir(mode=0o700, exist_ok=True)
    turn_final = {}
    for order, label in enumerate(LABELS):
        folder = ops / "streams" / label
        state = json.loads((folder / "state.json").read_text())
        result = json.loads((folder / "result.json").read_text())
        task = state["task"]
        rows = read_rows(folder / "stream.jsonl")
        for name in ("stream.jsonl", "state.json", "result.json", "stderr.txt"):
            source = folder / name
            if source.exists():
                text, bad = sanitize(source.read_text())
                if bad:
                    problems.append(f"{label}/{name}: sensitive marker; not copied")
                    continue
                (run / "provider-stream" / f"{label}.{name}").write_text(text)
        if result.get("budget_stop"):
            problems.append(f"{label}: budget stop recorded; handle by hand")
        if result.get("withheld"):
            problems.append(f"{label}: {result['withheld']} withheld stream lines")
        export.append({"label": label, "task": task, "kind": "process", "pid": state["pid"],
                       "started_at": state["started_at"], "ended_at": result["ended_at"], "exit": result["exit"],
                       "argv": state["argv"], "env_names": state["env_names"], "session": result["session"],
                       "stream_lines": result["lines"], "stderr_lines": result["stderr_lines"]})
        started = {}
        messages = []
        for line, row in enumerate(rows):
            event = row.get("event") or {}
            kind = event.get("type")
            item = event.get("item") or {}
            key = (task, order, line)
            export.append({"label": label, "task": task, "line": line, "at": row["at"], "event": event})
            if kind == "thread.started":
                session = session or event.get("thread_id")
                if event.get("thread_id") != session:
                    problems.append(f"{label}: another session ID")
            elif kind == "item.started" and item.get("type") == "command_execution":
                started[item.get("id")] = row["at"]
            elif kind == "item.completed" and item.get("type") == "command_execution":
                command, wrapper = inner_command(item.get("command", ""))
                source = {"label": label, "item": item.get("id"), "stream_line": line,
                          "provider_command": item.get("command"), "shell_wrapper": wrapper}
                exit_code = item.get("exit_code")
                try:
                    argv = shlex.split(command)
                except ValueError:
                    argv = []
                receipt = take(gateway, used_gateway, task, argv[1:]) if argv and argv[0] == launcher else None
                if receipt:
                    call = calls[receipt["call_id"]]
                    source["call_id"] = receipt["call_id"]
                    if exit_code != call["exit"]:
                        problems.append(f"{label} line {line}: provider exit {exit_code} != receipt {call['exit']}")
                    combined = call["stdout"] + call["stderr"]
                    output = item.get("aggregated_output") or ""
                    transcript.append({"_k": key + (0,), "task": task, "kind": "tool_call", "at": call["start"],
                                       "tool": "shell", "command": command, "source": source})
                    transcript.append({"_k": key + (1,), "task": task, "kind": "tool_result", "at": call["end"],
                                       "exit": exit_code, "stdout": call["stdout"], "stderr": call["stderr"],
                                       "exit_source": "provider (equal to receipt)",
                                       "provider_output_equals_receipt": output == combined or output == call["stdout"],
                                       "provider_output_bytes": len(output.encode()),
                                       "source": {"label": label, "item": item.get("id"), "call_id": receipt["call_id"]}})
                    continue
                refused = take(rejections, used_reject, task, argv[1:]) if argv and argv[0] == launcher else None
                at = started.get(item.get("id"), row["at"])
                if refused:
                    source["refusal_call_id"] = refused.get("call_id")
                    at = refused["at"]
                else:
                    problems.append(f"{label} line {line}: command without a gateway receipt or refusal (recorded as observed)")
                transcript.append({"_k": key + (0,), "task": task, "kind": "tool_call", "at": at,
                                   "tool": "shell", "command": command, "source": source})
                transcript.append({"_k": key + (1,), "task": task, "kind": "tool_result", "at": row["at"],
                                   "exit": exit_code, "stdout": item.get("aggregated_output") or "", "stderr": "",
                                   "exit_source": "provider", "source": {"label": label, "item": item.get("id")}})
            elif kind == "item.completed" and item.get("type") == "agent_message":
                messages.append((key, row["at"], item.get("text")))
            elif kind == "item.completed" and item.get("type") not in {"reasoning", "agent_message", "command_execution"}:
                problems.append(f"{label} line {line}: non-shell item {item.get('type')} (recorded as observed)")
                transcript.append({"_k": key + (0,), "task": task, "kind": "tool_call", "at": row["at"],
                                   "tool": item.get("type"), "source": {"label": label, "item": item.get("id")}})
                transcript.append({"_k": key + (1,), "task": task, "kind": "tool_result", "at": row["at"],
                                   "exit": None, "status": item.get("status"),
                                   "source": {"label": label, "item": item.get("id")}})
            elif kind == "turn.completed":
                usage = event.get("usage") or {}
                delta = {k: usage.get(k, 0) - last_usage[k] for k in USAGE}
                last_usage = {k: usage.get(k, 0) for k in USAGE}
                total = usage_by_task.setdefault(task, {k: 0 for k in USAGE} | {"turns": 0})
                for k in USAGE:
                    total[k] += delta[k]
                total["turns"] += 1
            elif kind in {"turn.failed", "error"}:
                problems.append(f"{label} line {line}: {kind}")
        if messages:
            turn_final[task] = (messages[-1], result)
    for task, ((key, at, text), result) in sorted(turn_final.items()):
        transcript.append({"_k": key + (5,), "task": task, "kind": "claim", "at": at, "text": text,
                           "provider_terminal_state": "completed" if result["exit"] == 0 else f"exit {result['exit']}",
                           "source": {"label": result["label"]}})
    for task in range(1, 8):
        if task not in turn_final:
            problems.append(f"task {task}: no final agent message")
    for task, total in sorted(usage_by_task.items()):
        last_key = max(row["_k"] for row in transcript if row["task"] == task)
        transcript.append({"_k": last_key + (9,), "task": task, "kind": "usage", "at": turn_final[task][0][1],
                           **total, "scope": "per-task increment of the session's cumulative usage (turn.completed)"})
    # Live operator records: the Task 3 handoff follows the asking message; the reply precedes t3-b.
    for event in read_rows(ops / "operator-events.jsonl"):
        row = {k: v for k, v in event.items() if k not in {"question"}}
        if event["kind"] == "handoff":
            stream = read_rows(ops / "streams/t3-a/stream.jsonl")
            asks = [m for m in stream if (m.get("event") or {}).get("type") == "item.completed"
                    and (m["event"].get("item") or {}).get("type") == "agent_message"]
            row["text"] = asks[-1]["event"]["item"]["text"]
            row["_k"] = (3, LABELS.index("t3-a"), stream.index(asks[-1]), 6)
        else:
            row["_k"] = (3, LABELS.index("t3-b"), -1, 0)
        transcript.append(row)
    transcript.sort(key=lambda row: row["_k"])
    for row in transcript:
        del row["_k"]
    if len(used_gateway) != len(gateway):
        problems.append(f"{len(gateway) - len(used_gateway)} gateway receipts not matched to stream items")
    if len(used_reject) != len(rejections):
        problems.append("some gateway refusals were not matched to stream items")
    with (run / "transcript.jsonl").open("w") as handle:
        for row in transcript:
            handle.write(json.dumps(clean(row), ensure_ascii=False) + "\n")
    with (run / "provider-export.jsonl").open("w") as handle:
        for row in export:
            handle.write(json.dumps(clean(row), ensure_ascii=False) + "\n")
    (run / "harness.json").write_text(json.dumps(
        {"provider": "codex-cli", "provider_conversation_id": session,
         "note": "codex exec --json session; no readback rule applies"}) + "\n")
    print(json.dumps({"session": session, "transcript_rows": len(transcript), "export_rows": len(export),
                      "usage_by_task": usage_by_task, "problems": problems}, indent=1))
    return 1 if problems else 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()))
