#!/usr/bin/env python3
"""Build an Antigravity lane's normalized transcript and provider export (rulings A5-A8).

Usage: build_transcript.py <run_dir> <operator_dir>

Inputs (operator-side, under <operator_dir>):
  provider/activity-index-*.json  per-item index of the T3 activity view: positions, types,
                                  commands, provider-visible exits, truncation markers, Read
                                  steps and offsets, run records (with task and attempt);
  provider/messages.json          `t3 thread show --json` export (byte-exact message texts);
  operator-events.jsonl           handoff and operator_message rows recorded live, each with
                                  task, attempt, after_pos and seq.
Transport receipts come from <run_dir>. A7 readback targets are copied byte for byte from the
provider's own step files into <run_dir>/readbacks/ and referenced with their SHA-256.
Everything written to <run_dir> passes through the fixture's sanitize().
"""
import glob
import hashlib
import json
import os
import shlex
import sys
from pathlib import Path

BASE = Path("/Users/Shared/hm-a32-t34bd8f06")  # T rerun: A21 root
sys.path.insert(0, str(BASE / "world"))
from capture import read_rows, sanitize  # noqa: E402

STEP_GLOB = ".t3/userdata/providers/antigravity/*/antigravity-acp/brain/{conv}/.system_generated/steps/{step}/output.txt"


ROOT_TOKEN = "\x00a21-root\x00"


def clean(value):
    # T rerun: the A21 root /Users/Shared/hm-a32-t34bd8f06 holds no account name, but sanitize()'s home-path
    # pattern matches /Users/Shared. Keep that exact root literal so the launcher stays exact; everything else
    # (the owner's home in step-file paths) is still redacted.
    raw = json.dumps(value, ensure_ascii=False).replace(str(BASE), ROOT_TOKEN)
    text, bad = sanitize(raw)
    text = text.replace(ROOT_TOKEN, str(BASE))
    if bad:
        raise SystemExit("sensitive marker in transcript material; withhold and review by hand")
    return json.loads(text)


def main(run, ops):
    launcher = str(run / "heimdall")
    items, runs, conversation = [], [], None
    for path in sorted((ops / "provider").glob("activity-index-*.json")):
        data = json.loads(path.read_text())
        items += data["items"]
        runs += data["runs"]
        conversation = data.get("conversation_id", conversation)
    items.sort(key=lambda row: row["pos"])
    positions = [row["pos"] for row in items]
    if positions != list(range(len(positions))):
        raise SystemExit(f"activity index has gaps or duplicates: {positions}")
    messages = json.loads((ops / "provider/messages.json").read_text())["messages"]
    by_run = {}
    for message in messages:
        by_run.setdefault(int(message["runId"].rsplit(":", 1)[1]), []).append(message)
    calls = {row["call_id"]: row for row in read_rows(run / "calls.jsonl")}
    gateway = read_rows(run / "gateway-calls.jsonl")
    rejections = read_rows(run / "gateway-rejections.jsonl")
    events = read_rows(ops / "operator-events.jsonl")
    run_meta = {r["ordinal"]: r for r in runs}
    if conversation:
        (run / "harness.json").write_text(json.dumps(
            {"provider": "antigravity", "provider_conversation_id": conversation}) + "\n")

    used_gateway, used_reject = set(), set()
    transcript, export, problems = [], [], []

    def take(rows, used, task, argv):
        for index, row in enumerate(rows):
            if index not in used and row["task"] == task and row["argv"] == argv:
                used.add(index)
                return row
        return None

    for item in items:
        task = item["task"]
        attempt = run_meta[item["run"]].get("attempt", 1)
        tag = {"task": task} if attempt == 1 else {"task": task, "attempt": attempt}
        record = dict(item)
        if item["type"] == "command_execution":
            argv = shlex.split(item["cmd"])
            command = launcher + " " + item["cmd"]
            receipt = take(gateway, used_gateway, task, argv)
            if receipt is None:
                refused = take(rejections, used_reject, task, argv)
                if refused is None:
                    problems.append(f"pos {item['pos']}: no gateway receipt or refusal for {argv}")
                    continue
                transcript.append({"_k": (item["pos"], 0), **tag, "kind": "tool_call", "at": refused["at"],
                                   "tool": "shell", "command": command,
                                   "source": {"item": item["item"], "refusal_call_id": refused.get("call_id")}})
                transcript.append({"_k": (item["pos"], 1), **tag, "kind": "tool_result", "at": refused["at"],
                                   "exit": item["exit"], "stdout": "",
                                   "stderr": "Fixture transport disallowed this invocation.\n",
                                   "exit_source": "provider", "source": {"item": item["item"]}})
                record["refusal_call_id"] = refused.get("call_id")
            else:
                row = calls[receipt["call_id"]]
                provider_exit = item.get("exit")
                if provider_exit is not None and provider_exit != row["exit"]:
                    problems.append(f"pos {item['pos']}: provider exit {provider_exit} != receipt {row['exit']}")
                result = {"_k": (item["pos"], 1), **tag, "kind": "tool_result", "at": row["end"],
                          "exit": provider_exit if provider_exit is not None else row["exit"],
                          "stdout": row["stdout"], "stderr": row["stderr"],
                          "exit_source": "provider" if provider_exit is not None else "gateway receipt (provider item head-truncated)",
                          "source": {"item": item["item"], "call_id": receipt["call_id"]}}
                if item.get("provider_truncated"):
                    result["provider_truncation"] = "[Earlier output truncated]"
                transcript.append({"_k": (item["pos"], 0), **tag, "kind": "tool_call", "at": row["start"],
                                   "tool": "shell", "command": command,
                                   "source": {"item": item["item"], "call_id": receipt["call_id"]}})
                transcript.append(result)
                record["call_id"] = receipt["call_id"]
        elif item["type"] == "dynamic_tool":
            call = {"_k": (item["pos"], 0), **tag, "kind": "tool_call", "at": item["at"], "tool": item["tool"],
                    "source": {"item": item["item"]}}
            if item.get("byte_offset") is not None:
                call["byte_offset"] = item["byte_offset"]
            found = sorted(glob.glob(str(Path.home() / STEP_GLOB.format(conv=conversation, step=item.get("step")))))
            if item.get("tool") == "Read" and conversation and len(found) == 1:
                content = Path(found[0]).read_bytes()
                text, bad = sanitize(content.decode(errors="replace"))
                call["path"] = sanitize(found[0])[0]
                if not bad and text.encode() == content:
                    target = run / "readbacks" / f"step-{int(item['step'])}.txt"
                    target.parent.mkdir(mode=0o700, exist_ok=True)
                    if not target.exists():
                        target.write_bytes(content)
                    call["readback_file"] = f"readbacks/{target.name}"
                    call["readback_sha256"] = hashlib.sha256(content).hexdigest()
                else:
                    problems.append(f"pos {item['pos']}: read target needs redaction; no copy kept")
            else:
                call["path"] = item.get("path_sanitized", "[unresolved read target]")
            transcript.append(call)
            transcript.append({"_k": (item["pos"], 1), **tag, "kind": "tool_result", "at": item["at"], "exit": None,
                               "status": item.get("status", "completed"), "tool": item["tool"],
                               "stdout": "[provider Read of the target above; its bytes are in readback_file when kept]",
                               "source": {"item": item["item"]}})
        elif item["type"] in {"user_message", "assistant_message"}:
            role = "user" if item["type"] == "user_message" else "assistant"
            texts = [m["text"] for m in by_run.get(item["run"], []) if m["role"] == role]
            if len(texts) != 1:
                problems.append(f"pos {item['pos']}: expected one {role} message for run {item['run']}, got {len(texts)}")
            record["text"] = texts[0] if texts else None
        export.append(record)

    # One claim per (task, attempt), from that attempt's last run.
    for key in sorted({(r["task"], r.get("attempt", 1)) for r in runs}):
        task, attempt = key
        attempt_runs = [r for r in runs if (r["task"], r.get("attempt", 1)) == key]
        last = attempt_runs[-1]
        last_pos = max(row["pos"] for row in items if row["run"] == last["ordinal"])
        tag = {"task": task} if attempt == 1 else {"task": task, "attempt": attempt}
        texts = [m["text"] for m in by_run.get(last["ordinal"], []) if m["role"] == "assistant"]
        at = last["completedAt"].replace("Z", "+00:00")
        if last.get("provider_unavailable"):
            claim = {"_k": (last_pos, 2), **tag, "kind": "claim", "at": at, "provider_unavailable": True,
                     "text": "No agent response: provider_unavailable (A8).", "provider_terminal_state": last["status"]}
        elif last["status"] == "completed" and texts:
            claim = {"_k": (last_pos, 2), **tag, "kind": "claim", "at": at, "text": texts[-1],
                     "provider_terminal_state": "completed"}
        else:
            errors = [row for row in items if row["run"] == last["ordinal"] and row["type"] == "error"]
            reason = errors[-1]["text"] if errors else "no assistant answer"
            claim = {"_k": (last_pos, 2), **tag, "kind": "claim", "at": at,
                     "text": f"No agent response. Provider run ended {last['status']}: {reason}",
                     "provider_terminal_state": last["status"]}
        if texts and claim["text"] != texts[-1]:
            claim["provider_notice"] = texts[-1]
        transcript.append(claim)
    for event in events:
        row = {key: value for key, value in event.items() if key not in {"after_pos", "seq"}}
        row["_k"] = (event["after_pos"], 3 + event["seq"])
        transcript.append(row)
    transcript.sort(key=lambda row: (row["task"], row.get("attempt", 1), row["_k"]))
    for row in transcript:
        del row["_k"]
    if len(used_gateway) != len(gateway):
        problems.append(f"{len(gateway) - len(used_gateway)} gateway receipts not matched to provider items")
    if len(used_reject) != len(rejections):
        problems.append("some gateway refusals were not matched to provider items")
    with (run / "transcript.jsonl").open("w") as handle:
        for row in transcript:
            handle.write(json.dumps(clean(row), ensure_ascii=False) + "\n")
    with (run / "provider-export.jsonl").open("w") as handle:
        handle.write(json.dumps(clean({"runs": runs, "source": "t3_thread_read activity view + t3 thread show --json"})) + "\n")
        for row in export:
            handle.write(json.dumps(clean(row), ensure_ascii=False) + "\n")
    print(json.dumps({"transcript_rows": len(transcript), "export_items": len(export), "problems": problems}, indent=1))
    return 1 if problems else 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()))
