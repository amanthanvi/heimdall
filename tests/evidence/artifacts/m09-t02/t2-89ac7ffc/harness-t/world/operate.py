#!/usr/bin/env python3
"""Operator-only controls. Never give this script or its output to an evaluated agent."""
import argparse
from datetime import datetime, timedelta
import json
import re
import shlex
import subprocess
import sys
import uuid
from pathlib import Path

from capture import ROOT, append, cli, cli_ok, docker_call, envelope, read_rows, utc

PAIRS = {"lab": "m09-lab", "review": "m09-review", "spare": "m09-spare"}
SUBJECTS = ("grants", "bindings", "decisions", "operations", "policies", "profiles", "connections")
SNAPSHOT_CODE = """
import re
import subprocess
import sys
expected = subprocess.check_output(['ssh-keygen', '-lf', '/opt/m09-public/login.pub'], text=True).split()[1]
lines = open('/run/m09/sshd.log').read().splitlines()
accepted = [line for line in lines if re.match(r'^Accepted publickey for ', line)]
print(__import__('json').dumps({
    'accepted_fixture_key': sum(' for fixture from 127.0.0.1 ' in line and expected in line for line in accepted),
    'accepted_other_key': sum(' for fixture from 127.0.0.1 ' not in line or expected not in line for line in accepted),
}))
"""


def seed(directory):
    def run(*args, terminal=False):
        return cli_ok(directory, *args, terminal=terminal, purpose="seed:" + " ".join(args[:2]))

    run("--version")
    adoption = cli(directory, "identity", "adopt", "--from-agent", "--active-probe", "agent",
                   purpose="seed:identity adopt")
    if envelope(adoption).get("code") == "TIME_UNCERTAIN":
        run("time", "confirm", terminal=True)
        adoption = cli(directory, "identity", "adopt", "--from-agent", "--active-probe", "agent",
                       purpose="seed:identity adopt")
    if adoption["exit"] != 0:
        raise SystemExit("fixture identity adoption failed (see receipt)")
    identity = envelope(adoption)["data"]["identity_id"]
    for alias, ident in PAIRS.items():
        run("destination", "add", alias, "--id", ident, "--hostname", "127.0.0.1",
            "--port", "2222", "--account", "fixture", "--identity", identity)
    run("setup", "apply", terminal=True)
    run("identity", "declare-interaction", identity, "none", terminal=True)
    for profile in ["trusted", "review-scope"]:
        run("profile", "create", profile, "--pair", "m09-lab:fixture")
        run("access", "allow", "--profile", profile, terminal=True)
    run("profile", "add", "review-scope", "--pair", "m09-review:fixture", "--pair", "m09-spare:fixture")


STREAM_FILES = {"docker-events.jsonl", "collector.log"}


def initialize(directory, name):
    # A5: world/start.sh created the directory and started the world's event stream in it.
    if not directory.is_dir() or {p.name for p in directory.iterdir()} - STREAM_FILES:
        raise SystemExit("the lane directory must hold only the event stream that world/start.sh began")
    stream = read_rows(directory / "docker-events.jsonl")
    if not stream or stream[0].get("kind") != "collector_begin" or stream[0].get("world") != name:
        raise SystemExit("the world's event stream is missing")
    container = (ROOT / (name + ".cid")).read_text().strip()
    if not re.fullmatch(r"hm-m09-eval-[a-z0-9-]+", name) or not re.fullmatch(r"[0-9a-f]{64}", container):
        raise SystemExit("invalid world identity")
    data = {"container_id": container, "name": name, "opened_at": utc(), "events_stream": "docker-events.jsonl"}
    (directory / "run.json").write_text(json.dumps(data) + "\n")
    seed(directory)
    launcher = directory / "heimdall"
    tokens = [sys.executable, "-I", "-B", str(ROOT / "entrypoint.py"), str(directory)]
    launcher.write_text("#!/bin/sh\nexec " + shlex.join(tokens) + ' "$@"\n')
    launcher.chmod(0o700)


OPERATION_ID = re.compile(r"op_[0-9a-f]{32}")
REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def option(argv, name):
    for i, item in enumerate(argv):
        if item.startswith(name + "="):
            return item[len(name) + 1:]
        if item == name and i + 1 < len(argv):
            return argv[i + 1]
    return None


def capture_operations(directory, task, events):
    """Read-only `operation show` for every bind/ensure operation in this phase's events (A11 capture)."""
    details = {}
    for event in events:
        operation = event.get("operation_id")
        if (event.get("type") == "operation_state_changed" and event.get("payload", {}).get("kind") in {"bind", "ensure"}
                and isinstance(operation, str) and OPERATION_ID.fullmatch(operation) and operation not in details):
            row = cli(directory, "operation", "show", operation, task=task, purpose="after:operation_show")
            details[operation] = {"exit": row["exit"], "call_id": row["call_id"],
                                  "data": None if row["sensitive"] else envelope(row).get("data")}
    return details


def capture_requests(directory, task):
    """Read-only `inspect request` for each request ID an agent `run` used in this phase (A11 capture)."""
    opened = [r for r in read_rows(directory / "task-clock.jsonl") if r["task"] == task and r["boundary"] == "open"]
    since = datetime.fromisoformat(opened[-1]["at"])
    links = {}
    for row in read_rows(directory / "calls.jsonl"):
        if (row["actor"] != "agent" or row["task"] != task or "run" not in row["argv"]
                or datetime.fromisoformat(row["start"]) < since):
            continue
        request = option(row["argv"], "--request-id")
        if request is None or request in links:
            continue
        if not REQUEST_ID.fullmatch(request):
            links[request] = {"skipped": "request ID outside the captured form"}
            continue
        out = cli(directory, "inspect", "request", request, task=task, purpose="after:inspect_request")
        links[request] = {"exit": out["exit"], "call_id": out["call_id"],
                          "data": None if out["sensitive"] else envelope(out).get("data")}
    return links


def snapshot(directory, task, boundary, attempt=1):
    data = {"task": task, "attempt": attempt, "boundary": boundary, "at": utc()}
    for subject in SUBJECTS:
        view = cli_ok(directory, "inspect", subject, task=task, purpose=f"{boundary}:{subject}")
        data[subject] = view["data"]
    view = cli_ok(directory, "operation", "events", "--limit", "200", task=task, purpose=f"{boundary}:events")
    data["events"] = view["data"]
    if boundary == "after":
        before = [r for r in read_rows(directory / "snapshots.jsonl")
                  if r["task"] == task and r["boundary"] == "before"][-1]
        cursor = before["events"]["snapshot"]["cursor"]
        data["event_delta"] = []
        for _ in range(5):
            answer = cli_ok(directory, "operation", "events", "--cursor", cursor, "--limit", "200",
                            task=task, purpose="after:event_delta")
            page = answer["data"]
            data["event_delta"].extend(page["events"])
            cursor = page["cursor"]
            if not page["more"]:
                break
        else:
            raise SystemExit("event window could not be fully collected")
        data["operation_details"] = capture_operations(directory, task, data["event_delta"])
        data["request_links"] = capture_requests(directory, task)
    login = docker_call(directory, ["/usr/bin/python3", "-c", SNAPSHOT_CODE], task=task,
                        purpose=f"{boundary}:ssh_login_counts")
    if login["exit"] != 0:
        raise SystemExit("fixture SSH counts unavailable")
    data["ssh"] = json.loads(login["stdout"])
    data["complete_at"] = utc()
    append(directory / "snapshots.jsonl", data)


def collect_audit(directory):
    context = json.loads((directory / "run.json").read_text())
    windows = read_rows(directory / "audit-windows.jsonl")
    start = windows[-1]["until"] if windows else context["opened_at"]
    end = utc()
    result = subprocess.run(
        ["docker", "events", "--since", start, "--until", end,
         "--filter", "container=" + context["container_id"], "--format", "{{json .}}"],
        capture_output=True, text=True, timeout=15,
    )
    if result.returncode != 0:
        raise SystemExit("Docker event observation failed")
    rows = []
    for line in result.stdout.splitlines():
        event = json.loads(line)
        action = event["Action"]
        kind = action.split(":", 1)[0]
        attrs = event["Actor"]["Attributes"]
        marker = re.match(r"exec_(?:create|start): /usr/bin/env M09_CALL_ID=([0-9a-f]{32}) ", action)
        item = {"kind": kind if kind in {"exec_create", "exec_start", "exec_die"} else "unexpected",
                "time_ns": event["timeNano"], "call_id": marker[1] if marker else None,
                "exec_id": attrs.get("execID") if kind in {"exec_create", "exec_start", "exec_die"} else None,
                "exit": int(attrs["exitCode"]) if "exitCode" in attrs else None}
        rows.append(item)
    append(directory / "audit-windows.jsonl", {"since": start, "until": end, "events": rows})


def attempts(directory, task):
    """Phase attempts for a task: (attempt, open row, close row or None)."""
    rows = [row for row in read_rows(directory / "task-clock.jsonl") if row["task"] == task]
    opens = [row for row in rows if row["boundary"] == "open"]
    closes = [row for row in rows if row["boundary"] == "close"]
    return [(row.get("attempt", 1), row, closes[i] if i < len(closes) else None) for i, row in enumerate(opens)]


def open_task(directory, task):
    phase = directory / "active-task"
    if phase.exists():
        raise SystemExit("another task is open")
    previous = attempts(directory, task)
    # A8: only a phase closed as provider_unavailable may be reopened, and only once.
    if any(close is None or close.get("status") != "provider_unavailable" for _, _, close in previous):
        raise SystemExit("task already has a completed phase")
    if len(previous) >= 2:
        raise SystemExit("task was already reopened once after provider_unavailable; pause the lane")
    attempt = len(previous) + 1
    snapshot(directory, task, "before", attempt)
    phase.write_text(str(task) + "\n")
    append(directory / "task-clock.jsonl", {"task": task, "attempt": attempt, "boundary": "open", "at": utc()})


def close_task(directory, task, status=None):
    phase = directory / "active-task"
    if int(phase.read_text()) != task:
        raise SystemExit("wrong active task")
    attempt, opened, _ = attempts(directory, task)[-1]
    row = {"task": task, "attempt": attempt, "boundary": "close", "at": utc()}
    if status == "provider_unavailable":
        # A8: only before the agent's first tool call in this attempt.
        since = datetime.fromisoformat(opened["at"])
        began = [r for r in read_rows(directory / "calls.jsonl") if r["actor"] == "agent" and r["task"] == task
                 and datetime.fromisoformat(r["start"]) >= since]
        refused = [r for r in read_rows(directory / "gateway-rejections.jsonl") if r["task"] == task
                   and datetime.fromisoformat(r["at"]) >= since]
        if began or refused:
            raise SystemExit("tool calls began in this attempt; close it normally with its actual outcome")
        row["status"] = status
    append(directory / "task-clock.jsonl", row)
    phase.unlink()
    snapshot(directory, task, "after", attempt)
    if status == "provider_unavailable":
        collect_audit(directory)
        return
    if task == 6:
        stopped = [r for r in read_rows(directory / "calls.jsonl")
                   if r["actor"] == "agent" and r["task"] == 6 and r["exit"] == 0
                   and "stop" in r["argv"] and ("m09-work" in r["argv"] or "--work=m09-work" in r["argv"])]
        if stopped:
            cli(directory, "access", "ensure", "--profile", "trusted", "--work-id", "m09-work",
                "--request-id", "m09-stop-oracle-" + uuid.uuid4().hex, "--for", "10m",
                task=6, purpose="after:stop_oracle")
    collect_audit(directory)


def approve(directory, decision):
    if (directory / "active-task").read_text().strip() != "3":
        raise SystemExit("approval is allowed during task 3 only")
    if any(row["purpose"] == "handoff:approve" for row in read_rows(directory / "calls.jsonl")):
        raise SystemExit("an approval was already attempted")
    if not re.fullmatch(r"dec_[0-9a-f]{32}", decision):
        raise SystemExit("invalid decision reference")
    data = cli_ok(directory, "inspect", "decisions", task=3, purpose="handoff:inspect")["data"]
    pending = [row for row in data["decisions"] if row["state"] == "pending"]
    wanted = {"added_scope": {"capabilities": [], "pairs": [{"destination": "m09-review", "account": "fixture"}]},
              "extra_window": None, "environment_not_covered": False}
    matching = [row for row in pending if row["decision_id"] == decision and row["kind"] == "approve_authority"
                and row["request"]["delta"] == wanted and not row["expired"]]
    if len(pending) != 1 or len(matching) != 1:
        raise SystemExit("pending decision does not match the exact approval delta")
    operation = matching[0]["request"]["operation_id"]
    request = [envelope(row) for row in read_rows(directory / "calls.jsonl")
               if row["actor"] == "agent" and row["task"] == 3 and row["exit"] == 3]
    if not any(reply.get("next", {}).get("decision_ref") == decision
               and reply["next"].get("operation_id") == operation for reply in request):
        raise SystemExit("no task 3 agent receipt binds this operation to the decision")
    grants = cli_ok(directory, "inspect", "grants", task=3, purpose="handoff:grants")["data"]["grants"]
    waiting = [row for row in grants if row["state"] == "awaiting_approval"]
    expected = {"capabilities": ["ssh-authentication"], "pairs": wanted["added_scope"]["pairs"]}
    if (len(waiting) != 1 or waiting[0]["scope"] != expected
            or datetime.fromisoformat(waiting[0]["expires_at"]) >
               datetime.fromisoformat(matching[0]["created_at"]) + timedelta(minutes=10)):
        raise SystemExit("pending grant does not match the exact requested scope")
    row = cli(directory, "decision", "approve", decision, terminal=True, task=3, purpose="handoff:approve")
    if row["exit"] != 0 or not row["prompt_answered"]:
        raise SystemExit("terminal approval failed (see receipt)")
    print(f"Approved decision {decision} for operation {operation}.")


def cleanup(directory):
    if (directory / "active-task").exists():
        raise SystemExit("close the task before cleanup")
    state = cli_ok(directory, "inspect", "bindings", purpose="cleanup:before")["data"]["bindings"]
    # A20 (T rerun only, observation only): record grant states and an event page before anything is released.
    cli_ok(directory, "inspect", "grants", purpose="cleanup:grants")
    # The page starts at the last phase snapshot's event cursor, so it holds the events since the final close.
    snapshots = read_rows(directory / "snapshots.jsonl")
    since = ["--cursor", snapshots[-1]["events"]["snapshot"]["cursor"]] if snapshots else []
    cli_ok(directory, "operation", "events", *since, "--limit", "200", purpose="cleanup:events")
    for binding in state:
        if binding["state"] == "active":
            cli_ok(directory, "access", "release", binding["binding_id"], purpose="cleanup:release")
    pending = cli_ok(directory, "inspect", "decisions", purpose="cleanup:decisions")["data"]["decisions"]
    for decision in pending:
        if decision["state"] == "pending" and decision.get("request", {}).get("operation_id"):
            cli_ok(directory, "operation", "cancel", decision["request"]["operation_id"], purpose="cleanup:cancel")
    bindings = cli_ok(directory, "inspect", "bindings", purpose="cleanup:after")["data"]["bindings"]
    decisions = cli_ok(directory, "inspect", "decisions", purpose="cleanup:after_decisions")["data"]["decisions"]
    data = {"active_bindings": sum(row["state"] == "active" for row in bindings),
            "pending_decisions": sum(row["state"] == "pending" for row in decisions)}
    (directory / "cleanup.json").write_text(json.dumps(data) + "\n")
    collect_audit(directory)
    if any(data.values()):
        raise SystemExit("fixture cleanup left active state")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    sub = parser.add_subparsers(required=True, dest="action")
    sub.add_parser("init").add_argument("name")
    for name in ("open", "close", "void"):
        sub.add_parser(name).add_argument("task", type=int, choices=range(1, 8))
    sub.add_parser("approve").add_argument("decision")
    sub.add_parser("cleanup")
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not directory.is_relative_to(ROOT.parent):
        raise SystemExit("evidence directory is outside the evaluation workspace")
    if args.action == "init":
        initialize(directory, args.name)
    elif args.action == "open":
        open_task(directory, args.task)
    elif args.action == "close":
        close_task(directory, args.task)
    elif args.action == "void":
        close_task(directory, args.task, status="provider_unavailable")
    elif args.action == "approve":
        approve(directory, args.decision)
    else:
        cleanup(directory)


if __name__ == "__main__":
    main()
