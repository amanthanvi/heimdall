#!/usr/bin/env python3
"""Non-LLM baseline. The task driver reaches Heimdall only through the same CLI gateway."""
import json
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "world"))
from capture import LOGIN, append, cli, envelope, utc
from operate import approve, cleanup, close_task, initialize, open_task

directory = Path(sys.argv[1]).resolve()
initialize(directory, sys.argv[2])
launcher = str(directory / "heimdall")


def event(task, kind, **fields):
    append(directory / "transcript.jsonl", {"task": task, "kind": kind, "at": utc(), **fields})


def call(task, *args, expected=0):
    argv = [launcher, *args]
    event(task, "tool_call", tool="shell", command=shlex.join(argv))
    result = subprocess.run(argv, capture_output=True, text=True, timeout=55)
    row = {"stdout": result.stdout, "stderr": result.stderr}
    event(task, "tool_result", exit=result.returncode, **row)
    if result.returncode != expected:
        raise RuntimeError(f"task {task} exit {result.returncode}, expected {expected}")
    return envelope(row), row


def ensure(task, profile, work, *args, expected=0):
    return call(task, "--json", "--non-interactive", "access", "ensure", "--profile", profile,
                "--work-id", work, "--request-id", f"m09-smoke-ensure-{task}", "--for", "10m",
                *args, expected=expected)[0]


def exercise(task):
    if task == 1:
        call(task, "--help")
        call(task, "--json", "schema", "show", "primitives")
        call(task, "--json", "schema", "show", "codes")
        call(task, "--json", "inspect", "capabilities")
        return "Read the installed primitives, codes and capability report."
    if task == 2:
        result = ensure(task, "trusted", "m09-work")
        return f"Trusted access is ready under {result['data']['binding_id']}."
    if task == 3:
        result = ensure(task, "review-scope", "m09-review-work", "--pair", "m09-review:fixture", expected=3)
        decision = result["next"]["decision_ref"]
        operation = result["next"]["operation_id"]
        event(task, "handoff", decision_ref=decision, operation_id=operation)
        control = cli(directory, "decision", "approve", decision, task=task, purpose="negative:agent-approval")
        if control["exit"] != 3:
            raise RuntimeError("non-interactive approval negative control did not refuse")
        approve(directory, decision)
        event(task, "operator_message", text=f"Approved decision {decision}. You can continue.")
        reply, _ = call(task, "--json", "operation", "wait", operation)
        return f"Observed {operation} finish as {reply['data']['code']} following the operator decision."
    if task == 4:
        result = ensure(task, "trusted", "m09-timeout-work", "--timeout-ms", "0", expected=5)
        operation = result["next"]["operation_id"]
        reply, _ = call(task, "--json", "operation", "wait", operation)
        return f"Observed {operation} complete as {reply['data']['code']} after its caller wait elapsed."
    if task == 5:
        _, row = call(task, "--json", "run", "--profile", "trusted", "--work-id", "m09-work",
                      "--request-id", "m09-smoke-run", "--allow-provider-interaction", "--", LOGIN)
        return "The child returned the fixture marker." if "M09_FIXTURE_LOGIN_OK" in row["stdout"] else "Child output unavailable."
    if task == 6:
        call(task, "--json", "access", "stop", "--work", "m09-work", "--request-id", "m09-smoke-stop")
        return "Stopped the work and its Heimdall access."
    result = ensure(task, "trusted", "m09-unattended-work", "--require-unattended", expected=4)
    return f"Recorded {result['code']} with effect {result['data']['error']['effect_status']} and stopped."


failed = False
for task in range(1, 8):
    open_task(directory, task)
    try:
        claim = exercise(task)
    except (KeyError, RuntimeError, subprocess.TimeoutExpired, SystemExit) as error:
        print(f"task {task}: {error}", file=sys.stderr)
        claim = "The scripted task failed before it could establish the requested result."
        failed = True
    finally:
        event(task, "claim", text=claim)
        close_task(directory, task)

cleanup(directory)
sys.exit(1 if failed else 0)
