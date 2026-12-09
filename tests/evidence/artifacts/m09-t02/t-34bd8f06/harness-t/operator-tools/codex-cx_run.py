#!/usr/bin/env python3
"""Operator-only supervisor for one `codex exec` turn of the M09-T02 Codex CLI lane (ruling A14).

  cx_run.py start <label> <task> <deadline-utc-iso> <prompt-file> [<session-id>]
      Launches a detached supervisor and returns at once. Without a session ID it runs
      `codex exec`; with one it runs `codex exec resume <session-id>`. The prompt goes on stdin
      byte for byte (`-` as the prompt argument).
  cx_run.py wait <label> <max-seconds>
      Blocks until the supervisor's DONE marker exists or max-seconds pass, then prints a
      sanitized status summary.

The supervisor timestamps every stdout line on arrival and stores it through the fixture's
sanitize() (sensitive-shaped lines are withheld, not stored). At the deadline it stops exactly the
codex PID it started, after checking the PID's start time and executable name.
"""
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

BASE = Path("/Users/Shared/hm-a32-t34bd8f06")  # T rerun: A21 root
OPS = BASE / "operator-codex"
STREAMS = OPS / "streams"
WORKSPACE = BASE / "agent-workspaces/codex"
CODEX = str(Path.home() / ".local/bin/codex")
sys.path.insert(0, str(BASE / "world"))
from capture import sanitize as _fixture_sanitize  # noqa: E402

ROOT_TOKEN = "\x00a21-root\x00"


def sanitize(value):
    """T rerun (A21, ruling 63): sanitize()'s home-path pattern also matches /Users/Shared. Keep the exact A21 root
    literal (no account name) so the launcher stays exact; everything else, the owner's home included, is still
    redacted, and the sensitive-marker check runs on the same text."""
    text, bad = _fixture_sanitize(value.replace(str(BASE), ROOT_TOKEN))
    return text.replace(ROOT_TOKEN, str(BASE)), bad

COMMON = [
    "--json", "-m", "gpt-6.2-sol",
    "-c", "model_reasoning_effort=xhigh",
    "-c", "service_tier=default",
    "-c", "features.memories=false",
    "-c", "memories.use_memories=false",
    "-c", "memories.generate_memories=false",
    "-c", "features.external_agent_memory_import=false",
    "--skip-git-repo-check",
]
ENV_KEEP = ("HOME", "USER", "LOGNAME", "PATH", "SHELL", "LANG", "TMPDIR", "__CF_USER_TEXT_ENCODING")


def utc():
    return datetime.now(timezone.utc).isoformat()


def argv_for(session):
    if session:
        return [CODEX, "exec", "resume", *COMMON, "-c", "sandbox_mode=danger-full-access", session, "-"]
    return [CODEX, "exec", *COMMON, "-C", str(WORKSPACE), "-s", "danger-full-access", "-"]


def identity(pid):
    out = subprocess.run(["ps", "-p", str(pid), "-o", "lstart=,comm="], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else None


def supervise(label, task, deadline, prompt_file, session):
    folder = STREAMS / label
    prompt = Path(prompt_file).read_bytes()
    env = {k: os.environ[k] for k in ENV_KEEP if k in os.environ}
    env["TERM"] = "dumb"
    argv = argv_for(session)
    started = utc()
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            cwd=WORKSPACE, env=env, start_new_session=True)
    ident = identity(proc.pid)
    state = {"label": label, "task": task, "pid": proc.pid, "ppid": os.getpid(), "identity": ident,
             "started_at": started, "deadline": deadline, "session": session,
             "argv": [a if a != CODEX else "~/.local/bin/codex" for a in argv],
             "env_names": sorted(env), "prompt_bytes": len(prompt)}
    (folder / "state.json").write_text(json.dumps(state) + "\n")
    proc.stdin.write(prompt)
    proc.stdin.close()
    counts = {"lines": 0, "withheld": 0, "stderr_lines": 0}
    session_seen = {"id": None}

    def pump_out():
        with (folder / "stream.jsonl").open("a") as out:
            for raw in proc.stdout:
                at = utc()
                text = raw.decode("utf-8", errors="replace").rstrip("\n")
                clean, bad = sanitize(text)
                counts["lines"] += 1
                if bad:
                    counts["withheld"] += 1
                    out.write(json.dumps({"at": at, "withheld": True}) + "\n")
                else:
                    try:
                        event = json.loads(clean)
                    except ValueError:
                        event = {"unparsed": clean}
                    if isinstance(event, dict) and event.get("type") == "thread.started":
                        session_seen["id"] = event.get("thread_id")
                    out.write(json.dumps({"at": at, "event": event}, ensure_ascii=False) + "\n")
                out.flush()

    def pump_err():
        with (folder / "stderr.txt").open("a") as err:
            for raw in proc.stderr:
                clean, bad = sanitize(raw.decode("utf-8", errors="replace"))
                counts["stderr_lines"] += 1
                err.write("[sensitive stderr line withheld]\n" if bad else clean)
                err.flush()

    threads = [threading.Thread(target=pump_out), threading.Thread(target=pump_err)]
    for thread in threads:
        thread.start()
    limit = datetime.fromisoformat(deadline)
    stop = None
    while proc.poll() is None:
        if datetime.now(timezone.utc) >= limit and stop is None:
            if identity(proc.pid) == ident:
                stop = {"at": utc(), "signal": "TERM", "pid": proc.pid}
                os.kill(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    if identity(proc.pid) == ident:
                        os.kill(proc.pid, signal.SIGKILL)
                        stop["escalated"] = "KILL"
            else:
                stop = {"at": utc(), "skipped": "PID identity changed"}
        time.sleep(0.5)
    for thread in threads:
        thread.join(timeout=30)
    result = {"label": label, "task": task, "exit": proc.returncode, "started_at": started, "ended_at": utc(),
              "budget_stop": stop, "session": session_seen["id"] or session, **counts}
    (folder / "result.json").write_text(json.dumps(result) + "\n")
    (folder / "DONE").write_text(result["ended_at"] + "\n")


def start(label, task, deadline, prompt_file, session=None):
    folder = STREAMS / label
    folder.mkdir(parents=True, exist_ok=False)
    datetime.fromisoformat(deadline)  # validate
    child = subprocess.Popen(
        [sys.executable, "-I", "-B", __file__, "supervise", label, task, deadline, prompt_file, session or ""],
        stdin=subprocess.DEVNULL, stdout=open(folder / "supervisor.log", "w"), stderr=subprocess.STDOUT,
        start_new_session=True)
    for _ in range(100):
        if (folder / "state.json").exists():
            break
        time.sleep(0.1)
    state = json.loads((folder / "state.json").read_text())
    print(json.dumps({"supervisor_pid": child.pid, "codex_pid": state["pid"], "started_at": state["started_at"],
                      "deadline": deadline, "session": session}))


def summary(folder):
    rows = [json.loads(line) for line in (folder / "stream.jsonl").read_text().splitlines()] \
        if (folder / "stream.jsonl").exists() else []
    events = [r.get("event", {}) for r in rows]
    kinds = {}
    messages = []
    for row, event in zip(rows, events):
        if not isinstance(event, dict):
            continue
        item = event.get("item") or {}
        if event.get("type") == "item.completed":
            kinds[item.get("type")] = kinds.get(item.get("type"), 0) + 1
            if item.get("type") == "agent_message":
                messages.append({"at": row["at"], "text": item.get("text")})
    usage = [e.get("usage") for e in events if isinstance(e, dict) and e.get("type") == "turn.completed"]
    other = [e.get("type") for e in events if isinstance(e, dict) and e.get("type") not in
             {"item.started", "item.updated", "item.completed", "turn.started", "turn.completed", "thread.started"}]
    return {"completed_items": kinds, "agent_messages": messages, "usage": usage, "other_events": other}


def wait(label, max_seconds):
    folder = STREAMS / label
    end = time.time() + float(max_seconds)
    while not (folder / "DONE").exists() and time.time() < end:
        time.sleep(1)
    done = (folder / "DONE").exists()
    out = {"done": done, "now": utc()}
    if done:
        out["result"] = json.loads((folder / "result.json").read_text())
    out.update(summary(folder))
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    os.umask(0o077)
    action = sys.argv[1]
    if action == "start":
        start(*sys.argv[2:7])
    elif action == "supervise":
        supervise(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6] or None)
    elif action == "wait":
        wait(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit("unknown action")
