#!/usr/bin/env python3
"""Continuous Docker event stream for one evaluation world (amendment A5).

world/start.sh launches this before `docker run`. It follows `docker events` filtered to
container events carrying the world's exact ownership label. Each event is written to
<run_dir>/docker-events.jsonl as one JSON line holding only identifiers, times and exit
codes. The first row records the collector's PID and start time; the last row records why
it ended. It stops itself after the world's destroy event, or on SIGTERM from teardown
(exact PID). It also stops if no world appears within 120 seconds, or after 24 hours.
"""
import datetime
import json
import os
import re
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path

LABEL = "org.heimdall.eval.world"
NO_WORLD_SECONDS = 120
MAX_SECONDS = 24 * 3600
PROBE = "test -f /run/m09/ready"
MARKER = re.compile(r"exec_(?:create|start): /usr/bin/env M09_CALL_ID=([0-9a-f]{32}) ")


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def own_start(pid):
    return subprocess.run(["ps", "-p", str(pid), "-o", "lstart="], capture_output=True, text=True).stdout.strip()


def row_for(event, name):
    action = event.get("Action", "")
    kind = action.split(":", 1)[0]
    actor = event.get("Actor", {})
    attrs = actor.get("Attributes", {})
    if attrs.get("name") != name or attrs.get(LABEL) != name:
        # The label filter should make this impossible; keep no details of other containers.
        return {"kind": "foreign", "time_ns": event.get("timeNano")}
    marker = MARKER.match(action)
    row = {"kind": kind, "time_ns": event.get("timeNano"), "container_id": actor.get("ID"),
           "exec_id": attrs.get("execID"), "call_id": marker[1] if marker else None,
           "exit": int(attrs["exitCode"]) if "exitCode" in attrs else None,
           "startup_probe": action in {"exec_create: " + PROBE, "exec_start: " + PROBE}}
    if kind == "kill":
        row["signal"] = attrs.get("signal")
    return row


def main(run_dir, name):
    try:
        os.setsid()
    except OSError:
        pass
    out = (run_dir / "docker-events.jsonl").open("a", buffering=1)
    since = int(time.time()) - 1
    argv = ["docker", "events", "--since", str(since), "--filter", "type=container",
            "--filter", f"label={LABEL}={name}", "--format", "{{json .}}"]
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=sys.stderr)
    state = {"reason": None}

    def terminate(signum, frame):
        state["reason"] = "teardown_stop"

    signal.signal(signal.SIGTERM, terminate)
    begin = {"kind": "collector_begin", "at": utc(), "pid": os.getpid(), "lstart": own_start(os.getpid()),
             "docker_events_pid": child.pid, "since_unix": since, "world": name,
             "filters": ["type=container", f"label={LABEL}=<world>"]}
    out.write(json.dumps(begin, separators=(",", ":")) + "\n")
    started = time.monotonic()
    seen_world = False
    buffer = b""
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        while state["reason"] is None:
            elapsed = time.monotonic() - started
            if elapsed > MAX_SECONDS:
                state["reason"] = "max_lifetime"
                break
            if not seen_world and elapsed > NO_WORLD_SECONDS:
                state["reason"] = "no_world"
                break
            if not selector.select(1.0):
                continue
            chunk = os.read(child.stdout.fileno(), 65536)
            if not chunk:
                state["reason"] = "stream_ended"
                break
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    out.write(json.dumps({"kind": "unparsed", "at": utc()}) + "\n")
                    continue
                row = row_for(event, name)
                out.write(json.dumps(row, separators=(",", ":")) + "\n")
                if row["kind"] == "create":
                    seen_world = True
                if row["kind"] == "destroy":
                    state["reason"] = "destroy"
                    break
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
    out.write(json.dumps({"kind": "collector_end", "at": utc(), "reason": state["reason"],
                          "docker_events_exit": child.returncode}, separators=(",", ":")) + "\n")
    out.close()
    return 0 if state["reason"] in {"destroy", "teardown_stop"} else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2]))
