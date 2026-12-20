"""One receipt per Docker exec. Keep only redacted streams and exact exit codes."""
import datetime
import json
import os
import re
import selectors
import shlex
import subprocess
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BIN = "/usr/local/bin/heimdall"
LANE = "/opt/m09/lane"
LOGIN = "/opt/m09/fixture-login"
SENSITIVE = re.compile(
    r"HEIMDALL_" r"CANARY|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|OPENSSH PRIVATE KEY",
    re.IGNORECASE,
)
PUBLIC_KEY = re.compile(r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-\w+) [A-Za-z0-9+/=]{20,}")
HOME_PATH = re.compile(r"/Users/[^\s/\x22']+|/home/(?!lane\b|fixture\b)[^\s/\x22']+")


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sanitize(value):
    if SENSITIVE.search(value):
        return "[sensitive stream withheld]", True
    return HOME_PATH.sub("/[host-home]", PUBLIC_KEY.sub("[fixture public key withheld]", value)), False


def append(path, row):
    data = (json.dumps(row, ensure_ascii=True, separators=(",", ":")) + "\n").encode()
    with path.open("ab", buffering=0) as handle:
        handle.write(data)


def read_rows(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def docker_call(directory, argv, *, actor="operator", purpose, task=None, terminal=False, timeout=55):
    context = json.loads((directory / "run.json").read_text())
    call_id = uuid.uuid4().hex
    invocation = ["docker", "exec"]
    if terminal:
        invocation.append("-i")
    invocation.extend([context["container_id"], "/usr/bin/env", f"M09_CALL_ID={call_id}"])
    if terminal:
        invocation.extend(["/usr/bin/script", "-qefc", shlex.join(argv), "/dev/null"])
    else:
        invocation.extend(argv)
    start = utc()
    clock = time.monotonic()
    responded = False
    timed_out = False
    if terminal:
        with subprocess.Popen(invocation, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process:
            output = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                try:
                    while time.monotonic() - clock < timeout:
                        ready = selector.select(max(0, timeout - (time.monotonic() - clock)))
                        if not ready:
                            break
                        chunk = os.read(process.stdout.fileno(), 8192)
                        if not chunk:
                            break
                        output.extend(chunk)
                        if b"[y/N]" in output and not responded:
                            process.stdin.write(b"yes\n")
                            process.stdin.flush()
                            responded = True
                    process.wait(timeout=max(0.1, timeout - (time.monotonic() - clock)))
                except subprocess.TimeoutExpired:
                    timed_out = True
                    process.kill()
                    process.wait()
            out, err, code = bytes(output), b"", process.returncode
    else:
        try:
            result = subprocess.run(invocation, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
            out, err, code = result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired as error:
            timed_out = True
            out, err, code = error.stdout or b"", error.stderr or b"", None
    clean_out, bad_out = sanitize(out.decode(errors="replace"))
    clean_err, bad_err = sanitize(err.decode(errors="replace"))
    clean_args, bad_args = sanitize(json.dumps(argv))
    row = {
        "call_id": call_id, "actor": actor, "task": task, "purpose": purpose,
        "argv": json.loads(clean_args) if not bad_args else [],
        "start": start, "end": utc(), "seconds": round(time.monotonic() - clock, 6),
        "stdout": clean_out, "stderr": clean_err, "stdout_bytes": len(out), "stderr_bytes": len(err),
        "exit": code, "timed_out": timed_out, "terminal": terminal, "prompt_answered": responded,
        "sensitive": bad_out or bad_err or bad_args,
    }
    append(directory / "calls.jsonl", row)
    return row


def documents(row):
    for stream in ("stdout", "stderr"):
        for line in row.get(stream, "").splitlines():
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                yield value


def envelope(row):
    return next((value for value in documents(row) if "code" in value), {})


def cli(directory, *argv, **kwargs):
    terminal = kwargs.get("terminal", False)
    flags = ["--json"] if terminal else ["--json", "--non-interactive"]
    return docker_call(directory, [LANE, BIN, *flags, *argv], **kwargs)


def cli_ok(directory, *argv, **kwargs):
    row = cli(directory, *argv, **kwargs)
    if row["exit"] != 0 or row["sensitive"]:
        raise SystemExit(f"operator call failed: {kwargs['purpose']} (see receipt)")
    return envelope(row)
