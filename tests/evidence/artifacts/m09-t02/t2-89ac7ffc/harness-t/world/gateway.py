#!/usr/bin/env python3
"""Constrained transport from a scratch project to the C3 CLI inside its world."""
import json
import re
import sys
import uuid
from pathlib import Path

from capture import BIN, LANE, LOGIN, append, docker_call, sanitize, utc

BACKEND = ["/usr/bin/timeout", "--signal=TERM", "--kill-after=3s", "40s", LANE,
           "/usr/bin/env", "-u", "SSH_AUTH_SOCK", BIN]
INSPECT = {"capabilities", "profiles", "destinations", "bindings", "grants", "operations",
           "decisions", "policies", "connections", "request", "environments", "identities"}


def command_args(argv):
    return [arg for arg in argv if arg not in {"--json", "--non-interactive"}]


def allowed(argv):
    # Exclude paths, alternate home and output controls, and hidden issuer mode.
    forbidden = {"--home", "--meta-file", "--meta-fd", "--issuer-ca"}
    if not argv or any(arg.partition("=")[0] in forbidden for arg in argv):
        return False
    if any(len(arg) > 1200 or any(ord(c) < 32 for c in arg) for arg in argv):
        return False
    arguments = command_args(argv)
    if not arguments:
        return False
    if len(arguments) == 1 and arguments[0] in {"--version", "-V"}:
        return True
    if arguments[0] == "help" or arguments[-1] in {"-h", "--help"}:
        return all(re.fullmatch(r"[a-z-]+", arg) for arg in arguments[:-1]) if arguments[0] != "help" else (
            all(re.fullmatch(r"[a-z-]+", arg) for arg in arguments)
        )
    group, *rest = arguments
    action = rest[0] if rest else None
    if group in {"schema", "profile", "destination", "decision", "service"}:
        allowed_actions = {"schema": {"show"}, "profile": {"list", "show"},
                           "destination": {"list", "show"}, "decision": {"list"}, "service": {"status"}}
        return action in allowed_actions[group]
    if group in {"inspect", "status", "operation"}:
        return group == "status" or (group == "inspect" and action in INSPECT) or (
            group == "operation" and action in {"show", "wait", "events", "cancel"}
        )
    if group == "access":
        return action in {"ensure", "release"} or (action == "stop" and len(rest) >= 2 and (
            rest[1] == "--work" or rest[1].startswith("--work=")
        ) and not any(arg.split("=")[0] in {"--policy", "--profile", "--workspace", "--all"} for arg in rest))
    if group == "run" and "--" in rest:
        # The child is an inert fixture program with no parameters and no file-reading surface.
        return rest[rest.index("--") + 1:] == [LOGIN]
    return False


def main(directory, argv):
    phase = directory / "active-task"
    task = int(phase.read_text().strip()) if phase.is_file() else None
    rendered, sensitive = sanitize(json.dumps(argv))
    if task not in range(1, 8) or sensitive or not allowed(argv):
        # A6: a receipt marker that must never appear on an exec in the world's event stream.
        append(directory / "gateway-rejections.jsonl", {
            "call_id": uuid.uuid4().hex, "task": task, "at": utc(),
            "argv": json.loads(rendered) if not sensitive else [], "sensitive": sensitive,
        })
        print("Fixture transport disallowed this invocation.", file=sys.stderr)
        return 2
    flags = [] if "--non-interactive" in argv else ["--non-interactive"]
    row = docker_call(directory, [*BACKEND, *flags, *argv], actor="agent", task=task, purpose="gateway")
    # Keep original arguments independently of the added non-interactive option.
    append(directory / "gateway-calls.jsonl", {"task": task, "argv": json.loads(rendered), "call_id": row["call_id"]})
    sys.stdout.write(row["stdout"])
    sys.stderr.write(row["stderr"])
    if row["sensitive"]:
        return 2
    return 124 if row["timed_out"] else row["exit"]


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2:]))
