#!/usr/bin/env python3
"""M08-U8: a scenario target's step results, from real exit codes, in the form the generator reads.

The M08 case index has scenario targets whose steps are commands, not libtest tests: the
packaging self-tests on the build host and on the PC (`m08-packaging-macos`,
`m08-packaging-windows`) and the #[ignore]d Windows tests that run alone by exact name
(`m08-windows-exact`). The job that runs them records, per step, the step's name, the
command's real exit code and the command, one tab-separated line each:

    <step>\t<exit code>\t<command>

This tool turns that file into the lines tests/native/m02/m02-evidence.py parses: a
`### <target>` header, then `test <step> ... ok` for exit 0 and `test <step> ... FAILED` for
any other code, and, with --commands, one `exit N: <command>` line per step. A step the file
does not name is not written, so it reads as absent (never as passed). Blank lines and lines
starting with `#` are skipped.

It refuses (exit 2, nothing written): a target that is not a scenario target of the case
index, a step that is not one of its steps, a step named twice, a line without three fields,
an exit code that is not an integer, and a command that names a canary prefix or a private-key
armour line. It records commands as given: the job passes no secret on a command
line (AGENTS.md).

Usage (from the repository root, stdlib only, no build):
  python3 -I tests/native/m08/steps-to-log.py --target <scenario target> --steps <file.tsv> \\
      --out <tests.txt> [--commands <commands.txt>] [--case-index tests/native/m08/case-index.json]
  python3 -I tests/native/m08/steps-to-log.py --self-test
"""

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STEP = re.compile(r"^\S+$")
# Built by concatenation, as tests/native/m02/test_m02_evidence.py does, so no scanner meets the literal here.
CANARY = "HEIMDALL_" + "CANARY_"
ARMOUR = "PRIVATE " + "KEY-----"
FORBIDDEN = (CANARY, ARMOUR)


class StepsError(Exception):
    pass


def scenario_steps(index_path, target):
    index = json.loads(Path(index_path).read_text(encoding="utf-8"))
    scen = (index.get("scenario_targets") or {}).get(target)
    if scen is None:
        raise StepsError(f"{target} is not a scenario target of {index_path}")
    return set((scen.get("steps") or {}).keys())


def parse_steps(text, known):
    """[(step, code, command)] in file order; StepsError on any refused line."""
    out, seen = [], set()
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3 or not parts[2].strip():
            raise StepsError(f"line {n}: needs <step>, <exit code> and <command>, tab-separated")
        step, code, command = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if not STEP.match(step) or step not in known:
            raise StepsError(f"line {n}: {step!r} is not a step of the scenario")
        if step in seen:
            raise StepsError(f"line {n}: {step} is named twice")
        if not re.fullmatch(r"-?\d+", code):
            raise StepsError(f"line {n}: exit code {code!r} is not an integer")
        if any(f in command for f in FORBIDDEN):
            raise StepsError(f"line {n}: the command names a canary or key armour; nothing is written")
        seen.add(step)
        out.append((step, int(code), command))
    return out


def render(target, steps):
    tests = [f"### {target}"] + [f"test {s} ... {'ok' if c == 0 else 'FAILED'}" for s, c, _ in steps]
    commands = [f"exit {c}: {cmd}" for _, c, cmd in steps]
    return "\n".join(tests) + "\n", ("\n".join(commands) + "\n") if commands else ""


def run(args):
    known = scenario_steps(args.case_index, args.target)
    steps = parse_steps(Path(args.steps).read_text(encoding="utf-8"), known)
    tests, commands = render(args.target, steps)
    Path(args.out).write_text(tests, encoding="utf-8")
    if args.commands:
        Path(args.commands).write_text(commands, encoding="utf-8")
    missing = sorted(known - {s for s, _, _ in steps})
    print(f"{args.target}: {len(steps)} step(s) written, {sum(1 for _, c, _ in steps if c)} failed, "
          f"{len(missing)} not named (absent)")
    return 0


def self_test():
    ok = True

    def expect(name, cond):
        nonlocal ok
        print(("ok   " if cond else "FAIL ") + name)
        ok = ok and cond

    known = {"a", "b", "c"}
    steps = parse_steps("# header\n\na\t0\tcmd one\nb\t3\tcmd two\n", known)
    tests, commands = render("t-x", steps)
    expect("steps_to_log_writes_ok_for_0_and_failed_otherwise",
           tests == "### t-x\ntest a ... ok\ntest b ... FAILED\n" and commands == "exit 0: cmd one\nexit 3: cmd two\n")
    expect("steps_to_log_leaves_an_unnamed_step_absent", "test c" not in tests)

    def refused(text):
        try:
            parse_steps(text, known)
        except StepsError:
            return True
        return False

    expect("steps_to_log_refuses_an_unknown_step", refused("z\t0\tcmd\n"))
    expect("steps_to_log_refuses_a_step_named_twice", refused("a\t0\tcmd\na\t1\tcmd\n"))
    expect("steps_to_log_refuses_a_line_without_three_fields", refused("a\t0\n") and refused("a 0 cmd\n"))
    expect("steps_to_log_refuses_a_non_integer_exit", refused("a\tok\tcmd\n"))
    expect("steps_to_log_refuses_a_canary_or_key_armour", refused(f"a\t0\techo {CANARY}X\n")
           and refused(f"a\t0\techo -----BEGIN OPENSSH {ARMOUR}\n"))
    with tempfile.TemporaryDirectory() as d:
        idx = Path(d) / "index.json"
        idx.write_text(json.dumps({"scenario_targets": {"t-x": {"steps": {"a": "", "b": ""}}}}), encoding="utf-8")
        try:
            scenario_steps(idx, "t-y")
            unknown_target_refused = False
        except StepsError:
            unknown_target_refused = True
        expect("steps_to_log_refuses_a_target_that_is_not_a_scenario", unknown_target_refused)
        real = HERE / "case-index.json"
        names = scenario_steps(real, "m08-windows-exact") if real.is_file() else set()
        expect("steps_to_log_reads_the_committed_index_scenarios",
               bool(names) and all(STEP.match(n) for n in names))
    return 0 if ok else 1


def main(argv):
    if "--self-test" in argv:
        return self_test()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", required=True)
    ap.add_argument("--steps", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--commands")
    ap.add_argument("--case-index", default=str(HERE / "case-index.json"))
    args = ap.parse_args(argv)
    try:
        return run(args)
    except (StepsError, OSError, json.JSONDecodeError) as e:
        print(f"steps-to-log: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
