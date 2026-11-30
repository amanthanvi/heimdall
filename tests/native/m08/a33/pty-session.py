#!/usr/bin/env python3
"""Run one interactive program on a fresh pseudo-terminal and type one line into it.

Usage: pty-session.py TRANSCRIPT TIMEOUT_S LINE_FILE SENTINEL -- PROGRAM [ARG]...

Once the program has printed something and gone quiet for half a second (the remote shell's
prompt), the line held in LINE_FILE is typed, followed by a newline. When SENTINEL appears in
the output after that, `exit` is typed. The line comes from a file, so nothing it holds is on any
command line. The whole terminal output (with the terminal's echo of what was typed) is written
to TRANSCRIPT, mode 0600; it is never printed. Exit status: the program's; 124 when it did not
exit within TIMEOUT_S seconds (it is then killed through its own PID, the forked child); 125 when
the sentinel never appeared; 128+N when a signal N ended it. Used by journey-hooks.sh for the
connect session of the defaults audit (tests/native/m08/a33/README.md).
"""

import os
import pty
import select
import signal
import sys
import time


def main(argv):
    if len(argv) < 7 or argv[5] != "--":
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    transcript, timeout, line_file, sentinel = argv[1], float(argv[2]), argv[3], argv[4].encode()
    with open(line_file, "rb") as f:
        line = f.read().strip(b"\r\n") + b"\n"
    program = argv[6:]
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp(program[0], program)
        finally:
            os._exit(127)
    out = bytearray()
    typed_at = None
    exited = False
    status = None
    last = time.monotonic()
    deadline = last + timeout
    while True:
        r, _, _ = select.select([fd], [], [], 0.05)
        now = time.monotonic()
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                out.extend(chunk)
                last = now
        if typed_at is None and out and now - last >= 0.5:
            os.write(fd, line)
            typed_at = len(out)
        if typed_at is not None and not exited and sentinel in out[typed_at:]:
            os.write(fd, b"exit\n")
            exited = True
        done, st = os.waitpid(pid, os.WNOHANG)
        if done:
            status = st
            while True:
                r, _, _ = select.select([fd], [], [], 0.1)
                if not r:
                    break
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out.extend(chunk)
            break
        if now > deadline:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            status = None
            break
    fdout = os.open(transcript, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fdout, "wb") as f:
        f.write(bytes(out))
    if status is None:
        return 124
    if not exited:
        return 125
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return os.WEXITSTATUS(status)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
