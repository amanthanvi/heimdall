#!/usr/bin/env python3
"""A delaying ssh-agent proxy for the benchmark's background work (W2-3; spec section 15.1
"responsive key handling under background operations"). Standard library only.

Usage: agent-delay.py LISTEN_SOCKET UPSTREAM_SOCKET DELAY_MS ALLOWED_DIR [REQUEST_LOG]
       agent-delay.py --bus LISTEN_SOCKET UPSTREAM_SOCKET DELAY_MS ALLOWED_DIR REQUEST_LOG
       agent-delay.py self-test

Listens on LISTEN_SOCKET (mode 0600) and relays every connection to the real agent at
UPSTREAM_SOCKET, holding each request DELAY_MS milliseconds before forwarding it. The answer is
the real agent's, unchanged: the provider is slow, not different. With DELAY_MS 0 it is a plain
request-logging relay: bench-world.sh puts every adopted agent behind one (review M09 RC-02), so
the idle-polling counter covers them all. Runs as the benchmark's own unprivileged account,
inside the container, until killed.

It refuses to start (exit 2) unless UPSTREAM_SOCKET, every link resolved, is a socket owned by
the calling account inside ALLOWED_DIR (the run's scratch directory), so it never relays to an
agent the run did not create (review M08-W2-R06).
With REQUEST_LOG, every connection it accepts and every request message a client sends (the
agent protocol's length-prefixed frames, counted by their type byte) is appended there as one
line, "<unix time> conn" or "<unix time> req <type>": the benchmark's idle-polling counter
(spec section 15.1 "no unrequested active credential/network probe").

With --bus the upstream is the fixture's session bus. Delay each client authentication line
and each D-Bus message. Log only connections and complete method calls ("<unix time> bus-request").
"""
import os
import socket
import stat
import sys
import tempfile
import threading
import time


def peer_of(sock):
    """(pid, uid) of the process at the other end of a connected Unix socket, where the
    platform reports it (Linux SO_PEERCRED; macOS LOCAL_PEERPID, pid only); else None."""
    import struct
    peercred = getattr(socket, "SO_PEERCRED", None)
    if peercred is not None:
        pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, peercred, struct.calcsize("3i")))
        return pid, uid
    if sys.platform == "darwin":
        (pid,) = struct.unpack("i", sock.getsockopt(0, 2, 4))  # SOL_LOCAL, LOCAL_PEERPID
        return pid, None
    return None


class Upstream:
    """The upstream as checked at start-up (review M08-W2-RC07). Every connection goes to the
    resolved path that was checked, never back through a link. It is refused unless the file
    there is still a socket of this account with the same device and inode, and unless the
    process at the other end is the one that answered at start-up (its pid, and on Linux its
    uid). The peer check is what catches a socket unlinked and bound again at the same path:
    Linux reuses the inode number, and even the change time can match (seen on the devbox)."""

    def __init__(self, path):
        self.real = os.path.realpath(path)
        st = os.lstat(self.real)
        self.ident = (st.st_dev, st.st_ino)
        self.peer = None
        probe = self._connect()
        try:
            self.peer = peer_of(probe)
        finally:
            probe.close()
        if self.peer is not None and self.peer[1] is not None and self.peer[1] != os.getuid():
            raise OSError("the upstream peer does not run as this account")

    def _connect(self):
        st = os.lstat(self.real)
        if not stat.S_ISSOCK(st.st_mode) or (st.st_dev, st.st_ino) != self.ident or st.st_uid != os.getuid():
            raise OSError("the upstream socket is not the one checked at start-up")
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            up.connect(self.real)
        except OSError:
            up.close()
            raise
        return up

    def open(self):
        up = self._connect()
        try:
            if self.peer is not None and peer_of(up) != self.peer:
                raise OSError("the process at the upstream is not the one checked at start-up")
        except OSError:
            up.close()
            raise
        return up


class RequestLog:
    """Appends one line per accepted connection and per request frame (see the module text)."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def note(self, what):
        if self.path is None:
            return
        with self.lock, open(self.path, "a", encoding="ascii") as fh:
            fh.write(f"{time.time():.3f} {what}\n")


class Frames:
    """Splits a client's byte stream into agent protocol frames (4-byte length, then the
    message, whose first byte is its type) and reports each frame's type once complete."""

    def __init__(self):
        self.buf = b""

    def feed(self, data):
        self.buf += data
        types = []
        while len(self.buf) >= 4:
            n = int.from_bytes(self.buf[:4], "big")
            if len(self.buf) < 4 + n:
                break
            types.append(self.buf[4] if n else None)
            self.buf = self.buf[4 + n:]
        return types


class BusFrames:
    """Separate the D-Bus authentication dialogue and binary messages across socket reads."""

    def __init__(self):
        self.buf = b""
        self.auth = True

    def feed(self, data):
        self.buf += data
        while self.buf:
            if self.auth:
                end = self.buf.find(b"\r\n")
                if end < 0:
                    return
                size = end + 2
                self.auth = self.buf[:end].lstrip(b"\0") != b"BEGIN"
                request = False
            else:
                if len(self.buf) < 16:
                    return
                # D-Bus fixed header: byte order, type, flags, version, body length,
                # serial, header fields length. The body starts on an 8-byte boundary.
                order = "little" if self.buf[:1] == b"l" else "big"
                fields = int.from_bytes(self.buf[12:16], order)
                size = 16 + ((fields + 7) & ~7) + int.from_bytes(self.buf[4:8], order)
                if len(self.buf) < size:
                    return
                request = self.buf[1] == 1  # METHOD_CALL
            frame, self.buf = self.buf[:size], self.buf[size:]
            yield frame, request


def relay(client, upstream, delay, log=None, bus=False):
    log = log or RequestLog(None)
    log.note("conn")
    frames = BusFrames() if bus else Frames()
    try:
        up = upstream.open()
    except OSError:
        client.close()
        return

    def back():
        try:
            while True:
                data = up.recv(65536)
                if not data:
                    break
                client.sendall(data)
        except OSError:
            pass
        finally:
            client.close()

    threading.Thread(target=back, daemon=True).start()
    try:
        while True:
            data = client.recv(65536)
            if not data:
                break
            if bus:
                for message, request in frames.feed(data):
                    if request:
                        log.note("bus-request")
                    time.sleep(delay)
                    up.sendall(message)
                continue
            for kind in frames.feed(data):
                log.note(f"req {kind}")
            time.sleep(delay)
            up.sendall(data)
    except OSError:
        pass
    finally:
        up.close()


def upstream_refusal(upstream, allowed_dir):
    """None when the upstream may be used, else the reason it may not."""
    real = os.path.realpath(upstream)
    root = os.path.realpath(allowed_dir)
    if not real.startswith(root.rstrip(os.sep) + os.sep):
        return "the upstream is not inside the allowed directory"
    try:
        st = os.stat(real)
    except OSError:
        return "the upstream does not exist"
    if not stat.S_ISSOCK(st.st_mode):
        return "the upstream is not a socket"
    if st.st_uid != os.getuid():
        return "the upstream is not owned by this account"
    return None


def self_test():
    bad = []
    # Keep the socket paths below macOS's limit even with a worktree-local TMPDIR.
    with tempfile.TemporaryDirectory(prefix="") as a, tempfile.TemporaryDirectory(prefix="") as b:
        socks = []
        for d in (a, b):
            sk = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sk.bind(os.path.join(d, "a"))
            socks.append(sk)
        with open(os.path.join(a, "plain"), "w") as fh:
            fh.write("x")
        os.symlink(os.path.join(b, "a"), os.path.join(a, "link.sock"))
        os.makedirs(a + "-sibling", exist_ok=True)
        try:
            cases = [
                ("this run's socket is accepted", os.path.join(a, "a"), True),
                ("another directory's socket is refused", os.path.join(b, "a"), False),
                ("a link inside to a socket outside is refused", os.path.join(a, "link.sock"), False),
                ("a path climbing out is refused", os.path.join(a, "..", os.path.basename(b), "a"), False),
                ("a regular file is refused", os.path.join(a, "plain"), False),
                ("a missing path is refused", os.path.join(a, "none.sock"), False),
                ("a sibling sharing the prefix is refused", os.path.join(a + "-sibling", "a"), False),
            ]
            for name, path, ok in cases:
                if (upstream_refusal(path, a) is None) != ok:
                    bad.append(name)
            # RC07: a link checked at start-up and swapped afterwards is not followed: the
            # connection goes to the socket that was checked.
            for sk in socks:
                sk.listen(8)
                sk.setblocking(False)
            inner = os.path.join(a, "inner.sock")
            os.symlink(os.path.join(a, "a"), inner)
            if upstream_refusal(inner, a) is not None:
                bad.append("a link inside to this run's socket is accepted")
            checked = Upstream(inner)
            os.unlink(inner)
            os.symlink(os.path.join(b, "a"), inner)
            conn = checked.open()
            got = []
            for d, sk in zip((a, b), socks):
                try:
                    c, _ = sk.accept()
                    got.append(d)
                    c.close()
                except BlockingIOError:
                    pass
            conn.close()
            if got != [a]:
                bad.append("after the link is swapped, the connection still goes to the checked socket")
            # RC07: the checked socket replaced by another process's socket at the same path
            # is refused at connect time.
            import subprocess
            socks[0].close()
            os.unlink(os.path.join(a, "a"))
            child = subprocess.Popen([sys.executable, "-I", "-c",
                                      "import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); "
                                      "s.listen(4); print('ready', flush=True); time.sleep(30)",
                                      os.path.join(a, "a")], stdout=subprocess.PIPE, text=True)
            try:
                child.stdout.readline()
                try:
                    checked.open().close()
                    bad.append("a replaced upstream socket is refused at connect time")
                except OSError:
                    pass
            finally:
                child.kill()
                child.wait()
                child.stdout.close()
            socks[0] = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        finally:
            os.rmdir(a + "-sibling")
            for sk in socks:
                sk.close()
    for name in bad:
        print(f"FAIL {name}")
    # The idle-polling counter: frames split across reads are counted once each, by type, and
    # a partial frame is not counted until it is complete.
    fr = Frames()
    one = (1).to_bytes(4, "big") + bytes([11])  # SSH2_AGENTC_REQUEST_IDENTITIES
    two = (5).to_bytes(4, "big") + bytes([13, 0, 0, 0, 0])  # a SIGN_REQUEST-typed frame
    seen = fr.feed(one + two[:3]) + fr.feed(two[3:])
    if seen != [11, 13] or fr.buf != b"" or fr.feed(two[:6]) != []:
        bad.append("request frames are counted once each, by type, across reads")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "requests")
        log = RequestLog(path)
        log.note("conn")
        log.note("req 11")
        with open(path, encoding="ascii") as fh:
            lines = [line.split(" ", 1)[1].strip() for line in fh]
        if lines != ["conn", "req 11"]:
            bad.append("the request log holds one line per connection and per request")
    # A split auth line, a split call with a padded header, a signal and a big-endian call.
    bus = BusFrames()
    auth = b"\0AUTH EXTERNAL\r\nBEGIN\r\n"
    call = b"l\x01\0\x01" + (3).to_bytes(4, "little") + b"\x01\0\0\0" * 2 + bytes(8) + b"abc"
    signal = b"l\x04\0\x01" + bytes(12)
    other = b"B\x01\0\x01" + (1).to_bytes(4, "big") + bytes(8) + b"x"
    start = list(bus.feed(auth[:-1])) + list(bus.feed(auth[-1:] + call[:-1]))
    end = list(bus.feed(call[-1:] + signal + other))
    if (any(req for _, req in start) or end != [(call, True), (signal, False), (other, True)]
            or b"".join(frame for frame, _ in start) != auth):
        bad.append("D-Bus framing and method count")
    # Not covered here: a socket owned by another account (making one needs a second account).
    print(f"agent-delay self-test: {len(bad)} failed of 13")
    return 1 if bad else 0


def main():
    if sys.argv[1:] == ["self-test"]:
        return self_test()
    bus = sys.argv[1:2] == ["--bus"]
    args = sys.argv[2:] if bus else sys.argv[1:]
    if len(args) not in (4, 5) or (bus and len(args) != 5):
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    listen, upstream, delay, allowed = args[0], args[1], int(args[2]) / 1000, args[3]
    why = upstream_refusal(upstream, allowed)
    if why:
        print(f"agent-delay: refused: {why}", file=sys.stderr)
        return 2
    checked = Upstream(upstream)
    log = RequestLog(args[4] if len(args) == 5 else None)
    if os.path.exists(listen):
        os.unlink(listen)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    srv.bind(listen)
    os.umask(old)
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=relay, args=(c, checked, delay, log, bus), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
