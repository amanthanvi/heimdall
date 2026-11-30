#!/usr/bin/env python3
"""The defaults audit's observer (M08 A33, tests/native/m08/a33/README.md).

Usage (inside the observer container only; defaults-audit.sh starts it):
  auditor.py --out DIR --stop FILE [--interval S] [--max-seconds N]
  auditor.py --self-test

It runs as root in its own container that joins the product container's network and process
namespaces (`--network container:<id> --pid container:<id>`), with every capability dropped
except NET_RAW (the packet capture), SYS_PTRACE (the product processes' executables, memory maps
and open sockets, which the runtime's non-dumpable flag hides even from root) and
DAC_READ_SEARCH (listing /proc/<pid>/fd of the account's processes, which is closed to a root
without it, so every socket can be tied to the process holding it). It reads only /proc, never
writes into the product container and never signals a process.

It writes, in the new directory DIR:
  ready           once the capture socket is open and the first sample is taken
  packets.jsonl   every packet on every interface of the namespace: time, interface, direction,
                  protocol, addresses and ports, length (headers only; no payload is kept)
  capture.pcap    the same packets, each cut at the end of its transport header
  ifaces.jsonl    the interfaces and their flags (up or down), then the kernel's per-interface
                  packet counters (/proc/net/dev) whenever they change
  sockets.jsonl   every TCP, UDP and raw socket of the namespace when first seen, with the
                  processes holding it (PID, executable, user)
  unix.jsonl      every listening Unix socket with a path, and its holders
  procs.jsonl     every process when first seen (PID, parent, user, name, executable, start
                  time); an `exec` event when a Heimdall process becomes another program; and for
                  each Heimdall process the files it maps (and which of them it maps executable),
                  again whenever the set grows
  status.json     at the end: packet and kernel-drop counts, samples, errors
  done            written last
It stops one second after FILE exists, or after --max-seconds (status.json says which).
"""

import argparse
import json
import os
import re
import select
import socket
import struct
import sys
import time

sys.dont_write_bytecode = True
ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_STATISTICS = 6
PKTTYPE = {0: "host", 1: "broadcast", 2: "multicast", 3: "otherhost", 4: "outgoing"}
TCP_STATE = {1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2", 6: "TIME_WAIT",
             7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV"}
NET_TABLES = ("tcp", "tcp6", "udp", "udp6", "udplite", "udplite6", "raw", "raw6")
HEIMDALL_NAMES = ("heimdall", "heimdall.previous")


# --------------------------------------------------------------------------- parsing (pure)


def ip4(b):
    return socket.inet_ntop(socket.AF_INET, bytes(b))


def ip6(b):
    return socket.inet_ntop(socket.AF_INET6, bytes(b))


def parse_frame(data, hatype):
    """A packet's header facts and the length of its headers (the pcap record is cut there)."""
    out = {"eth": None, "l4": None, "src": None, "dst": None, "sport": None, "dport": None}
    if hatype not in (1, 772) or len(data) < 14:
        return out, min(len(data), 64)
    p = 12
    eth = struct.unpack("!H", data[p:p + 2])[0]
    p += 2
    while eth in (0x8100, 0x88A8) and len(data) >= p + 4:
        eth = struct.unpack("!H", data[p + 2:p + 4])[0]
        p += 4
    out["eth"] = f"0x{eth:04x}"
    l3 = data[p:]
    if eth == 0x0800 and len(l3) >= 20:
        ihl = (l3[0] & 0x0F) * 4
        proto = l3[9]
        out.update(src=ip4(l3[12:16]), dst=ip4(l3[16:20]))
        return _l4(out, proto, l3[ihl:], p + ihl)
    if eth == 0x86DD and len(l3) >= 40:
        nh, q = l3[6], 40
        out.update(src=ip6(l3[8:24]), dst=ip6(l3[24:40]))
        while nh in (0, 43, 60) and len(l3) >= q + 2:
            nh, q = l3[q], q + (l3[q + 1] + 1) * 8
        if nh == 44 and len(l3) >= q + 8:
            nh, q = l3[q], q + 8
        return _l4(out, nh, l3[q:], p + q)
    if eth == 0x0806 and len(l3) >= 28:
        out.update(l4="arp", src=ip4(l3[14:18]), dst=ip4(l3[24:28]))
        return out, p + 28
    return out, min(len(data), p + 40)


def _l4(out, proto, l4, at):
    if proto == 6 and len(l4) >= 20:
        out.update(l4="tcp", sport=struct.unpack("!H", l4[0:2])[0], dport=struct.unpack("!H", l4[2:4])[0])
        return out, at + max(20, (l4[12] >> 4) * 4)
    if proto == 17 and len(l4) >= 8:
        out.update(l4="udp", sport=struct.unpack("!H", l4[0:2])[0], dport=struct.unpack("!H", l4[2:4])[0])
        return out, at + 8
    if proto in (1, 58) and len(l4) >= 4:
        out.update(l4="icmp" if proto == 1 else "icmpv6", sport=l4[0], dport=l4[1])
        return out, at + 8
    out["l4"] = f"proto {proto}"
    return out, at + min(len(l4), 8)


def parse_addr(hexaddr):
    """('127.0.0.1', 22) from /proc/net/tcp's `0100007F:0016` (IPv4 and IPv6 forms)."""
    a, p = hexaddr.split(":")
    raw = bytes.fromhex(a)
    words = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return (ip4(words) if len(words) == 4 else ip6(words)), int(p, 16)


def parse_net_table(proto, text):
    """[{proto, local, lport, remote, rport, state, uid, inode}] of one /proc/net table."""
    rows = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        try:
            (la, lp), (ra, rp) = parse_addr(f[1]), parse_addr(f[2])
            st = int(f[3], 16)
            uid, inode = int(f[7]), int(f[9])
        except (ValueError, IndexError, OSError):
            continue
        state = TCP_STATE.get(st, str(st)) if proto.startswith("tcp") else (
            "UNCONNECTED" if st == 7 else ("CONNECTED" if st == 1 else str(st)))
        rows.append({"proto": proto, "local": la, "lport": lp, "remote": ra, "rport": rp, "state": state,
                     "uid": uid, "inode": inode})
    return rows


def parse_unix(text):
    """[{inode, path, listening}] of /proc/net/unix entries that have a path."""
    rows = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 7:
            continue
        try:
            flags, inode = int(f[3], 16), int(f[6])
        except ValueError:
            continue
        path = f[7] if len(f) > 7 else ""
        if path:
            rows.append({"inode": inode, "path": path, "listening": bool(flags & 0x10000)})
    return rows


def parse_dev(text):
    """{interface: (rx_packets, tx_packets)} from /proc/net/dev."""
    out = {}
    for line in text.splitlines()[2:]:
        name, sep, rest = line.partition(":")
        if not sep:
            continue
        f = rest.split()
        if len(f) >= 10:
            out[name.strip()] = (int(f[1]), int(f[9]))
    return out


def parse_stat(text):
    """(comm, ppid, start time in clock ticks) from /proc/<pid>/stat."""
    m = re.match(r"^\d+ \((.*)\) (.*)$", text.strip(), re.S)
    if not m:
        return None
    rest = m.group(2).split()
    return m.group(1), int(rest[1]), int(rest[19])


def map_paths(text):
    """The files a /proc/<pid>/maps text maps (absolute paths, deleted marked)."""
    return sorted(map_entries(text))


def map_entries(text):
    """{path: executable?} of the files a /proc/<pid>/maps text maps."""
    out = {}
    for line in text.splitlines():
        f = line.split(None, 5)
        if len(f) == 6 and f[5].startswith("/"):
            path = f[5].strip()
            out[path] = out.get(path, False) or "x" in f[1]
    return out


SIOCGIFFLAGS = 0x8913
IFF_UP = 0x1


def iface_flags(sock, names):
    """{interface: flags} through SIOCGIFFLAGS on the capture socket (no new socket)."""
    import fcntl
    out = {}
    for n in names:
        try:
            r = fcntl.ioctl(sock.fileno(), SIOCGIFFLAGS, struct.pack("16sH22x", n.encode()[:15], 0))
            out[n] = struct.unpack("16sH22x", r)[1]
        except OSError:
            out[n] = None
    return out


def pcap_header():
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def pcap_record(t, data, caplen):
    sec = int(t)
    usec = int((t - sec) * 1_000_000)
    cut = data[:caplen]
    return struct.pack("<IIII", sec, usec, len(cut), len(data)) + cut


# --------------------------------------------------------------------------- the observer


class Observer:
    def __init__(self, out, proc="/proc"):
        self.out, self.proc = out, proc
        self.me = os.getpid()
        self.files = {}
        self.seen_sockets, self.seen_unix, self.procs, self.maps = set(), set(), {}, {}
        self.last_dev = None
        self.errors = []
        self.samples = 0

    def w(self, name, obj):
        f = self.files.get(name)
        if f is None:
            fd = os.open(os.path.join(self.out, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            f = self.files[name] = os.fdopen(fd, "w", encoding="utf-8")
        f.write(json.dumps(obj, sort_keys=True) + "\n")

    def read(self, rel):
        with open(os.path.join(self.proc, rel), encoding="utf-8", errors="replace") as f:
            return f.read()

    def pids(self):
        return [int(n) for n in os.listdir(self.proc) if n.isdigit() and int(n) != self.me]

    def proc_info(self, pid):
        try:
            comm, ppid, start = parse_stat(self.read(f"{pid}/stat"))
            uid = int(re.search(r"^Uid:\s+(\d+)", self.read(f"{pid}/status"), re.M).group(1))
        except (OSError, TypeError, AttributeError, ValueError):
            return None
        try:
            exe = os.readlink(os.path.join(self.proc, str(pid), "exe"))
        except OSError as e:
            exe = f"<unreadable: {type(e).__name__}>"
        return {"pid": pid, "ppid": ppid, "uid": uid, "comm": comm, "exe": exe, "start": start}

    def exe(self, pid):
        try:
            return os.readlink(os.path.join(self.proc, str(pid), "exe"))
        except OSError:
            return None

    def holders(self, inodes):
        want = {f"socket:[{i}]": i for i in inodes if i}
        found = {i: [] for i in inodes}
        if not want:
            return found
        for pid in self.pids():
            d = os.path.join(self.proc, str(pid), "fd")
            try:
                names = os.listdir(d)
            except OSError:
                continue
            for n in names:
                try:
                    target = os.readlink(os.path.join(d, n))
                except OSError:
                    continue
                if target in want:
                    info = self.procs.get(pid) or self.proc_info(pid) or {"pid": pid}
                    found[want[target]].append({k: info.get(k) for k in ("pid", "exe", "comm", "uid")})
        return found

    def sample(self, now):
        self.samples += 1
        # Processes, and the maps of Heimdall processes.
        for pid in self.pids():
            info = self.procs.get(pid)
            if info is None:
                info = self.proc_info(pid)
                if info is None:
                    continue
                self.procs[pid] = info
                self.w("procs.jsonl", dict(info, t=now, event="seen"))
            if os.path.basename(info["exe"].replace(" (deleted)", "")) in HEIMDALL_NAMES:
                # A Heimdall process can become another program (connect hands its process to
                # ssh; a fork child runs Heimdall's image until its exec): the image is read
                # before and after the maps, which are kept only while it is still Heimdall's.
                exe_now = self.exe(pid)
                if exe_now is not None and exe_now.replace(" (deleted)", "") != info["exe"].replace(" (deleted)", ""):
                    info = self.procs[pid] = dict(info, exe=exe_now)
                    self.w("procs.jsonl", {"t": now, "event": "exec", "pid": pid, "exe": exe_now})
                    if os.path.basename(exe_now.replace(" (deleted)", "")) not in HEIMDALL_NAMES:
                        continue
                try:
                    entries = map_entries(self.read(f"{pid}/maps"))
                    paths = set(entries)
                    after = self.exe(pid)
                    if after is None or after.replace(" (deleted)", "") != info["exe"].replace(" (deleted)", ""):
                        continue  # it changed image while its maps were read; the next sample sees it
                except OSError as e:
                    if (pid, "maps-error") not in self.maps:
                        self.maps[(pid, "maps-error")] = True
                        self.w("procs.jsonl", {"t": now, "event": "maps unreadable", "pid": pid, "why": type(e).__name__})
                    continue
                had = self.maps.get(pid, set())
                if not paths <= had:
                    self.maps[pid] = had | paths
                    self.w("procs.jsonl", {"t": now, "event": "maps", "pid": pid, "exe": info["exe"],
                                           "mapped": sorted(paths), "exec": sorted(p for p, x in entries.items() if x)})
        # Sockets of the namespace.
        rows = []
        for t in NET_TABLES:
            try:
                rows += parse_net_table(t, self.read(f"net/{t}"))
            except OSError:
                continue
        new = [r for r in rows if (r["proto"], r["local"], r["lport"], r["remote"], r["rport"], r["state"], r["inode"])
               not in self.seen_sockets]
        if new:
            held = self.holders([r["inode"] for r in new])
            for r in new:
                self.seen_sockets.add((r["proto"], r["local"], r["lport"], r["remote"], r["rport"], r["state"], r["inode"]))
                self.w("sockets.jsonl", dict(r, t=now, holders=held.get(r["inode"], [])))
        try:
            unix = [u for u in parse_unix(self.read("net/unix")) if u["listening"]]
        except OSError:
            unix = []
        newu = [u for u in unix if (u["inode"], u["path"]) not in self.seen_unix]
        if newu:
            held = self.holders([u["inode"] for u in newu])
            for u in newu:
                self.seen_unix.add((u["inode"], u["path"]))
                self.w("unix.jsonl", dict(u, t=now, holders=held.get(u["inode"], [])))
        try:
            dev = parse_dev(self.read("net/dev"))
        except OSError:
            dev = None
        if dev is not None and dev != self.last_dev:
            self.last_dev = dev
            self.w("ifaces.jsonl", {"t": now, "counters": {k: {"rx_packets": v[0], "tx_packets": v[1]} for k, v in dev.items()}})

    def close(self):
        for f in self.files.values():
            f.close()


def run(a):
    os.mkdir(a.out, 0o700)
    ob = Observer(a.out)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.setblocking(False)
    names = {i: n for i, n in socket.if_nameindex()}
    fd = os.open(os.path.join(a.out, "capture.pcap"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    pcap = os.fdopen(fd, "wb")
    pcap.write(pcap_header())
    started = time.time()
    ob.w("ifaces.jsonl", {"t": started, "interfaces": sorted(names.values()),
                          "flags": iface_flags(s, sorted(names.values()))})
    ob.sample(started)
    ready = os.open(os.path.join(a.out, "ready"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(ready, f"{started}\n".encode())
    os.close(ready)
    packets, drops, kernel_packets = 0, 0, 0
    last_sample, stop_at, why = 0.0, None, "stop file"
    while True:
        r, _, _ = select.select([s], [], [], 0.02)
        if r:
            for _ in range(256):
                try:
                    data, addr = s.recvfrom(65535)
                except BlockingIOError:
                    break
                now = time.time()
                info, caplen = parse_frame(data, addr[3])
                packets += 1
                ob.w("packets.jsonl", dict(info, t=now, iface=addr[0], dir=PKTTYPE.get(addr[2], str(addr[2])),
                                           len=len(data)))
                pcap.write(pcap_record(now, data, caplen))
        now = time.time()
        if now - last_sample >= a.interval:
            ob.sample(now)
            last_sample = now
            st = s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
            k, d = struct.unpack("II", st)
            kernel_packets += k
            drops += d
            if stop_at is None and os.path.exists(a.stop):
                stop_at = now + 1.0
        if stop_at is not None and now >= stop_at:
            break
        if now - started > a.max_seconds:
            why = "max seconds"
            break
    ob.sample(time.time())
    st = s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
    k, d = struct.unpack("II", st)
    kernel_packets += k
    drops += d
    pcap.close()
    ob.close()
    status = {"started": started, "finished": time.time(), "stopped_by": why, "packets": packets,
              "kernel_packets": kernel_packets, "kernel_drops": drops, "samples": ob.samples,
              "processes_seen": len(ob.procs), "errors": ob.errors, "interfaces": sorted(names.values()),
              "interface_flags_at_end": iface_flags(s, sorted(names.values())), "capabilities": caps_line()}
    with open(os.path.join(a.out, "status.json"), "w", encoding="utf-8") as f:
        json.dump(status, f, indent=1, sort_keys=True)
    with open(os.path.join(a.out, "done"), "w", encoding="utf-8") as f:
        f.write(f"{time.time()}\n")
    return 0


def caps_line():
    try:
        with open("/proc/self/status", encoding="ascii") as f:
            return {ln.split(":")[0]: ln.split(":")[1].strip() for ln in f if ln.startswith("Cap")}
    except OSError:
        return {}


# --------------------------------------------------------------------------- self-test (no socket)


def self_test():
    import tempfile
    ok = []

    def check(name, cond):
        ok.append(bool(cond))
        print(("ok   " if cond else "FAIL ") + name)

    eth = b"\x00" * 12 + b"\x08\x00"
    ip = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]) + bytes([10, 0, 0, 2]) + bytes([192, 0, 2, 1])
    tcp = struct.pack("!HHIIBBHHH", 40000, 443, 0, 0, 0x50, 0x02, 0, 0, 0)
    info, caplen = parse_frame(eth + ip + tcp + b"payload", 1)
    check("auditor: an IPv4 TCP frame parses (addresses, ports) and is cut after its TCP header",
          info["src"] == "10.0.0.2" and info["dst"] == "192.0.2.1" and info["dport"] == 443 and caplen == 14 + 20 + 20)
    ip6h = bytes([0x60, 0, 0, 0, 0, 8, 17, 64]) + socket.inet_pton(socket.AF_INET6, "fe80::1") + \
        socket.inet_pton(socket.AF_INET6, "ff02::fb")
    udp = struct.pack("!HHHH", 5353, 5353, 8, 0)
    info, caplen = parse_frame(b"\x00" * 12 + b"\x86\xdd" + ip6h + udp, 1)
    check("auditor: an IPv6 UDP frame parses", info["dst"] == "ff02::fb" and info["l4"] == "udp" and caplen == 14 + 40 + 8)
    tcp_text = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1\n"
                "   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4343 1\n")
    rows = parse_net_table("tcp", tcp_text)
    check("auditor: /proc/net/tcp rows parse (127.0.0.1:8080 LISTEN uid 1000; 0.0.0.0:80)",
          rows[0]["local"] == "127.0.0.1" and rows[0]["lport"] == 8080 and rows[0]["state"] == "LISTEN" and
          rows[0]["uid"] == 1000 and rows[1]["local"] == "0.0.0.0" and rows[1]["lport"] == 80)
    v6 = parse_net_table("tcp6", "h\n   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A "
                                 "00000000:00000000 00:00000000 00000000  1000 0 77 1\n")
    check("auditor: /proc/net/tcp6 rows parse (::1)", v6 and v6[0]["local"] == "::1" and v6[0]["lport"] == 22)
    dev = parse_dev("Inter-|   Receive\n face |bytes    packets\n"
                    "    lo: 100 2 0 0 0 0 0 0 100 2 0 0 0 0 0 0\n  eth0: 0 0 0 0 0 0 0 0 70 1 0 0 0 0 0 0\n")
    check("auditor: /proc/net/dev counters parse", dev == {"lo": (2, 2), "eth0": (0, 1)})
    check("auditor: maps say which files are mapped executable",
          map_entries("1-2 r-xp 0 08:02 1 /usr/lib/x/libc.so.6\n3-4 rw-s 0 00:2a 9 /home/a/.local/state/heimdall/state.db-shm\n"
                      "5-6 r--p 0 08:02 1 /usr/lib/x/libc.so.6\n")
          == {"/usr/lib/x/libc.so.6": True, "/home/a/.local/state/heimdall/state.db-shm": False})
    check("auditor: maps keep file-backed mappings only",
          map_paths("00400000-00452000 r-xp 00000000 08:02 173521 /home/a/.local/bin/heimdall\n"
                    "7f00-7f01 rw-p 00000000 00:00 0 \n7f02-7f03 r--p 0 08:02 1 /usr/lib/x/libc.so.6\n")
          == ["/home/a/.local/bin/heimdall", "/usr/lib/x/libc.so.6"])
    check("auditor: /proc/<pid>/stat parses a name with spaces and parentheses",
          parse_stat("42 (a (b) c) S 7 42 42 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0") == ("a (b) c", 7, 12345))
    with tempfile.TemporaryDirectory() as d:
        proc = os.path.join(d, "proc")
        os.makedirs(os.path.join(proc, "100", "fd"))
        os.makedirs(os.path.join(proc, "net"))
        with open(os.path.join(proc, "100", "stat"), "w") as f:
            f.write("100 (heimdall) S 1 100 100 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555 0 0")
        with open(os.path.join(proc, "100", "status"), "w") as f:
            f.write("Name:\theimdall\nUid:\t1000\t1000\t1000\t1000\n")
        with open(os.path.join(proc, "100", "maps"), "w") as f:
            f.write("1-2 r-xp 0 0:0 1 /home/a/.local/bin/heimdall\n3-4 r-xp 0 0:0 2 /home/a/.config/heimdall/plugins/x.so\n")
        os.symlink("/home/a/.local/bin/heimdall", os.path.join(proc, "100", "exe"))
        os.symlink("socket:[4242]", os.path.join(proc, "100", "fd", "3"))
        with open(os.path.join(proc, "net", "tcp"), "w") as f:
            f.write(tcp_text)
        with open(os.path.join(proc, "net", "unix"), "w") as f:
            f.write("Num RefCount Protocol Flags Type St Inode Path\n"
                    "0000: 00000002 00000000 00010000 0001 01 9090 /home/a/.local/state/heimdall/run/control.sock\n")
        with open(os.path.join(proc, "net", "dev"), "w") as f:
            f.write("a\nb\n    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n")
        out = os.path.join(d, "out")
        os.mkdir(out)
        ob = Observer(out, proc=proc)
        ob.sample(1.0)
        ob.close()
        socks = [json.loads(x) for x in open(os.path.join(out, "sockets.jsonl"))]
        procs = [json.loads(x) for x in open(os.path.join(out, "procs.jsonl"))]
        unix = [json.loads(x) for x in open(os.path.join(out, "unix.jsonl"))]
        listen = [s for s in socks if s["lport"] == 8080][0]
        check("auditor: a listening socket is attributed to the process holding it (inode to PID to executable)",
              listen["holders"] and listen["holders"][0]["exe"] == "/home/a/.local/bin/heimdall")
        check("auditor: a Heimdall process's mapped files are recorded (a plug-in mapping shows)",
              any(p.get("event") == "maps" and "/home/a/.config/heimdall/plugins/x.so" in p["mapped"] for p in procs))
        check("auditor: a listening Unix socket with a path is recorded", unix and unix[0]["path"].endswith("control.sock"))
        os.remove(os.path.join(proc, "100", "exe"))
        os.symlink("/usr/bin/ssh", os.path.join(proc, "100", "exe"))
        with open(os.path.join(proc, "100", "maps"), "w") as f:
            f.write("1-2 r-xp 0 0:0 1 /usr/bin/ssh\n3-4 r-xp 0 0:0 2 /usr/lib/x/libcrypto.so.3\n")
        out2 = os.path.join(d, "out2")
        os.mkdir(out2)
        ob2 = Observer(out2, proc=proc)
        ob2.procs, ob2.maps = ob.procs, ob.maps
        ob2.sample(2.0)
        ob2.close()
        later = [json.loads(x) for x in open(os.path.join(out2, "procs.jsonl"))]
        check("auditor: a Heimdall process that becomes ssh is recorded as an exec, and ssh's maps are not Heimdall's",
              any(p.get("event") == "exec" and p["exe"] == "/usr/bin/ssh" for p in later) and
              not any(p.get("event") == "maps" for p in later))
        hdr = pcap_header()
        rec = pcap_record(1.5, b"x" * 100, 54)
        check("auditor: the pcap header is the classic format and a record is cut at its caplen",
              hdr[:4] == b"\xd4\xc3\xb2\xa1" and struct.unpack("<IIII", rec[:16])[2:] == (54, 100) and len(rec) == 16 + 54)
    passed = sum(ok)
    print(f"auditor-selftest: {passed} passed, {len(ok) - passed} failed")
    return 0 if all(ok) else 1


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    ap = argparse.ArgumentParser(prog="auditor.py")
    ap.add_argument("--out", required=True)
    ap.add_argument("--stop", required=True)
    ap.add_argument("--interval", type=float, default=0.1)
    ap.add_argument("--max-seconds", type=float, default=3600)
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    if not os.path.exists("/.dockerenv") and not os.path.exists("/run/.containerenv"):
        print("auditor: refused: it runs only in the observer container", file=sys.stderr)
        return 2
    return run(a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
