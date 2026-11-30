#!/usr/bin/env python3
"""M08 A33: the defaults audit's judgement (m08-plan section 7.3 `defaults_audit`; one check per
row of docs/security/privacy-defaults.md). defaults-audit.sh runs it on the host after its two
container runs; it reads their output and runs nothing.

Usage (from the repository root; standard library only):
  python3 -I tests/native/m08/a33/audit-analyze.py --out <defaults-audit out dir> --archive <archive>
      [--runs 1,2] [--repo <root>]

Inputs, per run directory <out>/run1 (no network) and <out>/run2 (an internal network):
  journey.log, journey.exit, journey/    the lifecycle journey's output and what it kept
                                          (journey.sh --keep: the account's home after the
                                          journey, the uninstall report, the stop and support
                                          bundle previews, the account's Unix sockets, the
                                          canary file, the fixture keys)
  auditor/                               the observer's capture, sockets, processes and maps
  window-start, journey.done             the observation window (the journey runs inside it)
  writable-before.txt, writable-after.txt, writable-new/   /tmp, /var/tmp, /dev/shm and /run,
                                          before and after, and a copy of each new file
  containers.jsonl, network.json (out)   the containers' and the network's settings
  account.txt, caps.txt, settle.txt      the account, the capabilities, the interface settle
The archive gives the executable's digest and the archive's files (a skill or helper copied out
of it is found by digest). The product's source gives the bundle formats it writes and the
library allow-list (tools/packaging/verify_artifact.py LINUX_ALLOWED).

Output: <out>/result.json and <out>/defaults-audit.log (redacted, mode 0600), and on stdout a
`### a33-defaults-audit` header and `test <step> ... ok|FAILED|skipped (...)` lines. A part of a
row this audit cannot check is listed under the row with its reason (result.json
`privacy_rows[].not_checked`, and the log), never passed silently. A hit names the file and the
needle, never a value. Exit code: 0 when no step failed; 1 when one did; 2 on a usage error, an
input it cannot use at all, or the leak guard.
"""

import argparse
import importlib.util
import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
NAME = "defaults-audit"
TARGET = "a33-defaults-audit"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = load("a33lib", HERE / "a33lib.py")

HEIMDALL_NAMES = ("heimdall", "heimdall.previous")
# The product's own directories under the account home (crates/runtime/src/paths.rs table:
# config, state, and the runtime and log directories inside state when XDG_RUNTIME_DIR is unset).
HEIMDALL_DIRS = (".config/heimdall", ".local/state/heimdall", ".local/share/heimdall", ".cache/heimdall")
OWNER_ONLY_SOURCE = "crates/runtime/src/paths.rs: 'Owner-only (Unix). Every directory is created 0700.'"
SYSTEM_PROGRAM_DIRS = ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/lib/", "/usr/libexec/", "/lib/")
SYSTEM_LIB_DIRS = ("/lib/", "/usr/lib/", "/lib64/", "/usr/lib64/")
# Directories where coding agents look for skills (a Heimdall skill installed for one would be
# here), relative to the account home.
AGENT_DIRS = (".claude", ".codex", ".agents", ".cursor", ".gemini", ".continue", ".config/opencode",
              ".config/claude", ".config/codex", ".aider", ".windsurf", ".github/copilot")
# The journey steps that must pass for the first journey to count as complete (one archive).
REQUIRED_STEPS = ("a31_old_archive_matches_the_external_index", "a31_install_from_the_archive_alone",
                  "fixture_sshd", "a31_setup_apply", "a31_login_after_install", "a31_connect_through_the_runtime",
                  "a33_runtime_view_recorded", "a33_fixture_session_through_the_alias", "a33_heimdall_run_session",
                  "a33_connect_session_with_keystrokes", "a33_support_bundle_preview_writes_nothing",
                  "a33_kept_for_the_scan")
SESSION_CANARIES = ("session_command", "session_output", "run_argv", "run_output", "connect_keystrokes",
                    "connect_output")
TRANSPORT_TABLES = ("transport_keys", "route_consents", "remote_clients", "remote_invitations",
                    "remote_client_endpoints")
LOG_ROTATION_BYTES = 8 << 20
IFF_UP = 0x1
# The fallback tunnel devices the kernel puts in every network namespace when their modules are
# loaded (down and unconfigured); used only when the observer could not read interface flags.
FALLBACK_DEVICES = {"tunl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "sit0", "ip6tnl0", "ip6gre0"}
OBSERVER_CAPS = {"NET_RAW", "SYS_PTRACE", "DAC_READ_SEARCH"}
LABEL_OK = [lambda label: True]
TELEMETRY_SETTING = re.compile(r"telemetry|analytics|usage[_-]?data|crash[_-]?report|metrics|phone[_-]?home",
                               re.I)


# --------------------------------------------------------------------------- small readers


def jsonl(path):
    """(rows, error) of a JSON-lines file; error is None when it was read whole."""
    rows = []
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [], type(e).__name__
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            return rows, f"line {n} is not JSON"
    return rows, None


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def read_float(path):
    t = read_text(path)
    try:
        return float(t) if t else None
    except ValueError:
        return None


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def parse_journey_log(path):
    """{step: ok|FAILED|skipped} from the journey's own step lines."""
    out = {}
    text = read_text(path) or ""
    for line in text.splitlines():
        m = re.match(r"^test (\S+) \.\.\. (ok|FAILED|skipped)\b", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def base(exe):
    return os.path.basename((exe or "").replace(" (deleted)", ""))


def is_heimdall(info):
    exe = info.get("exe") or ""
    if not exe.startswith("<"):
        return base(exe) in HEIMDALL_NAMES
    return (info.get("comm") or "").startswith("heimdall")


def addr(a):
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def is_loopback(a):
    ip = addr(a)
    return ip is not None and ip.is_loopback


def snake(text):
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def privacy_rows(repo):
    """[(row name, default text, source line)] of docs/security/privacy-defaults.md's table."""
    rel = "docs/security/privacy-defaults.md"
    try:
        lines = (Path(repo) / rel).read_text(encoding="utf-8").splitlines()
    except OSError as e:
        raise L.SetupError(f"{rel}: {type(e).__name__}") from None
    rows, in_table = [], False
    for n, line in enumerate(lines, 1):
        if re.match(r"^\|\s*\|\s*Default\s*\|", line):
            in_table = True
            continue
        if in_table:
            if re.match(r"^\|[-\s|]+\|$", line):
                continue
            m = re.match(r"^\|\s*(.+?)\s*\|\s*(.+?)\s*\|$", line)
            if not m:
                break
            rows.append((m.group(1), m.group(2), f"{rel}:{n}"))
    if not rows:
        raise L.SetupError(f"{rel}: the defaults table was not found")
    return rows


def bundle_markers(repo):
    """{bundle kind: (marker bytes, how it is matched, source)} from the product's own constants."""
    specs = (
        ("support bundle", "crates/support/src/bundle.rs", r'pub const FORMAT: &str = "([^"]+)";', "start"),
        ("support bundle inverse map", "crates/support/src/bundle.rs",
         r'pub const INVERSE_MAP_FORMAT: &str = "([^"]+)";', "quoted"),
        ("issuer recovery bundle", "crates/contract/src/issuer.rs",
         r'pub const RECOVERY_BUNDLE_SCHEMA: &str = "([^"]+)";', "quoted"),
        ("portable export bundle", "crates/contract/src/project.rs",
         r'pub const PORTABLE_BUNDLE_SCHEMA: &str = "([^"]+)";', "quoted"),
    )
    out = {}
    for kind, rel, pat, how in specs:
        try:
            text = (Path(repo) / rel).read_text(encoding="utf-8")
        except OSError as e:
            raise L.SetupError(f"{rel}: {type(e).__name__}") from None
        m = re.search(pat, text)
        if not m:
            raise L.SetupError(f"{rel}: the {kind} format constant was not found")
        line = text.count("\n", 0, m.start()) + 1
        out[kind] = (m.group(1).encode(), how, f"{rel}:{line}")
    return out


def bundle_hits(data, name, markers):
    found = []
    for kind, (marker, how, _src) in markers.items():
        if how == "start" and data.startswith(marker + b" "):
            found.append(kind)
        elif how == "quoted" and b'"' + marker + b'"' in data:
            found.append(kind)
    if name.endswith(".inverse-map.json") and "support bundle inverse map" not in found:
        found.append("support bundle inverse map (by its name)")
    return found


# --------------------------------------------------------------------------- one run


class Run:
    """Everything one container run left, read once; problems are inputs that are missing."""

    def __init__(self, n, d, label):
        self.n, self.d, self.label = n, Path(d), label
        self.problems = []
        self.keep = self.d / "journey"
        self.kept = (self.keep / "KEPT").is_file() and L.KEEP_FORMAT in (read_text(self.keep / "KEPT") or "")
        self.facts = L.read_facts(self.keep / "facts.txt")
        self.home = self.keep / "home"
        self.product_exit = read_text(self.d / "product.exit")
        self.observer_exit = read_text(self.d / "observer.exit")
        self.journey_exit = read_text(self.d / "journey.exit")
        self.steps = parse_journey_log(self.d / "journey.log")
        self.window = (read_float(self.d / "window-start"), read_float(self.d / "journey.done"))
        aud = self.d / "auditor"
        self.status = read_json(aud / "status.json")
        self.observer_done = (aud / "done").is_file()
        self.packets, e1 = jsonl(aud / "packets.jsonl")
        self.ifaces, e2 = jsonl(aud / "ifaces.jsonl")
        self.sockets, e3 = jsonl(aud / "sockets.jsonl")
        self.unix, e4 = jsonl(aud / "unix.jsonl")
        self.procs_raw, e5 = jsonl(aud / "procs.jsonl")
        # packets.jsonl and unix.jsonl exist only once a packet or a listening Unix socket was seen.
        for what, err, needed in (("packets.jsonl", e1, False), ("ifaces.jsonl", e2, True),
                                  ("sockets.jsonl", e3, False), ("unix.jsonl", e4, False),
                                  ("procs.jsonl", e5, True)):
            if err and (needed or err != "FileNotFoundError"):
                self.problems.append(f"auditor/{what}: {err}")
        self.containers, _ = jsonl(self.d / "containers.jsonl")
        self.caps = read_text(self.d / "caps.txt")
        self.account = dict(kv.split("=", 1) for kv in (read_text(self.d / "account.txt") or "").split() if "=" in kv)
        self.procs = {}
        self.maps, self.maps_exec = {}, {}
        self.maps_unreadable = set()
        self.execs = {}
        for r in self.procs_raw:
            if r.get("event") == "seen":
                self.procs[r["pid"]] = r
            elif r.get("event") == "exec":
                self.execs.setdefault(r["pid"], []).append(r.get("exe") or "")
            elif r.get("event") == "maps":
                self.maps.setdefault(r["pid"], set()).update(r.get("mapped", []))
                if "exec" in r:
                    self.maps_exec.setdefault(r["pid"], set()).update(r["exec"])
            elif r.get("event") == "maps unreadable":
                self.maps_unreadable.add(r.get("pid"))
        self.heimdall_pids = {p for p, i in self.procs.items() if is_heimdall(i)}
        self.sshd_port = int(self.facts["sshd_port"]) if self.facts.get("sshd_port", "").isdigit() else None
        self.uid = int(self.facts["uid"]) if self.facts.get("uid", "").isdigit() else None

    def in_window(self, t):
        start, end = self.window
        return start is not None and end is not None and start <= t <= end

    def heimdall_dirs(self):
        return [self.home / d for d in HEIMDALL_DIRS if (self.home / d).is_dir()] + \
            ([self.keep / "heimdall-home"] if (self.keep / "heimdall-home").is_dir() else [])

    def modes(self):
        """{rel: (kind, mode, uid, size)} of the kept home (journey-hooks keep-home's modes.txt)."""
        out = {}
        for line in (read_text(self.keep / "modes.txt") or "").splitlines():
            f = line.split("\t", 4)
            if len(f) == 5:
                try:
                    out[f[4]] = (f[0], int(f[1], 8), int(f[2]), int(f[3]))
                except ValueError:
                    continue
        return out


# --------------------------------------------------------------------------- checks of one run


def check_journey(run):
    why = []
    if not run.kept:
        why.append("the journey kept nothing (no KEPT marker)")
    if run.journey_exit != "0":
        why.append(f"the journey exited {run.journey_exit or 'without an exit code'}")
    failed = sorted(s for s, r in run.steps.items() if r == "FAILED")
    if failed:
        why.append("failed journey steps: " + ", ".join(failed))
    missing = [s for s in REQUIRED_STEPS if run.steps.get(s) != "ok"]
    if missing:
        why.append("required steps not ok: " + ", ".join(missing))
    return not why, why, {"exit": run.journey_exit, "steps": len(run.steps), "failed": failed,
                          "skipped": sorted(s for s, r in run.steps.items() if r == "skipped")}


def check_containers(run, network, expect):
    why = []
    product = [c for c in run.containers if "product" in str(c.get("name", ""))]
    observer = [c for c in run.containers if "observer" in str(c.get("name", ""))]
    if len(product) != 1 or len(observer) != 1:
        why.append("containers.jsonl does not hold the product and the observer containers")
    for c in product + observer:
        if c.get("privileged"):
            why.append(f"{c.get('name')}: privileged")
        if c.get("port_bindings") not in (None, {}, []) or c.get("publish_all"):
            why.append(f"{c.get('name')}: a published port")
        if c.get("network_mode") == "host":
            why.append(f"{c.get('name')}: the host's network")
    for c in product:
        if expect == "none" and c.get("network_mode") != "none":
            why.append("the product container is not on --network none")
        if expect == "internal":
            if not (isinstance(network, dict) and network.get("internal") is True):
                why.append("the network is not an --internal network (network.json)")
            elif c.get("network_mode") != network.get("name"):
                why.append("the product container is not on the internal network")
        if c.get("cap_add"):
            why.append("the product container was given capabilities: " + ", ".join(c["cap_add"]))
    for c in observer:
        adds = {str(x).upper().removeprefix("CAP_") for x in (c.get("cap_add") or [])}
        drops = [str(x).upper() for x in (c.get("cap_drop") or [])]
        if drops != ["ALL"] or not adds <= OBSERVER_CAPS:
            why.append("the observer's capabilities are not ALL dropped plus " + ", ".join(sorted(OBSERVER_CAPS)))
        if not c.get("readonly_rootfs"):
            why.append("the observer's root file system is writable")
    interfaces = (run.status or {}).get("interfaces") or []
    first = next((r for r in run.ifaces if "interfaces" in r), {})
    flags = first.get("flags") or {}
    up, how = [], "flags"
    for i in interfaces:
        if i == "lo":
            continue
        f = flags.get(i)
        if f is None:
            how = "names (no flags read)"
            if i not in FALLBACK_DEVICES:
                up.append(i)
        elif f & IFF_UP:
            up.append(i)
    if expect == "none" and up:
        why.append("an interface other than loopback is up: " + ", ".join(up))
    if expect == "internal" and not up:
        why.append("no interface to the internal network is up, so the capture shows nothing about it")
    return not why, why, {"interfaces": interfaces, "up_besides_loopback": up, "judged_by": how}


def check_observer(run):
    why = list(run.problems)
    st = run.status
    start, end = run.window
    if not run.observer_done or not isinstance(st, dict):
        why.append("the observer did not finish (no done or status.json)")
        return False, why, {}
    if run.observer_exit != "0":
        why.append(f"the observer exited {run.observer_exit}")
    if st.get("stopped_by") != "stop file":
        why.append(f"the observer stopped by {st.get('stopped_by')}, not at the journey's end")
    if st.get("kernel_drops", 1) != 0:
        why.append(f"the capture dropped {st.get('kernel_drops')} packet(s)")
    if start is None or end is None or end < start:
        why.append("no observation window (window-start, journey.done)")
    else:
        if st.get("started", 1e18) > start:
            why.append("the observer started after the window began")
        if st.get("finished", 0) < end:
            why.append("the observer finished before the window ended")
    if not run.heimdall_pids:
        why.append("no Heimdall process was seen, so nothing it did was observed")
    if not any(p in run.maps for p in run.heimdall_pids):
        why.append("no Heimdall process's mapped files were read")
    samples = st.get("samples", 0)
    span = max(0.0, (st.get("finished", 0) or 0) - (st.get("started", 0) or 0))
    return not why, why, {"samples": samples, "mean_sample_interval_s": round(span / samples, 3) if samples else None,
                          "packets": st.get("packets"), "kernel_drops": st.get("kernel_drops"),
                          "processes_seen": st.get("processes_seen"), "heimdall_processes": len(run.heimdall_pids)}


def check_packets(run):
    """No packet on an interface other than loopback in the window; the kernel's counters agree."""
    why = []
    out_pk = [p for p in run.packets if p.get("iface") != "lo" and run.in_window(p.get("t", 0))]
    sent = [p for p in out_pk if p.get("dir") == "outgoing"]
    received = [p for p in out_pk if p.get("dir") != "outgoing"]
    for p in sent[:20]:
        why.append(f"a packet left on {p.get('iface')}: {p.get('l4')} to {p.get('dst')}:{p.get('dport')}")
    if len(sent) > 20:
        why.append(f"... and {len(sent) - 20} more")
    # The kernel's own counters, from the last sample before the window to the last one taken.
    samples = [r for r in run.ifaces if "counters" in r]
    start = run.window[0]
    before = [r for r in samples if start is not None and r["t"] <= start]
    first = before[-1] if before else (samples[0] if samples else None)
    last = samples[-1] if samples else None
    tx = {}
    if first and last:
        for iface, c in last["counters"].items():
            if iface == "lo":
                continue
            b = first["counters"].get(iface, {"tx_packets": 0, "rx_packets": 0})
            tx[iface] = {"tx": c["tx_packets"] - b["tx_packets"], "rx": c["rx_packets"] - b["rx_packets"]}
        for iface, d in tx.items():
            if d["tx"]:
                why.append(f"the kernel counted {d['tx']} packet(s) sent on {iface} in the window")
    else:
        why.append("no interface counter sample")
    outside = sum(1 for p in run.packets if p.get("iface") != "lo" and not run.in_window(p.get("t", 0)))
    return not why, why, {"sent_off_loopback": len(sent), "received_off_loopback": len(received),
                          "kernel_counters_in_window": tx, "off_loopback_outside_window": outside}


def socket_holders(run):
    """{(proto family, local address, local port): [holder]} of every socket seen."""
    out = {}
    for s in run.sockets:
        fam = "tcp" if s["proto"].startswith("tcp") else ("udp" if s["proto"].startswith("udp") else "raw")
        out.setdefault((fam, s["local"], s["lport"]), []).extend(s.get("holders") or [])
    return out


def check_listeners(run, docker_dns):
    """No TCP socket listening and no UDP socket bound, beyond the named fixture endpoints."""
    why, named, seen = [], [], set()
    for s in run.sockets:
        proto, state = s["proto"], s["state"]
        listening = (proto.startswith("tcp") and state == "LISTEN") or \
            (proto.startswith("udp") and state == "UNCONNECTED" and s["lport"] != 0) or proto.startswith("raw")
        if not listening:
            continue
        key = (proto, s["local"], s["lport"])
        if key in seen:
            continue
        seen.add(key)
        holders = s.get("holders") or []
        exes = sorted({base(h.get("exe")) for h in holders})
        what = f"{proto} {s['local']}:{s['lport']} ({state}; held by {', '.join(exes) or 'no process in the namespace'})"
        if any(is_heimdall(h) for h in holders):
            why.append(f"Heimdall listens: {what}")
        elif proto.startswith("tcp") and s["lport"] == run.sshd_port and is_loopback(s["local"]) and \
                all(base(h.get("exe")) == "sshd" for h in holders):
            named.append({"endpoint": what, "name": "the journey's fixture sshd (tests/native/m02/remote-lib.sh: "
                                                    "ListenAddress 127.0.0.1), not Heimdall's"})
        elif docker_dns and s["local"] == "127.0.0.11" and not holders:
            named.append({"endpoint": what, "name": "Docker's embedded DNS resolver for a user-defined network "
                                                    "(127.0.0.11; the engine's, held by no process in the container)"})
        else:
            why.append(f"a listening socket: {what}")
    return not why, why, {"named_endpoints": named}


def check_heimdall_sockets(run, docker_dns):
    """No IPv4 or IPv6 socket, in any state, held by a Heimdall process; and every open socket is
    tied to the process holding it, or explained by its addresses (Docker's resolver, which no
    process in the container holds; a socket of the fixture sshd or its ssh clients that closed
    before its holder was read)."""
    why = []
    held = [s for s in run.sockets if any(is_heimdall(h) for h in (s.get("holders") or []))]
    for s in held[:20]:
        why.append(f"a Heimdall process held {s['proto']} {s['local']}:{s['lport']} -> {s['remote']}:{s['rport']} "
                   f"({s['state']})")
    udp = [s for s in held if s["proto"].startswith("udp")]
    unheld, explained = [], 0
    for s in run.sockets:
        if s.get("holders") or not s.get("inode"):
            continue
        if docker_dns and "127.0.0.11" in (s["local"], s["remote"]):
            explained += 1
            continue
        if run.sshd_port in (s["lport"], s["rport"]) and is_loopback(s["local"]) and \
                (is_loopback(s["remote"]) or s["state"] in ("LISTEN", "UNCONNECTED")):
            explained += 1
            continue
        unheld.append(f"{s['proto']} {s['local']}:{s['lport']} -> {s['remote']}:{s['rport']} ({s['state']})")
    for u in unheld[:20]:
        why.append(f"no process was found holding {u} (it could be Heimdall's)")
    attributed = sum(1 for s in run.sockets if s.get("holders"))
    return not why, why, {"heimdall_sockets": len(held), "heimdall_udp_sockets": len(udp),
                          "sockets_tied_to_a_process": attributed, "unheld_explained_by_address": explained}


def check_loopback(run, docker_dns):
    """Every loopback flow in the window is the journey's ssh to its fixture sshd, or a name lookup
    by a program that is not Heimdall."""
    holders = socket_holders(run)
    flows = {}
    for p in run.packets:
        if p.get("iface") != "lo" or not run.in_window(p.get("t", 0)):
            continue
        ends = tuple(sorted([(p.get("src"), p.get("sport")), (p.get("dst"), p.get("dport"))], key=str))
        flows.setdefault((p.get("l4"), ends), []).append(p)
    why, out = [], []
    for (l4, ends), pkts in sorted(flows.items(), key=lambda kv: str(kv[0])):
        (a, ap), (b, bp) = ends
        fam = l4 if l4 in ("tcp", "udp") else None
        attributed = sorted({base(h.get("exe")) for e in ends for h in holders.get((fam, e[0], e[1]), [])})
        heimdall = any(is_heimdall(h) for e in ends for h in holders.get((fam, e[0], e[1]), []))
        item = {"l4": l4, "ends": f"{a}:{ap} <-> {b}:{bp}", "packets": len(pkts), "held_by": attributed}
        if heimdall:
            item["judged"] = "a Heimdall process's own traffic"
            why.append(f"loopback {l4} {item['ends']}: a Heimdall process's own traffic")
        elif fam and run.sshd_port in (ap, bp) and is_loopback(a) and is_loopback(b):
            item["judged"] = "the journey's ssh to its fixture sshd"
        elif fam and docker_dns and "127.0.0.11" in (a, b):
            if attributed:
                item["judged"] = "a name lookup through Docker's resolver by " + ", ".join(attributed)
            else:
                item["judged"] = "an unattributed name lookup (it could be Heimdall's)"
                why.append(f"loopback {l4} {item['ends']}: an unattributed name lookup through Docker's resolver")
        else:
            item["judged"] = "unexplained"
            why.append(f"loopback {l4} {item['ends']}: unexplained ({', '.join(attributed) or 'no holder seen'})")
        out.append(item)
    return not why, why, {"flows": out}


def check_unix(run):
    """Every listening Unix socket a Heimdall process holds has a path under the account home, and
    the socket or a directory above it inside the home is closed to group and other."""
    why, named = [], []
    home = run.facts.get("home") or run.account.get("home") or ""
    listing = {}
    for r in jsonl(run.keep / "product" / "unix-sockets.jsonl")[0]:
        listing[r.get("path")] = r
    for u in run.unix:
        if not any(is_heimdall(h) for h in (u.get("holders") or [])):
            continue
        path = u.get("path", "")
        if path.startswith("@") or not path.startswith("/"):
            why.append("Heimdall listens on an abstract Unix socket (no file permission protects it)")
            continue
        if not home or not path.startswith(home.rstrip("/") + "/"):
            why.append(f"Heimdall listens on a Unix socket outside the account home: {path}")
            continue
        rel = path[len(home.rstrip("/")) + 1:]
        r = listing.get(rel)
        if r is None:
            why.append(f"no mode recorded for Heimdall's socket ~/{rel} (journey-hooks a33_runtime_view)")
            continue
        closed = int(r["mode"], 8) & 0o077 == 0 or any(
            "mode" in d and int(d["mode"], 8) & 0o077 == 0 and d.get("uid") == run.uid for d in r.get("dirs", []))
        owner = r.get("uid") == run.uid
        named.append({"socket": "~/" + rel, "mode": r["mode"], "owner_is_the_account": owner,
                      "dirs": [f"~/{d['path']} {d.get('mode', d.get('error'))}" for d in r.get("dirs", [])]})
        if not (closed and owner):
            why.append(f"Heimdall's socket ~/{rel} is not owner-only (mode {r['mode']}, its directories "
                       + ", ".join(d.get("mode", "?") for d in r.get("dirs", [])) + ")")
    if not named and not why:
        why.append("no listening Unix socket held by Heimdall was seen (its control endpoint was not observed)")
    others = sorted({f"{u.get('path', '')[:120]} ({', '.join(sorted({base(h.get('exe')) for h in u.get('holders') or []})) or 'no holder seen'})"
                     for u in run.unix if not any(is_heimdall(h) for h in (u.get("holders") or []))})
    return not why, why, {"control_endpoints": named, "other_listening_unix_sockets": others}


def check_extensions(run, allowed_libs, archive_digests, exe_digest):
    """Nothing loads an extension or a helper: a Heimdall process maps only a Heimdall executable
    and the allowed system libraries; its children are Heimdall or system programs; no skill, and
    no file or executable of the archive's, is copied into the account's files."""
    why, info = [], {}
    unexpected, data_maps = set(), set()
    home = (run.facts.get("home") or "").rstrip("/")
    own = tuple(f"{home}/{d}/" for d in HEIMDALL_DIRS) if home else ()
    for pid in run.heimdall_pids:
        execs = run.maps_exec.get(pid)
        for path in run.maps.get(pid, ()):
            p = path.replace(" (deleted)", "")
            b = os.path.basename(p)
            executable = execs is None or path in execs  # an older record without permissions: strict
            if b in HEIMDALL_NAMES:
                continue
            if executable:
                if p.startswith(SYSTEM_LIB_DIRS) and (allowed_libs.match(b) or re.match(r"^libnss_[a-z]+\.so\.\d+$", b)):
                    continue
                unexpected.add(p)
            elif p.startswith(SYSTEM_LIB_DIRS + ("/usr/share/", "/dev/zero", "/memfd:")) or (own and p.startswith(own)):
                data_maps.add(p)
            else:
                unexpected.add(p)
    for p in sorted(unexpected):
        why.append(f"a Heimdall process mapped {p}")
    info["mapped_unexpected"] = sorted(unexpected)
    info["data_mappings"] = sorted(data_maps)
    info["maps_unreadable"] = len(run.maps_unreadable)
    children, unidentified = {}, []
    started = []  # (how, executable): its children, and the programs a Heimdall process became
    for pid, i in run.procs.items():
        if i.get("ppid") in run.heimdall_pids and pid not in run.heimdall_pids:
            started.append(("started", i.get("exe") or "", i.get("comm")))
    for pid in run.heimdall_pids:
        for exe in run.execs.get(pid, []):
            if base(exe) not in HEIMDALL_NAMES:
                started.append(("became", exe, None))
    for how, exe, comm in started:
        exe = exe.replace(" (deleted)", "")
        if exe.startswith("<"):
            unidentified.append(comm or "?")
            continue
        if exe.startswith(SYSTEM_PROGRAM_DIRS):
            children[f"{how} {exe}"] = children.get(f"{how} {exe}", 0) + 1
        else:
            why.append(f"a Heimdall process {how} {exe}, which is not a system program")
    info["children"] = [f"{k} x{v}" for k, v in sorted(children.items())]
    info["children_exited_before_identified"] = sorted(set(unidentified))
    # Files in the account's kept home and the new world-writable files.
    skills, copies, execs = [], [], []
    for label, f, rel in account_files(run):
        try:
            data = f.read_bytes()
        except OSError:
            continue
        parts = rel.split("/")
        if f.name == "SKILL.md" or any(rel == d or rel.startswith(d + "/") for d in AGENT_DIRS):
            skills.append(label)
        digest = L.hashlib.sha256(data).hexdigest()
        install_copy = parts[:2] == [".local", "bin"] and f.name in HEIMDALL_NAMES
        if data and digest in archive_digests and not (install_copy and digest == exe_digest):
            copies.append(f"{label} (the archive's {archive_digests[digest]})")
        if (L.is_executable(data) or data[:2] == b"#!") and not install_copy:
            execs.append(label)
    for x in skills:
        why.append(f"a skill file or agent directory: {x}")
    for x in copies:
        why.append(f"a file copied out of the archive: {x}")
    for x in execs:
        why.append(f"an executable that is not the installed heimdall: {x}")
    info.update(skill_files=skills, archive_copies=copies, other_executables=execs)
    return not why, why, info


def safe(label):
    return label if LABEL_OK[0](label) else "<file name withheld: it holds a needle>"


def account_files(run):
    """[(label, path, rel)] of every regular file of the kept home and of the new world-writable
    files the run copied (rel is relative to the home, or `writable/<n>`)."""
    out = []
    if run.home.is_dir():
        for f in L.walk_files(run.home):
            if f.is_file() and not f.is_symlink():
                rel = f.relative_to(run.home).as_posix()
                out.append((safe(f"run{run.n}:home/{rel}"), f, rel))
    wn = run.d / "writable-new"
    if wn.is_dir():
        for f in sorted(wn.iterdir()):
            if f.is_file() and re.fullmatch(r"\d{4}", f.name):
                out.append((f"run{run.n}:new file {f.name} in /tmp, /var/tmp, /dev/shm or /run", f, "writable/" + f.name))
    return out


def secret_residue(run):
    """Kept paths uninstall lists with the sensitivity `secret_material` (the user's own files)."""
    out = []
    for item in L.uninstall_remaining(run.keep) or []:
        if item.get("sensitivity") == "secret_material":
            p = L.display_to_keep(str(item.get("path_display", "")), run.keep, run.facts)
            if p is not None:
                out.append(p)
    return out


def scan_run(run, needles, controls):
    """The canary and key scans of one run: Heimdall's directories (store, logs, configuration,
    runtime), the rest of the account's files, the new world-writable files, and the product's
    kept outputs. The config canary may be in the user's own SSH configuration and in residue
    uninstall lists as secret_material; anywhere else it is a hit."""
    allowed_config = [run.home / ".ssh" / "config"] + secret_residue(run)

    def config_ok(path):
        return any(path == q or q in path.parents for q in allowed_config)

    hdirs = run.heimdall_dirs()
    scans = {k: L.FileScan(needles, LABEL_OK[0]) for k in ("heimdall dirs", "account files", "new files", "outputs")}
    expected = []
    config = [n for n in needles if n.cls == "config"]
    for label, f, rel in account_files(run):
        in_h = any(f == d or d in f.parents for d in hdirs)
        key = "heimdall dirs" if in_h else ("new files" if rel.startswith("writable/") else "account files")
        fs = scans[key]
        before = len(fs.expected)
        fs.path(label, f, allowed=config if key != "new files" and config_ok(f) else ())
        expected += [dict(h, why="the user's own SSH configuration, or residue stated secret_material")
                     for h in fs.expected[before:]]
    for name in ("support-bundle-preview.json", "stop-preview.json", "uninstall.txt"):
        f = run.keep / "product" / name
        if f.is_file():
            scans["outputs"].path(f"run{run.n}:product output {name}", f)
    # The control: the provider key's public blob, which the store keeps by design.
    found = 0
    for d in hdirs:
        for f in L.walk_files(d):
            if f.name.startswith("state.db") and f.is_file() and not f.is_symlink():
                try:
                    data = f.read_bytes()
                    hit = any(L.control_found(data, c) for c in controls)
                    if not hit and L.is_sqlite(data):
                        hit = any(L.control_found(v, c) for _t, _c, v in L.sqlite_cells(f) for c in controls)
                except (OSError, L.sqlite3.DatabaseError):
                    hit = False
                found += bool(hit)
    return scans, expected, found


def check_store(run, scans, control_found, values):
    fs = scans["heimdall dirs"]
    why = []
    if fs.read == 0:
        why.append("no file of Heimdall's directories was kept")
    for h in fs.hits:
        why.append(f"{h['file']}: {h['needle']} ({h['form']})")
    for n in fs.not_scanned:
        why.append(f"not read: {n['file']} ({n['why']})")
    if not control_found:
        why.append("the control (the provider key's public blob) was not found in the store: the scan may not "
                   "read it")
    missing = [c for c in SESSION_CANARIES if c not in values]
    if missing:
        why.append("the canary file lacks " + ", ".join(missing))
    ran = [s for s in ("a33_fixture_session_through_the_alias", "a33_heimdall_run_session",
                       "a33_connect_session_with_keystrokes") if run.steps.get(s) != "ok"]
    if ran:
        why.append("the fixture sessions whose content is looked for did not all run: " + ", ".join(ran))
    return not why, why, {"files_read": fs.read, "bytes": fs.bytes, "hits": len(fs.hits), "control_found_in": control_found}


def check_other_files(scans):
    why = []
    for key in ("account files", "new files", "outputs"):
        for h in scans[key].hits:
            why.append(f"{h['file']}: {h['needle']} ({h['form']})")
        for n in scans[key].not_scanned:
            why.append(f"not read: {n['file']} ({n['why']})")
    return not why, why, {k: {"files_read": scans[k].read, "hits": len(scans[k].hits)}
                          for k in ("account files", "new files", "outputs")}


def check_transport(run, heimdall_socks):
    """The transport is off: no endpoint key, consent, client or invitation was ever recorded, no
    route names the transport, the stop preview lists no served transport or runner, and no
    Heimdall process held a UDP socket."""
    why, info = [], {"tables": {}}
    dbs = [f for d in run.heimdall_dirs() for f in L.walk_files(d) if f.name == "state.db" and f.is_file()]
    if not dbs:
        why.append("no state store was kept")
    for db in dbs:
        try:
            for t in TRANSPORT_TABLES:
                n = L.sqlite_count(db, t)
                info["tables"][t] = n
                if n is None:
                    why.append(f"the store has no {t} table (the check cannot read the transport state)")
                elif n:
                    why.append(f"{t} holds {n} row(s)")
            routes = L.sqlite_rows(db, "SELECT route_json FROM destination_routes") \
                if L.sqlite_count(db, "destination_routes") is not None else []
            info["destination_routes"] = len(routes)
            tr = [r for r in routes if b"iroh" in (r[0] if isinstance(r[0], bytes) else str(r[0]).encode()).lower()]
            if tr:
                why.append(f"{len(tr)} route(s) name the Iroh transport")
        except (OSError, L.sqlite3.DatabaseError) as e:
            why.append(f"the store could not be read ({type(e).__name__})")
    env = read_json(run.keep / "product" / "stop-preview.json")
    data = env.get("data") if isinstance(env, dict) else None
    if not (isinstance(env, dict) and env.get("code") == "OK" and isinstance(data, dict)):
        why.append("no successful stop preview was kept (journey-hooks a33_runtime_view)")
    else:
        info["stop_preview"] = {"running": data.get("running"), "remote": len(data.get("remote") or [])}
        if data.get("running") is not True:
            why.append("the stop preview says no runtime was serving, so it shows nothing about a served transport")
        if data.get("remote"):
            why.append(f"the stop preview lists {len(data['remote'])} served transport or runner item(s)")
    if heimdall_socks.get("heimdall_udp_sockets"):
        why.append("a Heimdall process held a UDP socket")
    return not why, why, info


def check_bundles(run, markers):
    """No bundle of any kind exists without its command: none in the kept home, none among the new
    world-writable files; the preview wrote nothing (the journey's step)."""
    why, found = [], []
    for label, f, _rel in account_files(run):
        try:
            data = f.read_bytes()
        except OSError:
            continue
        if L.is_executable(data):
            continue
        for kind in bundle_hits(data, f.name, markers):
            found.append(f"{label}: {kind}")
    why += [f"a bundle file: {x}" for x in found]
    if run.steps.get("a33_support_bundle_preview_writes_nothing") != "ok":
        why.append("the support bundle preview step did not pass (it must write nothing)")
    env = read_json(run.keep / "product" / "support-bundle-preview.json")
    data = env.get("data") if isinstance(env, dict) else None
    if not (isinstance(env, dict) and env.get("code") == "OK" and isinstance(data, dict)):
        why.append("the kept support bundle preview is not a successful envelope")
    else:
        if data.get("out") or data.get("inverse_map"):
            why.append("the support bundle preview names a written file")
        if not data.get("preview"):
            why.append("the support bundle preview shows no bundle text (it must be shown before it is written)")
    return not why, why, {"bundle_files": found}


def check_self_update(run, exe_digest):
    why = []
    installed = run.facts.get("installed_exe_sha256_while_serving", "")
    if not installed:
        why.append("no digest of the installed executable was recorded while the runtime served")
    elif installed != exe_digest:
        why.append("the installed executable is not the archive's executable (something replaced it)")
    return not why, why, {"installed_is_the_archive_executable": bool(installed) and installed == exe_digest}


def check_local_history(run):
    """Heimdall's directories are owner-only and the account's; the store is kept here; the
    diagnostic log keeps at most heimdall.log and one previous file below the rotation size."""
    why, info = [], {}
    modes = run.modes()
    if not modes:
        why.append("no modes were kept (modes.txt)")
    tops = [d for d in HEIMDALL_DIRS if d in modes]
    info["directories"] = {d: f"{modes[d][1]:04o}" for d in tops}
    for d in tops:
        kind, mode, uid, _ = modes[d]
        if mode & 0o077:
            why.append(f"~/{d} is mode {mode:04o}, not owner-only ({OWNER_ONLY_SOURCE})")
        if run.uid is not None and uid != run.uid:
            why.append(f"~/{d} is not the account's")
    for rel, (kind, mode, uid, _size) in modes.items():
        if any(rel.startswith(d + "/") for d in tops):
            if run.uid is not None and uid != run.uid:
                why.append(f"~/{rel} is not the account's")
            if kind == "dir" and mode & 0o077:
                why.append(f"the directory ~/{rel} is mode {mode:04o}, not owner-only ({OWNER_ONLY_SOURCE})")
    stores = [r for r in modes if r.startswith(".local/state/heimdall/") and r.endswith("/state.db") or
              r == ".local/state/heimdall/state.db"]
    info["stores"] = len(stores)
    if not stores:
        why.append("no state store under ~/.local/state/heimdall")
    logs = sorted(r for r in modes if r.startswith(".local/state/heimdall/log/") and modes[r][0] == "file")
    info["log_files"] = [f"{r.rsplit('/', 1)[1]} {modes[r][3]} bytes" for r in logs]
    if len(logs) > 2:
        why.append(f"the log directory keeps {len(logs)} files (heimdall.log and one previous file expected)")
    for r in logs:
        if modes[r][3] > LOG_ROTATION_BYTES * 2:
            why.append(f"~/{r} is past twice the 8 MiB rotation threshold")
    info["home_mode"] = run.account.get("home_mode")
    return not why, why, info


# --------------------------------------------------------------------------- the privacy rows


def row_checks(rows_by_slug, results, run_labels, telemetry_settings):
    """[(slug, ok, why, covered, not_checked)] for each row of the privacy-defaults table."""
    def all_ok(parts):
        why = []
        for part in parts:
            for (n, p) in [(n, p) for n in run_labels for p in [part] if (n, p) in results]:
                ok, w, _ = results[(n, p)]
                if not ok:
                    why += [f"run {n} {p}: {x}" for x in (w or ["failed"])]
            if not any((n, part) in results for n in run_labels):
                why.append(f"{part}: not run")
        return why

    out = {}
    out["usage_data_telemetry"] = (
        all_ok(["no_packet_leaves_loopback", "no_heimdall_network_socket", "loopback_traffic_explained"]) +
        [f"the shipped configuration schema has a setting named like telemetry: {x}" for x in telemetry_settings],
        ["run 2: no packet left loopback (nothing was sent anywhere)",
         "both runs: no Heimdall process held an IPv4 or IPv6 socket",
         "both runs: every loopback flow is the journey's ssh, or a name lookup by another program",
         "the archive's configuration schema has no telemetry or usage-data setting ('nothing to turn off')"],
        ["data collected locally for a later upload is not separately looked for: the store and logs scans "
         "look for this run's canaries, not for usage counters"])
    out["network_connections_made_by_heimdall_itself"] = (
        all_ok(["no_packet_leaves_loopback", "no_heimdall_network_socket", "loopback_traffic_explained",
                "first_journey_completes"]),
        ["both runs: no Heimdall process held an IPv4 or IPv6 socket in any state",
         "run 2: no packet left loopback, and the kernel counted none sent",
         "both runs: every loopback flow is the user's ssh to the fixture sshd (or a lookup by another program)",
         "the user's ssh connects as before: the journey's login and connect steps passed"],
        ["a socket opened and closed between two 0.1 s samples is not attributed to its process; the capture "
         "still sees every packet it sends, on every interface, and an attempt to an address off the internal "
         "network fails in the kernel before any packet, which only a name lookup (seen on loopback) precedes"])
    out["listening_network_ports"] = (
        all_ok(["no_listening_tcp_or_udp_socket", "no_heimdall_network_socket", "control_endpoint_is_per_user"]),
        ["both runs: no TCP socket listening and no UDP socket bound, beyond the named fixture endpoints",
         "both runs: Heimdall's control endpoint is a Unix socket under the account home, owner-only"],
        [])
    out["recording_of_commands_output_or_keystrokes"] = (
        all_ok(["store_and_logs_hold_no_session_content", "account_files_hold_no_canary"]),
        ["both runs: a session through the alias, a `heimdall run` and an interactive `heimdall connect` "
         "carried canaries in their command, argument vector, keystrokes and output; none is in Heimdall's store "
         "(also read through SQLite), logs, configuration or runtime files, in the rest of the account's files, "
         "in new files under /tmp, /var/tmp, /dev/shm and /run, or in the product's kept outputs",
         "the scan reads the store: its control (the provider key's public blob) was found there"],
        ["memory is not inspected: a recording held only in a process's memory is not observable on disk"])
    out["reachability_through_a_relay_or_peer_to_peer_transport"] = (
        all_ok(["transport_off_until_asked_for", "no_packet_leaves_loopback"]),
        ["both runs: no transport endpoint key, exposure consent, paired client or invitation in the store; no "
         "route names the transport; the stop preview lists no served transport or runner; no Heimdall UDP socket",
         "run 2: no packet left loopback"],
        ["the platform key store (Secret Service) is not inspected: the M08 container has none; the store's "
         "transport_keys table is the product's record of every endpoint key it made"])
    out["plug_ins_helpers_or_skills_installed_or_loaded_automatically"] = (
        all_ok(["no_extension_loads"]),
        ["both runs: every Heimdall process mapped only a Heimdall executable and the libraries "
         "tools/packaging/verify_artifact.py allows (and the C library's name-service modules)",
         "both runs: every child of a Heimdall process is Heimdall or a system program (ssh)",
         "both runs: no skill file, agent directory, file copied out of the archive, or other executable in the "
         "account's files or the new world-writable files"],
        ["a child that exits before its executable is read is listed by name (children_exited_before_identified), "
         "not judged; a file it would run is still covered by the executable check",
         "macOS and Windows installs are not audited here (the defaults audit is the Linux container's, m08-plan "
         "section 7.3)"])
    out["update_checks_and_self_update"] = (
        all_ok(["no_packet_leaves_loopback", "no_heimdall_network_socket", "no_self_update", "no_extension_loads"]),
        ["run 2: no packet left loopback (no update check reached anything)",
         "both runs: no Heimdall process held a network socket",
         "both runs: the installed executable, while the runtime served, is the archive's executable",
         "both runs: no other executable appeared in the account's files or the new world-writable files"],
        ["an update check made only on a network with a route out is not exercised: the audit has no route out "
         "by design; such a check would first show as a name lookup or a packet, which the capture sees"])
    out["local_history"] = (
        all_ok(["local_history_is_owner_only", "no_packet_leaves_loopback"]),
        ["both runs: Heimdall's directories are owner-only (0700) and the account's; the store is under "
         "~/.local/state/heimdall; the log keeps at most heimdall.log and one previous file below the rotation size",
         "run 2: nothing left the machine"],
        ["retention periods (seven days for settled operations and events, 30 or 37 days for expired-request "
         "markers, the ledger trim) need days of trusted time; they are the unit tests' (the doc's Local retention "
         "links: crates/runtime/src/config.rs, crates/app/src/operations.rs, crates/store/src/lib.rs, "
         "crates/domain/src/idempotency.rs, crates/stategen/src/ledger.rs)"])
    out["support_bundles"] = (
        all_ok(["no_bundle_until_asked_for", "account_files_hold_no_canary", "no_packet_leaves_loopback"]),
        ["both runs: no support bundle, inverse map, recovery bundle or export bundle exists anywhere in the "
         "account's files or the new world-writable files (by the formats the product's source declares)",
         "both runs: the support bundle preview ran and wrote nothing, and its output holds no canary",
         "run 2: nothing was sent"],
        ["'kept as local files: the bundle, and beside it the map' is the written bundle's behaviour, which the "
         "first journey never asks for; A33's support bundle rows test it (e2e_support_bundle, "
         "adversarial_support_bundle_redaction)"])
    rows = []
    for slug, (name, default, src) in rows_by_slug.items():
        if slug not in out:
            rows.append((slug, name, src, False, [f"the row '{name}' has no check in this harness"], [], []))
            continue
        why, covered, not_checked = out[slug]
        rows.append((slug, name, src, not why, why, covered, not_checked))
    unknown = sorted(set(out) - set(rows_by_slug))
    return rows, unknown


# --------------------------------------------------------------------------- main


def main(argv):
    ap = argparse.ArgumentParser(prog="audit-analyze.py")
    ap.add_argument("--out", required=True)
    ap.add_argument("--archive", required=True)
    ap.add_argument("--runs", default="1,2")
    ap.add_argument("--repo", default=str(HERE.parents[3]))
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    out = Path(a.out)
    if not out.is_dir() or (out / "result.json").exists():
        print(f"{NAME}: --out must be a defaults-audit directory without a result.json", file=sys.stderr)
        return 2
    try:
        return run(a, out)
    except L.SetupError as e:
        print(f"{NAME}: refused: {e}", file=sys.stderr)
        L.write_private(out / "result.json", '{"harness": "defaults-audit", "exit_code": 2, "error": "setup"}\n')
        return 2
    except Exception as e:  # noqa: BLE001 - an unexpected input is exit 2, never a traceback that could quote it
        tb = e.__traceback__
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        where = f"{Path(tb.tb_frame.f_code.co_filename).name}:{tb.tb_lineno}" if tb is not None else "?"
        print(f"{NAME}: internal error {type(e).__name__} at {where}; nothing was judged", file=sys.stderr)
        if not (out / "result.json").exists():
            L.write_private(out / "result.json", '{"harness": "defaults-audit", "exit_code": 2, "error": "internal"}\n')
        return 2


def run(a, out):
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    repo = Path(a.repo).resolve()
    runs = [int(x) for x in a.runs.split(",") if x in ("1", "2")]
    if not runs or a.runs not in ("1", "2", "1,2"):
        raise L.SetupError("--runs is 1, 2 or 1,2")
    archive = Path(a.archive)
    if not archive.is_file():
        raise L.SetupError("--archive is not a file")
    values, plan = L.read_canaries(out / "canaries.env")
    try:
        va = load("verify_artifact", repo / "tools" / "packaging" / "verify_artifact.py")
        allowed_libs = va.LINUX_ALLOWED
    except (OSError, AttributeError, SyntaxError) as e:
        raise L.SetupError(f"tools/packaging/verify_artifact.py (its LINUX_ALLOWED list): {type(e).__name__}") from None
    markers = bundle_markers(repo)
    rows_by_slug = {snake(n): (n, d, s) for n, d, s in privacy_rows(repo)}
    # The archive: the executable's digest and every file's (copies out of it are found by digest).
    archive_digests, exe_digest, telemetry_settings = {}, None, []
    for member, data, _kind in L.archive_members(archive):
        if data is None:
            continue
        d = L.hashlib.sha256(data).hexdigest()
        rel = member.split("/", 1)[-1]
        if rel.startswith("examples/") or rel == "heimdall" or rel == "install.sh":
            archive_digests.setdefault(d, rel)
        if rel == "heimdall":
            exe_digest = d
        if member.endswith("schemas/configuration/config.schema.json"):
            try:
                telemetry_settings = sorted(property_names(json.loads(data)), key=str)
                telemetry_settings = [p for p in telemetry_settings if TELEMETRY_SETTING.search(p)]
            except ValueError:
                telemetry_settings = ["<the configuration schema is not JSON>"]
    if exe_digest is None:
        raise L.SetupError("the archive holds no heimdall executable")
    # Needles: this run's canaries, the bare prefix, the fixture keys; the control.
    needles = L.canary_needles(values) + [L.marker_needle()]
    controls = []
    run_dirs = {n: out / f"run{n}" for n in runs}
    for n, d in run_dirs.items():
        keydir = d / "journey" / "needles" / "keys"
        for k in sorted(keydir.glob("*.key")) if keydir.is_dir() else []:
            try:
                needles.append(L.key_needle(f"run {n} fixture private key {k.stem}", k.read_text(encoding="ascii")))
            except (ValueError, UnicodeDecodeError) as e:
                raise L.SetupError(f"run {n} fixture key {k.stem}: {e}") from None
            pub = k.with_suffix(".pub")
            if k.stem == "journey-k0" and pub.is_file():
                controls.append(L.public_control(f"run {n} provider key's public blob", pub.read_text(encoding="ascii")))
    guard = L.Guard(needles + controls, roots=[repo, out.resolve(), archive.resolve()])
    LABEL_OK[0] = guard.label_ok
    network = read_json(out / "network.json")
    steps = L.Steps()
    log = [f"{NAME}: started {started}"]
    result = {"harness": NAME, "format": 1, "started_at": started, "runs": {}, "privacy_rows": [],
              "inputs": {"archive": {"name": archive.name, "sha256": L.sha256_file(archive), "executable_sha256": exe_digest},
                         "canaries": [{"name": n, "planted_in": L.CANARIES[n][2]} for n in sorted(values)],
                         "plan": plan, "network": network}}
    results = {}
    labels = {1: "run 1 (no network)", 2: "run 2 (an internal network)"}
    for n in runs:
        d = run_dirs[n]
        if not d.is_dir():
            raise L.SetupError(f"run {n}'s directory is missing")
        r = Run(n, d, labels[n])
        docker_dns = n == 2
        rec = {"label": r.label, "facts": {k: r.facts.get(k) for k in ("journey", "build", "archives", "new_archive_sha256",
                                                                       "new_exe_sha256", "failed_steps")},
               "caps": caps_summary(r.caps), "settle": read_text(d / "settle.txt"), "account": r.account}
        parts = {}
        parts["containers_unprivileged_no_published_port"] = check_containers(r, network, "none" if n == 1 else "internal")
        parts["first_journey_completes"] = check_journey(r)
        parts["observer_complete"] = check_observer(r)
        parts["no_packet_leaves_loopback"] = check_packets(r)
        parts["no_listening_tcp_or_udp_socket"] = check_listeners(r, docker_dns)
        parts["no_heimdall_network_socket"] = check_heimdall_sockets(r, docker_dns)
        parts["loopback_traffic_explained"] = check_loopback(r, docker_dns)
        parts["control_endpoint_is_per_user"] = check_unix(r)
        scans, expected, control = scan_run(r, needles, controls)
        parts["store_and_logs_hold_no_session_content"] = check_store(r, scans, control, values)
        parts["account_files_hold_no_canary"] = check_other_files(scans)
        parts["transport_off_until_asked_for"] = check_transport(r, parts["no_heimdall_network_socket"][2])
        parts["no_bundle_until_asked_for"] = check_bundles(r, markers)
        parts["no_extension_loads"] = check_extensions(r, allowed_libs, archive_digests, exe_digest)
        parts["no_self_update"] = check_self_update(r, exe_digest)
        parts["local_history_is_owner_only"] = check_local_history(r)
        rec["checks"] = {k: {"ok": v[0], "why": v[1], "observed": v[2]} for k, v in parts.items()}
        rec["expected_hits"] = expected
        rec["hits"] = {k: s.hits for k, s in scans.items()}
        result["runs"][f"run{n}"] = rec
        for k, v in parts.items():
            results[(n, k)] = v
    # Steps, in the order of section 7.3's row; the network-specific ones per run.
    per_run = ("containers_unprivileged_no_published_port", "first_journey_completes", "observer_complete")
    for n in runs:
        net = "no_network" if n == 1 else "internal_network"
        for k in per_run:
            ok, why, _ = results[(n, k)]
            steps.add(f"a33_defaults_run{n}_{net}_{k}", ok, "; ".join(why))
    if 2 in runs:
        ok, why, _ = results[(2, "no_packet_leaves_loopback")]
        steps.add("a33_defaults_run2_no_packet_leaves_loopback", ok, "; ".join(why))
    else:
        steps.add("a33_defaults_run2_no_packet_leaves_loopback", None, "run 2 was not run")
    for k in ("no_listening_tcp_or_udp_socket", "no_heimdall_network_socket", "loopback_traffic_explained",
              "control_endpoint_is_per_user", "store_and_logs_hold_no_session_content", "account_files_hold_no_canary",
              "transport_off_until_asked_for", "no_bundle_until_asked_for", "no_extension_loads", "no_self_update",
              "local_history_is_owner_only"):
        why = [f"run {n}: {w}" for n in runs for w in results[(n, k)][1]]
        steps.add(f"a33_defaults_{k}", not why, "; ".join(why))
    rows, unknown = row_checks(rows_by_slug, results, runs, telemetry_settings)
    for slug, name, src, ok, why, covered, not_checked in rows:
        steps.add(f"a33_privacy_{slug}", ok, "; ".join(why))
        result["privacy_rows"].append({"row": name, "source": src, "step": f"a33_privacy_{slug}", "ok": ok, "why": why,
                                       "covered": covered, "not_checked": not_checked})
    steps.add("a33_privacy_rows_all_mapped", not [r for r in rows if r[4] and "has no check" in r[4][0]] and not unknown,
              "; ".join([f"no check for row {r[1]}" for r in rows if r[4] and "has no check" in r[4][0]] +
                        [f"a check for a row the document no longer has: {u}" for u in unknown]))
    if len(runs) < 2:
        steps.add("a33_defaults_both_runs", False, "the defaults audit needs both runs (--runs 1,2)")
    # The log.
    for n in runs:
        rec = result["runs"][f"run{n}"]
        log.append(f"{rec['label']}:")
        log.append(f"  capabilities: {json.dumps(rec['caps'], sort_keys=True)}")
        for k, c in rec["checks"].items():
            log.append(f"  {k}: {'ok' if c['ok'] else 'FAILED'}; observed {json.dumps(c['observed'], sort_keys=True)}")
            for w in c["why"]:
                log.append(f"    why: {w}")
        for h in rec["expected_hits"]:
            log.append(f"  expected: {h['file']}: {h['needle']} ({h['form']}): {h['why']}")
    log.append("privacy-defaults rows:")
    for r in result["privacy_rows"]:
        log.append(f"  {r['row']} ({r['source']}): {'ok' if r['ok'] else 'FAILED'} [{r['step']}]")
        for c in r["covered"]:
            log.append(f"    checked: {c}")
        for c in r["not_checked"]:
            log.append(f"    not checked: {c}")
        for w in r["why"]:
            log.append(f"    why: {w}")
    result["steps"] = steps.items
    result["exit_code"] = 1 if steps.failed() else 0
    result["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stdout = [f"### {TARGET}"] + steps.lines() + [f"{NAME}: {'FAIL' if steps.failed() else 'PASS'}"]
    log += stdout
    return L.finish(out, NAME, result, log, stdout, guard)


def property_names(schema):
    """Every key of every `properties` object of a JSON schema."""
    out = set()
    if isinstance(schema, dict):
        for k, v in schema.items():
            if k == "properties" and isinstance(v, dict):
                out.update(v)
            out |= property_names(v)
    elif isinstance(schema, list):
        for v in schema:
            out |= property_names(v)
    return out


def caps_summary(text):
    """{root|account: {CapEff: [names], CapBnd: [names]}} from caps.txt."""
    out = {}
    for line in (text or "").splitlines():
        who, _, rest = line.partition(" ")
        caps = dict(re.findall(r"(Cap\w+): ([0-9a-f]+)", rest))
        out[who] = {k: L.cap_names(v) for k, v in caps.items() if k in ("CapEff", "CapBnd")}
    return out


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
