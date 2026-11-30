#!/usr/bin/env python3
"""Self-tests of the M08 A33 harnesses on synthetic inputs (tests/native/m08/a33/README.md).

Usage: python3 -I tests/native/m08/a33/a33-selftest.py
Safe on any host: no Heimdall executable, container or network is used. Every input is made in
a new temporary directory, removed at the end: per-run canaries, a synthetic OpenSSH ed25519
private key (random bytes in the format; never a real key), fake executables, archives, kept
journeys and observer output. Each case runs artifact-scan.py or audit-analyze.py as a child
process and checks its exit code, the step it must fail, and that nothing it wrote or printed
holds a canary value, the canary prefix or a key byte form.
Prints `ok <case>` or `FAIL <case>` per case and a summary line; exit 0 when every case passed.
"""

import base64
import hashlib
import importlib.util
import io
import json
import os
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = load("a33lib", HERE / "a33lib.py")
A = load("audit_analyze", HERE / "audit-analyze.py")
RESULTS = []


def report(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(("ok   " if ok else "FAIL ") + name + ("" if ok or not detail else f" ({detail})"))


# --------------------------------------------------------------------------- synthetic material


def ssh_string(b):
    return struct.pack(">I", len(b)) + b


def fake_ed25519(comment):
    """(private key text, public key line) in the unencrypted OpenSSH format, from random bytes."""
    seed, pub = secrets.token_bytes(32), secrets.token_bytes(32)
    pubblob = ssh_string(b"ssh-ed25519") + ssh_string(pub)
    check = secrets.token_bytes(4)
    priv = check + check + ssh_string(b"ssh-ed25519") + ssh_string(pub) + ssh_string(seed + pub) + \
        ssh_string(comment.encode())
    pad = 1
    while len(priv) % 8:
        priv += bytes([pad])
        pad += 1
    blob = L.OPENSSH_MAGIC + ssh_string(b"none") + ssh_string(b"none") + ssh_string(b"") + struct.pack(">I", 1) + \
        ssh_string(pubblob) + ssh_string(priv)
    b64 = base64.b64encode(blob).decode()
    body = "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70))
    return f"{L.OPENSSH_BEGIN}\n{body}\n{L.OPENSSH_END}\n", f"ssh-ed25519 {base64.b64encode(pubblob).decode()} {comment}\n"


def fake_elf(extra=b""):
    return b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + secrets.token_bytes(256) + extra


def tar_gz(path, members):
    with tarfile.open(path, "w:gz") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith("heimdall") else 0o644
            t.addfile(info, io.BytesIO(data))


def sqlite_file(path, rows):
    """A SQLite file with the given {table: [text values]} (every table gets one TEXT column)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    for table, values in rows.items():
        col = "route_json" if table == "destination_routes" else "v"
        con.execute(f'CREATE TABLE "{table}" ({col} TEXT)')
        for v in values:
            con.execute(f'INSERT INTO "{table}" VALUES (?)', (v,))
    con.commit()
    con.close()


def write(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    os.chmod(path, mode)


def envelope(data):
    return json.dumps({"schema_version": 1, "state": "succeeded", "code": "OK", "data": data, "warnings": []})


class World:
    """Per-run canaries and keys, and the forms none of the harnesses' output may hold."""

    def __init__(self, tmp):
        self.tmp = Path(tmp)
        self.canary_file = self.tmp / "canaries.env"
        names = sorted(L.CANARIES)
        L.make_canaries(self.canary_file, names, ["session", "run", "connect", "preview"])
        self.values, _ = L.read_canaries(self.canary_file)
        self.key, self.pub = fake_ed25519("hm-a33-selftest-k0")
        self.host_key, self.host_pub = fake_ed25519("hm-a33-selftest-host")
        n = L.key_needle("k", self.key)
        self.forbidden = [v.encode() for v in self.values.values()] + [L.PREFIX_B]
        self.forbidden += [f for label, f in n.forms if label == "pem" or label.startswith("seed:")]
        self.forbidden += [line.encode() for line in self.key.splitlines()[1:-1]]

    def clean(self, *blobs):
        return not any(f in b for b in blobs for f in self.forbidden)


def run_tool(script, args):
    p = subprocess.run([sys.executable, "-I", str(HERE / script)] + [str(a) for a in args],
                       capture_output=True, timeout=300)
    return p.returncode, p.stdout, p.stderr


def outputs(out_dir, stdout, stderr):
    blobs = [stdout, stderr]
    for f in sorted(Path(out_dir).glob("*")) if Path(out_dir).is_dir() else []:
        if f.is_file() and f.suffix in (".json", ".log"):
            blobs.append(f.read_bytes())
    return blobs


def step_result(out_dir, step):
    try:
        res = json.loads((Path(out_dir) / "result.json").read_text())
    except (OSError, ValueError):
        return None
    for s in res.get("steps", []):
        if s["step"] == step:
            return s["result"]
    return "absent"


# --------------------------------------------------------------------------- the artifact scan


def scan_base(w, root):
    """Two archives and a clean kept journey that updated from the older one."""
    exe_old, exe_new = fake_elf(L.PREFIX_B + b"\x00marker constant"), fake_elf()
    tar_gz(root / "old.tar.gz", {"pkg-old/heimdall": exe_old, "pkg-old/install.sh": b"#!/bin/sh\necho install\n"})
    tar_gz(root / "new.tar.gz", {"pkg-new/heimdall": exe_new, "pkg-new/install.sh": b"#!/bin/sh\necho install\n",
                                 "pkg-new/docs/operations/install.md": b"# Install\n"})
    k = root / "keep"
    write(k / "KEPT", L.KEEP_FORMAT + "\n")
    write(k / "facts.txt", "journey=lifecycle\nbuild=release\narchives=two\nhome=/home/soaks\nheimdall_home=\nuid=1000\n"
          f"old_exe_sha256={hashlib.sha256(exe_old).hexdigest()}\nnew_exe_sha256={hashlib.sha256(exe_new).hexdigest()}\n")
    write(k / "installer" / "install.out", "install: installed heimdall to ~/.local/bin/heimdall\n")
    write(k / "installer" / "update.out", "install: updated; the previous executable is ~/.local/bin/heimdall.previous\n")
    remaining = [
        {"kind": "migration_backup", "path_display": "~/.local/state/heimdall/state.db.v14.backup",
         "sensitivity": "authority_records"},
        {"kind": "previous_binary", "path_display": "~/.local/bin/heimdall.previous", "sensitivity": "public"},
        {"kind": "state_store", "path_display": "~/.local/state/heimdall/state.db", "sensitivity": "authority_records"},
        {"kind": "backup", "path_display": "~/.local/state/heimdall/backups/ssh_config.1", "sensitivity": "secret_material"},
        {"kind": "log", "path_display": "~/.local/state/heimdall/log", "sensitivity": "identifiers"},
    ]
    write(k / "product" / "uninstall.txt", "Uninstall preview...\r\n\x1b[1mConfirm\x1b[0m\r\n" +
          envelope({"remaining": remaining}) + "\r\n")
    write(k / "needles" / "canaries.env", w.canary_file.read_bytes())
    write(k / "needles" / "keys" / "journey-k0.key", w.key)
    write(k / "needles" / "keys" / "journey-k0.pub", w.pub)
    write(k / "needles" / "keys" / "fixture-sshd-host.key", w.host_key)
    write(k / "needles" / "keys" / "fixture-sshd-host.pub", w.host_pub)
    h = k / "home"
    blob = w.pub.split()[1]
    sqlite_file(h / ".local/state/heimdall/state.db", {"identities": [blob], "events": ["runtime started"]})
    sqlite_file(h / ".local/state/heimdall/state.db.v14.backup", {"identities": [blob]})
    write(h / ".local/bin/heimdall.previous", exe_old, 0o755)
    write(h / ".local/state/heimdall/backups/ssh_config.1", f"# {w.values['config_comment']}\nHost before\n")
    write(h / ".local/state/heimdall/log/heimdall.log", "2026-11-30T00:00:00Z INFO runtime started\n")
    write(h / ".ssh/config", f"# {w.values['config_comment']}\nHost before\n")
    write(root / "install-ps1.out", "﻿install: installed heimdall\r\n".encode("utf-16-le"))
    return {"exe_old": exe_old}


def scan_case(w, base, name, mutate, step, expect_exit=1, ps1=True, expect="FAILED"):
    case = Path(tempfile.mkdtemp(dir=w.tmp, prefix="scan."))
    shutil.copytree(base, case / "b", symlinks=True)
    b = case / "b"
    if mutate:
        mutate(b)
    args = ["--archive", b / "old.tar.gz", "--archive", b / "new.tar.gz", "--journey", b / "keep", "--out", case / "out"]
    if ps1:
        args += ["--install-ps1-output", b / "install-ps1.out"]
    rc, so, se = run_tool("artifact-scan.py", args)
    got = step_result(case / "out", step) if step else None
    ok = rc == expect_exit and (step is None or got == expect) and w.clean(*outputs(case / "out", so, se))
    report(f"artifact-scan: {name}", ok, f"exit {rc}, {step} {got}")
    return case / "out"


def scan_tests(w):
    root = w.tmp / "scan-base"
    root.mkdir()
    scan_base(w, root)
    v = w.values
    out = scan_case(w, root, "a clean journey passes, and lists every residue item with its sensitivity and "
                    "source line", None, None, expect_exit=0)
    try:
        res = json.loads((out / "result.json").read_text())
        mig = [e for e in res["residue"] if e["kind"] == "migration_backup"][0]
        ok = (all(s["result"] == "ok" for s in res["steps"]) and mig["sensitivity"] == "authority_records" and
              mig["source"].startswith("crates/heimdall/src/uninstall_cmd.rs:") and "sensitivity_doc" in mig and
              res["expected_hits"] and res["controls"][0]["found_in"] >= 1)
    except (OSError, ValueError, KeyError, IndexError):
        ok = False
    report("artifact-scan: the clean result cites the product's residue table and finds its controls", ok)

    def in_backup(text):
        def m(b):
            p = b / "keep/home/.local/state/heimdall/state.db.v14.backup"
            con = sqlite3.connect(str(p))
            con.execute("INSERT INTO identities VALUES (?)", (text,))
            con.commit()
            con.close()
        return m

    scan_case(w, root, "a session canary planted in a migration backup (a SQLite cell) fails",
              in_backup("output: " + v["session_output"]), "a33_migration_backups_hold_no_canary_or_private_key")
    scan_case(w, root, "a canary base64-encoded inside a migration backup fails",
              in_backup(base64.b64encode(b"x" + v["run_argv"].encode()).decode()),
              "a33_migration_backups_hold_no_canary_or_private_key")
    scan_case(w, root, "the user-configuration canary in a migration backup (not secret_material) fails",
              in_backup(v["config_comment"]), "a33_migration_backups_hold_no_canary_or_private_key")

    def in_install(data):
        def m(b):
            with open(b / "keep/installer/install.out", "ab") as f:
                f.write(data if isinstance(data, bytes) else data.encode())
        return m

    scan_case(w, root, "the fixture private key planted in install.sh output fails", in_install(w.key),
              "a33_install_sh_output_holds_no_canary_or_private_key")
    # A body line that carries bytes of the private seed (M03's K_ca rule; the lines before it hold
    # public bytes only).
    one_line = [f.decode() for lbl, f in L.key_needle("k", w.key).forms if lbl.startswith("pem-line@")][0]
    scan_case(w, root, "one body line of the fixture key in install.sh output fails", in_install("dbg " + one_line + "\n"),
              "a33_install_sh_output_holds_no_canary_or_private_key")
    scan_case(w, root, "armour split over two lines, in another casing, fails",
              in_install("-----begin openssh\n private key-----\n"), "a33_install_sh_output_holds_no_canary_or_private_key")
    scan_case(w, root, "an unknown key's armour fails", in_install("-----BEGIN EC " + "PRIVATE KEY-----\nMHcCAQEE\n"),
              "a33_install_sh_output_holds_no_canary_or_private_key")
    scan_case(w, root, "the environment canary in install.sh output fails", in_install(v["env_value"] + "\n"),
              "a33_install_sh_output_holds_no_canary_or_private_key")

    def ps1(text):
        def m(b):
            write(b / "install-ps1.out", ("﻿" + text).encode("utf-16-le"))
        return m

    scan_case(w, root, "a canary in UTF-16LE install.ps1 output fails", ps1("install: " + v["key_comment"] + "\r\n"),
              "a33_install_ps1_output_holds_no_canary_or_private_key")
    scan_case(w, root, "no install.ps1 output is reported as skipped, never as passed", None,
              "a33_install_ps1_output_holds_no_canary_or_private_key", expect_exit=0, ps1=False, expect="skipped")

    def prev(data):
        def m(b):
            write(b / "keep/home/.local/bin/heimdall.previous", data, 0o755)
        return m

    scan_case(w, root, "a canary inside the previous-binary copy fails", prev(fake_elf(v["session_command"].encode())),
              "a33_previous_binary_holds_no_canary_or_private_key")
    scan_case(w, root, "a previous binary that is not an archive's executable fails", prev(fake_elf()),
              "a33_previous_binary_is_an_archive_executable")

    def unlisted(b):
        sqlite_file(b / "keep/home/.local/state/heimdall/state.db.v13.backup", {"identities": ["x"]})

    scan_case(w, root, "a migration backup on disk that uninstall does not list fails", unlisted,
              "a33_backups_listed_as_residue_with_their_sensitivity")

    def no_sensitivity(b):
        p = b / "keep/product/uninstall.txt"
        p.write_text(p.read_text().replace(', "sensitivity": "authority_records"}', "}", 1))

    scan_case(w, root, "a residue item without a stated sensitivity fails", no_sensitivity,
              "a33_backups_listed_as_residue_with_their_sensitivity")

    def wrong_sensitivity(b):
        p = b / "keep/product/uninstall.txt"
        p.write_text(p.read_text().replace('"sensitivity": "public"', '"sensitivity": "identifiers"', 1))

    scan_case(w, root, "a sensitivity other than the product's table states fails", wrong_sensitivity,
              "a33_backups_listed_as_residue_with_their_sensitivity")

    def in_archive(b):
        tar_gz(b / "new.tar.gz", {"pkg-new/heimdall": fake_elf(), "pkg-new/docs/x.md": ("see " + v["run_output"]).encode()})

    scan_case(w, root, "a canary in an archive's file fails", in_archive, "a33_archives_hold_no_canary_or_private_key")

    def marker_in_data(b):
        tar_gz(b / "new.tar.gz", {"pkg-new/heimdall": fake_elf(), "pkg-new/docs/x.md": L.PREFIX_B + b"TRUNC"})

    scan_case(w, root, "the bare canary prefix in an archive's data file fails (it is allowed in executables only)",
              marker_in_data, "a33_archives_hold_no_canary_or_private_key")

    def named(b):
        write(b / f"keep/home/.local/state/heimdall/log/{v['session_command']}.log", "x\n")

    out = scan_case(w, root, "a file named after a canary is withheld by name and still scanned", named, None,
                    expect_exit=0)
    report("artifact-scan: a withheld file name never reaches the result", w.clean(*outputs(out, b"", b"")))

    def refused_uninstall(b):
        write(b / "keep/product/uninstall.txt", json.dumps({"schema_version": "1", "state": "failed",
                                                            "code": "CAPABILITY_UNAVAILABLE", "data": {"error": {}}}) + "\n")

    scan_case(w, root, "an uninstall that listed nothing fails the completeness step (residue unknown)",
              refused_uninstall, "a33_scan_inputs_complete")

    def no_kept(b):
        (b / "keep/KEPT").unlink()

    scan_case(w, root, "a directory journey.sh did not keep is refused (exit 2)", no_kept, None, expect_exit=2)
    if os.geteuid() != 0:
        def unreadable(b):
            os.chmod(b / "keep/home/.local/state/heimdall/log/heimdall.log", 0)

        scan_case(w, root, "a residue file it cannot read fails the completeness step", unreadable,
                  "a33_scan_inputs_complete")
    else:
        report("artifact-scan: an unreadable file (skipped: root reads every file)", True)


# --------------------------------------------------------------------------- the defaults audit


def audit_base(w, root):
    exe = fake_elf()
    tar_gz(root / "archive.tar.gz", {
        "pkg/heimdall": exe, "pkg/install.sh": b"#!/bin/sh\n",
        "pkg/schemas/configuration/config.schema.json": json.dumps(
            {"type": "object", "properties": {"retention": {"properties": {"operations": {"type": "string"}}}}}).encode(),
        "pkg/examples/skills/heimdall/SKILL.md": b"---\nname: heimdall\n---\nUse heimdall.\n"})
    out = root / "out"
    out.mkdir()
    write(out / "canaries.env", w.canary_file.read_bytes())
    write(out / "network.json", json.dumps({"name": "hm-a33-t-internal", "internal": True, "driver": "bridge",
                                            "ipv6": False}))
    exe_sha = hashlib.sha256(exe).hexdigest()
    for n in (1, 2):
        d = out / f"run{n}"
        for f, t in (("product.exit", "0"), ("observer.exit", "0"), ("journey.exit", "0"), ("window-start", "1000.0"),
                     ("journey.done", "2000.0"), ("settle.txt", "interfaces=eth0 waited=6.0s quiet_for=5.0s"),
                     ("account.txt", "uid=1000 home=/home/soaks home_mode=700"),
                     ("caps.txt", "root CapPrm: 00000000a80425fb CapEff: 00000000a80425fb CapBnd: 00000000a80425fb \n"
                                  "account CapPrm: 0000000000000000 CapEff: 0000000000000000 CapBnd: 00000000a80425fb \n")):
            write(d / f, t + "\n")
        write(d / "journey.log", "".join(f"test {s} ... ok\n" for s in A.REQUIRED_STEPS) +
              "test a31_update_is_refused_while_the_runtime_runs ... skipped (one archive)\n")
        netmode = "none" if n == 1 else "hm-a33-t-internal"
        cont = [{"name": f"/hm-a33-t-product{n}", "privileged": False, "network_mode": netmode, "pid_mode": "",
                 "cap_add": None, "cap_drop": None, "port_bindings": {}, "publish_all": False, "readonly_rootfs": False},
                {"name": f"/hm-a33-t-observer{n}", "privileged": False, "network_mode": "container:x", "pid_mode": "container:x",
                 "cap_add": ["NET_RAW", "SYS_PTRACE", "DAC_READ_SEARCH"], "cap_drop": ["ALL"], "port_bindings": {},
                 "publish_all": False,
                 "readonly_rootfs": True}]
        write(d / "containers.jsonl", "".join(json.dumps(c) + "\n" for c in cont))
        (d / "writable-new").mkdir()
        write(d / "writable-new" / "index.tsv", "")
        k = d / "journey"
        write(k / "KEPT", L.KEEP_FORMAT + "\n")
        write(k / "facts.txt", f"journey=lifecycle\nbuild=release\narchives=one\nhome=/home/soaks\nheimdall_home=\nuid=1000\n"
              f"sshd_port=40022\nnew_exe_sha256={exe_sha}\ninstalled_exe_sha256_while_serving={exe_sha}\n")
        write(k / "needles" / "canaries.env", w.canary_file.read_bytes())
        write(k / "needles" / "keys" / "journey-k0.key", w.key)
        write(k / "needles" / "keys" / "journey-k0.pub", w.pub)
        write(k / "product" / "uninstall.txt", envelope({"remaining": [
            {"kind": "state_store", "path_display": "~/.local/state/heimdall/state.db", "sensitivity": "authority_records"},
            {"kind": "backup", "path_display": "~/.local/state/heimdall/backups/ssh_config.1",
             "sensitivity": "secret_material"}]}) + "\n")
        write(k / "product" / "support-bundle-preview.json", envelope(
            {"preview": "heimdall-support-bundle 1\nfile manifest.json 100\n", "out": None, "inverse_map": None}))
        write(k / "product" / "stop-preview.json", envelope({"running": True, "open_operations": 0, "held_bindings": 1,
                                                              "in_memory_keys": 0, "migration_backups": 0}))
        write(k / "product" / "unix-sockets.jsonl", json.dumps(
            {"path": ".local/state/heimdall/run/control.sock", "mode": "0600", "uid": 1000,
             "dirs": [{"path": ".local/state/heimdall/run", "mode": "0700", "uid": 1000},
                      {"path": ".local/state/heimdall", "mode": "0700", "uid": 1000}]}) + "\n")
        h = k / "home"
        tables = {t: [] for t in A.TRANSPORT_TABLES}
        tables.update(identities=[w.pub.split()[1]], destination_routes=[], events=["runtime started"])
        sqlite_file(h / ".local/state/heimdall/state.db", tables)
        write(h / ".local/state/heimdall/log/heimdall.log", "INFO runtime started\n")
        write(h / ".local/state/heimdall/backups/ssh_config.1", f"# {w.values['config_comment']}\n")
        write(h / ".config/heimdall/config.toml", "# Heimdall configuration\n")
        write(h / ".ssh/config", f"# {w.values['config_comment']}\nHost before-install\n")
        modes = ["dir\t0700\t1000\t4096\t.config", "dir\t0700\t1000\t4096\t.config/heimdall",
                 "file\t0600\t1000\t25\t.config/heimdall/config.toml", "dir\t0755\t1000\t4096\t.local",
                 "dir\t0700\t1000\t4096\t.local/state", "dir\t0700\t1000\t4096\t.local/state/heimdall",
                 "file\t0600\t1000\t8192\t.local/state/heimdall/state.db",
                 "dir\t0700\t1000\t4096\t.local/state/heimdall/log",
                 "file\t0600\t1000\t21\t.local/state/heimdall/log/heimdall.log",
                 "dir\t0700\t1000\t4096\t.local/state/heimdall/run",
                 "socket\t0600\t1000\t0\t.local/state/heimdall/run/control.sock"]
        write(k / "modes.txt", "\n".join(modes) + "\n")
        a = d / "auditor"
        ifaces = ["lo", "tunl0"] if n == 1 else ["eth0", "lo", "tunl0"]
        flags = {"lo": 0x49, "tunl0": 0x80, "eth0": 0x1043}
        write(a / "ready", "900.0\n")
        write(a / "done", "2001.5\n")
        write(a / "status.json", json.dumps({"started": 900.0, "finished": 2001.5, "stopped_by": "stop file",
                                             "packets": 4, "kernel_packets": 4, "kernel_drops": 0, "samples": 11000,
                                             "processes_seen": 40, "errors": [], "interfaces": ifaces}))
        flow = [{"t": 1100.0, "iface": "lo", "dir": "outgoing", "eth": "0x0800", "l4": "tcp", "src": "127.0.0.1",
                 "dst": "127.0.0.1", "sport": 51000, "dport": 40022, "len": 74},
                {"t": 1100.1, "iface": "lo", "dir": "host", "eth": "0x0800", "l4": "tcp", "src": "127.0.0.1",
                 "dst": "127.0.0.1", "sport": 40022, "dport": 51000, "len": 74}]
        write(a / "packets.jsonl", "".join(json.dumps(p) + "\n" for p in flow))
        c0 = {i: {"rx_packets": 3, "tx_packets": 3} for i in ifaces}
        c1 = {i: ({"rx_packets": 50, "tx_packets": 50} if i == "lo" else {"rx_packets": 3, "tx_packets": 3}) for i in ifaces}
        write(a / "ifaces.jsonl", json.dumps({"t": 900.0, "interfaces": ifaces,
                                              "flags": {i: flags[i] for i in ifaces}}) + "\n" +
              json.dumps({"t": 900.0, "counters": c0}) + "\n" + json.dumps({"t": 1500.0, "counters": c1}) + "\n")
        socks = [{"proto": "tcp", "local": "127.0.0.1", "lport": 40022, "remote": "0.0.0.0", "rport": 0, "state": "LISTEN",
                  "uid": 1000, "inode": 111, "t": 1050.0,
                  "holders": [{"pid": 40, "exe": "/usr/sbin/sshd", "comm": "sshd", "uid": 1000}]},
                 {"proto": "tcp", "local": "127.0.0.1", "lport": 51000, "remote": "127.0.0.1", "rport": 40022,
                  "state": "ESTABLISHED", "uid": 1000, "inode": 112, "t": 1100.0,
                  "holders": [{"pid": 60, "exe": "/usr/bin/ssh", "comm": "ssh", "uid": 1000}]}]
        if n == 2:
            socks += [{"proto": "udp", "local": "127.0.0.11", "lport": 45678, "remote": "0.0.0.0", "rport": 0,
                       "state": "UNCONNECTED", "uid": 0, "inode": 5, "t": 900.0, "holders": []},
                      {"proto": "tcp", "local": "127.0.0.11", "lport": 39999, "remote": "0.0.0.0", "rport": 0,
                       "state": "LISTEN", "uid": 0, "inode": 6, "t": 900.0, "holders": []}]
        write(a / "sockets.jsonl", "".join(json.dumps(s) + "\n" for s in socks))
        write(a / "unix.jsonl", json.dumps({"inode": 9090, "path": "/home/soaks/.local/state/heimdall/run/control.sock",
                                            "listening": True, "t": 1060.0,
                                            "holders": [{"pid": 50, "exe": "/home/soaks/.local/bin/heimdall",
                                                         "comm": "heimdall", "uid": 1000}]}) + "\n")
        procs = [{"event": "seen", "pid": 1, "ppid": 0, "uid": 0, "comm": "docker-init", "exe": "/sbin/docker-init", "start": 1},
                 {"event": "seen", "pid": 40, "ppid": 30, "uid": 1000, "comm": "sshd", "exe": "/usr/sbin/sshd", "start": 5},
                 {"event": "seen", "pid": 50, "ppid": 1, "uid": 1000, "comm": "heimdall",
                  "exe": "/home/soaks/.local/bin/heimdall", "start": 6},
                 {"event": "seen", "pid": 60, "ppid": 50, "uid": 1000, "comm": "ssh", "exe": "/usr/bin/ssh", "start": 7},
                 {"event": "maps", "pid": 50, "exe": "/home/soaks/.local/bin/heimdall",
                  "mapped": ["/home/soaks/.local/bin/heimdall", "/usr/lib/aarch64-linux-gnu/libc.so.6",
                             "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", "/usr/lib/aarch64-linux-gnu/libgcc_s.so.1",
                             "/home/soaks/.local/state/heimdall/state.db-shm"],
                  "exec": ["/home/soaks/.local/bin/heimdall", "/usr/lib/aarch64-linux-gnu/libc.so.6",
                           "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", "/usr/lib/aarch64-linux-gnu/libgcc_s.so.1"]}]
        write(a / "procs.jsonl", "".join(json.dumps(p) + "\n" for p in procs))
    return root


def audit_case(w, base, name, mutate, steps, expect_exit=1, repo=None):
    case = Path(tempfile.mkdtemp(dir=w.tmp, prefix="audit."))
    shutil.copytree(base, case / "b", symlinks=True)
    b = case / "b"
    if mutate:
        mutate(b)
    args = ["--out", b / "out", "--archive", b / "archive.tar.gz"] + (["--repo", repo] if repo else [])
    rc, so, se = run_tool("audit-analyze.py", args)
    got = {s: step_result(b / "out", s) for s in steps}
    ok = rc == expect_exit and all(g == "FAILED" for g in got.values()) and w.clean(*outputs(b / "out", so, se))
    report(f"defaults-audit: {name}", ok, f"exit {rc}, {got}")
    return b / "out"


def jl(path, row):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def audit_tests(w):
    root = w.tmp / "audit-base"
    root.mkdir()
    audit_base(w, root)
    v = w.values
    out = audit_case(w, root, "clean synthetic runs pass every step", None, [], expect_exit=0)
    try:
        res = json.loads((out / "result.json").read_text())
        rows = {r["row"] for r in res["privacy_rows"]}
        doc_rows = {n for n, _d, _s in A.privacy_rows(REPO)}
        ok = all(s["result"] == "ok" for s in res["steps"]) and rows == doc_rows and \
            all(r["covered"] for r in res["privacy_rows"])
        stdout_ok = True
    except (OSError, ValueError, KeyError):
        ok = stdout_ok = False
    report("defaults-audit: every privacy-defaults row has a step, named by its row, with what it checks", ok and stdout_ok)

    def r2(rel):
        return lambda b: b / "out" / "run2" / rel

    def heimdall_listens(b):
        jl(b / "out/run1/auditor/sockets.jsonl", {
            "proto": "tcp", "local": "0.0.0.0", "lport": 7000, "remote": "0.0.0.0", "rport": 0, "state": "LISTEN",
            "uid": 1000, "inode": 7, "t": 1200.0,
            "holders": [{"pid": 50, "exe": "/home/soaks/.local/bin/heimdall", "comm": "heimdall", "uid": 1000}]})

    audit_case(w, root, "a TCP socket Heimdall listens on fails (listening ports, network sockets, the row)",
               heimdall_listens, ["a33_defaults_no_listening_tcp_or_udp_socket", "a33_defaults_no_heimdall_network_socket",
                                  "a33_privacy_listening_network_ports"])

    def udp_listener(b):
        jl(b / "out/run2/auditor/sockets.jsonl", {
            "proto": "udp6", "local": "::", "lport": 5353, "remote": "::", "rport": 0, "state": "UNCONNECTED",
            "uid": 1000, "inode": 8, "t": 1200.0, "holders": [{"pid": 70, "exe": "/usr/sbin/avahi-daemon",
                                                               "comm": "avahi-daemon", "uid": 1000}]})

    audit_case(w, root, "a bound UDP socket of another program fails", udp_listener,
               ["a33_defaults_no_listening_tcp_or_udp_socket"])

    def packet_out(b):
        jl(b / "out/run2/auditor/packets.jsonl", {"t": 1300.0, "iface": "eth0", "dir": "outgoing", "eth": "0x0800",
                                                  "l4": "tcp", "src": "172.18.0.2", "dst": "192.0.2.1", "sport": 40000,
                                                  "dport": 443, "len": 74})
        jl(b / "out/run2/auditor/ifaces.jsonl", {"t": 1999.0, "counters": {"lo": {"rx_packets": 50, "tx_packets": 50},
                                                                           "eth0": {"rx_packets": 3, "tx_packets": 4}}})

    audit_case(w, root, "a packet to a non-loopback address fails (the capture and the kernel counter)", packet_out,
               ["a33_defaults_run2_no_packet_leaves_loopback", "a33_privacy_network_connections_made_by_heimdall_itself",
                "a33_privacy_usage_data_telemetry"])

    def counter_only(b):
        jl(b / "out/run2/auditor/ifaces.jsonl", {"t": 1999.0, "counters": {"lo": {"rx_packets": 50, "tx_packets": 50},
                                                                           "eth0": {"rx_packets": 3, "tx_packets": 9}}})

    audit_case(w, root, "a sent packet only the kernel counted (not captured) still fails", counter_only,
               ["a33_defaults_run2_no_packet_leaves_loopback"])

    def dns(b):
        jl(b / "out/run2/auditor/packets.jsonl", {"t": 1400.0, "iface": "lo", "dir": "outgoing", "eth": "0x0800",
                                                  "l4": "udp", "src": "127.0.0.1", "dst": "127.0.0.11", "sport": 33333,
                                                  "dport": 53, "len": 80})

    audit_case(w, root, "an unattributed name lookup through Docker's resolver fails", dns,
               ["a33_defaults_loopback_traffic_explained"])

    def drops(b):
        p = b / "out/run1/auditor/status.json"
        s = json.loads(p.read_text())
        s["kernel_drops"] = 3
        p.write_text(json.dumps(s))

    audit_case(w, root, "a capture that dropped packets fails", drops,
               ["a33_defaults_run1_no_network_observer_complete"])

    def in_store(b):
        con = sqlite3.connect(str(b / "out/run1/journey/home/.local/state/heimdall/state.db"))
        con.execute("INSERT INTO events VALUES (?)", ("ran: " + v["session_command"],))
        con.commit()
        con.close()

    audit_case(w, root, "a session command in the store fails (store and logs, the recording row)", in_store,
               ["a33_defaults_store_and_logs_hold_no_session_content",
                "a33_privacy_recording_of_commands_output_or_keystrokes"])

    def in_log_hex(b):
        with open(b / "out/run2/journey/home/.local/state/heimdall/log/heimdall.log", "a") as f:
            f.write("bytes=" + v["connect_keystrokes"].encode().hex() + "\n")

    audit_case(w, root, "typed keystrokes hex-encoded in the log fail", in_log_hex,
               ["a33_defaults_store_and_logs_hold_no_session_content"])

    def config_in_store(b):
        with open(b / "out/run1/journey/home/.local/state/heimdall/log/heimdall.log", "a") as f:
            f.write(v["config_comment"] + "\n")

    audit_case(w, root, "the user-configuration canary in the log fails (it is allowed only in the user's files)",
               config_in_store, ["a33_defaults_store_and_logs_hold_no_session_content"])

    def no_control(b):
        p = b / "out/run1/journey/home/.local/state/heimdall/state.db"
        p.unlink()
        tables = {t: [] for t in A.TRANSPORT_TABLES}
        tables.update(identities=["no blob"], destination_routes=[])
        sqlite_file(p, tables)

    audit_case(w, root, "a store the control is not found in fails (the scan must read the store)", no_control,
               ["a33_defaults_store_and_logs_hold_no_session_content"])

    def in_tmp(b):
        write(b / "out/run2/writable-new/0001", "cache " + v["run_output"] + "\n")

    audit_case(w, root, "a canary in a new file under /tmp fails", in_tmp, ["a33_defaults_account_files_hold_no_canary"])

    def plugin_map(b):
        jl(b / "out/run1/auditor/procs.jsonl", {"event": "maps", "pid": 50, "exe": "/home/soaks/.local/bin/heimdall",
                                                "mapped": ["/home/soaks/.config/heimdall/plugins/x.so"],
                                                "exec": ["/home/soaks/.config/heimdall/plugins/x.so"]})

    audit_case(w, root, "a plug-in a Heimdall process maps fails", plugin_map,
               ["a33_defaults_no_extension_loads", "a33_privacy_plug_ins_helpers_or_skills_installed_or_loaded_automatically"])

    def data_map_elsewhere(b):
        jl(b / "out/run2/auditor/procs.jsonl", {"event": "maps", "pid": 50, "exe": "/home/soaks/.local/bin/heimdall",
                                                "mapped": ["/tmp/blob.bin"], "exec": []})

    audit_case(w, root, "a file outside the system's and Heimdall's directories mapped (even as data) fails",
               data_map_elsewhere, ["a33_defaults_no_extension_loads"])

    def unheld(b):
        jl(b / "out/run2/auditor/sockets.jsonl", {
            "proto": "tcp", "local": "172.18.0.2", "lport": 41000, "remote": "192.0.2.7", "rport": 443,
            "state": "SYN_SENT", "uid": 1000, "inode": 77, "t": 1300.0, "holders": []})

    audit_case(w, root, "a socket no process could be found for fails (it could be Heimdall's)", unheld,
               ["a33_defaults_no_heimdall_network_socket"])

    def up_in_none(b):
        p = b / "out/run1/auditor/ifaces.jsonl"
        p.write_text(p.read_text().replace('"tunl0": 128', '"tunl0": 129', 1))

    audit_case(w, root, "an interface other than loopback up in the no-network run fails", up_in_none,
               ["a33_defaults_run1_no_network_containers_unprivileged_no_published_port"])

    def became_ssh(b):
        jl(b / "out/run1/auditor/procs.jsonl", {"event": "exec", "pid": 50, "exe": "/usr/bin/ssh", "t": 1500.0})

    out = audit_case(w, root, "a Heimdall process that becomes the user's ssh passes (a system program)", became_ssh, [],
                     expect_exit=0)

    def became_helper(b):
        jl(b / "out/run2/auditor/procs.jsonl", {"event": "exec", "pid": 50, "exe": "/tmp/h", "t": 1500.0})

    audit_case(w, root, "a Heimdall process that becomes a program outside the system's directories fails",
               became_helper, ["a33_defaults_no_extension_loads"])

    def helper_child(b):
        jl(b / "out/run2/auditor/procs.jsonl", {"event": "seen", "pid": 61, "ppid": 50, "uid": 1000, "comm": "helper",
                                                "exe": "/home/soaks/.local/share/heimdall/helper", "start": 9})

    audit_case(w, root, "a helper a Heimdall process starts from the account's files fails", helper_child,
               ["a33_defaults_no_extension_loads"])

    def skill_copy(b):
        write(b / "out/run1/journey/home/.claude/skills/heimdall/SKILL.md", b"---\nname: heimdall\n---\nUse heimdall.\n")

    audit_case(w, root, "a skill copied into an agent's directory fails", skill_copy, ["a33_defaults_no_extension_loads"])

    def transport_key(b):
        con = sqlite3.connect(str(b / "out/run2/journey/home/.local/state/heimdall/state.db"))
        con.execute("INSERT INTO transport_keys VALUES ('endpoint')")
        con.commit()
        con.close()

    audit_case(w, root, "a transport endpoint key in the store fails", transport_key,
               ["a33_defaults_transport_off_until_asked_for",
                "a33_privacy_reachability_through_a_relay_or_peer_to_peer_transport"])

    def served(b):
        write(b / "out/run1/journey/product/stop-preview.json", envelope(
            {"running": True, "remote": [{"kind": "iroh_endpoint", "id": "e1", "effect": "stops serving"}]}))

    audit_case(w, root, "a served transport in the stop preview fails", served, ["a33_defaults_transport_off_until_asked_for"])

    def bundle(b):
        write(b / "out/run2/journey/home/heimdall-support.txt", "heimdall-support-bundle 1\nfile manifest.json 2\n")

    audit_case(w, root, "a support bundle written without the command fails", bundle,
               ["a33_defaults_no_bundle_until_asked_for", "a33_privacy_support_bundles"])

    def export(b):
        write(b / "out/run1/writable-new/0002", json.dumps({"schema": "heimdall-portable/1", "destinations": []}))

    audit_case(w, root, "an export bundle in /tmp fails", export, ["a33_defaults_no_bundle_until_asked_for"])

    def replaced(b):
        p = b / "out/run1/journey/facts.txt"
        p.write_text(p.read_text().replace("installed_exe_sha256_while_serving=", "installed_exe_sha256_while_serving=0"))

    audit_case(w, root, "an installed executable that is not the archive's fails", replaced,
               ["a33_defaults_no_self_update", "a33_privacy_update_checks_and_self_update"])

    def open_mode(b):
        p = b / "out/run2/journey/modes.txt"
        p.write_text(p.read_text().replace("dir\t0700\t1000\t4096\t.local/state/heimdall\n",
                                           "dir\t0755\t1000\t4096\t.local/state/heimdall\n"))

    audit_case(w, root, "a state directory open to others fails", open_mode,
               ["a33_defaults_local_history_is_owner_only", "a33_privacy_local_history"])

    def abstract(b):
        write(b / "out/run1/auditor/unix.jsonl", json.dumps(
            {"inode": 9, "path": "@heimdall-control", "listening": True, "t": 1060.0,
             "holders": [{"pid": 50, "exe": "/home/soaks/.local/bin/heimdall", "comm": "heimdall", "uid": 1000}]}) + "\n")

    audit_case(w, root, "an abstract Unix socket for control fails", abstract, ["a33_defaults_control_endpoint_is_per_user"])

    def privileged(b):
        p = b / "out/run2/containers.jsonl"
        p.write_text(p.read_text().replace('"privileged": false', '"privileged": true', 1))

    audit_case(w, root, "a privileged container fails", privileged,
               ["a33_defaults_run2_internal_network_containers_unprivileged_no_published_port"])

    def journey_failed(b):
        with open(b / "out/run1/journey.log", "a") as f:
            f.write("test a31_setup_apply ... FAILED\n")

    audit_case(w, root, "a failed journey step fails the first-journey step", journey_failed,
               ["a33_defaults_run1_no_network_first_journey_completes"])

    def telemetry_setting(b):
        tar_gz(b / "archive.tar.gz", {"pkg/heimdall": fake_elf(), "pkg/schemas/configuration/config.schema.json":
                                      json.dumps({"properties": {"telemetry": {"type": "boolean"}}}).encode()})

    audit_case(w, root, "a telemetry setting in the shipped configuration schema fails", telemetry_setting,
               ["a33_privacy_usage_data_telemetry"])

    # A document row the harness has no check for: a repository copy with one more row.
    fake = w.tmp / "repo-extra-row"
    for rel in ("docs/security/privacy-defaults.md", "crates/support/src/bundle.rs", "crates/contract/src/issuer.rs",
                "crates/contract/src/project.rs", "tools/packaging/verify_artifact.py",
                "tools/packaging/release_payload.py"):
        (fake / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, fake / rel)
    doc = fake / "docs/security/privacy-defaults.md"
    doc.write_text(doc.read_text().replace("| Update checks and self-update |",
                                           "| Crash reports | None |\n| Update checks and self-update |"))
    audit_case(w, root, "a privacy-defaults row without a check fails (rows are read from the document)", None,
               ["a33_privacy_rows_all_mapped", "a33_privacy_crash_reports"], repo=fake)


# --------------------------------------------------------------------------- the shared library


def lib_tests(w):
    home = w.tmp / "home"
    (home / "j").mkdir(parents=True)
    write(home / "j" / "secret.out", "scratch\n")
    write(home / ".config/heimdall/config.toml", "x\n")
    os.symlink("/etc/hostname", home / "link")
    import socket
    sock_path = home / "s.sock"
    s = None
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(sock_path))
    except OSError:
        s = None
    dst = w.tmp / "kept-home"
    L.keep_home(str(home), str(home / "j"), str(dst), str(w.tmp / "modes.txt"), str(w.tmp / "errors.txt"))
    modes = (w.tmp / "modes.txt").read_text()
    ok = (not (dst / "j").exists() and (dst / "link").is_symlink() and (dst / ".config/heimdall/config.toml").is_file()
          and "\tj\n" not in modes and ".config/heimdall/config.toml" in modes and not (dst / "s.sock").exists())
    report("a33lib: keep-home leaves out the scratch, copies a link as a link, skips sockets, records modes", ok)
    if s is not None:
        L.list_sockets(str(home), str(home / "j"), str(w.tmp / "socks.jsonl"))
        rows = [json.loads(x) for x in (w.tmp / "socks.jsonl").read_text().splitlines()]
        report("a33lib: the socket listing records each socket's mode and its directories'",
               rows and rows[0]["path"] == "s.sock" and rows[0]["dirs"][0]["path"] == ".")
        s.close()
    else:
        report("a33lib: the socket listing (skipped: no Unix socket could be bound here)", True)
    n = L.key_needle("k", w.key)
    report("a33lib: the K_ca needle has the armoured text, the body lines carrying the seed, and the seed's forms",
           any(lbl == "pem" for lbl, _ in n.forms) and any(lbl.startswith("pem-line@") for lbl, _ in n.forms)
           and any(lbl == "seed:hex" for lbl, _ in n.forms))
    v = w.values["session_output"].encode()
    hits = L.scan_bytes(b"A" + base64.b64encode(b"zz" + v) + b"B", L.canary_needles(w.values), False)
    report("a33lib: a canary is found base64-encoded at any alignment", any(h[0] == "session_output" for h in hits))
    hits = L.scan_bytes(v.decode().encode("utf-16-le"), L.canary_needles(w.values), False)
    report("a33lib: a canary is found in UTF-16", any(h[0] == "session_output" for h in hits))
    g = L.Guard(L.canary_needles(w.values))
    report("a33lib: the leak guard refuses a canary and the bare prefix, and passes clean text",
           not g.clean(v) and not g.clean(L.PREFIX_B) and g.clean(b"test a33 ... ok"))


def pty_test(w):
    keys = w.tmp / "keys.txt"
    keys.write_text("echo hm-a33-$((6*7))\n")
    rc = subprocess.run([sys.executable, "-I", str(HERE / "pty-session.py"), str(w.tmp / "t.txt"), "20", str(keys),
                         "hm-a33-42", "--", "/bin/sh"], capture_output=True, timeout=60).returncode
    report("pty-session: types the line, waits for the sentinel, types exit (with /bin/sh)", rc == 0, f"exit {rc}")


def main():
    # Under /tmp when it exists: a Unix socket path must stay short (macOS allows 104 bytes).
    with tempfile.TemporaryDirectory(prefix="hm-a33-st.", dir="/tmp" if os.path.isdir("/tmp") else None) as tmp:
        w = World(tmp)
        lib_tests(w)
        pty_test(w)
        scan_tests(w)
        audit_tests(w)
    passed = sum(RESULTS)
    print(f"a33-selftest: {passed} passed, {len(RESULTS) - passed} failed")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
