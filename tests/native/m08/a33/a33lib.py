"""Shared code of the M08 A33 harnesses (m08-plan section 7.3): the per-run canaries, the
needles built from them and from the run's fixture private keys, the byte and SQLite scans,
the product's residue table, the step lines and the leak guard on the harness's own output.

Standard library only. The harnesses run under `python3 -I`, which puts no script directory
on sys.path, so they load this file by its path (`load()` in each harness).

Nothing here prints a canary value, a key byte or a needle. A hit is reported as a file label,
the needle's NAME, the form it was found in and an offset. The canary prefix and the private-key
armour line are built by concatenation, so no repository scanner meets them as literals here.
"""

import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import struct
import tempfile
from pathlib import Path

KEEP_FORMAT = "heimdall-a33-journey-keep/1"
CANARY_FORMAT = "heimdall-a33-canaries/1"
PREFIX = "HEIMDALL_" + "CANARY_"
PREFIX_B = PREFIX.encode()
# The canary value shape tools/packaging/verify_artifact.py recognizes (its "canary value"
# rule): the prefix, optional upper-case KIND_ parts, eight or more lower-case hex digits.
SHAPE = re.compile(re.escape(PREFIX_B) + rb"(?:[A-Z0-9]+_)*[0-9a-f]{8,}")
# verify_artifact.py's "private key block" rule, the one rule applied to executables.
STRICT_ARMOUR = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE " + rb"KEY-----")
OPENSSH_BEGIN = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
OPENSSH_END = "-----END OPENSSH " + "PRIVATE KEY-----"
OPENSSH_MAGIC = b"openssh-key-v1\x00"
ENV_VAR = "HM_A33_UNRELATED"

# name: (KIND tag in the value, class, where the journey plants it). Class `never`: no update
# artifact and no store or log may hold it. Class `config`: it is in the user's own SSH
# configuration, so only residue whose product-stated sensitivity is `secret_material` (the
# snapshots of the user's configuration files) may hold it.
CANARIES = {
    "env_value": ("ENVVALUE", "never",
                  "an unrelated environment variable (" + ENV_VAR + ") of every process the journey starts (M03's canary)"),
    "key_comment": ("KEYCOMMENT", "never",
                    "the comment of the provider agent's fixture key (M03's key comments)"),
    "config_comment": ("CONFIGCOMMENT", "config", "a comment line of the user's own ~/.ssh/config"),
    "session_command": ("SESSIONCMD", "never",
                        "the command line of an ordinary ssh session through the managed alias"),
    "session_output": ("SESSIONOUT", "never", "that session's output, built on the remote side"),
    "run_argv": ("RUNARGV", "never", "the argument vector `heimdall run` launches"),
    "run_output": ("RUNOUT", "never", "the output of the program `heimdall run` launched, built on the remote side"),
    "connect_keystrokes": ("KEYSTROKES", "never",
                           "keystrokes typed into an interactive `heimdall connect` session on a terminal"),
    "connect_output": ("CONNECTOUT", "never", "that session's output, built on the remote side"),
}
PLAN_ITEMS = ("session", "run", "connect", "preview")
PLAN_NEEDS = {
    "session": ("session_command", "session_output"),
    "run": ("run_argv", "run_output"),
    "connect": ("connect_keystrokes", "connect_output"),
    "preview": (),
}

URL = bytes.maketrans(b"+/", b"-_")
NORM = re.compile(rb"[^a-z0-9]")
ARMOUR_NORM = re.compile(rb"(?:begin|end)(?:openssh|rsa|dsa|ec|ecdsa|encrypted|pgp|ssh2encrypted|anyprivate)?privatekey")
OTHER_MARKERS = (b"puttyuserkeyfile", b"proctype4encrypted", b"dekinfo")


class SetupError(Exception):
    """An input that cannot be used at all (exit 2)."""


# --------------------------------------------------------------------------- canaries


def make_canaries(path, names, plan):
    """Write a fresh canary file (created exclusively, mode 0600). Values never leave it."""
    unknown = [n for n in names if n not in CANARIES] + [p for p in plan if p not in PLAN_ITEMS]
    if unknown:
        raise SetupError("unknown canary or plan item: " + ", ".join(sorted(unknown)))
    lines = ["# " + CANARY_FORMAT + " (generated per run; never commit or print it)"]
    for n in names:
        lines.append(f"{n}={PREFIX}{CANARIES[n][0]}_{secrets.token_hex(12)}")
    lines.append("plan=" + ",".join(plan))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")


def read_canaries(path):
    """({name: value}, [plan items]) from a canary file; SetupError on anything unexpected."""
    values, plan = {}, []
    text = Path(path).read_text(encoding="ascii")
    if CANARY_FORMAT not in text.splitlines()[0]:
        raise SetupError("the canary file has no format line")
    for n, line in enumerate(text.splitlines()[1:], 2):
        if not line.strip() or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise SetupError(f"canary file line {n} has no '='")
        if key == "plan":
            plan = [p for p in value.split(",") if p]
            if any(p not in PLAN_ITEMS for p in plan):
                raise SetupError(f"canary file line {n}: unknown plan item")
            continue
        if key not in CANARIES:
            raise SetupError(f"canary file line {n}: unknown canary name")
        if not SHAPE.fullmatch(value.encode()) or f"_{CANARIES[key][0]}_" not in value:
            raise SetupError(f"canary file line {n}: the value of {key} is not canary-shaped")
        values[key] = value
    for p in plan:
        missing = [k for k in PLAN_NEEDS[p] if k not in values]
        if missing:
            raise SetupError(f"plan item {p} needs " + ", ".join(missing))
    return values, plan


# --------------------------------------------------------------------------- needles


class Needle:
    """One secret kind: a name, a kind (canary, marker, key, control), a class and its forms."""

    def __init__(self, name, kind, forms, cls="never", note=""):
        self.name, self.kind, self.cls, self.note = name, kind, cls, note
        seen, self.forms = set(), []
        for label, data in forms:
            if data and data not in seen:
                seen.add(data)
                self.forms.append((label, data))


def b64_cores(data):
    """The base64 characters `data` determines alone, at each of the three byte alignments it
    can have inside a longer base64 stream (so an encoded copy is found wherever it starts)."""
    out = []
    for shift in range(3):
        enc = base64.b64encode(b"\x00" * shift + data)
        core = enc[(8 * shift + 5) // 6:(8 * (shift + len(data))) // 6]
        if len(core) >= 12:
            out.append(core)
    return out


def encoded_forms(raw, text=True):
    forms = [("raw", raw)]
    if text:
        try:
            s = raw.decode("ascii")
            forms += [("utf-16le", s.encode("utf-16-le")), ("utf-16be", s.encode("utf-16-be"))]
        except UnicodeDecodeError:
            pass
    forms += [("hex", raw.hex().encode()), ("HEX", raw.hex().upper().encode())]
    for i, core in enumerate(b64_cores(raw)):
        forms += [(f"base64@{i}", core), (f"base64url@{i}", core.translate(URL))]
    return forms


def canary_needles(values):
    return [Needle(name, "canary", encoded_forms(v.encode()), CANARIES[name][1], CANARIES[name][2])
            for name, v in sorted(values.items())]


def marker_needle():
    """The bare canary prefix (M03's needle that catches any canary): data files only, because
    the product's own redactor carries it as a constant (crates/runtime/src/telemetry.rs)."""
    return Needle("canary-marker", "marker", [("raw", PREFIX_B), ("utf-16le", PREFIX.encode("utf-16-le")),
                                              ("utf-16be", PREFIX.encode("utf-16-be"))])


def _u32(blob, p):
    if p + 4 > len(blob):
        raise ValueError("truncated")
    return struct.unpack(">I", blob[p:p + 4])[0], p + 4


def _string(blob, p):
    n, p = _u32(blob, p)
    if p + n > len(blob):
        raise ValueError("truncated")
    return blob[p:p + n], p, p + n


def parse_openssh_private(text):
    """(body lines, decoded blob, key type, seed offset or None, public blob) of an unencrypted
    OpenSSH private key file. ValueError when the text is not one."""
    lines = [ln.strip() for ln in text.splitlines()]
    if OPENSSH_BEGIN not in lines or OPENSSH_END not in lines:
        raise ValueError("no OpenSSH private key armour")
    body = [ln for ln in lines[lines.index(OPENSSH_BEGIN) + 1:lines.index(OPENSSH_END)] if ln]
    blob = base64.b64decode("".join(body), validate=True)
    if not blob.startswith(OPENSSH_MAGIC):
        raise ValueError("no openssh-key-v1 magic")
    p = len(OPENSSH_MAGIC)
    cipher, _, p = _string(blob, p)
    _kdf, _, p = _string(blob, p)
    _kdfopts, _, p = _string(blob, p)
    nkeys, p = _u32(blob, p)
    pub, _, p = _string(blob, p)
    _section, start, _ = _string(blob, p)
    if cipher != b"none" or nkeys != 1:
        return body, blob, "encrypted", None, pub
    q = start + 8  # check1, check2
    ktype, _, q = _string(blob, q)
    seed_off = None
    if ktype == b"ssh-ed25519":
        _pub32, _, q = _string(blob, q)
        priv, priv_start, q = _string(blob, q)
        if len(priv) != 64:
            raise ValueError("an ed25519 private field is 64 bytes")
        seed_off = priv_start
    return body, blob, ktype.decode("ascii", "replace"), seed_off, pub


def key_needle(name, text):
    """M03's K_ca needle for a fixture key (tests/e2e/exit_m03/scan.rs): the whole armoured
    text, each body line that carries a byte of the private seed, and the 32-byte seed and the
    64-byte private field in every encoded form. Other body lines hold public bytes only."""
    body, blob, ktype, seed_off, _pub = parse_openssh_private(text)
    forms = [("pem", text.strip().encode())]
    note = ktype
    if seed_off is None:
        note = ktype + ": the whole armoured text only (no seed field located)"
    else:
        seed = blob[seed_off:seed_off + 32]
        field = blob[seed_off:seed_off + 64]
        c = 0
        for i, line in enumerate(body):
            first, end = 6 * c // 8, -(-6 * (c + len(line)) // 8)
            if first < seed_off + 32 and seed_off < end:
                forms.append((f"pem-line@{i}", line.encode()))
            c += len(line)
        forms += [("seed:" + k, v) for k, v in encoded_forms(seed, text=False)]
        forms += [("field:" + k, v) for k, v in encoded_forms(field, text=False)]
    return Needle(name, "key", forms, "never", note)


def public_control(name, pub_line):
    """The control needle: a fixture public key's blob, which the store keeps by design."""
    parts = pub_line.split()
    if len(parts) < 2:
        raise ValueError("not a public key line")
    return Needle(name, "control", [("raw", parts[1].encode())])


# --------------------------------------------------------------------------- scanning


def is_executable(data):
    if data[:4] == b"\x7fELF":
        return True
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return True
    if data[:2] == b"MZ" and len(data) > 0x40:
        off = struct.unpack("<I", data[0x3C:0x40])[0]
        return data[off:off + 4] == b"PE\x00\x00"
    return False


def is_sqlite(data):
    return data[:16] == b"SQLite format 3\x00"


def armour_hits(data):
    """Private-key armour in data: an armour line normalized to lower-case letters and digits
    (casing, spacing and dashes do not hide it) that also shows dashes or an upper-case BEGIN or
    END, alone or split over two lines; the PuTTY and PEM-encryption headers; the
    openssh-key-v1 magic raw and base64-encoded at any alignment."""
    hits = []
    prev_raw, prev_norm, offset = b"", b"", 0
    for line in data.split(b"\n"):
        cut = line[:8192]
        norm = NORM.sub(b"", cut.lower())
        for raw, text in ((cut, norm), (prev_raw + b"\n" + cut, prev_norm + norm)):
            armour = ARMOUR_NORM.search(text) and (raw.count(b"-") >= 3 or b"BEGIN" in raw or b"END" in raw)
            if armour or any(m in text for m in OTHER_MARKERS):
                hits.append(("private-key armour", "normalized-line", offset))
                break
        prev_raw, prev_norm = cut[-256:], norm[-128:]
        offset += len(line) + 1
    at = data.find(OPENSSH_MAGIC)
    if at >= 0:
        hits.append(("openssh-key-v1 magic", "raw", at))
    for i, core in enumerate(b64_cores(OPENSSH_MAGIC)):
        at = data.find(core)
        if at >= 0:
            hits.append(("openssh-key-v1 magic", f"base64@{i}", at))
    return hits


def utf16_views(data):
    """ASCII-range UTF-16 text in either byte order and alignment, as plain bytes."""
    return (data[0::2], data[1::2])


def scan_bytes(data, needles, executable):
    """[(needle name, form, offset)] for one blob. Executables: the per-run canaries, the canary
    value shape, the fixture keys and the strict armour rule. Data: every needle, the bare marker
    and the full armour detector."""
    hits = []
    for n in needles:
        if n.kind == "control" or (executable and n.kind == "marker"):
            continue
        for label, form in n.forms:
            at = data.find(form)
            if at >= 0:
                hits.append((n.name, label, at))
    # A canary-shaped value that does not start with one of this run's values (those are
    # reported by name above): another run's canary, or a truncated copy of one of ours.
    values = [f for n in needles if n.kind == "canary" for label, f in n.forms if label == "raw"]
    for view_label, view in (("raw", data),) + tuple(zip(("utf-16 even", "utf-16 odd"), utf16_views(data))):
        for m in SHAPE.finditer(view):
            if not any(m.group(0).startswith(v) for v in values):
                hits.append(("canary-shaped value", view_label, m.start()))
                break
        rule = STRICT_ARMOUR.search(view)
        if rule:
            hits.append(("private-key armour", "pem-line" if view_label == "raw" else view_label, rule.start()))
    if not executable:
        hits += armour_hits(data)
    out, seen = [], set()
    for h in hits:
        if (h[0], h[1]) not in seen:
            seen.add((h[0], h[1]))
            out.append(h)
    return out


def control_found(data, control):
    return any(data.find(f) >= 0 for _, f in control.forms)


def sqlite_cells(path):
    """[(table, column, bytes)] of every text and blob value of a SQLite file, read from a copy
    (with its write-ahead log beside it, so state only the log holds is read too). Values held in
    overflow pages are whole here, so a value split across pages is still found."""
    out = []
    with tempfile.TemporaryDirectory(prefix="hm-a33-sqlite.") as d:
        dst = Path(d) / "db"
        shutil.copyfile(path, dst)
        wal = Path(str(path) + "-wal")
        if wal.is_file():
            shutil.copyfile(wal, str(dst) + "-wal")
        con = sqlite3.connect(str(dst))
        try:
            con.text_factory = bytes
            tables = [r[0] for r in con.execute("SELECT name FROM sqlite_schema WHERE type='table'")]
            for t in tables:
                tname = t.decode("utf-8", "replace") if isinstance(t, bytes) else t
                q = tname.replace('"', '""')
                cols = [(c[1].decode("utf-8", "replace") if isinstance(c[1], bytes) else c[1])
                        for c in con.execute(f'PRAGMA table_info("{q}")')]
                for row in con.execute(f'SELECT * FROM "{q}"'):
                    for col, v in zip(cols, row):
                        if isinstance(v, (bytes, bytearray)) and v:
                            out.append((tname, col, bytes(v)))
        finally:
            con.close()
    return out


def sqlite_count(path, table):
    """Row count of `table` in a SQLite file, read from a copy; None when the table is absent."""
    with tempfile.TemporaryDirectory(prefix="hm-a33-sqlite.") as d:
        dst = Path(d) / "db"
        shutil.copyfile(path, dst)
        wal = Path(str(path) + "-wal")
        if wal.is_file():
            shutil.copyfile(wal, str(dst) + "-wal")
        con = sqlite3.connect(str(dst))
        try:
            have = con.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", (table,)).fetchone()
            if not have:
                return None
            return con.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
        finally:
            con.close()


def ident(text):
    """A schema identifier fit to print (letters, digits, underscore), else a placeholder."""
    return text if re.fullmatch(r"[A-Za-z0-9_]{1,64}", text or "") else "<identifier withheld>"


def blank(data, allowed):
    """`data` with every form of the `allowed` needles overwritten by NUL bytes of the same length
    (offsets stay), and [(needle name, form)] of what was overwritten."""
    found = []
    for n in allowed:
        for label, f in n.forms:
            if f in data:
                found.append((n.name, label))
                data = data.replace(f, b"\x00" * len(f))
    return data, found


class FileScan:
    """Scans files of one category; collects hits, expected hits, files read and files not read.
    A needle passed as `allowed` for a file is expected there: its forms are blanked before the
    scan (so the canary prefix inside it is not a hit, but any other occurrence still is), and
    each one found is listed in `expected`."""

    def __init__(self, needles, label_ok):
        self.needles, self.label_ok = needles, label_ok
        self.read, self.bytes, self.hits, self.not_scanned, self.links = 0, 0, [], [], []
        self.expected = []

    def label(self, label):
        return label if self.label_ok(label) else "<file name withheld: it holds a needle>"

    def blob(self, label, data, sqlite_from=None, allowed=()):
        exe = is_executable(data)
        self.read += 1
        self.bytes += len(data)
        found = []
        data, exp = blank(data, allowed)
        for name, form in exp:
            self.expected.append({"file": self.label(label), "needle": name, "form": form})
        for name, form, at in scan_bytes(data, self.needles, exe):
            found.append({"file": self.label(label), "needle": name, "form": form, "offset": at})
        if is_sqlite(data) and sqlite_from is not None:
            try:
                for table, col, value in sqlite_cells(sqlite_from):
                    value, exp = blank(value, allowed)
                    for name, form in exp:
                        self.expected.append({"file": self.label(label), "needle": name,
                                              "form": f"sqlite {ident(table)}.{ident(col)} {form}"})
                    for name, form, at in scan_bytes(value, self.needles, False):
                        found.append({"file": self.label(label), "needle": name,
                                      "form": f"sqlite {ident(table)}.{ident(col)} {form}", "offset": at})
            except (sqlite3.DatabaseError, OSError) as e:
                self.not_scanned.append({"file": self.label(label), "why": "sqlite read: " + type(e).__name__})
        uniq, seen = [], set()
        for h in found:
            k = (h["file"], h["needle"], h["form"])
            if k not in seen:
                seen.add(k)
                uniq.append(h)
        self.hits += uniq
        return exe, uniq

    def path(self, label, path, allowed=()):
        try:
            st = os.lstat(path)
        except OSError as e:
            self.not_scanned.append({"file": self.label(label), "why": type(e).__name__})
            return None, []
        if stat.S_ISLNK(st.st_mode):
            self.links.append(self.label(label))
            return None, []
        if not stat.S_ISREG(st.st_mode):
            return None, []
        try:
            data = Path(path).read_bytes()
        except OSError as e:
            self.not_scanned.append({"file": self.label(label), "why": type(e).__name__})
            return None, []
        return self.blob(label, data, sqlite_from=path, allowed=allowed)


def walk_files(root):
    """Every regular file and link under `root` (links are not followed), sorted."""
    root = Path(root)
    if root.is_symlink() or root.is_file():
        return [root]
    out = []
    for d, dirs, files in os.walk(root, followlinks=False):
        for name in sorted(dirs):
            p = Path(d) / name
            if p.is_symlink():
                out.append(p)
        out += [Path(d) / f for f in sorted(files)]
    return sorted(out)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- the product's text


def snake(name):
    return re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower()


def residue_table(repo):
    """{kind: {sensitivity, description, source}} from the product's own residue table
    (crates/heimdall/src/uninstall_cmd.rs `RESIDUE`, ADR-0014 section 3.4), each with the
    `path:line` of its entry. SetupError when it cannot be read."""
    rel = "crates/heimdall/src/uninstall_cmd.rs"
    try:
        text = (Path(repo) / rel).read_text(encoding="utf-8")
    except OSError as e:
        raise SetupError(f"{rel}: {type(e).__name__}") from None
    start = text.find("const RESIDUE: &[(RemainingArtifactKind, RemainingArtifactSensitivity, &str)]")
    end = text.find("\n};", start)
    if start < 0 or end < 0:
        raise SetupError(f"{rel}: the RESIDUE table was not found")
    block = text[start:end]
    out = {}
    for m in re.finditer(r'\(\s*([A-Z][A-Za-z]+),\s*([A-Z][A-Za-z]+),\s*"((?:[^"\\]|\\.)*)",?\s*\)', block):
        line = text.count("\n", 0, start + m.start(1)) + 1
        out[snake(m.group(1))] = {"sensitivity": snake(m.group(2)), "description": m.group(3),
                                  "source": f"{rel}:{line}"}
    if not out:
        raise SetupError(f"{rel}: the RESIDUE table has no entry")
    return out


def sensitivity_docs(repo):
    """{sensitivity: {doc, source}} from `RemainingArtifactSensitivity` (crates/contract/src/setup.rs)."""
    rel = "crates/contract/src/setup.rs"
    try:
        lines = (Path(repo) / rel).read_text(encoding="utf-8").splitlines()
    except OSError as e:
        raise SetupError(f"{rel}: {type(e).__name__}") from None
    try:
        i = next(n for n, ln in enumerate(lines) if ln.startswith("pub enum RemainingArtifactSensitivity"))
    except StopIteration:
        raise SetupError(f"{rel}: RemainingArtifactSensitivity was not found") from None
    out, doc = {}, []
    for n in range(i + 1, len(lines)):
        ln = lines[n].strip()
        if ln.startswith("}"):
            break
        if ln.startswith("///"):
            doc.append(ln[3:].strip())
            continue
        m = re.fullmatch(r"([A-Z][A-Za-z]+),", ln)
        if m:
            out[snake(m.group(1))] = {"doc": " ".join(doc), "source": f"{rel}:{n + 1}"}
            doc = []
    if not out:
        raise SetupError(f"{rel}: RemainingArtifactSensitivity has no variant")
    return out


def last_envelope(path):
    """The last JSON object line of a transcript (a pseudo-terminal's, with CR and colour codes)."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for raw in reversed(text.splitlines()):
        line = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", raw).strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


def read_facts(path):
    out = {}
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            k, sep, v = line.partition("=")
            if sep:
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


# --------------------------------------------------------------------------- output


class Steps:
    """The `test <step> ... ok|FAILED|skipped (...)` lines the M08 case index reads."""

    def __init__(self):
        self.items = []

    def add(self, name, ok, why=""):
        self.items.append({"step": name, "result": "ok" if ok is True else ("skipped" if ok is None else "FAILED"),
                           "why": why})

    def failed(self):
        return any(i["result"] == "FAILED" for i in self.items)

    def lines(self):
        out = []
        for i in self.items:
            if i["result"] == "skipped":
                out.append(f"test {i['step']} ... skipped ({i['why']})")
            else:
                out.append(f"test {i['step']} ... {i['result']}")
                if i["result"] == "FAILED" and i["why"]:
                    out.append(f"    why: {i['why']}")
        return out


class Guard:
    """Refuses the harness's own output when it holds a needle form, the bare canary prefix, an
    input's absolute path, or the host account's home path or user name."""

    def __init__(self, needles, roots=()):
        self.forbidden = [PREFIX_B, PREFIX.encode("utf-16-le")]
        for n in needles:
            for _label, f in n.forms:
                if len(f) >= 12 and n.kind != "control":
                    self.forbidden.append(f)
        for r in roots:
            r = str(r)
            if len(r) >= 4:
                self.forbidden.append(r.encode())
        home = os.environ.get("HOME", "")
        if len(home) >= 6:
            self.forbidden.append(home.encode())
        try:
            import pwd
            user = pwd.getpwuid(os.getuid()).pw_name
            if len(user) >= 4:
                self.forbidden.append(("/" + user + "/").encode())
        except (ImportError, KeyError):
            pass

    def clean(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        return not any(f in data for f in self.forbidden)

    def label_ok(self, label):
        return self.clean(label.encode("utf-8", "replace"))


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def finish(out_dir, name, result, log_lines, stdout_lines, guard):
    """Write `result.json` and the redacted log, print the step lines. If any of the three
    holds a forbidden text, write only a refusal note and return exit code 2."""
    body = json.dumps(result, indent=1, sort_keys=True) + "\n"
    log = "\n".join(log_lines) + "\n"
    out = "\n".join(stdout_lines) + "\n"
    if not (guard.clean(body) and guard.clean(log) and guard.clean(out)):
        note = {"harness": name, "error": "leak guard: the harness's own output named a needle, a canary prefix "
                                          "or a host path; nothing else was kept", "exit_code": 2}
        write_private(Path(out_dir) / "result.json", json.dumps(note, indent=1) + "\n")
        print(f"{name}: refused: its own output failed the leak guard; nothing was kept")
        return 2
    write_private(Path(out_dir) / "result.json", body)
    write_private(Path(out_dir) / (name + ".log"), log)
    print(out, end="")
    return result["exit_code"]


# --------------------------------------------------------------------------- shared readers

MAX_ARCHIVE_BYTES = 2 << 30


def archive_members(path):
    """[(member name, bytes or None for a non-file, kind)] of a .tar.gz or .zip, read in memory
    (never unpacked to disk); SetupError past 2 GiB unpacked."""
    import tarfile
    import zipfile
    out, total = [], 0
    if str(path).endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                total += info.file_size
                if total > MAX_ARCHIVE_BYTES:
                    raise SetupError("an archive unpacks to more than 2 GiB")
                out.append((info.filename, z.read(info), "file"))
        return out
    with tarfile.open(path, "r:*") as t:
        for m in t.getmembers():
            if m.isdir():
                continue
            if not m.isfile():
                out.append((m.name, None, "link or special"))
                continue
            total += m.size
            if total > MAX_ARCHIVE_BYTES:
                raise SetupError("an archive unpacks to more than 2 GiB")
            f = t.extractfile(m)
            out.append((m.name, f.read() if f else b"", "file"))
    return out


def display_to_keep(display, keep, facts):
    """The kept copy of a path uninstall displayed (`~/...` under the account home), or None."""
    rel = None
    if display.startswith("~/"):
        rel = ("home", display[2:])
    else:
        hh, home = facts.get("heimdall_home", ""), facts.get("home", "")
        if hh and display.startswith(hh.rstrip("/") + "/"):
            rel = ("heimdall-home", display[len(hh.rstrip("/")) + 1:])
        elif home and display.startswith(home.rstrip("/") + "/"):
            rel = ("home", display[len(home.rstrip("/")) + 1:])
    if rel is None:
        return None
    norm = os.path.normpath(rel[1])
    if norm.startswith("..") or os.path.isabs(norm):
        return None
    return Path(keep) / rel[0] / norm


def uninstall_remaining(keep):
    """The kept uninstall report's `data.remaining` list, or None when there is none."""
    env = last_envelope(Path(keep) / "product" / "uninstall.txt")
    if isinstance(env, dict) and isinstance(env.get("data"), dict) and isinstance(env["data"].get("remaining"), list):
        return env["data"]["remaining"]
    return None


def sqlite_rows(path, sql, params=()):
    """The rows of one read-only query of a SQLite file, run on a copy (with its write-ahead log)."""
    with tempfile.TemporaryDirectory(prefix="hm-a33-sqlite.") as d:
        dst = Path(d) / "db"
        shutil.copyfile(path, dst)
        wal = Path(str(path) + "-wal")
        if wal.is_file():
            shutil.copyfile(wal, str(dst) + "-wal")
        con = sqlite3.connect(str(dst))
        try:
            return con.execute(sql, params).fetchall()
        finally:
            con.close()


CAP_NAMES = ("CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP",
             "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER",
             "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE",
             "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP",
             "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
             "CHECKPOINT_RESTORE")


def cap_names(mask_hex):
    """The capability names of a /proc/<pid>/status Cap* mask."""
    try:
        mask = int(mask_hex, 16)
    except ValueError:
        return ["<unreadable mask>"]
    return [CAP_NAMES[i] if i < len(CAP_NAMES) else f"cap{i}" for i in range(64) if mask >> i & 1]


# --------------------------------------------------------------------------- the journey's helpers


def keep_home(src, exclude, dst, modes_path, errors_path):
    """Copy the account home `src` to the new directory `dst`, leaving out `exclude` (the
    journey's own scratch), never following a link (a link is copied as a link) and skipping
    sockets and FIFOs; record every entry's type, mode, owner and size in `modes_path`, and
    every entry it could not read in `errors_path`."""
    src, dst = os.path.abspath(src), os.path.abspath(dst)
    excl = os.path.abspath(exclude) if exclude else None
    os.mkdir(dst, 0o700)
    modes, errors = [], []

    def record(kind, st, rel):
        modes.append(f"{kind}\t{stat.S_IMODE(st.st_mode):04o}\t{st.st_uid}\t{st.st_size}\t{rel}")

    def walk_error(e):
        errors.append(f"{os.path.relpath(getattr(e, 'filename', '') or src, src)}\t{type(e).__name__}")

    for d, dirs, files in os.walk(src, followlinks=False, onerror=walk_error):
        rel_d = os.path.relpath(d, src)
        for name in sorted(dirs):
            p = os.path.join(d, name)
            rel = os.path.normpath(os.path.join(rel_d, name))
            if excl and os.path.abspath(p) == excl:
                dirs.remove(name)
                continue
            try:
                st = os.lstat(p)
            except OSError as e:
                errors.append(f"{rel}\t{type(e).__name__}")
                dirs.remove(name)
                continue
            if stat.S_ISLNK(st.st_mode):
                record("link", st, rel)
                os.symlink(os.readlink(p), os.path.join(dst, rel))
                dirs.remove(name)
                continue
            record("dir", st, rel)
            os.mkdir(os.path.join(dst, rel), 0o700)
        for name in sorted(files):
            p = os.path.join(d, name)
            rel = os.path.normpath(os.path.join(rel_d, name))
            try:
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode):
                    record("link", st, rel)
                    os.symlink(os.readlink(p), os.path.join(dst, rel))
                elif stat.S_ISREG(st.st_mode):
                    record("file", st, rel)
                    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    with os.fdopen(fd, "rb") as fin, open(os.path.join(dst, rel), "wb") as fout:
                        shutil.copyfileobj(fin, fout)
                    os.chmod(os.path.join(dst, rel), 0o600)
                else:
                    record("socket" if stat.S_ISSOCK(st.st_mode) else "special", st, rel)
            except OSError as e:
                errors.append(f"{rel}\t{type(e).__name__}")
    Path(modes_path).write_text("\n".join(modes) + "\n", encoding="utf-8", errors="surrogateescape")
    Path(errors_path).write_text("\n".join(errors) + ("\n" if errors else ""), encoding="utf-8", errors="surrogateescape")


def list_sockets(home, exclude, out_path):
    """Every Unix socket under `home` (leaving out `exclude`) as a JSON line: its path relative to
    `home`, mode and owner, and the mode and owner of each directory above it up to `home`
    (nothing is opened or read)."""
    home = os.path.abspath(home)
    excl = os.path.abspath(exclude) if exclude else None
    lines = []
    for d, dirs, files in os.walk(home, followlinks=False):
        dirs[:] = [n for n in sorted(dirs) if not (excl and os.path.abspath(os.path.join(d, n)) == excl)]
        for name in sorted(files):
            p = os.path.join(d, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISSOCK(st.st_mode):
                continue
            chain, q = [], os.path.dirname(p)
            while q.startswith(home) and len(q) >= len(home):
                try:
                    dst = os.lstat(q)
                    chain.append({"path": os.path.relpath(q, home), "mode": f"{stat.S_IMODE(dst.st_mode):04o}",
                                  "uid": dst.st_uid})
                except OSError as e:
                    chain.append({"path": os.path.relpath(q, home), "error": type(e).__name__})
                if q == home:
                    break
                q = os.path.dirname(q)
            lines.append(json.dumps({"path": os.path.relpath(p, home), "mode": f"{stat.S_IMODE(st.st_mode):04o}",
                                     "uid": st.st_uid, "dirs": chain}, sort_keys=True))
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write("".join(x + "\n" for x in lines))


def _cli(argv):
    """The journey hooks' entry points (tests/native/m08/a33/journey-hooks.sh). `value` prints a
    canary for the hook to capture; nothing else prints one."""
    import sys
    if argv[:1] == ["make"] and len(argv) == 4:
        make_canaries(argv[1], [n for n in argv[2].split(",") if n], [p for p in argv[3].split(",") if p])
        return 0
    if argv[:1] == ["value"] and len(argv) == 3:
        values, _ = read_canaries(argv[1])
        if argv[2] not in values:
            return 1
        sys.stdout.write(values[argv[2]] + "\n")
        return 0
    if argv[:1] == ["has"] and len(argv) == 3:
        values, _ = read_canaries(argv[1])
        return 0 if argv[2] in values else 1
    if argv[:1] == ["plan"] and len(argv) == 2:
        _, plan = read_canaries(argv[1])
        sys.stdout.write(" ".join(plan) + "\n")
        return 0
    if argv[:1] == ["contains"] and len(argv) == 4:
        values, _ = read_canaries(argv[1])
        data = Path(argv[3]).read_bytes() if Path(argv[3]).is_file() else b""
        return 0 if argv[2] in values and values[argv[2]].encode() in data else 1
    if argv[:1] == ["keep-home"] and len(argv) == 6:
        keep_home(argv[1], argv[2], argv[3], argv[4], argv[5])
        return 0
    if argv[:1] == ["sockets"] and len(argv) == 4:
        list_sockets(argv[1], argv[2], argv[3])
        return 0
    sys.stderr.write("a33lib: usage: make FILE NAMES PLAN | value FILE NAME | has FILE NAME | plan FILE | "
                     "contains FILE NAME PATH | keep-home SRC EXCLUDE DST MODES ERRORS | sockets HOME EXCLUDE OUT\n")
    return 2


if __name__ == "__main__":
    import sys
    try:
        sys.exit(_cli(sys.argv[1:]))
    except SetupError as e:
        sys.stderr.write(f"a33lib: {e}\n")
        sys.exit(2)
