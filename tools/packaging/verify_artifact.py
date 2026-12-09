#!/usr/bin/env python3
"""Static check of a Heimdall release archive (m08-plan U3a; ADR-0014 sections 4.2 and 4.4).

Usage:
    python3 -I tools/packaging/verify_artifact.py <archive.tar.gz|archive.zip|directory>
            [--target <triple>] [--index <SHA256SUMS>] [--forbid <text>]... [--forbid-file <file>]
            [--allow-exact <text>]... [--candidate]
    python3 -I tools/packaging/verify_artifact.py --self-test

Nothing in the archive is executed. Exit code 0 only when every check passes; 1 when
any check fails (each failure is one line on stdout); 2 on a usage or setup error.

Checks:
  * layout: one top-level directory; no link, device or path that leaves it;
  * MANIFEST.sha256, the inner payload manifest, lists every file except itself with a
    matching digest, and nothing else; SHA256SUMS, the external index, is never inside;
  * with --index, the archive's own digest is in that external index (ADR-0014 section 4.4);
  * no file, and no text field of the archive itself (member names, owner and group names,
    PAX records, comments, the gzip header), holds: a home directory path, meaning exactly
    /Users/<name>/, /home/<name>/ or <drive>:/Users/<name>/ (with backslashes) for any name, except the exact
    literal placeholder paths HOME_PLACEHOLDER_PATHS (`/Users/<name>/`, `/home/<name>/`,
    `C:/Users/<name>/` with backslashes). The name is any run of characters other than a
    separator or a control character, so Unicode names and names with spaces count, and no
    account name is exempt; a cargo registry,
    cargo checkout or rustup toolchain path; a private-key block; a canary value, meaning
    exactly HEIMDALL_CANARY_ + optional upper-case KIND_ parts + 8 or more lower-case hex
    digits (the shape the test kit generates; other shapes are not recognized); or any
    --forbid text. Each is looked for as bytes and as ASCII-range UTF-16
    (the build script passes the builder's home, cargo, rustup and checkout paths and the
    builder's user name). `--allow-exact <text>` names one exact string that may contain a
    forbidden text: an occurrence of a forbidden text is excused only when the WHOLE of it
    lies inside an occurrence of exactly those bytes, so the same text anywhere else, or
    merely overlapping the allowed string, still fails. It never excuses a generic rule.
    An empty --forbid value is a usage error. It exists for the product's own identifiers (the
    macOS login-entry label embeds the repository owner's account name), not for paths;
  * each executable imports only the libraries the bare operating system has:
    macOS system frameworks, libSystem and libiconv; glibc's own libraries with no
    symbol version above the floor; Windows system DLLs with no separate C runtime;
  * the required release payload is present; --candidate also requires final release
    material, including the compatibility matrix;
  * BUILD-RECORD.json names the target and lists exactly the executables,
    with their digests, and no digest of itself, the manifest or the archive.

Standard library only. `--forbid` values are never printed: a hit names the rule.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import sys
import tarfile
import tempfile
import zipfile

GLIBC_FLOOR = (2, 31)
SUMS = "MANIFEST.sha256"
INDEX = "SHA256SUMS"
RECORD = "BUILD-RECORD.json"
PAYLOAD = runpy.run_path(str(Path(__file__).with_name("release_payload.py")))
WINDOWS_TARGET = "x86_64-pc-windows-msvc"
WSL_TARGET = "x86_64-unknown-linux-gnu"
WSL_PATH = "linux-x86_64/heimdall"
RELEASE_TARGETS = {WINDOWS_TARGET, WSL_TARGET, "aarch64-unknown-linux-gnu", "aarch64-apple-darwin"}

# Generic build-host traces. Standard-library paths are remapped by rustc itself to
# /rustc/<hash>/ and are not build-host paths.
GENERIC = [
    ("cargo registry path", re.compile(rb"\.cargo[/\\]registry[/\\]")),
    ("cargo git checkout path", re.compile(rb"\.cargo[/\\]git[/\\]checkouts")),
    ("rustup toolchain path", re.compile(rb"\.rustup[/\\]toolchains")),
    ("private key block", re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("canary value", re.compile(rb"HEIMDALL_CANARY_(?:[A-Z0-9]+_)*[0-9a-f]{8,}")),
]

# A home directory path: /Users/<name>/, /home/<name>/ or <drive>:\Users\<name>\, where the
# name is ANY run of characters other than a path separator or a control character (so
# Unicode names and names with spaces count; review M08-W01 on R06). Nothing is exempted by
# name: `bob` is as real an account as any. The only exemptions are the exact literal
# placeholder paths below, which documents use to describe a path.
HOME_PATH = re.compile(rb"(?:/Users/|/home/|[A-Za-z]:\\Users\\)([^/\\\x00-\x1f\x7f]{1,128})[/\\]")
HOME_PLACEHOLDER_PATHS = (b"/Users/<name>/", b"/home/<name>/", b"C:\\Users\\<name>\\")


def home_path_hits(data):
    return [m.group(0) for m in HOME_PATH.finditer(data) if m.group(0) not in HOME_PLACEHOLDER_PATHS]


def utf16_views(data):
    """ASCII-range UTF-16 text, either byte order and either alignment, shows up as plain
    ASCII in the even bytes or in the odd bytes. Scanning both covers wide strings."""
    return (data[0::2], data[1::2])


def forbidden_hits(data, needle, allowed):
    """Occurrences of `needle` that do not lie ENTIRELY inside an occurrence of an allowed
    exact string. A forbidden text that only overlaps an allowed string still counts."""
    spans = []
    for a in allowed:
        start = data.find(a)
        while start != -1:
            spans.append((start, start + len(a)))
            start = data.find(a, start + 1)
    hits, start = 0, data.find(needle)
    while start != -1:
        end = start + len(needle)
        if not any(s0 <= start and end <= e0 for s0, e0 in spans):
            hits += 1
        start = data.find(needle, start + 1)
    return hits


MACOS_ALLOWED = re.compile(
    r"^(?:/System/Library/Frameworks/[A-Za-z0-9]+\.framework/Versions/[A-Z0-9]+/[A-Za-z0-9]+"
    r"|/usr/lib/libSystem\.B\.dylib|/usr/lib/libiconv\.2\.dylib)$")
LINUX_ALLOWED = re.compile(
    r"^(?:libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|libpthread\.so\.0|libdl\.so\.2|librt\.so\.1"
    r"|libutil\.so\.1|ld-linux-x86-64\.so\.2|ld-linux-aarch64\.so\.1)$")
WINDOWS_ALLOWED = re.compile(
    r"^(?:kernel32|kernelbase|ntdll|advapi32|bcrypt|bcryptprimitives|crypt32|ncrypt|secur32"
    r"|ws2_32|userenv|user32|shell32|ole32|oleaut32|rpcrt4|iphlpapi|netapi32|psapi|dbghelp"
    r"|synchronization|sspicli|wtsapi32|api-ms-win-core-[a-z0-9-]+"
    # combase: System32's COM base library. windows-sys 0.61 links CoTaskMemFree and
    # CoTaskMemAlloc to it, not to ole32 (PC job 36: heimdall.exe imports CoTaskMemFree).
    r"|combase)\.dll$")


class Failure(Exception):
    """A setup problem: the archive cannot be examined at all."""


# --------------------------------------------------------------------------- unpack

GZIP_FIELD_MAX = 1 << 20


def gzip_header_fields(path):
    """The optional fields of the first gzip member's header (extra, name, comment), read in
    full whatever their length. A field longer than GZIP_FIELD_MAX is refused, not skipped."""
    out = []
    with open(path, "rb") as fh:
        head = fh.read(10)
        if len(head) < 10 or head[:2] != b"\x1f\x8b":
            raise Failure("not a gzip file")
        flags = head[3]
        if flags & 0x04:  # FEXTRA
            n = struct.unpack("<H", fh.read(2))[0]
            out.append(fh.read(n))
        for bit in (0x08, 0x10):  # FNAME, FCOMMENT: NUL-terminated
            if flags & bit:
                buf = bytearray()
                while True:
                    c = fh.read(1)
                    if not c or c == b"\0":
                        break
                    buf += c
                    if len(buf) > GZIP_FIELD_MAX:
                        raise Failure("a gzip header field is longer than 1 MiB")
                out.append(bytes(buf))
    return out


def unpack(src, dest, metadata=None):
    """Extract `src` into `dest` with every member checked; return the root directory.
    `metadata`, when given, collects the archive's own text fields (member names, owner and
    group names, PAX records, comments, the gzip header's file name) for the scan."""
    meta = metadata if metadata is not None else []
    if os.path.isdir(src):
        return os.path.abspath(src)
    if src.endswith((".tar.gz", ".tgz")):
        meta += gzip_header_fields(src)
        with tarfile.open(src, "r:gz") as tar:
            seen = set()
            for key, value in sorted(tar.pax_headers.items()):
                meta += [str(key).encode("utf-8", "replace"), str(value).encode("utf-8", "replace")]
            for m in tar.getmembers():
                if not (m.isreg() or m.isdir()):
                    raise Failure(f"archive member is not a regular file or directory: {m.name}")
                _safe_name(m.name)
                key = os.path.normcase(m.name.rstrip("/"))
                if key in seen:
                    raise Failure("archive contains a duplicate member")
                seen.add(key)
                # Each field's own value, never a repr of it (a repr doubles backslashes
                # and would hide a Windows path).
                fields = [m.name, m.uname, m.gname, m.linkname]
                for key, value in sorted(m.pax_headers.items()):
                    fields += [str(key), str(value)]
                for field in fields:
                    meta.append(field.encode("utf-8", "replace"))
            for m in tar.getmembers():
                target = os.path.join(dest, m.name)
                if m.isdir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with tar.extractfile(m) as fh, open(target, "wb") as out:
                    out.write(fh.read())
    elif src.endswith(".zip"):
        with zipfile.ZipFile(src) as z:
            meta.append(z.comment)
            for info in z.infolist():
                _safe_name(info.filename)
                meta += [info.filename.encode("utf-8", "replace"), info.comment, info.extra]
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise Failure(f"archive member is a link: {info.filename}")
                target = os.path.join(dest, info.filename)
                if info.is_dir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as out:
                    out.write(z.read(info))
    else:
        raise Failure("not a directory, .tar.gz or .zip")
    tops = sorted(os.listdir(dest))
    if len(tops) != 1 or not os.path.isdir(os.path.join(dest, tops[0])):
        raise Failure("the archive must hold exactly one top-level directory")
    return os.path.join(dest, tops[0])


def _safe_name(name):
    parts = name.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in parts) or any(c in name for c in ("\\", ":")):
        raise Failure("archive member leaves the archive root or uses an ambiguous path")


def files_under(root):
    out = []
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for n in sorted(names):
            full = os.path.join(base, n)
            if os.path.islink(full) or not os.path.isfile(full):
                raise Failure(f"not a regular file: {os.path.relpath(full, root)}")
            out.append(os.path.relpath(full, root).replace(os.sep, "/"))
    return out


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ binary formats

def macho_dylibs(data):
    """Names of the dynamic libraries a 64-bit little-endian Mach-O loads."""
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off, libs = 32, []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        if size < 8 or off + size > len(data):
            raise Failure("malformed Mach-O load command")
        # LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB
        if cmd in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023):
            name_off = struct.unpack_from("<I", data, off + 8)[0]
            raw = data[off + name_off:off + size]
            libs.append(raw.split(b"\0", 1)[0].decode("utf-8", "replace"))
        off += size
    return libs


def elf_needed(data):
    """(needed libraries, required symbol versions) of a 64-bit little-endian ELF."""
    if data[4] != 2 or data[5] != 1:
        raise Failure("only 64-bit little-endian ELF is supported")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    loads, dyn = [], None
    for i in range(phnum):
        p_type, _flags, p_offset, p_vaddr, _pa, p_filesz = struct.unpack_from(
            "<IIQQQQ", data, phoff + i * phentsize)
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:
            dyn = (p_offset, p_filesz)
    if dyn is None:
        return [], []  # statically linked

    def at(vaddr):
        for va, fo, sz in loads:
            if va <= vaddr < va + sz:
                return fo + (vaddr - va)
        raise Failure("ELF address outside every loaded segment")

    tags = {}
    needed_offs = []
    for i in range(dyn[1] // 16):
        tag, val = struct.unpack_from("<qQ", data, dyn[0] + i * 16)
        if tag == 0:
            break
        if tag == 1:
            needed_offs.append(val)
        else:
            tags[tag] = val
    if 5 not in tags:
        raise Failure("ELF dynamic section has no string table")
    strtab = at(tags[5])

    def cstr(o):
        end = data.index(b"\0", strtab + o)
        return data[strtab + o:end].decode("utf-8", "replace")

    needed = [cstr(o) for o in needed_offs]
    versions = []
    if 0x6FFFFFFE in tags:  # DT_VERNEED, DT_VERNEEDNUM
        off = at(tags[0x6FFFFFFE])
        for _ in range(tags.get(0x6FFFFFFF, 0)):
            _ver, cnt, _file, aux, nxt = struct.unpack_from("<HHIII", data, off)
            aoff = off + aux
            for _ in range(cnt):
                _hash, _fl, _other, name, anext = struct.unpack_from("<IHHII", data, aoff)
                versions.append(cstr(name))
                if anext == 0:
                    break
                aoff += anext
            if nxt == 0:
                break
            off += nxt
    return needed, versions


def pe_imports(data):
    """Lower-cased DLL names in a PE's import and delay-import tables."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise Failure("not a PE image")
    nsect, = struct.unpack_from("<H", data, pe + 6)
    optsize, = struct.unpack_from("<H", data, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from("<H", data, opt)
    ddir = opt + (112 if magic == 0x20B else 96)
    sects = []
    for i in range(nsect):
        s = opt + optsize + i * 40
        vsize, vaddr, rsize, raw = struct.unpack_from("<IIII", data, s + 8)
        sects.append((vaddr, max(vsize, rsize), raw))

    def at(rva):
        for va, sz, raw in sects:
            if va <= rva < va + sz:
                return raw + (rva - va)
        raise Failure("PE address outside every section")

    def name_at(rva):
        o = at(rva)
        return data[o:data.index(b"\0", o)].decode("ascii", "replace").lower()

    names = []
    imp_rva, _ = struct.unpack_from("<II", data, ddir + 1 * 8)
    if imp_rva:
        o = at(imp_rva)
        while True:
            ilt, _t, _f, nm, iat = struct.unpack_from("<IIIII", data, o)
            if not (ilt or nm or iat):
                break
            names.append(name_at(nm))
            o += 20
    delay_rva, _ = struct.unpack_from("<II", data, ddir + 13 * 8)
    if delay_rva:
        o = at(delay_rva)
        while True:
            _attr, nm = struct.unpack_from("<II", data, o)
            if not nm:
                break
            names.append(name_at(nm))
            o += 32
    return names


def check_binary(rel, data, target, fail):
    """Check one executable's imports against its platform's allow-list."""
    kind = None
    if data[:4] == b"\xcf\xfa\xed\xfe":
        kind = "macho"
        for lib in macho_dylibs(data):
            if not MACOS_ALLOWED.match(lib):
                fail(f"{rel}: loads a library outside the macOS system set: {lib}")
    elif data[:4] == b"\x7fELF":
        kind = "elf"
        needed, versions = elf_needed(data)
        for lib in needed:
            if not LINUX_ALLOWED.match(lib):
                fail(f"{rel}: needs a library outside glibc's own: {lib}")
        for v in versions:
            m = re.match(r"^GLIBC_(\d+)\.(\d+)", v)
            if m and (int(m.group(1)), int(m.group(2))) > GLIBC_FLOOR:
                fail(f"{rel}: needs {v}, above the glibc {GLIBC_FLOOR[0]}.{GLIBC_FLOOR[1]} floor")
    elif data[:2] == b"MZ":
        kind = "pe"
        for dll in pe_imports(data):
            if not WINDOWS_ALLOWED.match(dll):
                fail(f"{rel}: imports a DLL outside the Windows system set: {dll}")
    elif data[:4] in (b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"):
        fail(f"{rel}: a universal or 32-bit Mach-O is not a declared artifact")
    if kind and target:
        want = ("macho" if "apple" in target else "pe" if "windows" in target else "elf")
        # The Windows archive carries the Linux helper beside heimdall.exe (ADR-0014 section 4.2).
        wsl = target == WINDOWS_TARGET and rel == WSL_PATH
        if kind != ("elf" if wsl else want):
            fail(f"{rel}: a {kind} executable in an archive for {target}")
        machine = {"aarch64-unknown-linux-gnu": 183, WSL_TARGET: 62}.get(WSL_TARGET if wsl else target)
        if kind == "elf" and machine and struct.unpack_from("<H", data, 18)[0] != machine:
            fail(f"{rel}: ELF machine does not match the target")
    return kind


# -------------------------------------------------------------------------- verify

def release_feature_set(label):
    """The recorded Cargo feature selection, independent of list ordering and separators."""
    if not isinstance(label, str):
        return None
    match = re.fullmatch(r"--no-default-features(?: --features ([A-Za-z0-9_./+,? \t-]+))?", label)
    if not match:
        return None
    return set(filter(None, re.split(r"[\s,]+", match.group(1) or "")))


def verify(src, target=None, forbid=(), index=None, allow_exact=(), candidate=False, inspected=None,
           binding=None):
    """Return the list of failures for `src` (empty when it passes). `binding`: the candidate
    flow's check (`release_payload.candidate_binding` over this checkout's Git, with the
    evidence committed at the release base, unless given; the self-test gives its own)."""
    failures = []
    fail = failures.append
    if index is not None:
        if os.path.isdir(src):
            fail("--index checks an archive file, not a directory")
        else:
            matches = []
            with open(index, encoding="utf-8") as fh:
                for line in fh.read().splitlines():
                    m = re.match(r"^([0-9a-f]{64})  (\S.*)$", line)
                    if m and m.group(2) == os.path.basename(src):
                        matches.append(m.group(1))
            if not matches:
                fail(f"the archive is not listed in the external index")
            elif len(matches) != 1:
                fail("the archive has multiple entries in the external index")
            elif matches[0] != sha256(src):
                fail(f"the archive's digest differs from the external index")
        if failures:
            return failures
    with tempfile.TemporaryDirectory(prefix="hm-verify-") as tmp:
        metadata = []
        root = unpack(src, tmp, metadata)
        files = files_under(root)

        if INDEX in files:
            fail(f"{INDEX} is the external index and must not be inside the archive")
        listed = {}
        if SUMS not in files:
            fail(f"{SUMS} is missing")
        else:
            with open(os.path.join(root, SUMS), encoding="utf-8") as fh:
                for line in fh.read().splitlines():
                    m = re.match(r"^([0-9a-f]{64})  (\S.*)$", line)
                    if not m:
                        fail(f"{SUMS}: malformed line")
                        continue
                    listed[m.group(2)] = m.group(1)
        actual = {f: sha256(os.path.join(root, f)) for f in files if f != SUMS}
        for f, digest in sorted(actual.items()):
            if f not in listed:
                fail(f"{f}: not listed in {SUMS}")
            elif listed[f] != digest:
                fail(f"{f}: digest differs from {SUMS}")
        for f in sorted(set(listed) - set(actual)):
            fail(f"{f}: listed in {SUMS} but absent")

        # Generic rules and the home-path rule scan the real bytes, and ASCII-range UTF-16
        # (R07). A --forbid text is excused only where the whole of it lies inside an
        # --allow-exact string, so an allowed string can never hide a path, a key block, a
        # canary, or a forbidden text that merely overlaps it.
        allowed = [a.encode("utf-8") for a in allow_exact if a]
        needles = [(f"forbidden text #{i + 1}", t.encode("utf-8")) for i, t in enumerate(forbid)]

        def scan(where, data, wide=True):
            views = [("", data)] + ([(" (UTF-16)", v) for v in utf16_views(data)] if wide else [])
            for suffix, view in views:
                for label, rx in GENERIC:
                    n = len(rx.findall(view))
                    if n:
                        fail(f"{where}: {label}{suffix}, {n} occurrence(s)")
                n = len(home_path_hits(view))
                if n:
                    fail(f"{where}: home directory path{suffix}, {n} occurrence(s)")
                for label, needle in needles:
                    n = forbidden_hits(view, needle, allowed)
                    if n:
                        fail(f"{where}: {label}{suffix}, {n} occurrence(s)")
            for label, needle in needles:  # non-ASCII forbidden text in UTF-16
                text = needle.decode("utf-8")
                if not text.isascii():
                    for enc in ("utf-16-le", "utf-16-be"):
                        if text.encode(enc) in data:
                            fail(f"{where}: {label} (UTF-16), 1 or more occurrence(s)")

        # The archive's own text fields: defence in depth (the packer zeroes the owner fields).
        # Each field is scanned by itself, as bytes and as UTF-16 (a ZIP comment may be wide).
        for field in metadata:
            if field:
                scan("(archive metadata)", field)
        rec = {}
        if RECORD in files:
            try:
                rec = json.loads((Path(root) / RECORD).read_text(encoding="utf-8"))
            except ValueError:
                fail(f"{RECORD}: not JSON")
            if not isinstance(rec, dict):
                rec = {}
                fail(f"{RECORD}: expected a JSON object")
        recorded_target = rec.get("target")
        if not isinstance(recorded_target, str) or recorded_target not in RELEASE_TARGETS:
            fail(f"{RECORD}: expected a declared release target")
            recorded_target = None
        if candidate and rec.get("tree_clean") is not True:
            fail(f"{RECORD}: candidate must come from a clean checkout")
        release_target = target or recorded_target
        executables = {}
        for f in files:
            with open(os.path.join(root, f), "rb") as fh:
                data = fh.read()
            scan(f, data)
            try:
                kind = check_binary(f, data, release_target, fail)
                if kind:
                    executables[f] = kind
            except (Failure, struct.error, ValueError, IndexError) as e:
                fail(f"{f}: executable could not be parsed ({e})")
        if not executables:
            fail("the archive holds no executable")

        if RECORD in files:
            if target and recorded_target != target:
                fail(f"{RECORD}: target is not {target}")
            outs = rec.get("outputs")
            paths = set()
            if isinstance(outs, list):
                for out in outs:
                    if not isinstance(out, dict) or not isinstance(out.get("path"), str):
                        fail(f"{RECORD}: malformed executable output")
                        continue
                    path = out["path"]
                    if path in paths:
                        fail(f"{RECORD}: duplicate executable output")
                    paths.add(path)
                    if not isinstance(out.get("sha256"), str) or actual.get(path) != out["sha256"]:
                        fail(f"{RECORD}: an executable digest differs from the file")
            if paths != set(executables):
                fail(f"{RECORD}: its outputs are not exactly the archive's executables")
        if release_target == WINDOWS_TARGET:
            if executables != {"heimdall.exe": "pe", WSL_PATH: "elf"}:
                fail("Windows release must contain heimdall.exe and the Linux x86-64 WSL helper")
            helper = rec.get("wsl_helper")
            features = release_feature_set(rec.get("features"))
            if (not isinstance(helper, dict) or helper.get("target") != WSL_TARGET
                    or not re.fullmatch(r"[0-9a-f]{40}", str(rec.get("commit")))
                    or helper.get("commit") != rec.get("commit")
                    or features is None or release_feature_set(helper.get("features")) != features
                    or helper.get("sha256") != actual.get(WSL_PATH)
                    or not re.fullmatch(r"[0-9a-f]{64}", str(helper.get("archive_sha256")))):
                fail(f"{RECORD}: WSL helper provenance does not match the Windows release")
        elif release_target and set(executables) != {"heimdall"}:
            fail("release must contain exactly the platform's heimdall executable")
        PAYLOAD["check"](Path(root), files, release_target, candidate, fail)
        # ⟨M08 W4-RF4; ruling on W4B-5, amended⟩ A candidate's matrix, build record and release
        # notes are bound to the tested commit T, the release base X (T or a descendant that
        # changes no executable input) and the archive's own commit, X's child.
        if candidate:
            for problem in (binding or PAYLOAD["candidate_binding"])(Path(root), rec):
                fail(problem)
        if not failures and inspected is not None:
            inspected(Path(root), rec)
    return failures


# ----------------------------------------------------------------------- self-test

def _pe(dlls):
    """A minimal PE32+ whose import table names `dlls` (one section, file offset = RVA)."""
    names = b"".join(d.encode() + b"\0" for d in dlls)
    table = 0x1000
    strings = table + 20 * (len(dlls) + 1)
    desc, off = b"", strings
    for d in dlls:
        desc += struct.pack("<IIIII", 0, 0, 0, off, 0)
        off += len(d) + 1
    desc += b"\0" * 20
    body = desc + names
    pe = 0x40
    opt = b"\x0b\x02" + b"\0" * 110 + b"\0" * 8 + struct.pack("<II", table, len(desc)) + b"\0" * 14 * 8
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(opt), 0x22)
    sect = b".idata\0\0" + struct.pack("<IIII", len(body), table, len(body), table) + b"\0" * 16
    head = b"MZ" + b"\0" * 0x3A + struct.pack("<I", pe) + b"PE\0\0" + coff + opt + sect
    return head + b"\0" * (table - len(head)) + body


def _elf(needed, version=None):
    """A minimal ELF64 with one PT_LOAD and a PT_DYNAMIC naming `needed`."""
    strtab = b"\0"
    offs = []
    for n in needed:
        offs.append(len(strtab))
        strtab += n.encode() + b"\0"
    ver_name = None
    if version:
        ver_name = len(strtab)
        strtab += version.encode() + b"\0"
    base = 64 + 2 * 56
    dyn_entries = [(1, o) for o in offs]
    str_off = base + 16 * (len(dyn_entries) + (4 if version else 2))
    dyn_entries.append((5, str_off))
    verneed = b""
    if version:
        vn_off = str_off + len(strtab)
        dyn_entries += [(0x6FFFFFFE, vn_off), (0x6FFFFFFF, 1)]
        verneed = struct.pack("<HHIII", 1, 1, 0, 16, 0) + struct.pack("<IHHII", 0, 0, 2, ver_name, 0)
    dyn_entries.append((0, 0))
    dyn = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
    body = dyn + strtab + verneed
    total = base + len(body)
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    hdr += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    dynp = struct.pack("<IIQQQQQQ", 2, 6, base, base, base, len(dyn), len(dyn), 8)
    return hdr + load + dynp + body


def _payload_fixture(files, target=WSL_TARGET):
    repo = PAYLOAD["REPO"]
    payload = {name: b"synthetic payload\n" for name in PAYLOAD["payload"]()}
    for name in (PAYLOAD["CONFIG"], PAYLOAD["MANIFEST"]):
        payload[name] = (repo / PAYLOAD["payload"]()[name]).read_bytes()
    install = "install.ps1" if target == WINDOWS_TARGET else "install.sh"
    payload.update({install: b"# fixture\n", "THIRD-PARTY-NOTICES.txt": b"notices\n",
                    f"heimdall-{target}.cdx.json": b"{}\n"})
    payload.update(files)
    if target == WINDOWS_TARGET:
        payload[WSL_PATH] = _elf(["libc.so.6"])
    outputs = [{"path": path, "sha256": hashlib.sha256(data).hexdigest()} for path, data in payload.items()
               if data.startswith((b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe"))]
    rec = {"target": target, "outputs": outputs, "commit": "a" * 40, "tree_clean": True,
           "features": "--no-default-features"}
    if target == WINDOWS_TARGET:
        rec["wsl_helper"] = {"target": WSL_TARGET, "commit": rec["commit"], "features": rec["features"],
                             "sha256": hashlib.sha256(payload[WSL_PATH]).hexdigest(), "archive_sha256": "b" * 64}
    payload.setdefault(RECORD, json.dumps(rec).encode())
    return payload


def _tree(tmp, name, files, sums=True, tamper=None):
    root = os.path.join(tmp, name, "heimdall-0.0.0-test")
    os.makedirs(root)
    for rel, data in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
    if sums:
        lines = [f"{sha256(os.path.join(root, r))}  {r}" for r in sorted(files)]
        if tamper:
            lines = [l for l in lines if not l.endswith("  " + tamper)] + [f"{'0' * 64}  {tamper}"]
        with open(os.path.join(root, SUMS), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    return root


def _fixture_git(repo):
    """A commit builder for a synthetic repository in `repo`: no global or system
    configuration, no inherited GIT_* variables, a fixed identity and fixed dates. Commits are
    built with plumbing on a private index, never through the working tree, so case-variant
    paths, symlinks and gitlinks are exact on any file system."""
    import subprocess
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
               GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z",
               GIT_INDEX_FILE=os.path.join(repo, ".git", "fixture-index"))

    def run(*args, data=None):
        return subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True,
                              input=data).stdout.decode().strip()

    def commit(parent, changes, message="fixture"):
        """A commit of `changes` on `parent` (None: the root). A change is bytes (a regular
        file), None (delete), ("symlink", target) or ("gitlink", commit)."""
        run("read-tree", parent) if parent else run("read-tree", "--empty")
        info = []
        for path, data in changes.items():
            if data is None:
                info.append(f"0 {'0' * 40}\t{path}")
            elif isinstance(data, tuple) and data[0] == "gitlink":
                info.append(f"160000 {data[1]}\t{path}")
            elif isinstance(data, tuple):
                info.append(f"120000 {run('hash-object', '-w', '--stdin', data=data[1].encode())}\t{path}")
            else:
                info.append(f"100644 {run('hash-object', '-w', '--stdin', data=data)}\t{path}")
        if info:
            run("update-index", "-z", "--index-info", data="".join(f"{i}\0" for i in info).encode())
        tree = run("write-tree")
        return run("commit-tree", tree, *(["-p", parent] if parent else []), "-m", message)

    os.makedirs(repo)
    run("init", "-q")
    return commit


def self_test():
    """Each known-bad fixture must fail for its own reason, and the good one must pass."""
    good = _elf(["libc.so.6", "libm.so.6"], "GLIBC_2.17")
    home = b"/Users/" + b"builder" + b"/.cargo/registry/src/x/lib.rs"
    canary = b"HEIMDALL_CANARY_" + b"AGENT_" + b"0123abcd4567ef89"
    key = b"-----BEGIN OPENSSH " + b"PRIVATE KEY-----"
    cases = [
        ("good", {"heimdall": good, "README": b"ok\n"}, {}, None),
        ("bare canary marker is allowed", {"heimdall": good + b"HEIMDALL_CANARY_\0x"}, {}, None),
        ("home path", {"heimdall": good + home}, {}, "cargo registry path"),
        ("canary", {"heimdall": good, "notes.txt": canary}, {}, "canary value"),
        ("private key", {"heimdall": good, "k": key}, {}, "private key block"),
        ("forbidden text", {"heimdall": good + b"xx-builder-name-xx"}, {"forbid": ["builder-name"]},
         "forbidden text #1"),
        ("forbidden text inside an allowed exact string passes",
         {"heimdall": good + b"\0io.example.builder-name.label.\0"},
         {"forbid": ["builder-name"], "allow": ["io.example.builder-name.label."]}, None),
        ("the same text elsewhere still fails",
         {"heimdall": good + b"\0io.example.builder-name.label.\0/x/builder-name/y"},
         {"forbid": ["builder-name"], "allow": ["io.example.builder-name.label."]}, "forbidden text #1"),
        ("a near miss of the allowed string still fails",
         {"heimdall": good + b"\0io.example.builder-name.other\0"},
         {"forbid": ["builder-name"], "allow": ["io.example.builder-name.label."]}, "forbidden text #1"),
        ("an allowed string does not mask a generic rule",
         {"heimdall": good + home}, {"allow": ["/.cargo/"]}, "cargo registry path"),
        ("an allowed string does not mask the home-path rule",
         {"heimdall": good + b"\0/Users/" + b"realperson/x\0"}, {"allow": ["/Users/" + "realperson/"]}, "home directory path"),
        # R06: any home path, not only a few subdirectories; placeholders are not people.
        ("home path, Desktop", {"heimdall": good + b"\0/Users/" + b"realperson/Desktop/x\0"}, {}, "home directory path"),
        ("home path, Linux dot-local", {"heimdall": good + b"\0/home/" + b"realperson/.local/share/x\0"}, {}, "home directory path"),
        ("home path, Windows AppData", {"heimdall": good + b"\0C:\\Users\\" + b"realperson\\AppData\\Local\0"}, {}, "home directory path"),
        ("the literal placeholder paths are allowed", {"heimdall": good + b"\0/Users/<name>/x\0/home/<name>/.ssh\0C:\\Users\\<name>\\x\0"}, {}, None),
        # The re-check's cases: no account name is exempt, and names need not be ASCII words.
        ("bob, macOS Desktop", {"heimdall": good + b"\0/Users/" + b"bob/Desktop/x\0"}, {}, "home directory path"),
        ("bob, Linux dot-local", {"heimdall": good + b"\0/home/" + b"bob/.local/share/x\0"}, {}, "home directory path"),
        ("bob, Windows AppData", {"heimdall": good + b"\0C:\\Users\\" + b"bob\\AppData\\Local\0"}, {}, "home directory path"),
        ("a name called builder is not exempt", {"heimdall": good + b"\0/home/" + b"builder/y\0"}, {}, "home directory path"),
        ("a Unicode user name", {"heimdall": good + "\0/Users/J\u00fcrgen M\u00fcller/x\0".encode("utf-8")}, {}, "home directory path"),
        ("a user name with a space", {"heimdall": good + b"\0C:\\Users\\" + b"Real Person\\x\0"}, {}, "home directory path"),
        # R07: an overlapping forbidden text is not hidden by an allowed string.
        ("an overlapping forbidden text still fails",
         {"heimdall": good + b"\0/opt/builderx.label.suffix\0"},
         {"forbid": ["/opt/builderx"], "allow": ["builderx.label."]}, "forbidden text #1"),
        # R07: UTF-16, both byte orders.
        ("forbidden text in UTF-16LE", {"heimdall": good + "xx-builder-name-xx".encode("utf-16-le")},
         {"forbid": ["builder-name"]}, "forbidden text #1 (UTF-16)"),
        ("forbidden text in UTF-16BE", {"heimdall": good + b"\0" + "xx-builder-name-xx".encode("utf-16-be")},
         {"forbid": ["builder-name"]}, "forbidden text #1 (UTF-16)"),
        ("a canary in UTF-16LE", {"heimdall": good, "w.bin": canary.decode().encode("utf-16-le")}, {}, "canary value (UTF-16)"),
        ("a home path in UTF-16LE", {"heimdall": good, "w.bin": "C:\\Users\\realperson\\x".encode("utf-16-le")}, {}, "home directory path (UTF-16)"),
        ("extra library", {"heimdall": _elf(["libc.so.6", "libssl.so.3"])}, {}, "libssl.so.3"),
        ("glibc above the floor", {"heimdall": _elf(["libc.so.6"], "GLIBC_2.38")}, {}, "GLIBC_2.38"),
        ("no executable", {"README": b"ok\n"}, {}, "no executable"),
        ("digest mismatch", {"heimdall": good}, {"tamper": "heimdall"}, "digest differs"),
        ("wrong platform", {"heimdall": good}, {"target": "aarch64-apple-darwin"}, "elf executable"),
        # PC job 36: the Windows build imports combase.dll; an unknown DLL still fails.
        ("windows system DLLs, combase included, pass",
         {"heimdall.exe": _pe(["kernel32.dll", "ntdll.dll", "combase.dll", "api-ms-win-core-synch-l1-2-0.dll"])},
         {"target": "x86_64-pc-windows-msvc"}, None),
        ("a DLL outside the Windows system set fails",
         {"heimdall.exe": _pe(["kernel32.dll", "vcruntime140.dll"])},
         {"target": "x86_64-pc-windows-msvc"}, "imports a DLL outside the Windows system set: vcruntime140.dll"),
        # Ruling 33: two exact allowances (the label and the repository URL); each is excused,
        # and the bare name elsewhere in the same file still fails.
        ("two allowances, both excused",
         {"heimdall": good, "SECURITY.md": b"<https://github.com/builder-name/heimdall/security/advisories>\n"
          b"label io.example.builder-name.label.\n"},
         {"forbid": ["builder-name"], "allow": ["io.example.builder-name.label.", "https://github.com/builder-name/heimdall/"]}, None),
        ("two allowances, the bare name elsewhere still fails",
         {"heimdall": good, "SECURITY.md": b"<https://github.com/builder-name/heimdall/security/advisories>\n"
          b"contact builder-name\n"},
         {"forbid": ["builder-name"], "allow": ["io.example.builder-name.label.", "https://github.com/builder-name/heimdall/"]}, "forbidden text #1"),
        ("a name that only starts like combase fails",
         {"heimdall.exe": _pe(["combase2.dll"])},
         {"target": "x86_64-pc-windows-msvc"}, "outside the Windows system set: combase2.dll"),
    ]
    bad = 0
    with tempfile.TemporaryDirectory(prefix="hm-verify-selftest-") as tmp:
        for i, (name, files, opt, expect) in enumerate(cases):
            if expect is None:
                files = _payload_fixture(files, opt.get("target", WSL_TARGET))
            root = _tree(tmp, f"c{i}", files, tamper=opt.get("tamper"))
            got = verify(root, target=opt.get("target"), forbid=opt.get("forbid", ()),
                         allow_exact=opt.get("allow", ()))
            ok = (not got) if expect is None else any(expect in g for g in got)
            if not ok:
                bad += 1
                print(f"self-test FAILED: {name}: {got}")
        # An unlisted file, and no SHA256SUMS at all.
        root = _tree(tmp, "unlisted", {"heimdall": good})
        with open(os.path.join(root, "extra"), "wb") as fh:
            fh.write(b"x")
        if not any("not listed" in g for g in verify(root)):
            bad += 1
            print("self-test FAILED: unlisted file")
        root = _tree(tmp, "nosums", {"heimdall": good}, sums=False)
        if not any("is missing" in g for g in verify(root)):
            bad += 1
            print("self-test FAILED: missing manifest")
        # The external index inside an archive, and a build record naming a non-executable.
        root = _tree(tmp, "index-inside", {"heimdall": good, INDEX: b"x\n"})
        if not any("must not be inside" in g for g in verify(root)):
            bad += 1
            print("self-test FAILED: external index inside the archive")
        rec = json.dumps({"target": "x86_64-unknown-linux-gnu", "outputs": [
            {"path": "heimdall", "sha256": hashlib.sha256(good).hexdigest()},
            {"path": "README", "sha256": hashlib.sha256(b"ok\n").hexdigest()}]}).encode()
        root = _tree(tmp, "record", {"heimdall": good, "README": b"ok\n", RECORD: rec})
        if not any("not exactly the archive's executables" in g for g in verify(root)):
            bad += 1
            print("self-test FAILED: build record listing a non-executable")
        # An archive checked against an external index: listed, tampered, absent.
        import shutil
        root = _tree(tmp, "packed", _payload_fixture({"heimdall": good}))
        arc = shutil.make_archive(os.path.join(tmp, "heimdall-0.0.0-test"), "gztar",
                                  os.path.dirname(root), os.path.basename(root))
        idx = os.path.join(tmp, "IDX")
        for label, line, expect in (
                ("listed", f"{sha256(arc)}  {os.path.basename(arc)}\n", None),
                ("tampered", f"{'0' * 64}  {os.path.basename(arc)}\n", "differs from the external index"),
                ("absent", f"{sha256(arc)}  other.tar.gz\n", "not listed in the external index")):
            with open(idx, "w", encoding="utf-8") as fh:
                fh.write(line)
            got = verify(arc, index=idx)
            if (not got) != (expect is None) or (expect and not any(expect in g for g in got)):
                bad += 1
                print(f"self-test FAILED: external index, {label}: {got}")
        # R07: the archive's own metadata is scanned (owner names, PAX records).
        import io
        root = _tree(tmp, "metasrc", {"heimdall": good})
        for label, uname, pax, expect in (
                ("owner name", "builder-name", {}, "(archive metadata): forbidden text #1"),
                ("PAX record", "", {"comment": "/Users/" + "realperson/x"}, "(archive metadata): home directory path"),
                ("PAX Windows path", "", {"comment": "C:\\Users\\" + "realperson\\x"}, "(archive metadata): home directory path")):
            arc = os.path.join(tmp, "meta-" + label.replace(" ", "-") + ".tar.gz")
            with tarfile.open(arc, "w:gz", format=tarfile.PAX_FORMAT) as tar:
                for name in sorted(os.listdir(root)):
                    info = tar.gettarinfo(os.path.join(root, name), "heimdall-0.0.0-test/" + name)
                    info.uname, info.gname, info.pax_headers = uname, "", dict(pax)
                    with open(os.path.join(root, name), "rb") as fh:
                        tar.addfile(info, fh)
            got = verify(arc, forbid=["builder-name"])
            if not any(expect in g for g in got):
                bad += 1
                print(f"self-test FAILED: archive metadata, {label}: {got}")
        # Re-check M08-W01-R05: a gzip comment of any length, and a wide ZIP comment.
        import gzip as _gzip
        plain = os.path.join(tmp, "plain.tar")
        with tarfile.open(plain, "w", format=tarfile.PAX_FORMAT) as tar:
            for name in sorted(os.listdir(root)):
                info = tar.gettarinfo(os.path.join(root, name), "heimdall-0.0.0-test/" + name)
                info.uname = info.gname = ""
                with open(os.path.join(root, name), "rb") as fh:
                    tar.addfile(info, fh)
        with open(plain, "rb") as fh:
            body = _gzip.compress(fh.read(), mtime=0)
        longc = os.path.join(tmp, "long-comment.tar.gz")
        with open(longc, "wb") as fh:  # set FCOMMENT and insert a 5000-byte comment + the text
            fh.write(body[:3] + bytes([body[3] | 0x10]) + body[4:10] + b"x" * 5000 + b"builder-name\0" + body[10:])
        got = verify(longc, forbid=["builder-name"])
        if not any("(archive metadata): forbidden text #1" in g for g in got):
            bad += 1
            print(f"self-test FAILED: long gzip comment: {got}")
        for enc in ("utf-16-le", "utf-16-be"):
            zp = os.path.join(tmp, f"wide-{enc}.zip")
            with zipfile.ZipFile(zp, "w") as z:
                for name in sorted(os.listdir(root)):
                    z.write(os.path.join(root, name), "heimdall-0.0.0-test/" + name)
                z.comment = "xx-builder-name-xx".encode(enc)
            got = verify(zp, forbid=["builder-name"])
            if not any("(archive metadata): forbidden text #1 (UTF-16)" in g for g in got):
                bad += 1
                print(f"self-test FAILED: ZIP comment in {enc}: {got}")
        # R07: an empty --forbid is a usage error (exit 2), from the command line.
        for args in (["--forbid", ""],):
            saved = sys.stdout
            sys.stdout = io.StringIO()
            try:
                code = main([root] + args)
            finally:
                sys.stdout = saved
            if code != 2:
                bad += 1
                print(f"self-test FAILED: empty --forbid gave exit {code}")
        # A tar member that leaves the root is refused before extraction.
        evil = os.path.join(tmp, "evil.tar.gz")
        with tarfile.open(evil, "w:gz") as tar:
            info = tarfile.TarInfo("../escape")
            info.size = 0
            tar.addfile(info)
        try:
            verify(evil)
            bad += 1
            print("self-test FAILED: escaping tar member accepted")
        except Failure:
            pass
        if os.path.exists(os.path.join(os.path.dirname(tmp), "escape")):
            bad += 1
            print("self-test FAILED: escaping tar member written")
        full = _payload_fixture({"heimdall": good, "LICENSE": b"fixture", "SECURITY.md": b"fixture"})
        checks = 0

        def release_case(label, files, expected=None, candidate=True):
            nonlocal checks, bad
            checks += 1
            root = _tree(tmp, f"payload-{checks}", files)
            got = verify(root, candidate=candidate, binding=lambda *_: [])
            if (not got) != (expected is None) or (expected and not any(expected in g for g in got)):
                bad += 1
                print(f"self-test FAILED: {label}: {got}")
            return root

        release_case("complete final payload", full)
        for missing in sorted(set(full) - {"heimdall"}):
            release_case("missing required payload file",
                         {k: v for k, v in full.items() if k != missing}, f"{missing} is missing")
        # ⟨W-RC1, ruling on Q5⟩ A candidate's release notes are not the skeleton; a rehearsal's may be.
        committed = (PAYLOAD["REPO"] / PAYLOAD["NOTES"]).read_bytes()
        # ⟨ruling 71⟩ From X the committed notes are filled; the skeleton cases then use a built one.
        skeleton = committed if PAYLOAD["notes_skeleton_markers"](committed.decode("utf-8")) else (
            "# Notes (skeleton)\n\n" + "\n".join(PAYLOAD["NOTES_SKELETON"]) + "\n").encode()
        for marker in PAYLOAD["NOTES_SKELETON"]:
            release_case(f"candidate release notes with the skeleton marker {marker!r}",
                         dict(full, **{PAYLOAD["NOTES"]: f"# Notes\n\n{marker}\n".encode()}), "is still the skeleton")
        if PAYLOAD["notes_skeleton_markers"](skeleton.decode("utf-8")):
            release_case("the committed skeleton notes in a candidate", dict(full, **{PAYLOAD["NOTES"]: skeleton}),
                         "is still the skeleton")
        release_case("the skeleton notes in a rehearsal", dict(full, **{PAYLOAD["NOTES"]: skeleton}), candidate=False)
        # ⟨W-RC1 review N3⟩ The notes are filled at X; staging at X+1 only appends "This build". Filled
        # notes plus that section pass; the skeleton plus that section is still refused.
        staged = PAYLOAD["build_section"]("1" * 40, "3" * 40, "2" * 40)
        filled = committed.decode("utf-8")
        for marker in PAYLOAD["NOTES_SKELETON"]:
            filled = filled.replace(marker, "")
        release_case("candidate notes filled at X, with the staged \"This build\" section",
                     dict(full, **{PAYLOAD["NOTES"]: (filled + staged).encode()}))
        release_case("candidate skeleton notes, with the staged \"This build\" section",
                     dict(full, **{PAYLOAD["NOTES"]: skeleton + staged.encode()}), "is still the skeleton")
        release_case("invalid reference config", dict(full, **{PAYLOAD["CONFIG"]: b"schema_version = -1\n"}),
                     "config.toml:")
        release_case("invalid example manifest", dict(full, **{PAYLOAD["MANIFEST"]: b"schema_version = 0\n"}),
                     "heimdall.toml:")
        release_case("installer references optional skill",
                     dict(full, **{"install.sh": b". ./skills/heimdall/SKILL.md\n"}), "must leave the skill")
        win = _payload_fixture({"heimdall.exe": _pe(["kernel32.dll"])}, WINDOWS_TARGET)
        release_case("Windows installer references optional skill",
                     dict(win, **{"install.ps1": b"Copy-Item .\\skills\\heimdall\\SKILL.md $Prefix\n"}),
                     "must leave the skill", candidate=False)
        bad_record = json.loads(win[RECORD])
        bad_record["wsl_helper"]["sha256"] = "0" * 64
        release_case("Windows package helper receipt differs", dict(win, **{RECORD: json.dumps(bad_record).encode()}),
                     "WSL helper provenance does not match", candidate=False)
        full[PAYLOAD["MATRIX"]] = PAYLOAD["MATRIX_MARKER"]
        root = release_case("a placeholder matrix in a rehearsal", full, candidate=False)
        for argv, expected in (([root], 0), ([root, "--candidate"], 1)):
            checks += 1
            saved, sys.stdout = sys.stdout, io.StringIO()
            try:
                code = main(argv)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = saved
            if code != expected or (expected and "still a placeholder" not in output):
                bad += 1
                print("self-test FAILED: placeholder matrix CLI check")
        # ⟨M08 W4-RF4; ruling on W4B-5⟩ The candidate flow's binding: the tested commit X is
        # the build commit's first parent, the build commit changes only the matrix slot, every
        # cited record is at X, and the build record and release notes name both commits.
        tool = runpy.run_path(str(PAYLOAD["REPO"] / "tools" / "release" / "matrix.py"))
        tested, built = "c" * 40, "d" * 40
        evidence = Path(tmp) / "binding-evidence"
        evidence.mkdir()
        fixture = {"case_id": "A31", "status": "verified", "requirement_ids": [],
                   "build_commit": tested, "artifact_digest": None, "environment": "fixture",
                   "provider_versions": ["fixture ssh 9.6"], "started_at": "2026-11-26T12:00:00Z",
                   "commands_or_harness": "fixture", "observed_result": "fixture result",
                   "evidence_paths": [], "limitations": ["fixture limitation"]}
        for name, record in (("at-x", fixture), ("elsewhere", dict(fixture, build_commit="e" * 40))):
            (evidence / f"{name}.json").write_text(json.dumps(record), encoding="utf-8")

        def matrix(cited, sha=tested):
            row = f"| R1 | Fixture OS | SSH | Agent | Sign | verified | verified | SSH 9.6 | `{cited}.json` | Limit |"
            return "\n".join(["# Compatibility matrix", "", tool["BEGIN"], "",
                              f"Candidate build: `{sha}`.", "", tool["HEADER"], tool["SEPARATOR"], row,
                              "", tool["END"], ""]).encode()

        # The slot committed at the build commit: the case's archive matrix unless `slot` is
        # given (⟨W-RC1, RC-06⟩ the archive's matrix must be X+1's committed slot).
        committed_slot = [None]

        def git(parent=tested, changed=(PAYLOAD["SLOT"],), slot=None):
            def run(*args, binary=False):
                if args[:3] == ("rev-parse", "--verify", "--quiet") and args[3] == f"{built}^1":
                    return f"{parent}\n" if parent else None
                if args[:3] == ("diff", "--name-only", "--no-renames") and args[4] == built:
                    return "".join(f"{c}\n" for c in changed)
                if args == ("show", f"{built}:{PAYLOAD['SLOT']}") and binary:
                    return committed_slot[0] if slot is None else slot
                return None
            return run

        notes = PAYLOAD["build_section"](built, tested).encode()
        good = {PAYLOAD["MATRIX"]: matrix("at-x"), PAYLOAD["NOTES"]: notes}
        record = {"commit": built, "tested_commit": tested}
        for label, files, rec, run, expected in (
            ("a bound candidate", good, record, git(), None),
            ("the tested commit is not the first parent", good, record, git(parent="f" * 40),
             "is not the first parent"),
            ("a root build commit", good, record, git(parent=None), "is not the first parent"),
            ("the build commit changes more than the matrix", good, record,
             git(changed=(PAYLOAD["SLOT"], "crates/heimdall/src/main.rs")), "changes more than the matrix slot"),
            ("a cited record from another build", dict(good, **{PAYLOAD["MATRIX"]: matrix("elsewhere")}),
             record, git(), "build_commit differs"),
            ("a matrix with no candidate build", dict(good, **{PAYLOAD["MATRIX"]: PAYLOAD["MATRIX_MARKER"]}),
             record, git(), "names no candidate build"),
            ("a build record without the tested commit", good, {"commit": built}, git(),
             "does not name the tested commit"),
            ("release notes without the archive's commit",
             dict(good, **{PAYLOAD["NOTES"]: PAYLOAD["build_section"]("a" * 40, tested).encode()}),
             record, git(), "does not name both"),
            ("the archive's matrix is not X+1's committed slot (W-RC1, RC-06)", good, record,
             git(slot=matrix("at-x") + b"\n"), "is not the slot"),
            ("no slot committed at the build commit (W-RC1, RC-06)", good, record,
             git(slot=b""), "is not the slot"),
        ):
            checks += 1
            committed_slot[0] = files.get(PAYLOAD["MATRIX"])
            root = Path(_tree(tmp, f"binding-{checks}", files))
            got = PAYLOAD["candidate_binding"](root, rec, git=run, evidence=evidence)
            if (not got) != (expected is None) or (expected and not any(expected in g for g in got)):
                bad += 1
                print(f"self-test FAILED: {label}: {got}")

        # ⟨The amended candidate flow: test at T, package at X+1⟩ The binding over synthetic Git
        # repositories: T is X or an ancestor of it, X changes no executable input but the
        # Cargo.toml license line (check A), X+1 changes only the slot, each executable equals
        # T's build of it as committed at X (check B), and the notes end with the section that
        # names X+1, X and T.
        flow = os.path.join(tmp, "flow-repo")
        commit = _fixture_git(flow)
        prov = (PAYLOAD["REPO"] / "tools" / "packaging" / "provenance.py").read_bytes()
        cargo = (b'[workspace]\nmembers = ["crates/x"]\n\n[workspace.package]\nversion = "1.0.0"\n'
                 b'license = "UNLICENSED"\n\n[profile.release]\nlto = true\n')
        deny = (b'[licenses]\nallow = [\n    "MIT",\n    "Apache-2.0",\n'
                b'    "Apache-2.0 WITH LLVM-exception",\n]\n')
        slot = PAYLOAD["SLOT"]
        base_tree = {
            "Cargo.toml": cargo, "Cargo.lock": b"# lock\n", "rust-toolchain.toml": b"[toolchain]\n",
            ".cargo/audit.toml": b"[advisories]\n", "deny.toml": deny,
            "crates/x/Cargo.toml": b"[package]\nname = \"x\"\n", "crates/x/src/lib.rs": b"// x\n",
            "crates/x/migrations/0001.sql": b"-- sql\n", "fuzz/Cargo.toml": b"[package]\n",
            "tools/packaging/build-release.sh": b"#!/bin/sh\n", "tools/packaging/build-release.ps1": b"# ps\n",
            "tools/packaging/provenance.py": prov, "docs/readme.md": b"docs\n", slot: b"placeholder\n",
            "tests/evidence/record.schema.json": (PAYLOAD["REPO"] / "tests" / "evidence" / "record.schema.json").read_bytes(),
            # ⟨W-RC1, RC-06⟩ An earlier candidate's build record for the same target, added
            # before T: check B never reads its history (every bound case below has it).
            f"tests/evidence/artifacts/m08-archives-c0/{WSL_TARGET}.BUILD-RECORD.json": json.dumps(
                {"commit": "0" * 40, "target": WSL_TARGET, "outputs": [{"path": "heimdall", "sha256": "0" * 64}]}).encode()}
        root_commit = commit(None, base_tree)
        T = commit(root_commit, {"docs/readme.md": b"docs at T\n"})
        target, exe = WSL_TARGET, "e" * 64
        # ⟨W-RC1, RC-06⟩ The cited record is read from X's committed tests/evidence/ (good_x
        # commits it), never from a directory: the working-tree copy below is a decoy.
        at_t = json.dumps(dict(fixture, build_commit=T)).encode()
        flow_evidence = Path(tmp) / "flow-evidence"
        flow_evidence.mkdir()
        (flow_evidence / "at-t.json").write_bytes(at_t)
        tested_build = json.dumps({"commit": T, "target": target,
                                   "outputs": [{"path": "heimdall", "sha256": exe, "size": 1}]}).encode()
        t_record = f"tests/evidence/artifacts/m08-archives-fixture/{target}.BUILD-RECORD.json"
        # The records committed after T: T's build, and a build of the same target at another
        # commit in another directory, which check B must not pick.
        records = {t_record: tested_build,
                   f"tests/evidence/artifacts/m08-archives-other/{target}.BUILD-RECORD.json": json.dumps(
                       {"commit": "f" * 40, "target": target,
                        "outputs": [{"path": "heimdall", "sha256": "0" * 64}]}).encode()}
        flow_git = lambda *args, **kw: PAYLOAD["git"](*args, cwd=flow, **kw)
        licensed = {"LICENSE": b"SPDX-License-Identifier: MIT\n\nMIT License\n", "SECURITY.md": b"security\n",
                    "Cargo.toml": cargo.replace(b'"UNLICENSED"', b'"MIT"')}
        # The good release base: two commits after T (an ancestor, not the parent). The first
        # commits T's build records; the second adds the licence and security files and an
        # evidence file, changes the license line and cargo-audit's policy.
        good_x = dict(licensed, **{".cargo/audit.toml": b"[advisories]\nignore = []\n",
                                   "tests/evidence/x.json": b"{}\n", "tests/evidence/at-t.json": at_t})

        def flow_case(label, expected, x=None, x_parent=None, x1_extra=None, record=None, notes=None,
                      same=False, mid=None, after=None, slot_bytes=None):
            """X: `x` committed on a commit that adds `mid` (T's build records by default) to
            `x_parent` (T by default), or T itself when `same`; X+1: the slot (and `x1_extra`)
            on X. `after(X1)` runs before the binding is checked."""
            nonlocal checks, bad
            checks += 1
            if same:
                X = T
            else:
                between = commit(x_parent or T, dict(records if mid is None else mid,
                                                     **{"docs/between.md": f"{checks}\n".encode()}))
                X = commit(between, good_x if x is None else x)
            archive_matrix = matrix("at-t", sha=T)
            X1 = commit(X, dict({slot: archive_matrix if slot_bytes is None else slot_bytes}, **(x1_extra or {})))
            rec = {"commit": X1, "tested_commit": T, "target": target,
                   "outputs": [{"path": "heimdall", "sha256": exe, "size": 1}]}
            rec = record(rec) if record else rec
            text = (notes or PAYLOAD["build_section"])(X1, T, X)
            files = {PAYLOAD["MATRIX"]: archive_matrix, PAYLOAD["NOTES"]: text.encode()}
            root = Path(_tree(tmp, f"flow-{checks}", files))
            cleanup = after(X1) if after else None
            try:
                got = PAYLOAD["candidate_binding"](root, rec, git=flow_git)
            finally:
                if cleanup:
                    cleanup()
            if (not got) != (expected is None) or (expected and not any(expected in g for g in got)):
                bad += 1
                print(f"self-test FAILED: candidate flow: {label}: {got}")

        # ⟨W-RC1, RC-06⟩ With T == X no record naming T can be committed at X, so a matrix that
        # cites one is refused (the tooling directory's copy is not read).
        flow_case("T == X with a cited record (none can be committed at X)", "at-t.json: missing evidence record",
                  same=True)
        flow_case("T == X, a record with a stray release_base", "at-t.json: missing evidence record", same=True,
                  record=lambda r: dict(r, release_base="0" * 40))
        flow_case("bound with T an ancestor of X", None)
        flow_case("the archive's matrix is not X+1's committed slot (W-RC1, RC-06)", "is not the slot",
                  slot_bytes=b"finalized otherwise\n")
        flow_case("a cited record only in the working tree, not committed at X (W-RC1, RC-06)",
                  "at-t.json: missing evidence record", x=dict(good_x, **{"tests/evidence/at-t.json": None}))
        flow_case("a cited record committed at X with another build_commit (W-RC1, RC-06)", "build_commit differs",
                  x=dict(good_x, **{"tests/evidence/at-t.json": json.dumps(dict(fixture, build_commit="e" * 40)).encode()}))
        flow_case("no record.schema.json committed at X (W-RC1, RC-06)", "cannot be read",
                  x=dict(good_x, **{"tests/evidence/record.schema.json": None}))
        flow_case("bound with a licence choice the allow list accepts (OR)", None,
                  x=dict(good_x, **{"Cargo.toml": cargo.replace(b'"UNLICENSED"', b'"MIT OR GPL-3.0-only"'),
                                    "LICENSE": b"SPDX-License-Identifier: MIT OR GPL-3.0-only\n"}))
        flow_case("T not an ancestor of X", "nor an ancestor of that parent", x_parent=root_commit)
        flow_case("X+1 changes more than the slot", "changes more than the matrix slot",
                  x1_extra={"docs/after.md": b"x\n"})
        flow_case("X+1 changes an executable input besides the slot", "changes more than the matrix slot",
                  x1_extra={"crates/x/src/lib.rs": b"// changed at X+1\n"})
        # Check A: each list entry, in other spellings (finding 3: casefolded), and the whole
        # of provenance.py (finding 1: no exception).
        for path, data in (("crates/x/src/lib.rs", b"// changed\n"),
                           ("crates/x/Cargo.toml", b"[package]\nname = \"y\"\n"),
                           ("crates/x/migrations/0001.sql", b"-- changed\n"),
                           ("crates/x/build.rs", b"fn main() {}\n"),
                           ("CRATES/x/src/lib.rs", b"// a case variant\n"),
                           ("Crates/x/src/lib.rs", b"// a case variant\n"),
                           ("Cargo.lock", b"# lock 2\n"), ("Cargo.lock", None), ("CARGO.LOCK", b"# lock\n"),
                           ("cargo.toml", b"[workspace]\n"),
                           ("rust-toolchain.toml", b"[toolchain]\nchannel = \"x\"\n"),
                           ("rust-toolchain", b"1.0.0\n"),
                           (".cargo/config.toml", b"[build]\nrustflags = []\n"),
                           (".Cargo/config.toml", b"[build]\nrustflags = []\n"),
                           (".CARGO/audit.toml", b"[advisories]\n"),
                           (".gitattributes", b"*.sql text eol=crlf\n"),
                           ("crates/x/.gitattributes", b"*.sql -text\n"),
                           ("docs/.GitAttributes", b"* text\n"),
                           ("tools/packaging/build-release.sh", b"#!/bin/sh\nexit 0\n"),
                           ("tools/packaging/build-release.ps1", b"# ps 2\n"),
                           ("Tools/Packaging/Build-Release.ps1", b"# ps 2\n"),
                           ("fuzz/Cargo.toml", b"[package]\nname = \"f\"\n"),
                           ("fuzz/Cargo.lock", b"# fuzz lock\n")):
            flow_case(f"check A: {path} {'deleted' if data is None else 'changed'} between T and X",
                      f"{path}: an executable input changed", x=dict(good_x, **{path: data}))
        for label, edit in (("a comment", prov + b"\n# a tooling change\n"),
                            ("one byte", prov.replace(b"0o755", b"0o775", 1)),
                            ("a module-level rebind", prov + b"\nglobals()['stage_exe'] = lambda *a: None\n"),
                            ("an edit to parse", prov.replace(b"def parse(argv):", b"def parse(argv, _=None):", 1))):
            assert edit != prov, label
            flow_case(f"check A: provenance.py changed between T and X ({label})",
                      "tools/packaging/provenance.py: an executable input changed",
                      x=dict(good_x, **{"tools/packaging/provenance.py": edit}))
        flow_case("check A: a Cargo.toml change beyond the license line",
                  "changes more than [workspace.package]'s license line",
                  x=dict(good_x, **{"Cargo.toml": licensed["Cargo.toml"].replace(b'"1.0.0"', b'"1.0.1"')}))
        flow_case("check A: a second license line in Cargo.toml",
                  "changes more than [workspace.package]'s license line",
                  x=dict(good_x, **{"Cargo.toml": licensed["Cargo.toml"].replace(b"lto = true\n",
                                                                                b'lto = true\nlicense = "MIT"\n')}))
        for value in ("MIT/Apache-2.0", "mit", "MIT or Apache-2.0", "MIT OR", "Proprietary", "LicenseRef-x+"):
            flow_case(f"a licence value that is not valid SPDX: {value!r}", "is not a valid SPDX expression",
                      x=dict(good_x, **{"Cargo.toml": cargo.replace(b'"UNLICENSED"', f'"{value}"'.encode()),
                                        "LICENSE": f"SPDX-License-Identifier: {value}\n".encode()}))
        for value in ("GPL-3.0-only", "MIT AND GPL-3.0-only", "MPL-2.0", "Apache-2.0 WITH Classpath-exception-2.0"):
            flow_case(f"a valid licence outside the allow list: {value!r}", "not accepted by deny.toml",
                      x=dict(good_x, **{"Cargo.toml": cargo.replace(b'"UNLICENSED"', f'"{value}"'.encode()),
                                        "LICENSE": f"SPDX-License-Identifier: {value}\n".encode()}))
        for label, licence in (("another licence", b"SPDX-License-Identifier: Apache-2.0\n"),
                               ("no identifier line", b"MIT License\n"),
                               ("two identifier lines", b"SPDX-License-Identifier: MIT\nSPDX-License-Identifier: MIT\n"),
                               ("no LICENSE file", None)):
            flow_case(f"a licence not matching the LICENSE file: {label}", "LICENSE: it does not name",
                      x=dict(good_x, LICENSE=licence))
        # Check B: T's records as committed at X (finding 2).
        flow_case("a missing T record for the target", "no tested build for aarch64-apple-darwin",
                  record=lambda r: dict(r, target="aarch64-apple-darwin"))
        flow_case("an executable digest that differs from T's build", "an executable differs from the tested build",
                  record=lambda r: dict(r, outputs=[{"path": "heimdall", "sha256": "0" * 64, "size": 1}]))
        flow_case("an executable T's build does not have", "an executable differs from the tested build",
                  record=lambda r: dict(r, outputs=r["outputs"] + [{"path": "extra", "sha256": exe}]))
        flow_case("a T record that is a symlink", "not a regular file (mode 120000)",
                  mid=dict(records, **{"docs/real.json": tested_build,
                                       t_record: ("symlink", "../../../../docs/real.json")}))
        flow_case("a T record that is a gitlink", "not a regular file (mode 160000)",
                  mid=dict(records, **{t_record: ("gitlink", T)}))
        flow_case("a T record rewritten after it was added", "changed after it was added",
                  x=dict(good_x, **{t_record: tested_build + b"\n"}))
        other_record = f"tests/evidence/artifacts/m08-archives-other/{target}.BUILD-RECORD.json"
        flow_case("another commit's record for the target, changed after it was added (W-RC1, RC-06)", None,
                  x=dict(good_x, **{other_record: records[other_record] + b"\n"}))
        flow_case("a T record added in X+1 only (not at X)", "no tested build for",
                  mid={}, x1_extra={t_record: tested_build})

        def worktree_record(_):
            path = os.path.join(flow, *t_record.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(tested_build)
            return lambda: os.remove(path)
        flow_case("a T record only in the working tree (uncommitted)", "no tested build for",
                  mid={}, after=worktree_record)
        flow_case("a malformed T record (empty outputs)", "malformed or disagree",
                  mid=dict(records, **{t_record: json.dumps({"commit": T, "target": target, "outputs": []}).encode()}))
        flow_case("two T records that disagree", "malformed or disagree",
                  mid=dict(records, **{t_record.replace("fixture", "fixture-2"): json.dumps(
                      {"commit": T, "target": target, "outputs": [{"path": "heimdall", "sha256": "1" * 64}]}).encode()}))
        # Paths with control characters (the re-check of fd6b103f): refused anywhere in the
        # T..X diff (check A) and anywhere under the artifacts at X (check B), escaped.
        for ch, label in (("\r", "CR"), ("\n", "LF"), ("\t", "TAB")):
            for path in (f"crates/x/src/a{ch}b.rs", f"docs/a{ch}b.md"):
                flow_case(f"check A: a {label} path, {path.split('/')[0]}/", ascii(path) +
                          ": a path with a control character changed", x=dict(good_x, **{path: b"x\n"}))
            path = t_record.replace("m08-archives-fixture", f"m08{ch}dir")
            flow_case(f"check B: a {label} path under the artifacts", ascii(path) +
                      ": a path with a control character under", mid=dict(records, **{path: tested_build}))
        # The reviewer's decoy: an LF path added once after T (not T's build), and a CR path
        # added with T's outputs and then rewritten to other outputs. Text decoding turned the
        # CR path into the LF one, whose history is one commit, and accepted the rewrite.
        attacker = json.dumps({"commit": T, "target": target,
                               "outputs": [{"path": "heimdall", "sha256": "a" * 64}]}).encode()
        lf_path = t_record.replace("m08-archives-fixture", "m08\ndir")
        cr_path = t_record.replace("m08-archives-fixture", "m08\rdir")
        decoy = {lf_path: json.dumps({"commit": "f" * 40, "target": target, "outputs": []}).encode(),
                 cr_path: tested_build}
        flow_case("check B: the CR/LF decoy with a rewritten CR record", "a path with a control character under",
                  mid=decoy, x=dict(good_x, **{cr_path: attacker}),
                  record=lambda r: dict(r, outputs=[{"path": "heimdall", "sha256": "a" * 64}]))
        # And the history check itself reads the CR path exactly: two commits, not the LF one's.
        checks += 1
        decoy_x = commit(commit(T, decoy), {cr_path: attacker})
        listed = [e.partition("\t")[2] for e in PAYLOAD["paths"](
            flow_git("ls-tree", "-r", "-z", decoy_x, "--", PAYLOAD["ARTIFACTS"], binary=True))]
        counts = {path: len((flow_git("--literal-pathspecs", "log", "--format=%H", "--no-renames", decoy_x,
                                      "--", path) or "").split()) for path in listed}
        if counts.get(cr_path) != 2 or counts.get(lf_path) != 1:
            bad += 1
            print(f"self-test FAILED: the CR record's history is not read exactly: {counts}")
        # The notes (finding 4): the exact section, at the end.
        flow_case("the notes missing X", "does not end with the \"This build\" section",
                  notes=lambda x1, t, x: PAYLOAD["build_section"](x1, t))
        flow_case("the notes with the archive and base commits swapped", "does not end with the \"This build\" section",
                  notes=lambda x1, t, x: PAYLOAD["build_section"](x, t, x1))
        flow_case("the notes with the section not last", "does not end with the \"This build\" section",
                  notes=lambda x1, t, x: PAYLOAD["build_section"](x1, t, x) + "\n## Later\n")
        flow_case("the notes with trailing whitespace after the section", None,
                  notes=lambda x1, t, x: PAYLOAD["build_section"](x1, t, x) + "\n  \n")
        # Git (finding 5): an inherited GIT_DIR or GIT_WORK_TREE never redirects the binding.
        other = os.path.join(tmp, "other-repo")
        _fixture_git(other)
        saved_env = {k: os.environ.get(k) for k in ("GIT_DIR", "GIT_WORK_TREE")}
        os.environ.update(GIT_DIR=os.path.join(other, ".git"), GIT_WORK_TREE=other)
        try:
            flow_case("bound with T an ancestor of X, under an inherited GIT_DIR", None)
            checks += 1
            own = PAYLOAD["git"]("rev-parse", "--absolute-git-dir")
            if own is None or os.path.realpath(own.strip()) == os.path.realpath(os.path.join(other, ".git")):
                bad += 1
                print(f"self-test FAILED: git() follows an inherited GIT_DIR: {own!r}")
        finally:
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        # The notes' "This build" section names the three commits (the design's section 5);
        # when X is T it is the unamended flow's archive and tested commits. Both name
        # BUILD-RECORD.json and SHA256SUMS (W-RC1 ruling 13, re-check N3).
        checks += 1
        section = PAYLOAD["build_section"]("1" * 40, "3" * 40, "2" * 40)
        old_section = ("\n## This build\n\n"
                       f"- Archive commit: `{'1' * 40}`, the commit this archive was built from.\n"
                       f"- Tested commit: `{'3' * 40}`, the build the compatibility matrix's evidence was "
                       f"recorded at. The archive's commit is its child, and changes only the matrix "
                       f"(`{slot}`).\n"
                       "- Digests: `BUILD-RECORD.json` in this archive records the build and the SHA-256 of each "
                       "executable; the release's external index `SHA256SUMS`, kept beside the archives "
                       "and never inside one, lists the SHA-256 of each archive and of its build record.\n")
        if not all(f"{word}: `{sha * 40}`" in section for word, sha in
                   (("Archive commit", "1"), ("Release base", "2"), ("Tested commit", "3"))) \
                or "check A" not in section or "check B" not in section \
                or not section.endswith(old_section[old_section.index("- Digests: "):]) \
                or PAYLOAD["build_section"]("1" * 40, "3" * 40, "3" * 40) != old_section \
                or PAYLOAD["build_section"]("1" * 40, "3" * 40) != old_section:
            bad += 1
            print("self-test FAILED: the notes' section (three commits, or two when X is T; the digest files named)")
        # The SPDX parser on its own.
        for text, valid in (("MIT", True), ("MIT OR Apache-2.0", True), ("(MIT OR Apache-2.0) AND Unicode-3.0", True),
                            ("Apache-2.0 WITH LLVM-exception", True), ("MPL-2.0+", True),
                            ("LicenseRef-Heimdall-1.0", True), ("((MIT))", True),
                            ("", False), ("MIT OR", False), ("(MIT", False), ("MIT)", False), ("mit", False),
                            ("MIT or Apache-2.0", False), ("UNLICENSED", False), ("MIT WITH LLVM", False),
                            ("MIT WITH", False), ("LicenseRef-x+", False), ("MIT/Apache-2.0", False),
                            ("MIT Apache-2.0", False), ("(MIT) WITH LLVM-exception", False), ("MIT, ISC", False)):
            checks += 1
            try:
                PAYLOAD["spdx_parse"](text)
                ok = valid
            except ValueError:
                ok = not valid
            if not ok:
                bad += 1
                print(f"self-test FAILED: SPDX parser on {text!r}")
        checks += 1
        if (PAYLOAD["spdx_parse"]("(MIT OR Apache-2.0) OR ISC") != PAYLOAD["spdx_parse"]("MIT OR Apache-2.0 OR ISC")
                or not PAYLOAD["spdx_allowed"](PAYLOAD["spdx_parse"]("Apache-2.0 WITH LLVM-exception"),
                                               {"Apache-2.0 WITH LLVM-exception"})
                or PAYLOAD["spdx_allowed"](PAYLOAD["spdx_parse"]("Apache-2.0 WITH LLVM-exception"), {"Apache-2.0"})):
            bad += 1
            print("self-test FAILED: SPDX canonical form or allow-list evaluation")
    print(f"verify_artifact self-test: {len(cases) + 15 + checks} cases, {bad} failed")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    src, target, forbid, index, allow, candidate = None, None, [], None, [], False
    it = iter(argv)
    try:
        for a in it:
            if a == "--target":
                target = next(it)
            elif a == "--index":
                index = next(it)
            elif a == "--candidate":
                candidate = True
            elif a == "--allow-exact":
                allow.append(next(it))
            elif a == "--forbid":
                value = next(it)
                if not value:
                    raise Failure("an empty --forbid value (it would forbid nothing, silently)")
                forbid.append(value)
            elif a == "--forbid-file":
                with open(next(it), encoding="utf-8") as fh:
                    lines = fh.read().splitlines()
                if not lines or any(not l for l in lines):
                    raise Failure("--forbid-file is empty or holds an empty line")
                forbid += lines
            elif a.startswith("-"):
                raise Failure(f"unknown option {a}")
            elif src is None:
                src = a
            else:
                raise Failure("one archive at a time")
        if src is None:
            raise Failure("no archive given")
        failures = verify(src, target, forbid, index, allow, candidate)
    except StopIteration:
        print("verify_artifact: an option is missing its value")
        return 2
    except (Failure, OSError, tarfile.TarError, zipfile.BadZipFile) as e:
        print(f"verify_artifact: cannot examine the archive: {e}")
        return 2
    for f in failures:
        print(f"FAIL {f}")
    print(f"verify_artifact: {'PASS' if not failures else 'FAIL'} ({len(failures)} failure(s))")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
