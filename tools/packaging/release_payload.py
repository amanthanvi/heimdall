"""The shared release payload and its checks for both packagers."""

import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import tomllib

REPO = Path(__file__).resolve().parents[2]
MATRIX = "docs/compatibility/matrix.md"
MATRIX_MARKER = b"HEIMDALL-COMPATIBILITY-MATRIX-PLACEHOLDER"
# The packaging slot the staged matrix is copied from and the release notes that name the
# build (the candidate flow, ruling on W4B-5). The evidence its citations name is read from
# Git at the release base (`committed_evidence`).
SLOT = "tools/packaging/compatibility-matrix.md"
NOTES = "docs/release-notes/v1-candidate.md"
RECORD = "BUILD-RECORD.json"
TESTED = re.compile(rb"(?m)^Candidate build: `([0-9a-f]{40})`\.$")
SHA = re.compile(r"[0-9a-f]{40}")
SKILL = "skills/heimdall/SKILL.md"
CONFIG = "examples/reference-config/config.toml"
MANIFEST = "examples/reference-config/heimdall.toml"
CONFIG_SCHEMA = "schemas/configuration/config.schema.json"
MANIFEST_SCHEMA = "schemas/project/manifest.schema.json"

# Keep the ADR's skill location and a copy alongside the other M07 examples. Only the
# explicit files go into the release; tests and development fixtures stay in the checkout.
EXAMPLES = (
    "examples/reference-wrapper/README.md",
    "examples/reference-wrapper/reference_wrapper.py",
    "examples/reference-wrapper/reference_wrapper_windows.py",
    "examples/reference-wrapper/journey.py",
    "examples/harnesses/cli/README.md",
    "examples/harnesses/cli/harness.py",
    "examples/harnesses/goal-loop/README.md",
    "examples/harnesses/goal-loop/harness.py",
)
DOCS = (
    "docs/release-notes/v1-candidate.md",
    # ⟨W-RC1, T03C-06⟩ The pages the packaged notes and matrix point users to.
    "docs/release-notes/m03-macos-ca-key-access.md",
    "docs/user/limitations.md",
    "docs/operations/install.md",
    "docs/operations/update-and-rollback.md",
    "docs/operations/recovery.md",
    "docs/operations/unenrollment.md",
    "docs/operations/uninstall.md",
    "docs/operations/urgent-fix-disclosure.md",
    "docs/compatibility/policy.md",
)
SCHEMA_DIRS = ("configuration", "project", "public-api", "examples")
WORKSPACE_PAYLOAD_EXAMPLES = {
    "schemas/examples/inspect.workspace.json",
    "schemas/examples/inspect.workspace.proposal.json",
    "schemas/examples/request.ensure.context.json",
    "schemas/examples/request.inspect.workspace.json",
    "schemas/examples/request.policy.trust-workspace.json",
}


def payload():
    files = {name: name for name in (*EXAMPLES, *DOCS, SKILL, MANIFEST, CONFIG_SCHEMA, MANIFEST_SCHEMA)}
    files[f"examples/{SKILL}"] = SKILL
    files[CONFIG] = "tools/packaging/config.toml"
    files[MATRIX] = "tools/packaging/compatibility-matrix.md"
    for directory in SCHEMA_DIRS:
        for path in sorted((REPO / "schemas" / directory).rglob("*.json")):
            name = path.relative_to(REPO).as_posix()
            files[name] = name
    return files


def stage(root, commit=None):
    for dest, source in payload().items():
        path = root / dest
        path.parent.mkdir(parents=True, exist_ok=True)
        if dest in WORKSPACE_PAYLOAD_EXAMPLES:
            # These published example strings use the synthetic account "dev". Use the
            # same explicit placeholder as the runbooks, under the regular privacy scan.
            path.write_bytes((REPO / source).read_bytes().replace(b'"/home/dev/', b'"/home/<name>/'))
        else:
            shutil.copyfile(REPO / source, path)
    # ⟨M08 W4-RF4; ruling on W4B-5, amended⟩ A finalized matrix names the tested commit T;
    # the staged release notes then name it, the archive's own commit (`commit`, X+1) and,
    # when it is not T, the release base X (that commit's first parent).
    tested = tested_commit((root / MATRIX).read_bytes())
    if commit and tested:
        with open(root / NOTES, "a", encoding="utf-8") as fh:
            fh.write(build_section(commit, tested, first_parent(commit)))


def tested_commit(matrix):
    """The tested commit a finalized matrix names (its one `Candidate build:` line), or None."""
    found = TESTED.findall(matrix)
    return found[0].decode() if len(found) == 1 else None


def build_section(commit, tested, base=None):
    """The staged release notes' last section. When the release base `base` (the archive
    commit's first parent) is the tested commit, or unknown, it is the unamended flow's
    section (the archive's commit and the tested commit); otherwise it names the archive's
    commit, the release base and the tested commit (the amended flow). ⟨W-RC1 ruling 13,
    re-check N3⟩ Both end with the files that carry the digests, `BUILD-RECORD.json` and
    `SHA256SUMS`, named, not quoted: the notes travel inside the archive those files cover."""
    head = ("\n## This build\n\n"
            f"- Archive commit: `{commit}`, the commit this archive was built from.")
    files = (f"- Digests: `{RECORD}` in this archive records the build and the SHA-256 of each "
             f"executable; the release's external index `SHA256SUMS`, kept beside the archives "
             f"and never inside one, lists the SHA-256 of each archive and of its build record.\n")
    if base is None or base == tested:
        return (f"{head}\n"
                f"- Tested commit: `{tested}`, the build the compatibility matrix's evidence was "
                f"recorded at. The archive's commit is its child, and changes only the matrix "
                f"(`{SLOT}`).\n{files}")
    return (f"{head} It changes only the compatibility matrix (`{SLOT}`).\n"
            f"- Release base: `{base}`, its parent: the tested commit plus records, documents and "
            f"the licence and security files; no executable input changed (check A).\n"
            f"- Tested commit: `{tested}`, the build the compatibility matrix's evidence was "
            f"recorded at. Each executable in this archive is byte-identical to the tested "
            f"commit's build of it (check B).\n{files}")


def git(*args, cwd=REPO, binary=False):
    """`git <args>` in `cwd` (this checkout): its standard output (bytes when `binary`), or
    None when it fails. No inherited GIT_* variable (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE,
    GIT_OBJECT_DIRECTORY, ...) can point it at another repository or object store. Text mode
    translates newlines, so anything that carries repository paths (`-z` listings) is read
    with `binary` and split with `paths`; an argument that cannot be encoded fails (None)."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    try:
        out = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True,
                             text=not binary, check=False, timeout=60)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return out.stdout if out.returncode == 0 else None


def paths(listing):
    """The entries of a `-z` Git listing read as bytes, each decoded losslessly (UTF-8 with
    surrogateescape, so a CR stays a CR and invalid bytes round-trip back to Git)."""
    return [p.decode("utf-8", "surrogateescape") for p in listing.split(b"\0") if p]


# A repository path holding a control character is refused by checks A and B: Git's text
# output and terminals cannot show it faithfully (a CR path decoded as text names an LF path).
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def shown(path):
    """A repository path as it may appear in a message: escaped unless printable."""
    return path if path.isprintable() else ascii(path)


def first_parent(commit, git=git):
    """The release base X of the archive commit `commit` (X+1): its first parent, or None."""
    if not isinstance(commit, str) or not SHA.fullmatch(commit):
        return None
    return (git("rev-parse", "--verify", "--quiet", f"{commit}^1") or "").strip() or None


# ⟨The amended candidate flow, check A⟩ The executable inputs: the files that reach rustc or
# the linker, or choose what is staged as the executable. Paths are compared casefolded (a
# case-insensitive checkout would build `.Cargo/config.toml` as `.cargo/config.toml`): a path
# is listed when its casefolded form equals an entry or lies under an entry ending in "/", or
# when its base name casefolds to `.gitattributes` anywhere in the tree (its `eol`/`text`
# attributes change the checked-out bytes of `include_str!`'d files). `.cargo/audit.toml`,
# exactly as spelled, is cargo-audit's advisory policy, which neither cargo nor rustc reads
# (cargo reads only `.cargo/config` and `.cargo/config.toml`); like `deny.toml` and
# `clippy.toml` it is policy, not an input. `tools/packaging/provenance.py` is listed whole.
EXECUTABLE_INPUTS = ("crates/", "cargo.toml", "cargo.lock", "rust-toolchain", "rust-toolchain.toml",
                     ".cargo/", "tools/packaging/build-release.sh",
                     "tools/packaging/build-release.ps1", "tools/packaging/provenance.py", "fuzz/")
NOT_EXECUTABLE_INPUTS = frozenset({".cargo/audit.toml"})
# Check B: T's build records, committed at X as regular files at
# `tests/evidence/artifacts/<directory>/<target>.BUILD-RECORD.json` (C3's are in
# `m08-archives-c3/`), chosen by their `commit` and `target`.
ARTIFACTS = "tests/evidence/artifacts/"
TARGET = re.compile(r"[A-Za-z0-9_.-]+")


def executable_input(path):
    """Whether a repository path is on check A's list."""
    if path in NOT_EXECUTABLE_INPUTS:
        return False
    folded = path.casefold()
    if folded.rsplit("/", 1)[-1] == ".gitattributes":
        return True
    return any(folded == entry or (entry.endswith("/") and folded.startswith(entry))
               for entry in EXECUTABLE_INPUTS)


# ⟨The amended candidate flow, the Cargo.toml exception⟩ A strict SPDX license expression
# parser (SPDX 2.3, annex D): ids from SPDX_IDS or `LicenseRef-<idstring>`, an optional `+`
# directly after an id, `WITH <exception>` from SPDX_EXCEPTIONS, `AND` (binds tighter) and
# `OR`, and parentheses. Case-sensitive; operators in upper case only; no deprecated ids.
SPDX_IDS = frozenset("""
0BSD AFL-3.0 AGPL-3.0-only AGPL-3.0-or-later Apache-1.1 Apache-2.0 Artistic-2.0 BlueOak-1.0.0
BSD-1-Clause BSD-2-Clause BSD-2-Clause-Patent BSD-3-Clause BSD-3-Clause-Clear BSD-4-Clause BSL-1.0
CC-BY-4.0 CC-BY-SA-4.0 CC0-1.0 CDDL-1.0 CDDL-1.1 EPL-1.0 EPL-2.0 EUPL-1.2 GPL-2.0-only
GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later ISC LGPL-2.0-only LGPL-2.0-or-later LGPL-2.1-only
LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later MIT MIT-0 MPL-1.1 MPL-2.0
MPL-2.0-no-copyleft-exception MS-PL MS-RL NCSA OpenSSL OSL-3.0 PostgreSQL PSF-2.0 Python-2.0
Unicode-3.0 Unicode-DFS-2016 Unlicense UPL-1.0 W3C WTFPL X11 Zlib zlib-acknowledgement
""".split())
SPDX_EXCEPTIONS = frozenset("""
Autoconf-exception-3.0 Bison-exception-2.2 Classpath-exception-2.0 Font-exception-2.0
GCC-exception-3.1 LLVM-exception Linux-syscall-note OpenJDK-assembly-exception-1.0
Qt-LGPL-exception-1.1 Swift-exception u-boot-exception-2.0 WxWindows-exception-3.1
""".split())
LICENSE_REF = re.compile(r"LicenseRef-[A-Za-z0-9.-]+")


def spdx_parse(text):
    """The expression `text` as a tree: a leaf is its canonical string (`MIT`, `GPL-2.0-or-later+`,
    `Apache-2.0 WITH LLVM-exception`); a branch is ("AND"|"OR", children), flattened. Raises
    ValueError when `text` is not a valid expression."""
    tokens = re.findall(r"\(|\)|[^\s()]+", text)
    if not tokens or "".join(tokens) != re.sub(r"\s+", "", text):
        raise ValueError("an empty expression or a stray character")
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        if pos >= len(tokens):
            return None
        pos += 1
        return tokens[pos - 1]

    def join(op, parts):
        flat = []
        for part in parts:
            flat.extend(part[1] if isinstance(part, tuple) and part[0] == op else [part])
        return (op, tuple(flat)) if len(flat) > 1 else flat[0]

    def simple():
        token = take()
        if token == "(":
            inner = compound()
            if take() != ")":
                raise ValueError("an unclosed parenthesis")
            return inner
        if token is None or token in ("AND", "OR", "WITH", ")"):
            raise ValueError(f"a licence id expected, not {token!r}")
        if LICENSE_REF.fullmatch(token):
            leaf = token
        elif token in SPDX_IDS or (token.endswith("+") and token[:-1] in SPDX_IDS):
            leaf = token
        else:
            raise ValueError(f"{token!r} is not a known SPDX licence id")
        if peek() == "WITH":
            take()
            exception = take()
            if exception not in SPDX_EXCEPTIONS:
                raise ValueError(f"{exception!r} is not a known SPDX exception id")
            leaf = f"{leaf} WITH {exception}"
        return leaf

    def conjunction():
        parts = [simple()]
        while peek() == "AND":
            take()
            parts.append(simple())
        return join("AND", parts)

    def compound():
        parts = [conjunction()]
        while peek() == "OR":
            take()
            parts.append(conjunction())
        return join("OR", parts)

    tree = compound()
    if pos != len(tokens):
        raise ValueError(f"unexpected {tokens[pos]!r}")
    return tree


def spdx_allowed(tree, allow):
    """Whether cargo-deny's allow list `allow` accepts the expression `tree`: a leaf must be
    listed verbatim (an exception or a `+` included); AND needs every part, OR one."""
    if isinstance(tree, str):
        return tree in allow
    parts = (spdx_allowed(part, allow) for part in tree[1])
    return all(parts) if tree[0] == "AND" else any(parts)


LICENSE_LINE = re.compile(rb'license = "([^"\\\r\n]*)"\r?\n?')
SPDX_LINE = re.compile(r"(?m)^[ \t]*SPDX-License-Identifier:[ \t]*(.*?)[ \t]*\r?$")


def without_license_line(data):
    """The root Cargo.toml's lines without `[workspace.package]`'s one `license = "…"` line,
    and that line's value; None when the section has no such line, or more than one."""
    lines = data.splitlines(keepends=True)
    section, found = None, []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(b"["):
            section = stripped
        elif section == b"[workspace.package]" and LICENSE_LINE.fullmatch(line):
            found.append(i)
    if len(found) != 1:
        return None
    i = found[0]
    return b"".join(lines[:i] + lines[i + 1:]), LICENSE_LINE.fullmatch(lines[i]).group(1).decode()


def cargo_license_change(git, tested, base):
    """The Cargo.toml exception: the root Cargo.toml at `base` differs from `tested` only in
    `[workspace.package]`'s `license = "…"` line, and its value is (i) a valid SPDX expression,
    (ii) accepted by `deny.toml`'s `[licenses] allow` and (iii) the licence of `LICENSE`,
    which names it in its one `SPDX-License-Identifier: <expression>` line. The problems."""
    old = git("show", f"{tested}:Cargo.toml", binary=True)
    new = git("show", f"{base}:Cargo.toml", binary=True)
    old, new = (without_license_line(old) if old is not None else None,
                without_license_line(new) if new is not None else None)
    if old is None or new is None or old[0] != new[0]:
        return [f"Cargo.toml: it changes more than [workspace.package]'s license line between "
                f"the tested commit {tested} and the release base {base} (check A)"]
    value = new[1]
    try:
        tree = spdx_parse(value)
    except ValueError as exc:
        return [f"Cargo.toml: its license {value!r} is not a valid SPDX expression ({exc})"]
    problems = []
    try:
        policy = tomllib.loads((git("show", f"{base}:deny.toml", binary=True) or b"").decode("utf-8"))
        allow = {" ".join(str(entry).split()) for entry in policy["licenses"]["allow"]}
    except (ValueError, KeyError, TypeError) as exc:
        allow = None
        problems.append(f"deny.toml: its [licenses] allow list cannot be read ({type(exc).__name__})")
    if allow is not None and not spdx_allowed(tree, allow):
        problems.append(f"Cargo.toml: its license {value!r} is not accepted by deny.toml's "
                        f"[licenses] allow list")
    text = (git("show", f"{base}:LICENSE", binary=True) or b"").decode("utf-8", errors="replace")
    named = SPDX_LINE.findall(text)
    try:
        same = len(named) == 1 and spdx_parse(named[0]) == tree
    except ValueError:
        same = False
    if not same:
        problems.append(f"LICENSE: it does not name the license {value!r} in exactly one "
                        f"`SPDX-License-Identifier:` line")
    return problems


def check_a(git, tested, base):
    """Check A: no executable input changes from the tested commit to the release base, but
    for the Cargo.toml license line. The problems."""
    changed = git("diff", "--name-only", "--no-renames", "-z", tested, base, binary=True)
    if changed is None:
        return [f"the diff from the tested commit {tested} to the release base {base} cannot be read"]
    problems = [f"{ascii(p)}: a path with a control character changed between the tested commit "
                f"{tested} and the release base {base} (check A)"
                for p in sorted(paths(changed)) if CONTROL.search(p)]
    for path in sorted(p for p in paths(changed) if executable_input(p) and not CONTROL.search(p)):
        if path == "Cargo.toml":
            problems += cargo_license_change(git, tested, base)
        else:
            problems.append(f"{shown(path)}: an executable input changed between the tested commit "
                            f"{tested} and the release base {base} (check A)")
    return problems


def output_set(record):
    """A build record's executables as {(path, sha256)}, or None when malformed."""
    outs = record.get("outputs") if isinstance(record, dict) else None
    if not isinstance(outs, list) or not outs:
        return None
    pairs = set()
    for out in outs:
        if not isinstance(out, dict) or not isinstance(out.get("path"), str) \
                or not isinstance(out.get("sha256"), str):
            return None
        pairs.add((out["path"], out["sha256"]))
    return pairs if len(pairs) == len(outs) else None


def check_b(git, record, tested, base):
    """Check B: each executable in the archive's record equals the tested commit's build of
    it for the same target (path and sha256). T's build records are read from Git at the
    release base, never from the working tree: regular files (mode 100644) at
    `tests/evidence/artifacts/<directory>/<target>.BUILD-RECORD.json` whose `commit` is T and
    `target` the target, each written once, by a commit that descends from T, and never
    changed since (`git log X -- <path>` lists exactly that commit). The problems."""
    target = record.get("target")
    if not isinstance(target, str) or not TARGET.fullmatch(target):
        return [f"{RECORD}: it names no target"]
    listing = git("ls-tree", "-r", "-z", "--full-tree", base, "--", ARTIFACTS, binary=True)
    if listing is None:
        return [f"the tested build records at the release base {base} cannot be listed"]
    name = re.compile(re.escape(ARTIFACTS) + r"[^/]+/" + re.escape(f"{target}.{RECORD}"))
    builds = []
    entries = [entry.partition("\t") for entry in paths(listing)]
    control = sorted(path for _, _, path in entries if CONTROL.search(path))
    if control:
        return [f"{ascii(path)}: a path with a control character under {ARTIFACTS} at the release "
                f"base {base} (check B)" for path in control]
    for meta, _, path in entries:
        if not name.fullmatch(path):
            continue
        mode, kind, oid = (meta.split() + ["", "", ""])[:3]
        if mode != "100644" or kind != "blob":
            return [f"{shown(path)}: a tested build record that is not a regular file (mode {mode})"]
        try:
            data = json.loads(git("cat-file", "blob", oid, binary=True) or b"")
        except ValueError:
            return [f"{shown(path)}: a tested build record cannot be read"]
        # ⟨W-RC1, RC-06⟩ Only T's record for this target is held to the history rule: another
        # candidate's record (another commit, or another target) never refuses this one.
        if not (isinstance(data, dict) and data.get("commit") == tested and data.get("target") == target):
            continue
        # The exact path (as listed, byte for byte), as a literal pathspec: no glob, no magic.
        history = (git("--literal-pathspecs", "log", "--format=%H", "--no-renames", base, "--", path)
                   or "").split()
        if len(history) != 1 or git("merge-base", "--is-ancestor", tested, history[0]) is None:
            return [f"{shown(path)}: a tested build record changed after it was added, or added "
                    f"before the tested commit {tested}"]
        builds.append(output_set(data))
    if not builds:
        return [f"no tested build for {target}"]
    if None in builds or len({frozenset(b) for b in builds}) != 1:
        return [f"the tested build records for {target} at {tested} are malformed or disagree"]
    if output_set(record) != builds[0]:
        return [f"{RECORD}: an executable differs from the tested build of {target} at "
                f"{tested} (check B)"]
    return []


EVIDENCE_DIR = "tests/evidence/"
SCHEMA_NAME = "record.schema.json"
RECORD_FILE = re.compile(r"[a-z0-9][a-z0-9-]*\.json")


def committed_evidence(git, rev, dest):
    """⟨W-RC1, RC-06⟩ Write the evidence records committed at `rev` (the regular files directly
    under tests/evidence/ whose names are record IDs) into the directory `dest`, never the
    working tree's. The committed record.schema.json (bytes), or None when it cannot be read."""
    listing = git("ls-tree", "-z", "--full-tree", rev, "--", EVIDENCE_DIR, binary=True)
    if listing is None:
        return None
    schema = None
    for entry in paths(listing):
        meta, _, path = entry.partition("\t")
        mode, kind, oid = (meta.split() + ["", "", ""])[:3]
        leaf = path[len(EVIDENCE_DIR):] if path.startswith(EVIDENCE_DIR) else ""
        if mode != "100644" or kind != "blob" or not (RECORD_FILE.fullmatch(leaf) or leaf == SCHEMA_NAME):
            continue
        data = git("cat-file", "blob", oid, binary=True)
        if data is None:
            continue
        (Path(dest) / leaf).write_bytes(data)
        if leaf == SCHEMA_NAME:
            schema = data
    return schema


def candidate_binding(root, record, git=git, evidence=None):
    """⟨M08 W4-RF4; ruling on W4B-5, amended: test at T, package at X+1⟩ The candidate flow:
    the evidence is recorded at a tested commit T; the release base X is T or a descendant of
    it that changes no executable input; the finalized matrix is committed as X's child X+1,
    which changes the matrix only; and the archive is built from X+1. Every way `root` (a
    staged or unpacked archive whose build record is `record`) breaks that, as messages; none
    when it is bound:
    1. the matrix's `Candidate build:` SHA is T; X is the build commit's first parent; the
       diff from X to the build commit touches only the matrix slot; T is X or an ancestor;
    2. check A (T != X only): no path on `EXECUTABLE_INPUTS` changes from T to X, but for
       the Cargo.toml license line (`cargo_license_change`);
    3. check B (T != X only): the record's executables equal T's build of the same target,
       from the records committed at X (`check_b`);
    4. every label other than `not-tested` cites records whose `build_commit` is T
       (`tools/release/matrix.py`'s `matrix_rows_cite_existing_records`), read from X's
       committed tests/evidence/ and its committed record.schema.json, never the working tree
       (`evidence`, a directory, replaces them in the self-test's synthetic cases only);
       ⟨W-RC1, RC-06⟩ and the archive's matrix is byte for byte the slot committed at the
       build commit X+1;
    5. the build record names T (`tested_commit`), and the release notes end with the "This
       build" section `build_section` writes (T != X), or name the build commit and T (T == X).
    When T is X, this is the unamended flow: checks A and B have nothing to compare."""
    matrix = (root / MATRIX).read_bytes() if (root / MATRIX).is_file() else b""
    tested = tested_commit(matrix)
    if tested is None:
        return ["compatibility matrix: it names no candidate build (`Candidate build:`)"]
    commit = record.get("commit") if isinstance(record, dict) else None
    if not isinstance(commit, str) or not SHA.fullmatch(commit):
        return [f"{RECORD}: it names no build commit"]
    failures = []
    parent = first_parent(commit, git=git)
    descends = parent is not None and (
        parent == tested or git("merge-base", "--is-ancestor", tested, parent) is not None)
    if not descends:
        failures.append(f"compatibility matrix: its candidate build {tested} is not the first "
                        f"parent of the build commit {commit} (that is {parent or 'none'}) "
                        f"nor an ancestor of that parent")
    if parent:
        changed = git("diff", "--name-only", "--no-renames", parent, commit)
        if changed is None or changed.splitlines() != [SLOT]:
            failures.append(f"the build commit {commit} changes more than the matrix slot "
                            f"({SLOT}) since its first parent")
    amended = descends and parent != tested
    if amended:
        failures += check_a(git, tested, parent)
        failures += check_b(git, record, tested, parent)
    if git("show", f"{commit}:{SLOT}", binary=True) != matrix:
        failures.append(f"compatibility matrix: it is not the slot ({SLOT}) committed at the "
                        f"build commit {commit}")
    tool = runpy.run_path(str(REPO / "tools" / "release" / "matrix.py"))
    with tempfile.TemporaryDirectory(prefix="heimdall-binding-") as scratch:
        try:
            if evidence is not None:
                records = tool["Records"](Path(evidence))
            elif parent is None:
                raise ValueError("no release base to read the cited records from")
            else:
                schema = committed_evidence(git, parent, scratch)
                if schema is None:
                    raise ValueError(f"the evidence records at the release base {parent} cannot be read")
                records = tool["Records"](Path(scratch))
                records.schema = json.loads(schema)
            tool["matrix_rows_cite_existing_records"](matrix.decode("utf-8"), records, tested)
        except (ValueError, KeyError, TypeError, OSError, tool["VALIDATOR"]["SchemaUnsupported"]) as exc:
            failures.append(f"compatibility matrix: {exc}")
    if record.get("tested_commit") != tested:
        failures.append(f"{RECORD}: it does not name the tested commit {tested}")
    notes = (root / NOTES).read_text(encoding="utf-8", errors="replace") if (root / NOTES).is_file() else ""
    if amended:
        if not notes.rstrip().endswith(build_section(commit, tested, parent).rstrip()):
            failures.append(f"{NOTES}: it does not end with the \"This build\" section naming the "
                            f"archive's commit {commit}, the release base {parent} and the "
                            f"tested commit {tested}")
    elif commit not in notes or tested not in notes:
        failures.append(f"{NOTES}: it does not name both the archive's commit and the tested commit")
    return failures


# ⟨W-RC1, ruling on Q5⟩ The release notes' skeleton markers (docs/release-notes/v1-candidate.md as
# drafted): a candidate archive whose notes still hold one is refused.
NOTES_SKELETON = (
    "(skeleton)",
    "Nothing here is a release claim.",
    "- Version, commit, date.",
    "- From the packaged compatibility matrix.",
    "- Each row, with the machine or account it needed.",
)


def notes_skeleton_markers(text):
    """The skeleton markers `text` (the release notes) still holds."""
    return [marker for marker in NOTES_SKELETON if marker in text]


def installer_references_examples(data):
    """Reject direct references to optional resources in installer code, including comments.

    The file-only install regression also checks actual side effects with the full payload.
    """
    return re.search(rb"\b(?:skills?|examples)\b|(?<![\w.-])\.(?:claude|codex|agents)\b",
                     data, flags=re.IGNORECASE) is not None


def check(root, files, target, candidate, fail):
    required = set(payload())
    if candidate:
        required.update(("LICENSE", "SECURITY.md"))
    required.update(("BUILD-RECORD.json", "THIRD-PARTY-NOTICES.txt"))
    install = "install.ps1" if target == "x86_64-pc-windows-msvc" else "install.sh"
    required.add(install)
    if target:
        required.add(f"heimdall-{target}.cdx.json")
    else:
        if not any(re.fullmatch(r"heimdall-[^/]+\.cdx\.json", name) for name in files):
            fail("release payload: SBOM is missing")
    names = set(files)
    for name in sorted(required - names):
        fail(f"release payload: {name} is missing")
    if MATRIX in names:
        matrix = (root / MATRIX).read_bytes()
        if not matrix.strip() or (candidate and MATRIX_MARKER in matrix):
            fail("release payload: compatibility matrix is empty or still a placeholder")
    if candidate and NOTES in names:
        found = notes_skeleton_markers((root / NOTES).read_text(encoding="utf-8", errors="replace"))
        if found:
            fail(f"release payload: {NOTES} is still the skeleton ({'; '.join(repr(m) for m in found)})")
    if install in names and installer_references_examples((root / install).read_bytes()):
        fail(f"{install}: installer must leave the skill and examples inert")

    schema_check = runpy.run_path(str(REPO / "examples/reference-config/check.py"))
    for name, schema_name in ((CONFIG, CONFIG_SCHEMA), (MANIFEST, MANIFEST_SCHEMA)):
        if name not in names:
            continue
        try:
            schema = json.loads((REPO / schema_name).read_text(encoding="utf-8"))
            value = tomllib.loads((root / name).read_text(encoding="utf-8"))
            for error in schema_check["validate"](value, schema, schema):
                fail(f"release payload: {name}: {error}")
        except (ValueError, schema_check["Unsupported"], KeyError) as exc:
            fail(f"release payload: {name}: schema validation failed ({type(exc).__name__})")
