"""The shared release payload and its checks for both packagers."""

import ast
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tomllib

REPO = Path(__file__).resolve().parents[2]
MATRIX = "docs/compatibility/matrix.md"
MATRIX_MARKER = b"HEIMDALL-COMPATIBILITY-MATRIX-PLACEHOLDER"
# The packaging slot the staged matrix is copied from, the evidence its citations name, and
# the release notes that name the build (the candidate flow, ruling on W4B-5).
SLOT = "tools/packaging/compatibility-matrix.md"
EVIDENCE = REPO / "tests" / "evidence"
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
    # ⟨M08 W4-RF4; ruling on W4B-5; the amended candidate flow⟩ A finalized matrix names the
    # tested commit; the staged release notes then name it, the archive's own commit
    # (`commit`, the build's) and the release base (that commit's first parent).
    tested = tested_commit((root / MATRIX).read_bytes())
    if commit and tested:
        with open(root / NOTES, "a", encoding="utf-8") as fh:
            fh.write(build_section(commit, tested, release_base(commit)))


def tested_commit(matrix):
    """The tested commit a finalized matrix names (its one `Candidate build:` line), or None."""
    found = TESTED.findall(matrix)
    return found[0].decode() if len(found) == 1 else None


def build_section(commit, tested, base=None):
    """The staged release notes' last section: the archive's commit, the release base (its
    first parent) and the tested commit. `base` is None only when the parent cannot be
    resolved; the section then names two commits, and the verifier refuses a candidate whose
    release base is not the tested commit."""
    head = ("\n## This build\n\n"
            f"- Archive commit: `{commit}`, the commit this archive was built from.")
    if base is None:
        return (f"{head}\n"
                f"- Tested commit: `{tested}`, the build the compatibility matrix's evidence was "
                f"recorded at. The archive's commit is its child, and changes only the matrix "
                f"(`{SLOT}`).\n")
    if base == tested:
        return (f"{head} It changes only the compatibility matrix (`{SLOT}`).\n"
                f"- Release base: `{base}`, its parent, which is the tested commit itself.\n"
                f"- Tested commit: `{tested}`, the build the compatibility matrix's evidence was "
                f"recorded at.\n")
    return (f"{head} It changes only the compatibility matrix (`{SLOT}`).\n"
            f"- Release base: `{base}`, its parent: the tested commit plus records, documents and "
            f"the licence and security files; no executable input changed (check A).\n"
            f"- Tested commit: `{tested}`, the build the compatibility matrix's evidence was "
            f"recorded at. Each executable in this archive is byte-identical to the tested "
            f"commit's build of it (check B).\n")


def git(*args, cwd=REPO, binary=False):
    """`git <args>` in `cwd` (this checkout): its standard output (bytes when `binary`), or
    None when it fails."""
    try:
        out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=not binary,
                             check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout if out.returncode == 0 else None


def release_base(commit, git=git):
    """The release base X of the archive commit `commit` (X+1): its first parent, or None."""
    if not isinstance(commit, str) or not SHA.fullmatch(commit):
        return None
    return (git("rev-parse", "--verify", "--quiet", f"{commit}^1") or "").strip() or None


# ⟨The amended candidate flow, check A⟩ The executable inputs: the files that reach rustc or
# the linker, or choose what is staged as the executable. A path is listed when it equals an
# entry or lies under an entry ending in "/". `.cargo/audit.toml` is cargo-audit's advisory
# policy, which neither cargo nor rustc reads (cargo reads only `.cargo/config` and
# `.cargo/config.toml`); like `deny.toml` and `clippy.toml` it is policy, not an input. Every
# other file under `.cargo/` is listed. `tools/packaging/provenance.py` is compared by its
# stage-exe code only (`STAGE_EXE`): the rest of the file writes records and the payload,
# which check B and the verifier cover, and the tooling that implements this flow changes it.
EXECUTABLE_INPUTS = ("crates/", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/",
                     "tools/packaging/build-release.sh", "tools/packaging/build-release.ps1",
                     "tools/packaging/provenance.py", "fuzz/")
NOT_EXECUTABLE_INPUTS = frozenset({".cargo/audit.toml"})
PROVENANCE = "tools/packaging/provenance.py"
# provenance.py's stage-exe code: the top-level definitions it runs and the `stage-exe`
# command's branch in `main`.
STAGE_EXE = ("ROOT_CRATE", "sha256", "built_executable", "stage_exe", "refuse_other_target_dir")
# Check B: T's build records, `<target>.BUILD-RECORD.json` in any directory directly under
# the evidence's `artifacts/` (C3's are in `m08-archives-c3/`), chosen by their `commit`.
TESTED_BUILDS = "artifacts/*/{target}.BUILD-RECORD.json"
TARGET = re.compile(r"[A-Za-z0-9_.-]+")


def executable_input(path):
    """Whether a repository path is on check A's list."""
    if path in NOT_EXECUTABLE_INPUTS:
        return False
    return any(path == entry or (entry.endswith("/") and path.startswith(entry))
               for entry in EXECUTABLE_INPUTS)


def stage_exe_source(text):
    """provenance.py's stage-exe code as source text, or None when any piece is missing."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    pieces = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in STAGE_EXE:
            pieces[node.name] = ast.get_source_segment(text, node)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id in STAGE_EXE):
            pieces[node.targets[0].id] = ast.get_source_segment(text, node)
        elif isinstance(node, ast.FunctionDef) and node.name == "main":
            for sub in ast.walk(node):
                if (isinstance(sub, ast.If) and isinstance(sub.test, ast.Compare)
                        and isinstance(sub.test.left, ast.Name) and sub.test.left.id == "cmd"
                        and len(sub.test.comparators) == 1
                        and isinstance(sub.test.comparators[0], ast.Constant)
                        and sub.test.comparators[0].value == "stage-exe"):
                    pieces.setdefault("main:stage-exe", []).append(
                        "\n".join(ast.get_source_segment(text, s) for s in sub.body))
    if set(pieces) != set(STAGE_EXE) | {"main:stage-exe"} or len(pieces["main:stage-exe"]) != 1:
        return None
    return pieces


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
    for the Cargo.toml exception and provenance.py's code outside stage-exe. The problems."""
    changed = git("diff", "--name-only", "--no-renames", "-z", tested, base)
    if changed is None:
        return [f"the diff from the tested commit {tested} to the release base {base} cannot be read"]
    problems = []
    for path in sorted(p for p in changed.split("\0") if p and executable_input(p)):
        if path == "Cargo.toml":
            problems += cargo_license_change(git, tested, base)
        elif path == PROVENANCE:
            sources = [git("show", f"{commit}:{PROVENANCE}") for commit in (tested, base)]
            pieces = [stage_exe_source(s) if s is not None else None for s in sources]
            if pieces[0] is None or pieces[0] != pieces[1]:
                problems.append(f"{PROVENANCE}: its stage-exe code changed between the tested "
                                f"commit {tested} and the release base {base} (check A)")
        else:
            problems.append(f"{path}: an executable input changed between the tested commit "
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


def check_b(record, tested, evidence):
    """Check B: each executable in the archive's record equals the tested commit's build of
    it for the same target (path and sha256), from T's build records in the evidence."""
    target = record.get("target")
    if not isinstance(target, str) or not TARGET.fullmatch(target):
        return [f"{RECORD}: it names no target"]
    builds = []
    for path in sorted(Path(evidence).glob(TESTED_BUILDS.format(target=target))):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return [f"{path.name}: a tested build record cannot be read"]
        if isinstance(data, dict) and data.get("commit") == tested and data.get("target") == target:
            builds.append(output_set(data))
    if not builds:
        return [f"no tested build for {target}"]
    if None in builds or len({frozenset(b) for b in builds}) != 1:
        return [f"the tested build records for {target} at {tested} are malformed or disagree"]
    if output_set(record) != builds[0]:
        return [f"{RECORD}: an executable differs from the tested build of {target} at "
                f"{tested} (check B)"]
    return []


def candidate_binding(root, record, git=git, evidence=EVIDENCE):
    """⟨M08 W4-RF4; ruling on W4B-5, amended: test at T, package at X+1⟩ The candidate flow:
    the evidence is recorded at a tested commit T; the release base X is T or a descendant of
    it that changes no executable input; the finalized matrix is committed as X's child X+1,
    which changes the matrix only; and the archive is built from X+1. Every way `root` (a
    staged or unpacked archive whose build record is `record`) breaks that, as messages; none
    when it is bound:
    1. the matrix's `Candidate build:` SHA is T; X is the build commit's first parent; the
       diff from X to the build commit touches only the matrix slot; T is X or an ancestor;
    2. check A (T != X only): no path on `EXECUTABLE_INPUTS` changes from T to X, but for
       the Cargo.toml license line (`cargo_license_change`) and provenance.py outside its
       stage-exe code;
    3. check B (T != X only): the record's executables equal T's build of the same target;
    4. every label other than `not-tested` cites records whose `build_commit` is T
       (`tools/release/matrix.py`'s `matrix_rows_cite_existing_records`, over `evidence`);
    5. the build record names T (`tested_commit`) and X (`release_base`, which may be absent
       only when X is T), and the release notes name the build commit, X and T.
    When T is X, this is the unamended flow: checks A and B have nothing to compare."""
    matrix = (root / MATRIX).read_bytes() if (root / MATRIX).is_file() else b""
    tested = tested_commit(matrix)
    if tested is None:
        return ["compatibility matrix: it names no candidate build (`Candidate build:`)"]
    commit = record.get("commit") if isinstance(record, dict) else None
    if not isinstance(commit, str) or not SHA.fullmatch(commit):
        return [f"{RECORD}: it names no build commit"]
    failures = []
    parent = release_base(commit, git=git)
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
    if descends and parent != tested:
        failures += check_a(git, tested, parent)
        failures += check_b(record, tested, evidence)
    tool = runpy.run_path(str(REPO / "tools" / "release" / "matrix.py"))
    try:
        tool["matrix_rows_cite_existing_records"](matrix.decode("utf-8"), tool["Records"](evidence),
                                                  tested)
    except (ValueError, KeyError, TypeError, OSError, tool["VALIDATOR"]["SchemaUnsupported"]) as exc:
        failures.append(f"compatibility matrix: {exc}")
    if record.get("tested_commit") != tested:
        failures.append(f"{RECORD}: it does not name the tested commit {tested}")
    if parent and record.get("release_base", tested) != parent:
        failures.append(f"{RECORD}: it does not name the release base {parent}")
    notes = (root / NOTES).read_text(encoding="utf-8", errors="replace") if (root / NOTES).is_file() else ""
    if commit not in notes or tested not in notes:
        failures.append(f"{NOTES}: it does not name both the archive's commit and the tested commit")
    if parent and parent not in notes:
        failures.append(f"{NOTES}: it does not name the release base {parent}")
    return failures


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
