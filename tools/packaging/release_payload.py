"""The shared release payload and its checks for both packagers."""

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
    # ⟨M08 W4-RF4; ruling on W4B-5⟩ A finalized matrix names the tested commit; the staged
    # release notes then name it and the archive's own commit (`commit`, the build's).
    tested = tested_commit((root / MATRIX).read_bytes())
    if commit and tested:
        with open(root / NOTES, "a", encoding="utf-8") as fh:
            fh.write(build_section(commit, tested))


def tested_commit(matrix):
    """The tested commit a finalized matrix names (its one `Candidate build:` line), or None."""
    found = TESTED.findall(matrix)
    return found[0].decode() if len(found) == 1 else None


def build_section(commit, tested):
    """The staged release notes' last section: the archive's commit and the tested commit."""
    return ("\n## This build\n\n"
            f"- Archive commit: `{commit}`, the commit this archive was built from.\n"
            f"- Tested commit: `{tested}`, the build the compatibility matrix's evidence was "
            f"recorded at. The archive's commit is its child, and changes only the matrix "
            f"(`{SLOT}`).\n")


def git(*args):
    """`git <args>` in this checkout: its standard output, or None when it fails."""
    try:
        out = subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True,
                             check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout if out.returncode == 0 else None


def candidate_binding(root, record, git=git, evidence=EVIDENCE):
    """⟨M08 W4-RF4; ruling on W4B-5⟩ The candidate flow: the evidence is recorded at a tested
    commit X, the finalized matrix is committed as its child X+1, which changes the matrix
    only, and the archive is built from X+1. Every way `root` (a staged or unpacked archive
    whose build record is `record`) breaks that, as messages; none when it is bound:
    1. the matrix's `Candidate build:` SHA is the build commit's first parent;
    2. the diff from that parent to the build commit touches only the matrix slot;
    3. every label other than `not-tested` cites records whose `build_commit` is that SHA
       (`tools/release/matrix.py`'s `matrix_rows_cite_existing_records`, over `evidence`);
    and the build record and the release notes name both commits."""
    matrix = (root / MATRIX).read_bytes() if (root / MATRIX).is_file() else b""
    tested = tested_commit(matrix)
    if tested is None:
        return ["compatibility matrix: it names no candidate build (`Candidate build:`)"]
    commit = record.get("commit") if isinstance(record, dict) else None
    if not isinstance(commit, str) or not SHA.fullmatch(commit):
        return [f"{RECORD}: it names no build commit"]
    failures = []
    parent = (git("rev-parse", "--verify", "--quiet", f"{commit}^1") or "").strip() or None
    if parent != tested:
        failures.append(f"compatibility matrix: its candidate build {tested} is not the first "
                        f"parent of the build commit {commit} (that is {parent or 'none'})")
    if parent:
        changed = git("diff", "--name-only", "--no-renames", parent, commit)
        if changed is None or changed.splitlines() != [SLOT]:
            failures.append(f"the build commit {commit} changes more than the matrix slot "
                            f"({SLOT}) since its first parent")
    tool = runpy.run_path(str(REPO / "tools" / "release" / "matrix.py"))
    try:
        tool["matrix_rows_cite_existing_records"](matrix.decode("utf-8"), tool["Records"](evidence),
                                                  tested)
    except (ValueError, KeyError, TypeError, OSError, tool["VALIDATOR"]["SchemaUnsupported"]) as exc:
        failures.append(f"compatibility matrix: {exc}")
    if record.get("tested_commit") != tested:
        failures.append(f"{RECORD}: it does not name the tested commit {tested}")
    notes = (root / NOTES).read_text(encoding="utf-8", errors="replace") if (root / NOTES).is_file() else ""
    if commit not in notes or tested not in notes:
        failures.append(f"{NOTES}: it does not name both the archive's commit and the tested commit")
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
