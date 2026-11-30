#!/usr/bin/env python3
"""M08-U8: the claim audit (m08-plan §2 U8, §1.4, §7.5) and the gate ledger (m08-plan §1.5).

The audit's data is tests/native/m08/claim-audit.json. Every claims-table entry
(crates/domain/src/claims.rs: CLAIMS and RESIDUALS) and every sentence of the audited
documents (the limitation statement and the release notes) has one entry there, naming what it
claims (`kind`) and the evidence it maps to at the candidate build (`basis`): a section of the
M08 case index with the tests in it that carry the sentence, a record, or a decision. A sentence
whose basis cannot be shown at the candidate build is removed from its document (m08-plan U8);
the audit never widens a claim to fit the evidence.

Kinds: `behaviour` (what Heimdall does; its tests run in the exit suite), `limit` (what it does
not do, or a residual window, pinned by a test or a decision), `openssh` (a property of OpenSSH
itself; a gate probe record, with the client versions the candidate runs used), `decision` (a
deferral or ruling; no test), `procedure` (steps the user runs; the commands exist, and the
journey that exercises them is named), `pointer` (refers elsewhere; claims nothing), `template`
(a release-notes skeleton line, to be filled from the candidate's records or removed).

Modes (stdlib only, no build; from the repository root):
  claim_audit.py --check [--build SHA]   every sentence and entry covered, nothing stale, every
                                         section, test and record it names present; with --build,
                                         also each M08 record it names at that build
  claim_audit.py --sentences DOC         the sentences of DOC, as the audit splits them
  claim_audit.py --ledger-md             the gate ledger as the Markdown table in m08-exit.md
  claim_audit.py --self-test             the splitter and the checks against built inputs

m08-evidence.py calls evaluate() and ledger() for the exit record. M04-F4 (a follower commit
must check its own lock continuity) blocks any `lock_continuity` claim entry while it is open
(m08-plan §1.4): --check refuses one.
"""

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
AUDIT = HERE / "claim-audit.json"
KINDS = {"behaviour", "limit", "openssh", "decision", "procedure", "pointer", "template"}
BASIS_KEYS = {"section", "tests", "record", "decision", "note"}
STATES = {"mapped", "intended", "open", "template", "removed"}
LEDGER_BEGIN = "<!-- BEGIN GATE LEDGER (tests/native/m08/claim_audit.py --ledger-md) -->"
LEDGER_END = "<!-- END GATE LEDGER -->"
ABBREV = ("e.g.", "i.e.", "etc.", "vs.", "cf.")


# --- sentences ---------------------------------------------------------------------------


def _blocks(text):
    """The prose blocks of a Markdown document: each list item (top-level or nested, with its
    continuation lines) and each paragraph, in order. The title, block quotes, headings, tables
    and code fences are not prose and are left out."""
    blocks, cur, fence = [], [], False

    def flush():
        if cur:
            blocks.append(" ".join(s.strip() for s in cur))
            cur.clear()

    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            flush()
            fence = not fence
            continue
        if fence:
            continue
        s = line.strip()
        if not s or s.startswith(("#", ">", "|")):
            flush()
            continue
        m = re.match(r"^\s*(?:[-*]|\d+\.)\s+(.*)$", line)
        if m:
            flush()
            cur.append(m.group(1))
        else:
            cur.append(s)
    flush()
    return blocks


def _normalize(s):
    s = s.replace("**", "")
    return re.sub(r"\s+", " ", s).strip()


def sentences(text):
    """Every sentence of the document's prose, normalized (emphasis markers removed, white space
    collapsed). A sentence ends at `.`, `!` or `?` (optionally closed by `)`, `"` or `*`) followed
    by white space and a capital letter, a backquote, a parenthesis or a quote; never inside a
    code span, and never after one of ABBREV."""
    out = []
    for block in _blocks(text):
        spans = {}

        def keep(m):
            key = f"\x00{len(spans)}\x00"
            spans[key] = m.group(0)
            return key

        protected = re.sub(r"`[^`]*`", keep, block)
        for a in ABBREV:
            protected = protected.replace(a, a.replace(".", "\x01"))
        parts = re.split(r"(?<=[.!?])([)\"*]*)\s+(?=[A-Z`(\"\x00])", protected)
        # re.split with a group returns [text, closer, text, closer, ...]
        joined = []
        for i in range(0, len(parts), 2):
            piece = parts[i] + (parts[i + 1] if i + 1 < len(parts) else "")
            joined.append(piece)
        for piece in joined:
            for key, val in spans.items():
                piece = piece.replace(key, val)
            piece = _normalize(piece.replace("\x01", "."))
            if piece:
                out.append(piece)
    return out


def digest(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


# --- loading -------------------------------------------------------------------------------


def load_audit(path=AUDIT):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def claims_table(root=ROOT):
    """(CLAIMS entries, RESIDUALS entries) parsed by tools/validation/claims_table.py."""
    sys.path.insert(0, str(Path(root) / "tests" / "g02"))
    ct = _load_module("claims_table_m08", Path(root) / "tools" / "validation" / "claims_table.py")
    src = (Path(root) / "crates" / "domain" / "src" / "claims.rs").read_text(encoding="utf-8")
    claims = ct.parse_claims(src)
    res = ct.parse_residuals(src)
    return (claims[0] if isinstance(claims, tuple) else claims), (res[0] if isinstance(res, tuple) else res)


def claim_key(c):
    return f"{c['field']}={c['value']}@{c['platform']['os']}-{c['platform']['arch']}"


def expanded_index(root=ROOT):
    old = sys.argv
    sys.argv = ["m08-evidence.py"]
    try:
        m08 = _load_module("m08_evidence_audit", Path(root) / "tests" / "native" / "m08" / "m08-evidence.py")
    finally:
        sys.argv = old
    raw = json.loads((Path(root) / "tests" / "native" / "m08" / "case-index.json").read_text(encoding="utf-8"))
    return m08, m08.expand_reuse(raw, root)


# --- checks --------------------------------------------------------------------------------


_SOURCE_NAMES = {}


def _source_names(m08):
    """Every `fn` name in crates/ and tests/ (m08-evidence.py's source scan), read once."""
    if "names" not in _SOURCE_NAMES:
        _SOURCE_NAMES["names"] = m08.source_fn_names()
    return _SOURCE_NAMES["names"]


def _basis_problems(where, basis, index, m08, root):
    problems = []
    if not isinstance(basis, list):
        return [f"{where}: basis is not a list"]
    for i, b in enumerate(basis):
        w = f"{where}: basis[{i}]"
        if not isinstance(b, dict) or not b or set(b) - BASIS_KEYS:
            problems.append(f"{w} needs section and tests, record, decision or note")
            continue
        if "tests" in b and "section" not in b:
            problems.append(f"{w}: tests need their section")
        if "section" in b:
            sec = (index.get("groups") or {}).get(b["section"])
            if sec is None:
                problems.append(f"{w}: no section {b['section']!r} in the M08 case index")
                continue
            for t in b.get("tests", []):
                target, _, name = t.partition("::")
                spec = (sec.get("tests") or {}).get(target)
                if spec is None:
                    problems.append(f"{w}: {t}: target {target} is not in section {b['section']}")
                elif spec != "*" and not any(m08.ev.matches(item, name) for item in spec):
                    problems.append(f"{w}: {t} is not required by section {b['section']}")
                scen = (index.get("scenario_targets") or {}).get(target)
                if scen is not None:
                    if name not in (scen.get("steps") or {}):
                        problems.append(f"{w}: {t}: {name} is not a step of the scenario target {target}")
                elif name.rsplit("::", 1)[-1] not in _source_names(m08):
                    problems.append(f"{w}: {t}: no test function {name.rsplit('::', 1)[-1]} in the sources")
        if "record" in b and not (Path(root) / b["record"]).is_file() and not b["record"].startswith("tests/evidence/m08-"):
            problems.append(f"{w}: record {b['record']} does not exist")
    return problems


def check(root=ROOT, build=None, audit=None):
    """Problems (strings) in the audit against the tree; with `build`, also against the M08
    records at that build."""
    root = Path(root)
    audit = audit or load_audit(root / "tests" / "native" / "m08" / "claim-audit.json")
    problems = []
    m08, index = expanded_index(root)
    entries = audit.get("entries", [])
    seen_ids = set()
    for doc in audit.get("docs", []):
        path = root / doc
        if not path.is_file():
            problems.append(f"{doc}: audited document does not exist")
            continue
        have = sentences(path.read_text(encoding="utf-8"))
        listed = [e for e in entries if e.get("doc") == doc]
        texts = [e.get("text") for e in listed]
        for s in have:
            if have.count(s) > texts.count(s):
                problems.append(f"{doc}: sentence with no audit entry ({digest(s)}): {s[:120]}")
        for e in listed:
            if e.get("text") not in have:
                problems.append(f"{doc}: audit entry {e.get('id')} is stale (its sentence is no longer in the document): {str(e.get('text'))[:120]}")
    for e in entries:
        w = f"entry {e.get('id')}"
        if e.get("id") in seen_ids:
            problems.append(f"{w}: duplicate id")
        seen_ids.add(e.get("id"))
        if e.get("doc") not in audit.get("docs", []):
            problems.append(f"{w}: doc {e.get('doc')} is not an audited document")
        if e.get("kind") not in KINDS:
            problems.append(f"{w}: kind {e.get('kind')!r} is not one of {', '.join(sorted(KINDS))}")
        if e.get("state") not in STATES:
            problems.append(f"{w}: state {e.get('state')!r} is not one of {', '.join(sorted(STATES))}")
        if e.get("kind") not in ("pointer", "template") and not e.get("basis"):
            problems.append(f"{w}: a {e.get('kind')} sentence needs a basis")
        problems += _basis_problems(w, e.get("basis", []), index, m08, root)
    claims, residuals = claims_table(root)
    listed = {c.get("key"): c for c in audit.get("claims", [])}
    for c in claims:
        k = claim_key(c)
        if c["field"] == "lock_continuity":
            problems.append(f"claims table: {k}: a lock_continuity entry is refused while M04-F4 is open (m08-plan §1.4)")
        if k not in listed:
            problems.append(f"claims table: {k} has no audit row")
        else:
            row = listed[k]
            if row.get("record_now") != c["record"] or row.get("record_commit_now") != c["record_commit"]:
                problems.append(f"claims table: {k}: the audit row's record_now/record_commit_now differ from claims.rs")
            problems += _basis_problems(f"claim {k}", row.get("basis", []), index, m08, root)
    for k in set(listed) - {claim_key(c) for c in claims}:
        problems.append(f"claims audit row {k} names no CLAIMS entry")
    rlisted = {r.get("id"): r for r in audit.get("residuals", [])}
    for r in residuals:
        if r["id"] not in rlisted:
            problems.append(f"residual {r['id']} has no audit row")
            continue
        row = rlisted[r["id"]]
        probe = r["probe"]
        if probe.get("test"):
            problems += _basis_problems(f"residual {r['id']}", row.get("basis", []), index, m08, root)
            names = [t for b in row.get("basis", []) for t in b.get("tests", [])]
            if not any(n.endswith(probe["test"].rsplit("::", 1)[-1]) for n in names):
                problems.append(f"residual {r['id']}: its probe {probe['test']} is not in the audit row's basis")
        elif not any("decision" in b or "note" in b for b in row.get("basis", [])):
            problems.append(f"residual {r['id']}: a code citation needs a note or decision basis")
    for k in set(rlisted) - {r["id"] for r in residuals}:
        problems.append(f"residual audit row {k} names no RESIDUALS entry")
    for g in audit.get("gate_ledger", []):
        if not {"gate", "recorded_in", "status", "open"} <= set(g):
            problems.append(f"gate ledger row {g.get('gate')}: needs gate, recorded_in, status and open")
    if build:
        problems += build_problems(root, build, audit)
    return problems


def _records_named(audit):
    names = set()
    for item in audit.get("entries", []) + audit.get("claims", []) + audit.get("residuals", []):
        for b in item.get("basis", []):
            if "record" in b:
                names.add(b["record"])
        if item.get("intended_record"):
            names.add(item["intended_record"])
    return names


def build_problems(root, build, audit):
    """Every M08 record the audit names exists and is at `build` (an earlier milestone's record
    is the record of its own build and is checked only for existence)."""
    problems = []
    for name in sorted(_records_named(audit)):
        path = Path(root) / name
        if not path.is_file():
            problems.append(f"{name}: not in the tree")
            continue
        if Path(name).name.startswith("m08-"):
            rec = json.loads(path.read_text(encoding="utf-8"))
            if rec.get("build_commit") != build:
                problems.append(f"{name}: build_commit {rec.get('build_commit')} is not the candidate {build}")
    return problems


def evaluate(build=None, root=ROOT):
    """The audit's state for the exit record (m08-evidence.py): counts, and the entries whose
    basis is still open at this build."""
    audit = load_audit(Path(root) / "tests" / "native" / "m08" / "claim-audit.json")
    problems = check(root, build, audit)
    by_kind = {}
    for e in audit.get("entries", []):
        by_kind[e["kind"]] = by_kind.get(e["kind"], 0) + 1
    open_entries = [{"id": x.get("id") or x.get("key"), "state": x.get("state")}
                    for x in audit.get("entries", []) + audit.get("claims", []) + audit.get("residuals", [])
                    if x.get("state") not in ("mapped", "removed")]
    return {
        "source": "tests/native/m08/claim-audit.json",
        "build_commit": build,
        "documents": audit.get("docs", []),
        "sentences": len(audit.get("entries", [])),
        "sentences_by_kind": by_kind,
        "claims_table_entries": len(audit.get("claims", [])),
        "residuals": len(audit.get("residuals", [])),
        "open": open_entries,
        "check_problems": problems,
    }


def ledger(root=ROOT):
    return load_audit(Path(root) / "tests" / "native" / "m08" / "claim-audit.json").get("gate_ledger", [])


def ledger_phase(root=ROOT):
    """The audit's phase (A, B, ...): the ledger's status column is read at it."""
    return load_audit(Path(root) / "tests" / "native" / "m08" / "claim-audit.json").get("phase", "A")


def ledger_md(rows, phase="A"):
    lines = [f"| Gate | Recorded in | Status at phase {phase} | Open |", "|---|---|---|---|"]
    for g in rows:
        cells = [g["gate"], g["recorded_in"], g["status"], g["open"]]
        lines.append("| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in cells) + " |")
    return "\n".join(lines)


def ledger_doc_problems(root=ROOT):
    path = Path(root) / "docs" / "architecture" / "m08-exit.md"
    if not path.is_file():
        return ["docs/architecture/m08-exit.md does not exist"]
    text = path.read_text(encoding="utf-8")
    if LEDGER_BEGIN not in text or LEDGER_END not in text:
        return ["docs/architecture/m08-exit.md: no gate ledger markers"]
    body = text.split(LEDGER_BEGIN, 1)[1].split(LEDGER_END, 1)[0].strip()
    if body != ledger_md(ledger(root), ledger_phase(root)):
        return ["docs/architecture/m08-exit.md: the gate ledger differs from claim-audit.json (claim_audit.py --ledger-md)"]
    return []


# --- self-test -----------------------------------------------------------------------------


def self_test():
    ok = True

    def expect(name, cond):
        nonlocal ok
        print(("ok   " if cond else "FAIL ") + name)
        ok = ok and cond

    doc = ("# Title\n\n> A quote. Not prose.\n\n- **One.** Two `a. B` here. Three, e.g. this one.\n"
           "  - Nested? Yes.\n\n  1. Step one. Step two.\n\nA paragraph (with a clause). Next \"quoted\" one.\n"
           "| a | b |\n```\ncode. Code.\n```\n")
    got = sentences(doc)
    expect("claim_audit_splits_items_and_paragraphs",
           got == ["One.", "Two `a. B` here.", "Three, e.g. this one.", "Nested?", "Yes.", "Step one.", "Step two.",
                   "A paragraph (with a clause).", "Next \"quoted\" one."])
    expect("claim_audit_never_splits_inside_code_or_after_abbreviations",
           "Two `a. B` here." in got and "Three, e.g. this one." in got)
    expect("claim_audit_skips_titles_quotes_tables_and_code",
           not any(s.startswith(("Title", "A quote", "Not prose", "code", "Code")) or "|" in s for s in got))
    rows = [{"gate": "G01", "recorded_in": "ADR-0001 (proposed)", "status": "open", "open": "a | b"}]
    expect("claim_audit_ledger_escapes_table_cells", "a \\| b" in ledger_md(rows))
    return 0 if ok else 1


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if "--sentences" in argv:
        path = Path(argv[argv.index("--sentences") + 1])
        for s in sentences(path.read_text(encoding="utf-8")):
            print(f"{digest(s)}\t{s}")
        return 0
    if "--ledger-md" in argv:
        print(ledger_md(ledger(), ledger_phase()))
        return 0
    if "--check" in argv:
        build = argv[argv.index("--build") + 1] if "--build" in argv else None
        if build is not None and not re.fullmatch(r"[0-9a-f]{40}", build):
            print("--build needs a full commit SHA", file=sys.stderr)
            return 2
        problems = check(ROOT, build) + ledger_doc_problems()
        for p in problems:
            print(f"claim audit: {p}", file=sys.stderr)
        audit = load_audit()
        states = {}
        for x in audit.get("entries", []) + audit.get("claims", []) + audit.get("residuals", []):
            states[x.get("state")] = states.get(x.get("state"), 0) + 1
        by_state = ", ".join(f"{k} {v}" for k, v in sorted(states.items(), key=lambda kv: str(kv[0])))
        print(f"claim audit: {len(audit.get('entries', []))} sentences, {len(audit.get('claims', []))} claims-table "
              f"entries, {len(audit.get('residuals', []))} residuals ({by_state}); {len(problems)} problem(s)")
        return 1 if problems else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
