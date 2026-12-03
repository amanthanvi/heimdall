#!/usr/bin/env python3
"""Generate and check the U7b compatibility matrix. See matrix-rows.json and README.md."""
import argparse
import json
from pathlib import Path
import re
import runpy
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/compatibility/matrix.md"
PACKAGE = ROOT / "tools/packaging/compatibility-matrix.md"
ROWS = Path(__file__).with_name("matrix-rows.json")
EVIDENCE = ROOT / "tests/evidence"
SCHEMA = EVIDENCE / "record.schema.json"
LIMITS = ROOT / "docs/user/limitations.md"
BEGIN = "<!-- BEGIN GENERATED COMPATIBILITY MATRIX -->"
END = "<!-- END GENERATED COMPATIBILITY MATRIX -->"
PLACEHOLDER = "<!-- HEIMDALL-COMPATIBILITY-MATRIX-PLACEHOLDER -->"
PACKAGE_TITLE = "# Compatibility matrix\n\n"
CANDIDATE = re.compile(r"[0-9a-f]{40}")
RECORD_ID = re.compile(r"[a-z0-9][a-z0-9-]*\.json")
LABELS = {"verified", "supported-with-limitations", "experimental", "unsupported", "not-tested"}
SUPPORT = {"verified", "supported-with-limitations"}
# ⟨M08 W4-RF4; ruling on W4B-6⟩ The account kinds a row and its evidence name (ADR-0014 §4.8:
# a fresh account on a developer machine never closes a clean-machine row).
ACCOUNT_KINDS = ("clean-machine", "fresh-account", "developer")
STATUSES = ("blocked", "not_started", "in_progress", "implemented_unverified", "verified")
# ⟨M08 W4-RF4; ruling on W4B-10⟩ The statuses a gate override may state with no record behind
# it: none of them claims progress.
NO_CLAIM = ("blocked", "not_started", "deferred_with_decision")
PENDING = re.compile(r"(blocked|not_started|deferred_with_decision): \S")
COLUMNS = (
    "#", "Environment", "Client", "Provider / signer", "Mechanism", "Label",
    "Gate evidence", "Versions and record start", "Record", "Limitation",
)
HEADER = "| " + " | ".join(COLUMNS) + " |"
SEPARATOR = "| " + " | ".join(["---"] * len(COLUMNS)) + " |"
VALIDATOR = runpy.run_path(str(ROOT / "tests/g02/minischema.py"))


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


class Records:
    def __init__(self, directory):
        self.directory = directory
        self.schema = read_json(SCHEMA)
        self.cache = {}

    def get(self, name):
        if not RECORD_ID.fullmatch(name):
            raise ValueError("invalid record ID")
        if name not in self.cache:
            path = self.directory / name
            if not path.is_file():
                raise ValueError(f"{name}: missing evidence record")
            record = read_json(path)
            if VALIDATOR["validate"](self.schema, record):
                raise ValueError(f"{name}: fails record.schema.json")
            self.cache[name] = record
        return self.cache[name]


def selected_subrow(record, prefix):
    """Select one observed platform row, never the first of several matches."""
    observed = record["observed_result"]
    rows = observed.get("rows", []) if isinstance(observed, dict) else []
    matches = [
        row for row in rows
        if isinstance(row.get("platform"), str) and row["platform"].startswith(prefix)
    ]
    if len(matches) != 1:
        raise ValueError("platform selector must match exactly one observed row")
    return matches[0]


def version_values(record, prefixes):
    for entry in record["provider_versions"]:
        if isinstance(entry, str) and any(entry.startswith(prefix) for prefix in prefixes):
            yield entry
        elif isinstance(entry, dict):
            name, version = entry.get("name"), entry.get("version")
            if (isinstance(name, str) and isinstance(version, str)
                    and any(name.startswith(prefix) for prefix in prefixes)):
                yield version


def support_matches_row(row, bindings, records):
    """⟨M08 W4-RF4; ruling on W4B-6⟩ A support label's evidence is from the row's own platform
    and account kind: the row declares both (`platform`, a prefix of an observation's
    `platform`, and `account`), and every binding selects one observation (a `platform`
    selector) whose `platform` begins with the row's and whose `account` is the row's."""
    platform, account = row.get("platform"), row.get("account")
    if not isinstance(platform, str) or not platform or account not in ACCOUNT_KINDS:
        raise ValueError("a support label needs the row's platform and account kind "
                         f"(`platform`, and `account`: one of {', '.join(ACCOUNT_KINDS)})")
    for binding in bindings:
        name = binding["record"]
        if "platform" not in binding:
            raise ValueError(f"{name}: a support label's binding needs a `platform` selector")
        selected = selected_subrow(records.get(name), binding["platform"])
        if not str(selected.get("platform", "")).startswith(platform):
            raise ValueError(f"{name}: the selected observation is not on the row's platform {platform}")
        if selected.get("account") != account:
            raise ValueError(f"{name}: the selected observation's account kind is not the row's ({account})")


def documented_limit(document, heading):
    # Use one named, top-level bullet. A removed or ambiguous source fails the check.
    blocks = re.split(r"(?m)^- ", document)[1:]
    matches = [block for block in blocks if block.startswith(f"**{heading}")]
    if len(matches) != 1:
        raise ValueError(f"one limitations.md bullet must begin with {heading!r}")
    excerpt = matches[0].split("\n\n", 1)[0].strip()
    return f"{excerpt} (`docs/user/limitations.md`)"


def check_gate_overrides(row, status):
    """⟨M08 W4-RF4; ruling on W4B-10⟩ A row's `draft_gate` is a status of the evidence
    vocabulary, and one that claims progress (`in_progress`, `implemented_unverified`,
    `verified`) never states more than the cited records show (`status`: their aggregate, or
    `None` when the row cites none). A `pending` text begins with a status that claims nothing
    (`blocked: `, `not_started: ` or `deferred_with_decision: `) and then gives its reason."""
    draft_gate = row.get("draft_gate")
    if draft_gate is not None:
        if draft_gate not in (*STATUSES, "deferred_with_decision"):
            raise ValueError(f"draft_gate {draft_gate!r} is not an evidence status")
        if draft_gate not in NO_CLAIM and (
            status not in STATUSES or STATUSES.index(draft_gate) > STATUSES.index(status)
        ):
            raise ValueError(
                f"draft_gate {draft_gate!r} states more than the cited records show ({status})"
            )
    pending = row.get("pending")
    if pending is not None and not (isinstance(pending, str) and PENDING.match(pending)):
        raise ValueError(
            "pending must begin with `blocked: `, `not_started: ` or "
            "`deferred_with_decision: ` and give its reason"
        )


def evidence_fields(row, records, limits, candidate):
    bindings = row.get("candidate" if candidate else "draft", [])
    names, statuses, versions, dates, excerpts = [], [], [], [], []
    for binding in bindings:
        name = binding["record"]
        record = records.get(name)
        if candidate and record["build_commit"] != candidate:
            raise ValueError(f"{name}: build_commit differs from candidate {candidate}")
        names.append(name)
        selected = selected_subrow(record, binding["platform"]) if "platform" in binding else record
        status = selected["status"]
        if status not in (*STATUSES, "deferred_with_decision"):
            raise ValueError(f"{name}: unknown evidence status")
        statuses.append(status)
        if "versions" in binding:
            versions.extend(version_values(record, binding["versions"]))
        if record["started_at"]:
            dates.append(record["started_at"])
        if "limitation" in binding:
            index = binding["limitation"]
            if not 0 <= index < len(record["limitations"]):
                raise ValueError(f"{name}: missing declared limitations entry")
            excerpts.append(f"{record['limitations'][index]} (`{name}`)")
        if selected.get("blocked_on"):
            excerpts.append(f"{selected['blocked_on']} (`{name}`)")

    # Historical notes can cite supporting records without making their aggregate
    # platform statuses count for the combination in this row.
    if not candidate:
        for name in row.get("historical_records", []):
            records.get(name)
            names.append(name)

    active = [status for status in statuses if status != "deferred_with_decision"]
    if active:
        status = min(active, key=STATUSES.index)
    elif statuses:
        status = "deferred_with_decision"
    else:
        status = "not_started"

    # Baseline gate and plan gaps can describe missing inputs without an evidence
    # record. They never supply the product-support label.
    check_gate_overrides(row, status if statuses else None)
    gate = status
    if not candidate:
        gate = row.get("draft_gate", "; ".join(dict.fromkeys(statuses)) or status)
    if not statuses and row.get("pending"):
        gate = row["pending"]

    label = row.get("candidate_label", "not-tested") if candidate else "not-tested"
    if label in SUPPORT and (
        not statuses or any(status != "verified" for status in statuses)
    ):
        raise ValueError("claimed support needs verified evidence for this combination")
    if label in SUPPORT:
        support_matches_row(row, bindings, records)
    if not excerpts:
        heading = row.get("limit", "What was not run before this release:")
        excerpts.append(documented_limit(limits, heading))
    # Historical pins and stated versions live in the repo's notes. The generated
    # versions column reports only the selected observations.
    version_text = "; ".join(dict.fromkeys(versions)) or "—"
    if dates:
        version_text += " / Record started " + ", ".join(dict.fromkeys(dates))
    return label, gate, version_text, ", ".join(f"`{name}`" for name in dict.fromkeys(names)) or "—", (
        "<br>".join(dict.fromkeys(excerpts))
    )


def markdown_cell(value):
    return " ".join(value.splitlines()).replace("|", "&#124;")


def render(rows, records, limits, candidate=None):
    state = f"Candidate build: `{candidate}`." if candidate else (
        "Draft generated from the available evidence records. Historical gate evidence "
        "does not set a release support label."
    )
    lines = [
        BEGIN, "", "## Provider × client × environment × mechanism", "", state, "",
        "Labels use spec §3.3. Gate evidence is the status of the selected observation "
        "or a documented gap. Clean-machine and fresh-account rows are separate (M08 plan §4).",
        "", HEADER, SEPARATOR,
    ]
    for row in rows:
        try:
            fields = evidence_fields(row, records, limits, candidate)
        except ValueError as exc:
            raise ValueError(f"{row['id']}: {exc}") from exc
        cells = [row[key] for key in ("id", "environment", "client", "provider", "mechanism")]
        lines.append("| " + " | ".join(map(markdown_cell, (*cells, *fields))) + " |")
    return "\n".join([*lines, "", END])


def generated_parts(markdown):
    before, begin, rest = markdown.partition(BEGIN)
    body, end, after = rest.partition(END)
    if not begin or not end or BEGIN in body + after or END in before + after:
        raise ValueError("expected exactly one generated matrix block")
    return before, begin + body + end, after


def matrix_rows_cite_existing_records(markdown, records, candidate=None):
    """Validate the generated Markdown itself, including all actual record citations."""
    _, generated, _ = generated_parts(markdown)
    lines = generated.splitlines()
    if HEADER not in lines or lines.count(HEADER) != 1:
        raise ValueError("missing or repeated generated table header")
    table = lines[lines.index(HEADER):]
    if len(table) < 5:
        raise ValueError("malformed or empty generated table")
    _, separator, *rows = table
    if separator != SEPARATOR or rows[-2:] != ["", END] or len(rows) == 2:
        raise ValueError("malformed or empty generated table")

    seen = set()
    for line in rows[:-2]:
        cells = line.split("|")
        if (len(cells) != len(COLUMNS) + 2 or cells[0] or cells[-1]
                or not all(cell.strip() for cell in cells[1:-1])):
            raise ValueError("malformed generated table row")
        row, _, _, _, _, label, _, _, cited, _ = (cell.strip() for cell in cells[1:-1])
        if row in seen:
            raise ValueError(f"{row}: duplicate row")
        seen.add(row)
        if label not in LABELS:
            raise ValueError(f"{row}: unknown support label")
        if cited == "—":
            if label != "not-tested":
                raise ValueError(f"{row}: {label} requires an evidence record")
            continue
        for citation in cited.split(", "):
            if not re.fullmatch(r"`[a-z0-9][a-z0-9-]*\.json`", citation):
                raise ValueError(f"{row}: malformed record citation")
            name = citation[1:-1]
            record = records.get(name)
            if candidate and record["build_commit"] != candidate:
                raise ValueError(f"{row}: {name} build_commit differs from candidate {candidate}")
    return len(seen)


def self_test():
    sha = "a" * 40
    fixture = {
        "case_id": "A31", "status": "verified", "requirement_ids": [],
        "build_commit": sha, "artifact_digest": None, "environment": "fixture",
        "provider_versions": ["fixture ssh 9.6"], "started_at": "2026-11-26T12:00:00Z",
        "commands_or_harness": "fixture", "observed_result": "fixture result",
        "evidence_paths": [], "limitations": ["fixture limitation"],
    }
    row = "| SAMPLE | Fixture OS | SSH | Agent | Sign | verified | verified | SSH 9.6 | `{}.json` | Fixture limit |"
    with tempfile.TemporaryDirectory(prefix="heimdall-matrix-") as directory:
        root = Path(directory)
        for name, record in {
            "valid": fixture,
            "invalid": dict(fixture, provider_versions="unstructured"),
            "old-build": dict(fixture, build_commit="b" * 40),
        }.items():
            (root / f"{name}.json").write_text(json.dumps(record), encoding="utf-8")
        records = Records(root)
        for name, error in (
            ("missing", "missing evidence record"),
            ("invalid", "fails record.schema.json"),
            ("old-build", "build_commit differs"),
            ("valid", None),
        ):
            markdown = "\n".join([BEGIN, HEADER, SEPARATOR, row.format(name), "", END])
            try:
                count = matrix_rows_cite_existing_records(markdown, records, sha)
            except ValueError as exc:
                if not error or error not in str(exc):
                    raise ValueError(f"self-test {name}: {exc}") from exc
            else:
                if error or count != 1:
                    raise ValueError(f"self-test {name}: unexpected acceptance")
        # ⟨M08 W4-RF4; ruling on W4B-6⟩ A support label needs evidence from the row's own
        # platform and account kind.
        observed = {"rows": [
            {"platform": "windows-11-x86_64 (clean VM)", "status": "verified", "account": "clean-machine"},
            {"platform": "macos-arm64 (developer Mac)", "status": "verified", "account": "fresh-account"},
        ]}
        (root / "journey.json").write_text(json.dumps(dict(fixture, observed_result=observed)),
                                           encoding="utf-8")
        limits = "- **What was not run before this release:** fixture.\n"
        base = {"id": "W", "environment": "Windows x86-64, clean VM", "client": "c", "provider": "p",
                "mechanism": "m", "candidate_label": "verified", "platform": "windows-11",
                "account": "clean-machine",
                "candidate": [{"record": "journey.json", "platform": "windows-11"}]}
        support = (
            ("the row's own platform and account kind", base, None),
            ("another platform's observation",
             dict(base, candidate=[{"record": "journey.json", "platform": "macos"}]),
             "not on the row's platform"),
            ("another account kind", dict(base, account="fresh-account"), "account kind is not the row's"),
            ("a binding without a platform selector", dict(base, candidate=[{"record": "journey.json"}]),
             "needs a `platform` selector"),
            ("a row without its platform", {k: v for k, v in base.items() if k != "platform"},
             "needs the row's platform"),
        )
        # ⟨W-RC1, RC-06⟩ The support cases run here, before journey.json is overwritten for the
        # gate cases below: a candidate row (candidate commit `sha`, the fixture's build).
        records = Records(root)
        for name, row, error in support:
            try:
                evidence_fields(row, records, limits, sha)
            except ValueError as exc:
                if not error or error not in str(exc):
                    raise ValueError(f"self-test {name}: {exc}") from exc
            else:
                if error:
                    raise ValueError(f"self-test {name}: unexpected acceptance")
        # ⟨M08 W4-RF4; ruling on W4B-10⟩ The gate overrides: draft rows (no candidate commit).
        draft = {k: v for k, v in base.items() if k not in ("candidate", "candidate_label")}
        draft["draft"] = [{"record": "valid.json"}]
        gates = (
            ("a draft_gate that claims nothing", dict(draft, draft_gate="blocked"), None),
            ("a draft_gate the records support", dict(draft, draft_gate="verified"), None),
            ("a draft_gate outside the vocabulary", dict(draft, draft_gate="blokced"),
             "is not an evidence status"),
            ("a draft_gate above the records",
             dict(draft, draft_gate="verified", draft=[{"record": "journey.json", "platform": "linux"}]),
             "states more than the cited records show"),
            ("a draft_gate that claims progress with no record",
             dict(draft, draft_gate="in_progress", draft=[]), "states more than the cited records show"),
            ("a pending text with its status", dict(draft, draft=[], pending="blocked: B15, no VM"), None),
            ("a pending text that claims progress", dict(draft, draft=[], pending="verified: on the PC"),
             "pending must begin with"),
            ("a pending text with no reason", dict(draft, draft=[], pending="blocked:"),
             "pending must begin with"),
        )
        (root / "journey.json").write_text(json.dumps(dict(
            fixture, observed_result={"rows": [dict(observed["rows"][0], platform="linux-x86_64",
                                                    status="blocked")]},
        )), encoding="utf-8")
        records = Records(root)
        for name, row, error in gates:
            try:
                evidence_fields(row, records, limits, None)
            except ValueError as exc:
                if not error or error not in str(exc):
                    raise ValueError(f"self-test {name}: {exc}") from exc
            else:
                if error:
                    raise ValueError(f"self-test {name}: unexpected acceptance")
    cases = 4 + len(support) + len(gates)
    print(f"matrix_rows_cite_existing_records self-test: {cases} cases, 0 failed")


def check_file(path, markdown, expected, records, candidate=None):
    matrix_rows_cite_existing_records(markdown, records, candidate)
    if markdown != expected:
        command = "matrix.py --write" + (f" --candidate {candidate}" if candidate else "")
        raise ValueError(f"{path.name}: generated matrix is stale; run {command}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true", help="regenerate the draft or candidate")
    action.add_argument("--check", action="store_true", help="verify the checked-in matrix")
    action.add_argument("--self-test", action="store_true", help="run only the fixture tests")
    parser.add_argument("--candidate", metavar="SHA", help="finalize or check the packaged slot for a full build SHA")
    args = parser.parse_args()
    if args.candidate and (args.self_test or not CANDIDATE.fullmatch(args.candidate)):
        parser.error("--candidate requires a full lowercase commit SHA with --write or --check")

    try:
        if args.check or args.self_test:
            self_test()
        if args.self_test:
            return 0

        records = Records(EVIDENCE)
        rows = read_json(ROWS)
        limits = LIMITS.read_text(encoding="utf-8")
        if not args.candidate:
            draft = render(rows, records, limits)
            doc = DOC.read_text(encoding="utf-8")
            before, _, after = generated_parts(doc)
            expected_doc = before + draft + after
            matrix_rows_cite_existing_records(expected_doc, records)
            if args.write:
                DOC.write_text(expected_doc, encoding="utf-8")
            else:
                check_file(DOC, doc, expected_doc, records)

        candidate = args.candidate
        package = PACKAGE.read_text(encoding="utf-8") if args.check else ""
        if args.check and not candidate and not package.startswith(PLACEHOLDER):
            _, body, _ = generated_parts(package)
            match = re.search(r"(?m)^Candidate build: `([0-9a-f]{40})`\.$", body)
            if not match:
                raise ValueError("packaged matrix needs the draft placeholder or a candidate build")
            candidate = match[1]
        if candidate:
            if PLACEHOLDER in package:
                raise ValueError(f"{PACKAGE.name}: candidate matrix still has its placeholder")
            if not any(row.get("candidate") for row in rows):
                raise ValueError("bind the candidate's exit records in matrix-rows.json before finalizing")
            body = render(rows, records, limits, candidate)
            expected_package = PACKAGE_TITLE + body + "\n"
        else:
            expected_package = PLACEHOLDER + "\n" + PACKAGE_TITLE + draft + "\n"
        count = matrix_rows_cite_existing_records(expected_package, records, candidate)
        if args.write:
            PACKAGE.write_text(expected_package, encoding="utf-8")
        else:
            check_file(PACKAGE, package, expected_package, records, candidate)
        print(f"matrix_rows_cite_existing_records: {count} rows ({'candidate' if candidate else 'draft'})")
        return 0
    except (OSError, ValueError, KeyError, TypeError, VALIDATOR["SchemaUnsupported"]) as exc:
        print(f"matrix_rows_cite_existing_records: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
