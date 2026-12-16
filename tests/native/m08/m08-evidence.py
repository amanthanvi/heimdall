#!/usr/bin/env python3
"""M08-U8: the combined exit suite's run plan, required inventory and evidence records
(m08-plan §2 U8, §7, rules 7 and 8).

This is tests/native/m07/m07-evidence.py with the M08 constants, over the same generator
(tests/native/m02/m02-evidence.py, loaded by path through the M07, M06 and M05 modules; ADR-0009:
generalized, never copied). Every mode, rule and check is the M02 one, documented there: the
case index (tests/native/m08/case-index.json) resolved against the build host's sources into
tests/native/m08/required-inventory.json, the lowest-row rule, the coverage guard, schema
validation before anything is written, and no record for a run whose logs do not exist. M07's
index-row rule holds: a row no native run produces is `blocked` with `blocked_on`,
`not_started` with `not_configured`, or `deferred_with_decision` with `decision`. M06's
iroh-feature handling holds (FEATURE_UNIT, `feature-blocked-<target>` facts), because the suite
reuses M06's A26 and its feature targets. M07's A30 owner row is M07's and M09's, not M08's.

M08 additions:
  * **reuse (m08-plan rule 7: earlier milestones' groups are reused by reference).** A section
    may carry `"reuse": [{"index": <an earlier case index, repository-relative>, "group": <its
    group id>, "rows": true|false (default true), "platform_map": {<theirs>: <ours>}}]`. When the
    case index is loaded (every mode), each reference is expanded into the section from the
    referenced index **as it is in the tree at that moment**: its tests (a whole-target `"*"`
    wins over names), its declared platforms, its `platform_required`, its `blocked_rows`
    (unless `"rows": false`), and the referenced index's `platform_only`, `child_entries`,
    `macro_tests`, `build_host_paths`, `observation_targets` and `scenario_targets` entries for
    the targets it pulls in. Platforms go through `platform_map`; a platform this index does not
    declare is dropped and named in the section's `reused` note, never silently kept or turned
    into a row. M01's index has no platforms: its groups count as macos, linux and windows, and
    its group-level `platform_only` becomes an entry only where `platform_only_rationale` gives
    the reason (the inventory scan decides the rest, and an exclusion with no reason keeps the
    row in_progress, as for every other index). Precedence for a `platform_only` key: this
    index's own entry, then the reference expanded last (the case index lists M01 to M07 in
    order, so the most recent milestone wins). A reference to a missing index or group stops
    every mode (exit 2).
    ⟨M08 phase B⟩ A reference may also carry `"renamed": {"<target>::<old name>": "<new name>"}`
    with `"renamed_reason"` (the commit that renamed the test, and why): a test the referenced
    group names exactly, which a later commit renamed without editing that milestone's index, is
    read under its new name, and so are its `platform_only`, `child_entries`, `macro_tests` and
    `build_host_paths` entries. The earlier index is never edited. A rename whose old name is not
    an exact test of the group, or with no reason, stops every mode (exit 2); the section's
    `reused` note keeps the rename and its reason.
  * **Exact names a scanned platform alone has** (C4+; install_scan_exact). An exact name that
    names no build-host test resolves to the one test a platform scan found in that target's
    cross-built binary, as a pattern's platform-only match does (`platform_extra`,
    `platform_only`); a name no scan has still resolves to nothing.
  * **Row labels in the exit record.** The exit record (case_id `m08-exit-claims`) holds every
    section's rows; each copy's platform reads `<platform label> · <section id>`, so a matrix
    binding (tools/release/matrix.py `selected_subrow`) selects exactly one row per section and
    platform. The case records keep the plain labels.
  * **Account kinds.** A runs.json platform may name its `account` (`developer`,
    `fresh-account` or `clean-machine`; ADR-0014 §4.8). Every row of that platform carries it, so
    a matrix support label can check it (tools/release/README.md). An index row may carry its
    own.
  * **Linked records.** A section may carry `"linked_records": [{"platform": <row label>,
    "record": <tests/evidence/m08-*.json>}]`: a row whose status is the linked record's own,
    read from the tree. It is `in_progress` (`linked_record_not_at_this_build`) when the linked
    record's `build_commit` is not this run's, `not_started` when the file does not exist yet,
    and never more than the record says. This is how A29 holds its fuzz row, A31 its provenance
    row and the exit record the benchmark and soak records, which are written from their own
    runs (m08-plan §7.5).
  * **A record's own environment** (phase B). A runs.json record entry may carry `environment`, an
    object merged into that record's `environment` (the run's environment and host facts stay):
    the A33 record names its observer container's capabilities there.
  * **Supplementary, pre-candidate runs** (phase B). A runs.json record entry may carry
    `supplementary_pre_candidate`: a list of `{"what", "artifacts"}` objects (a run before the
    candidate, and the repository path of its README), copied into that record's
    `observed_result.supplementary_pre_candidate` with `standing` set to SUPPLEMENTARY_STANDING.
    They set no row and no status: the record's rows and status come from this run only. An
    entry without both strings, or with any other key, stops the run (exit 2).
  * **The claim audit and the gate ledger** (m08-plan §1.5, §2 U8, §7.5). The exit record's
    `observed_result` also holds `claim_audit` (tests/native/m08/claim_audit.py's evaluation of
    tests/native/m08/claim-audit.json at this build) and `gate_ledger` (the same file's ledger).
    While any audit row is not `mapped` or `removed`, or the audit's check reports a problem, the
    exit record is at most `in_progress` (`claim_audit_gate` says why).
  * **Failures by construction** (C2; the orchestrator's ruling (A) of 2026-11-30). C1 (8ea666d7)
    compiles version 1.0.0-rc.1 while its claims table still names 0.1.0-m01, so four tests fail on
    every platform by construction, and every command that runs them exits nonzero. A runs.json may
    carry `"failures_by_construction": {"build_commit", "ruling", "cause", "tests", "platforms":
    {<platform>: {"commands": {<exact command>: <exit>}}}}`. BY_CONSTRUCTION holds the only build it
    may name, with the ruling, the cause, the four tests and, per platform, the one command it may
    excuse: the platform's test-run command, by its exact recorded text and exit (macOS's check.sh,
    1; the devbox's and the PC's test-binary step, 101). The declaration restates the ruling, the
    cause and the tests exactly, and each declared platform's commands are exactly its pinned one.
    The run's build_commit must be that build, so a C3 or C4 run carrying it is refused, and each
    declared platform's run_commit must be present and be that build too. On each declared platform:
      - the pinned command was recorded with exactly its exit, and every other command exited 0:
        the canary scan, the leak scan and the owner `.ssh`/Git check are never excused;
      - the FAILED tests in its logs are exactly the four, none of them passed in any log (a pass
        outside any binary's output counts), and none is a required test of any section (its
        inventory, platform_extra, platform_required or a whole target);
      - the only nonzero `### <target> exit=` trailers, and the only targets cargo reports failed,
        are the four's two binaries (exit 101), and libtest's summary for each reports exactly its
        declared failures;
      - check.sh's only nonzero steps are `test` (101) and `overall` (1) where check.sh is the pinned
        command, and no other platform's logs hold a nonzero check.sh step.
    Any deviation is a RunError, so nothing is written, and so is a runs.json platform that carries
    its own `_by_construction`. Each row of a declared platform then carries
    `failed_commands_by_construction` (the build, the ruling, the cause, the four tests, the excused
    command with its exit, and the binaries' exits, cargo's failed targets or check.sh's failed
    steps), and that command alone no longer keeps it below verified. What is excused is held only
    for that evaluation, keyed by the platform objects the checks passed, and never read from a
    platform object. Without a declaration none of this runs.
  * **Named failures count against their rows** (C4; the orchestrator's ruling (B) of 2026-12-01;
    opt-in: a runs.json with `"named_failures_by_row": true`). By default a nonzero command keeps
    every row of its platform below verified. With the key, a failed command counts only against
    the rows that require a test it reported FAILED, when, in every commands log that recorded it
    nonzero, it is that log's only nonzero command and the one test log beside it (the same
    directory, listed in the platform's logs, or else that directory's unlisted tests.txt, the
    output of a rerun whose commands log alone is listed, read only to attribute it) is harness output in which every failure is a named
    test: each `### <target>` section closes with its `### <target> exit=N` trailer and has one
    libtest result line, an exit 0 section reads `ok` with 0 failed and no FAILED test, and a
    nonzero section exits 101 with `FAILED` and exactly as many failed as named `test <name> ...
    FAILED` lines (at least one); no FAILED line or FAILED libtest result stands outside a
    section. ⟨W-RC1, RC-01⟩ Only a test-runner command (the runners' "every test binary ...", a
    `cargo test` that is not `--no-run`) is attributed, and only when every test it named is one
    some row of that platform requires. Any other failure (a build failure, a crash, a timeout,
    a cargo log, no named failure, two nonzero commands in one log, a failed scan, leak, cleanup
    or metadata command, a failed test no row of the platform requires) keeps today's
    platform-wide effect. A row holding a named failure keeps the command
    in `failed_commands`; a row that does not lists it in `failed_commands_not_counted` with the
    tests it named. A test missing from the logs is untouched (incomplete, or a missing
    capability). The key is refused beside a `failures_by_construction` declaration.
  * **--check-index** (no run, no inventory, no build): expands the index, runs every index
    check, prints each section's size and what its references dropped. ⟨M08 phase B⟩ It also
    requires the index's own `observation_targets` to hold every one its references pull in:
    tests/native/m02/run-macos.sh reads that list from the file with jq, unexpanded. **--check-sources**
    (no build: it reads `cargo metadata --no-deps` and the `.rs` sources): every exact test name
    the expanded index requires has a `fn <name>` somewhere under crates/ or tests/, every target
    is a workspace test target or a scenario, and every scenario step it requires is a step of
    its scenario. A pattern is resolved only by --generate-inventory at the build commit.

HM_SKIP_TARGETS works as in m05-evidence.py (never with --write).

Usage (from the repository root):
  python3 -I tests/native/m08/m08-evidence.py --config tests/native/m08/runs.json --check-index
  python3 -I tests/native/m08/m08-evidence.py --config tests/native/m08/runs.json --check-sources
  tests/native/m08/refresh-inventory.sh            # at the candidate commit, before the runs
  python3 -I tests/native/m08/m08-evidence.py --config <artifacts_root>/runs.json --write
"""

import copy
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load_m07():
    argv = sys.argv
    spec = importlib.util.spec_from_file_location("m07_evidence", HERE.parent / "m07" / "m07-evidence.py")
    mod = importlib.util.module_from_spec(spec)
    sys.argv = ["m07-evidence.py"]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


m07 = load_m07()
m06 = m07.m06
m05 = m07.m05
ev = m07.ev
ev.MILESTONE = "M08"
ev.PLAN_REF = "m08-plan §7"
ev.GENERATOR = "m08-evidence.py"
ev.OBSERVATION_LINE = re.compile(r"^\s*(?:m0[3-8] )?observation\b")
ev.EXTRA_FACT_KEYS = list(ev.EXTRA_FACT_KEYS) + ["account", "archive-.*", "container-.*", "image-.*"]
# M06's feature-built unit target, which M07 switched off: the suite reuses M06's A26.
m06.FEATURE_UNIT = {"heimdall-transport-iroh": "iroh"}
# M07's fixed A30 owner row belongs to M07's and M09's records, not to M08's. M07's record check
# refuses an exit record (case_id m07.EXIT_CASE_ID) that is not `blocked` (m07-plan §6.1: A30's
# owner inputs). That rule is M07's: M08's exit record reads what its rows say (m08-plan §7.6),
# so m07.EXIT_CASE_ID keeps M07's id, which no M08 record uses (selftest_synthetic.py pins it).
m07.OWNER_BLOCKED = {}
EXIT_CASE_ID = "m08-exit-claims"
m07.RECORD_PREFIX = "m08-"

ROOT = ev.ROOT
ACCOUNTS = ("developer", "fresh-account", "clean-machine")
REUSE_KEYS = {"index", "group", "rows", "platform_map", "renamed", "renamed_reason"}
M01_PLATFORMS = ["macos", "linux", "windows"]
LABEL_SEP = " · "
# ⟨phase B⟩ A run before the candidate is cited, never counted (m08-plan §7.6; the orchestrator's
# rulings of 2026-11-30): see supplementary_entries().
SUPPLEMENTARY_STANDING = "supplementary, pre-candidate: sets no status of this record"
SUPPLEMENTARY_KEYS = {"what", "artifacts"}


class ReuseError(Exception):
    """A reference cannot be expanded."""


# --- reuse ------------------------------------------------------------------------------


def _merge_spec(tests, target, spec):
    if target not in tests or spec == "*" or tests[target] == "*":
        tests[target] = "*" if spec == "*" or tests.get(target) == "*" else list(spec)
        return
    for name in spec:
        if name not in tests[target]:
            tests[target].append(name)


def _target(key):
    return key.split("::", 1)[0]


def _map_platforms(names, pmap, plats):
    kept, dropped = [], []
    for p in names:
        q = pmap.get(p, p)
        (kept if q in plats else dropped).append(q if q in plats else p)
    return kept, dropped


def _renames(ref, group, where):
    """({"<target>::<old>": "<new>"}, reason, the group's tests and platform_required with the
    renames applied) for one reference (module docstring); raises ReuseError."""
    ren = ref.get("renamed")
    tests = copy.deepcopy(group.get("tests") or {})
    required = copy.deepcopy(group.get("platform_required") or {})
    if ren is None:
        return {}, None, tests, required
    reason = ref.get("renamed_reason")
    if not isinstance(ren, dict) or not ren or not all(
            isinstance(k, str) and "::" in k and isinstance(v, str) and v.strip() and "::" not in v
            for k, v in ren.items()):
        raise ReuseError(f"{where}: renamed maps \"<target>::<old name>\" to a new test name")
    if not (isinstance(reason, str) and reason.strip()):
        raise ReuseError(f"{where}: renamed needs a renamed_reason")
    for key, new in ren.items():
        target, old = key.split("::", 1)
        spec = tests.get(target)
        if not isinstance(spec, list) or old not in spec:
            raise ReuseError(f"{where}: renamed {key}: not an exact test of {ref['group']}")
        tests[target] = [new if n == old else n for n in spec]
        for by_target in required.values():
            if old in (by_target.get(target) or []):
                by_target[target] = [new if n == old else n for n in by_target[target]]
    return dict(ren), reason.strip(), tests, required


def _rekey(entries, ren):
    """A referenced index's {"<target>::<name>": entry} with renamed names re-keyed."""
    out = {}
    for key, entry in (entries or {}).items():
        if key in ren:
            key = f"{_target(key)}::{ren[key]}"
        out[key] = entry
    return out


def _m01_platform_only(group):
    """M01's group-level entries ({key: [platforms]}, reasons in platform_only_rationale) in the
    M02 form; an entry with no reason is left to the inventory scan."""
    reasons = group.get("platform_only_rationale") or {}
    out = {}
    for key, where in (group.get("platform_only") or {}).items():
        if isinstance(where, list) and isinstance(reasons.get(key), str) and reasons[key].strip():
            out[key] = {"platforms": list(where), "rationale": "(M01) " + reasons[key]}
    return out


def expand_reuse(index, root=None):
    """The case index with every section's `reuse` expanded (module docstring). Pure: it reads
    the referenced indexes and returns a new dict."""
    root = Path(root or ROOT)
    index = copy.deepcopy(index)
    plats = index.get("platforms", {})
    cargo = {p for p, m in plats.items() if m.get("runs") in ("cargo", "procedure")}
    cache = {}
    own_po = dict(index.get("platform_only") or {})
    inherited_po = {}
    scen = index.setdefault("scenario_targets", {})
    obs = list(index.get("observation_targets", []))
    for kind in ("groups", "exit_claims"):
        for sid, sec in (index.get(kind) or {}).items():
            refs = sec.pop("reuse", None)
            if refs is None:
                continue
            if not isinstance(refs, list) or not refs:
                raise ReuseError(f"{sid}: reuse is not a non-empty list")
            notes = sec.setdefault("reused", [])
            for i, ref in enumerate(refs):
                where = f"{sid}: reuse[{i}]"
                if not isinstance(ref, dict) or not {"index", "group"} <= set(ref) <= REUSE_KEYS:
                    raise ReuseError(f"{where} needs index and group (and optionally rows, platform_map)")
                path = root / ref["index"]
                if ref["index"] not in cache:
                    if not path.is_file():
                        raise ReuseError(f"{where}: {ref['index']} does not exist")
                    cache[ref["index"]] = json.loads(path.read_text(encoding="utf-8"))
                src = cache[ref["index"]]
                group = (src.get("groups") or {}).get(ref["group"])
                if not isinstance(group, dict):
                    raise ReuseError(f"{where}: {ref['index']} has no group {ref['group']!r}")
                pmap = ref.get("platform_map") or {}
                ren, ren_reason, group_tests, group_required = _renames(ref, group, where)
                m01 = "platforms" not in src
                declared = M01_PLATFORMS if m01 else list(group.get("declared_platforms") or [])
                kept, dropped = _map_platforms(declared, pmap, plats)
                tests = sec.setdefault("tests", {})
                src_scen = src.get("scenario_targets") or {}
                pulled, dropped_targets = [], []
                for target, spec in group_tests.items():
                    if target in src_scen:
                        st_kept, _ = _map_platforms(src_scen[target].get("platforms", []), pmap, plats)
                        if not st_kept:
                            dropped_targets.append(target)
                            continue
                        entry = copy.deepcopy(src_scen[target])
                        entry["platforms"] = sorted(set(st_kept) | set((scen.get(target) or {}).get("platforms", [])))
                        if target in scen:
                            entry["steps"] = {**entry.get("steps", {}), **scen[target].get("steps", {})}
                        scen[target] = entry
                    _merge_spec(tests, target, spec)
                    pulled.append(target)
                sec["declared_platforms"] = sorted(set(sec.get("declared_platforms", [])) | set(kept))
                for p, by_target in group_required.items():
                    q = pmap.get(p, p)
                    if q not in plats:
                        continue
                    req = sec.setdefault("platform_required", {}).setdefault(q, {})
                    for target, names in by_target.items():
                        if target in dropped_targets:
                            continue
                        lst = req.setdefault(target, [])
                        lst.extend(n for n in names if n not in lst)
                if ref.get("rows", True):
                    rows = sec.setdefault("blocked_rows", [])
                    for r in group.get("blocked_rows") or []:
                        r = dict(r, reused_from=f"{ref['index']}#{ref['group']}")
                        if not any(x.get("platform") == r.get("platform") and x.get("blocked_on") == r.get("blocked_on")
                                   and x.get("status") == r.get("status") for x in rows):
                            rows.append(r)
                if not sec.get("title"):
                    sec["title"] = group.get("title")
                sec["requirement_ids"] = sorted(set(sec.get("requirement_ids", [])) | set(group.get("requirement_ids", [])))
                src_po = _rekey(_m01_platform_only(group) if m01 else src.get("platform_only"), ren)
                for key, entry in src_po.items():
                    if _target(key) in pulled:
                        inherited_po[key] = entry
                for name in ("child_entries", "macro_tests", "build_host_paths"):
                    for key, entry in _rekey(src.get(name), ren).items():
                        if _target(key) in pulled:
                            index.setdefault(name, {}).setdefault(key, copy.deepcopy(entry))
                obs.extend(t for t in (src.get("observation_targets") or []) if t in pulled and t not in obs)
                note = {"index": ref["index"], "group": ref["group"],
                        "dropped_platforms": sorted(set(dropped)),
                        "dropped_scenario_targets": sorted(dropped_targets)}
                if ren:
                    note.update(renamed=ren, renamed_reason=ren_reason)
                notes.append(note)
    po = {}
    for key, entry in inherited_po.items():
        where = [p for p in (entry.get("platforms") or []) if p in cargo]
        if where:
            e = {k: v for k, v in entry.items() if k in ("platforms", "rationale", "ignored_elsewhere")}
            e["platforms"] = where
            po[key] = e
    po.update(own_po)
    index["platform_only"] = po
    if obs:
        index["observation_targets"] = obs
    for name, entry in list(index.get("macro_tests", {}).items()):
        entry["platforms"] = [p for p in entry.get("platforms", []) if p in cargo]
        if not entry["platforms"]:
            del index["macro_tests"][name]
    return index


def is_case_index(data):
    return isinstance(data, dict) and "groups" in data and "platforms" in data and "build_host" in data


def install_reuse():
    load = ev.load_json

    def load_json(path):
        data = load(path)
        if is_case_index(data):
            try:
                return expand_reuse(data)
            except ReuseError as e:
                print(f"case index: {e}", file=sys.stderr)
                sys.exit(2)
        return data

    ev.load_json = load_json


install_reuse()


# --- exact names a scanned platform alone has ------------------------------------------------


def install_scan_exact():
    """⟨M08 C4+⟩ An exact case-index name (full or last segment, never a pattern) that names no
    test on the build host resolves to a test a platform scan found in that target's cross-built
    binary (platform-tests.py `extra`: a function of the binary's own crate whose name is a
    `#[test]` of its own sources), and to nothing else. The M02 generator resolves exact names on
    the build host only, so a `#[cfg(windows)]` test named exactly (M01's A29, which M08 reuses,
    and M08's own LIMITS, RESIDUALS and A29 entries) could never resolve on the macOS build host.
    Such a name goes where a pattern's platform-only match goes: the section's `platform_extra`
    for each platform whose scan has it, and `platform_only` with those platforms. A name that
    matches no scanned test still resolves to nothing (the M02 refusal, unchanged), and one that
    matches two scanned tests is ambiguous."""
    original = ev.build_inventory

    def build_inventory(index, lister, host, scans=None, digest=None):
        scans = scans or {}
        listed = {}

        def memo(target):
            if target not in listed:
                listed[target] = list(lister(target) or [])
            return listed[target]

        child = set(index.get("child_entries", {}))
        scenario = index.get("scenario_targets", {})
        reduced = copy.deepcopy(index)
        found, problems = [], []
        for kind, sid, spec, _ in ev.sections(reduced):
            for target, raw in list(spec.items()):
                if target in scenario or raw == "*":
                    continue
                keep = []
                for item in raw:
                    names = [n for n in memo(target) if f"{target}::{n}" not in child]
                    if ev.is_pattern(item) or any(ev.matches(item, n) for n in names):
                        keep.append(item)
                        continue
                    hits = {}
                    for plat, rep in scans.items():
                        for n in (rep.get(target) or {}).get("extra", []):
                            if ev.matches(item, n) and f"{target}::{n}" not in child:
                                hits.setdefault(n, set()).add(plat)
                    if len(hits) > 1:
                        problems.append(f"{sid}: {target}::{item} is ambiguous on the scanned platforms "
                                        f"({len(hits)} tests)")
                    elif hits:
                        (name, plats), = hits.items()
                        found.append((sid, target, name, plats))
                        continue
                    keep.append(item)
                spec[target] = keep
        try:
            inv = original(reduced, memo, host, scans, digest)
        except ev.InventoryError as e:
            raise ev.InventoryError("; ".join([str(e)] + problems)) from None
        if problems:
            raise ev.InventoryError("; ".join(problems))
        for sid, target, name, plats in found:
            for plat in plats:
                lst = inv["platform_extra"].setdefault(sid, {}).setdefault(plat, {}).setdefault(target, [])
                if name not in lst:
                    lst.append(name)
                    lst.sort()
            key = f"{target}::{name}"
            inv["platform_only"][key] = sorted(set(inv["platform_only"].get(key, [])) | plats)
        return inv

    ev.build_inventory = build_inventory


install_scan_exact()


# --- index checks -----------------------------------------------------------------------


def m08_index_problems(index):
    problems = []
    for kind in ("groups", "exit_claims"):
        for sid, sec in (index.get(kind) or {}).items():
            for i, link in enumerate(sec.get("linked_records") or []):
                where = f"{sid}: linked_records[{i}]"
                if not isinstance(link, dict) or set(link) - {"platform", "record", "account"} \
                        or not isinstance(link.get("platform"), str) or not link["platform"].strip():
                    problems.append(f"{where} needs platform and record (and optionally account)")
                    continue
                rec = link.get("record", "")
                if not (isinstance(rec, str) and re.fullmatch(r"tests/evidence/m08-[a-z0-9-]+\.json", rec)):
                    problems.append(f"{where}: record must be a tests/evidence/m08-*.json path")
                if link.get("account") not in (None, *ACCOUNTS):
                    problems.append(f"{where}: account must be one of {', '.join(ACCOUNTS)}")
            for i, r in enumerate(sec.get("blocked_rows") or []):
                if isinstance(r, dict) and r.get("account") not in (None, *ACCOUNTS):
                    problems.append(f"{sid}: blocked_rows[{i}]: account must be one of {', '.join(ACCOUNTS)}")
    return problems


def install_m08_index_checks():
    check = ev.check_index

    def check_index(index):
        return check(index) + m08_index_problems(index)

    ev.check_index = check_index


install_m08_index_checks()


# --- evaluation: accounts, linked rows, labelled exit rows ---------------------------------


def linked_row(link, build_commit):
    path = ROOT / link["record"]
    row = {"platform": link["platform"], "linked_record": link["record"]}
    if link.get("account"):
        row["account"] = link["account"]
    if not path.is_file():
        row.update(status="not_started", not_configured=f"{link['record']} does not exist yet (written from its own run)")
        return row
    rec = json.loads(path.read_text(encoding="utf-8"))
    status = rec.get("status")
    row["linked_build_commit"] = rec.get("build_commit")
    if status not in ev.ORDER and status != ev.NOT_COUNTED:
        row.update(status="in_progress", linked_record_invalid=f"status {status!r}")
    elif not build_commit or rec.get("build_commit") != build_commit:
        row.update(status="in_progress" if status in ("verified", "implemented_unverified") else status,
                   linked_record_not_at_this_build=f"{link['record']} is at {rec.get('build_commit')}, this run at {build_commit}")
        if row["status"] == "blocked":
            row["blocked_on"] = rec.get("blocked_on") or "the linked record names no input"
    else:
        row["status"] = status
        if status == "blocked":
            row["blocked_on"] = rec.get("blocked_on") or "the linked record names no input"
    return row


def install_m08_evaluate():
    evaluate = ev.evaluate

    def evaluate_m08(cfg, index, inv):
        summary, plats, rc = evaluate(cfg, index, inv)
        # m02 puts an exit claim's own rows first, then copies of its groups' rows.
        own = {}
        for claim, c in (index.get("exit_claims") or {}).items():
            s = summary["exit_claims"][claim]
            n_groups = sum(len(summary["groups"][g]["rows"]) for g in c.get("groups", []))
            own[claim] = list(s["rows"][: len(s["rows"]) - n_groups])
        build = cfg.get("build_commit")
        for gid, sec in (index.get("groups") or {}).items():
            summary["groups"][gid]["rows"].extend(linked_row(link, build) for link in sec.get("linked_records") or [])
        for claim, c in (index.get("exit_claims") or {}).items():
            own[claim].extend(linked_row(link, build) for link in c.get("linked_records") or [])
        accounts = {}
        for pname, (p, _) in plats.items():
            acct = (cfg.get("platforms", {}).get(pname) or {}).get("account")
            if acct is not None and acct not in ACCOUNTS:
                print(f"runs.json platform {pname}: account must be one of {', '.join(ACCOUNTS)}", file=sys.stderr)
                rc = 1
            elif acct:
                accounts[p["label"]] = acct
        every = [r for g in summary["groups"].values() for r in g["rows"]] + [r for rows in own.values() for r in rows]
        for r in every:
            if "account" not in r and r.get("platform") in accounts:
                r["account"] = accounts[r["platform"]]
        for g in summary["groups"].values():
            g["status"] = ev.lowest([r["status"] for r in g["rows"]])
        for claim, c in (index.get("exit_claims") or {}).items():
            s = summary["exit_claims"][claim]
            rows = [dict(r, platform=f"{r['platform']}{LABEL_SEP}{claim}") for r in own[claim]]
            for gid in c.get("groups", []):
                rows.extend(dict(r, platform=f"{r['platform']}{LABEL_SEP}{gid}") for r in summary["groups"][gid]["rows"])
            s["rows"] = rows
            s["status"] = ev.lowest([r["status"] for r in rows]) if rows else "not_started"
        return summary, plats, rc

    ev.evaluate = evaluate_m08


install_m08_evaluate()


def supplementary_entries(meta, where):
    """A runs.json record entry's `supplementary_pre_candidate` list, each item with its standing.

    None when the entry has none. Each item holds exactly a non-empty `what` and `artifacts`, a
    repository path that exists; anything else raises ValueError (the run stops)."""
    items = meta.get("supplementary_pre_candidate")
    if items is None:
        return None
    if not isinstance(items, list) or not items:
        raise ValueError(f"{where}: supplementary_pre_candidate is a non-empty list")
    out = []
    for i, item in enumerate(items):
        if (not isinstance(item, dict) or set(item) != SUPPLEMENTARY_KEYS
                or not all(isinstance(item[k], str) and item[k].strip() for k in SUPPLEMENTARY_KEYS)):
            raise ValueError(f"{where}: supplementary_pre_candidate[{i}] holds exactly a non-empty what and artifacts")
        if not (ROOT / item["artifacts"]).is_file():
            raise ValueError(f"{where}: supplementary_pre_candidate[{i}]: {item['artifacts']} is not a file in the tree")
        out.append({"what": item["what"], "artifacts": item["artifacts"], "standing": SUPPLEMENTARY_STANDING})
    return out


def install_m08_records():
    records = ev.records

    def records_m08(cfg, summary, plats):
        out = records(cfg, summary, plats)
        by_path = {meta.get("path"): meta for meta in cfg["records"].values()}
        for path, rec in out:
            # ⟨phase B⟩ A record entry's own environment (an object) joins that record's: the A33
            # record names its observer container's capabilities, which no host fact carries.
            meta = by_path.get(path) or {}
            extra = meta.get("environment")
            if isinstance(extra, dict) and extra:
                rec["environment"] = {**rec["environment"], **extra}
            # ⟨phase B⟩ Runs before the candidate are cited with their standing; they add no row.
            try:
                supp = supplementary_entries(meta, path)
            except ValueError as e:
                print(f"records: {e}", file=sys.stderr)
                sys.exit(2)
            if supp:
                rec["observed_result"]["supplementary_pre_candidate"] = supp
            if rec["case_id"] == EXIT_CASE_ID:
                spec = importlib.util.spec_from_file_location("claim_audit", HERE / "claim_audit.py")
                audit = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(audit)
                result = audit.evaluate(cfg.get("build_commit"))
                rec["observed_result"]["claim_audit"] = result
                rec["observed_result"]["gate_ledger"] = audit.ledger()
                # A sentence or entry whose basis is not shown at this build keeps the exit record
                # below verified: it is mapped, narrowed or removed first (m08-plan §2 U8).
                if result["check_problems"] or result["open"]:
                    rec["status"] = ev.lowest([rec["status"], "in_progress"])
                    rec["observed_result"]["claim_audit_gate"] = (
                        f"{len(result['open'])} audit row(s) not mapped and {len(result['check_problems'])} check problem(s) "
                        "at this build: the exit record stays below verified until each is mapped, narrowed or removed")
                rec["evidence_paths"] = rec["evidence_paths"] + [
                    "tests/native/m08/claim-audit.json", "tests/native/m08/claim_audit.py"]
        return out

    ev.records = records_m08


install_m08_records()


# --- failures by construction (C1 only; the orchestrator's ruling (A) of 2026-11-30) -----------

# The only build a runs.json `failures_by_construction` declaration may name, with the ruling,
# the cause, the exact tests it covers and, per platform, the one command it may excuse: that
# platform's test-run command, by its exact recorded text and exit (module docstring). A
# declaration must restate them exactly; any other build, including the candidate C3 and its C4
# runs, is refused, and every other command a declared platform recorded must exit 0.
BY_CONSTRUCTION = {
    "8ea666d728baa52aa0a8ac3b588a227af61d8bc8": {
        "ruling": "2026-11-30: C1's gate red by construction; C3's gate is the gate of record",
        "cause": ("C1 compiles SIGNER_BUILD 1.0.0-rc.1 while the claims table's entries still name 0.1.0-m01, "
                  "so no claim applies and the product correctly reports Unknown"),
        "tests": {
            "heimdall_domain-unit": ["claims::tests::real_table_applies_only_within_its_ranges"],
            "integration_managed_adapter": [
                "container_binding_reads_every_claim_field_unknown_on_a_qualifying_linux_host",
                "report_with_the_real_claim_table_reports_verified_with_record",
                "wsl_mode_b_binding_reads_every_claim_field_unknown_on_a_qualifying_windows_host",
            ],
        },
        "commands": {
            "macos": {"bash tools/validation/check.sh (TMPDIR in scratch under /tmp; HM_REPO_ROOT at the checkout; "
                      "inherited agent, Git and Heimdall variables unset)": 1},
            "linux": {"remote: every test binary under timeout 1800 and nice -n 10 (overall exit = last failing "
                      "binary's exit, 0 if all passed)": 101},
            "windows": {"every test binary natively, each under its timeout (overall exit = last failing binary's "
                        "exit, 0 if all passed)": 101},
        },
    },
    "4f907f8046ae4686ca075a2ae82d67a86b549e64": {
        "ruling": "2026-12-16 (ruling 84): P's gate red by construction; T2's gate is the gate of record",
        "cause": ("P compiles SIGNER_BUILD 1.0.0-rc.2 while the table names 1.0.0-rc.1, "
                  "so no claim applies and the product correctly reports Unknown"),
        "tests": {
            "heimdall_domain-unit": ["claims::tests::real_table_applies_only_within_its_ranges"],
            "integration_managed_adapter": [
                "container_binding_reads_every_claim_field_unknown_on_a_qualifying_linux_host",
                "report_with_the_real_claim_table_reports_verified_with_record",
                "wsl_mode_b_binding_reads_every_claim_field_unknown_on_a_qualifying_windows_host",
            ],
        },
        "commands": {
            "macos": {"bash tools/validation/check.sh (TMPDIR in scratch under /tmp; HM_REPO_ROOT at the checkout; "
                      "inherited agent, Git and Heimdall variables unset)": 1},
            "linux": {"remote: every test binary under timeout 1800 and nice -n 10 (overall exit = last failing "
                      "binary's exit, 0 if all passed)": 101},
            "windows": {"every test binary natively, each under its timeout (overall exit = last failing binary's "
                        "exit, 0 if all passed)": 101},
        },
    },
}
BY_CONSTRUCTION_KEYS = {"build_commit", "ruling", "cause", "tests", "platforms"}
# libtest exits 101 when a test fails; check.sh then exits 1, with `test` (cargo test, 101) and
# `overall` its only nonzero steps.
TEST_BINARY_EXIT = 101
CHECK_SH_EXIT = 1
CHECK_STEPS_FAILED = {"test": TEST_BINARY_EXIT, "overall": CHECK_SH_EXIT}


def by_construction_scan(path):
    """One log, read for the declaration's checks: the FAILED and passed tests ({(target, test)}),
    each `### <target> exit=N` trailer (the M02 harnesses' tests.txt), each target cargo reports
    failed (its `error: test failed, to rerun pass` line, under the binary whose output it
    follows), cargo's `error: N targets failed:` counts, each libtest `test result: FAILED` count
    by target, and each `== <step>: exit N` line (check.sh). Targets are named as parse_log names
    them."""
    out = {"failed": set(), "passed": set(), "exits": [], "rerun": set(), "targets_failed": [],
           "result_failed": {}, "steps": []}
    current, since = None, 0
    for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw).rstrip("\r")
        m = re.match(r"^\s*Running (.+?) \((?:.*[/\\])?([A-Za-z0-9_-]+?)-[0-9a-f]+(?:\.exe)?\)$", line)
        if m:
            src, binary = m.groups()
            current = binary if src.startswith("../") or src.startswith("tests") else binary + "-unit"
            continue
        if re.match(r"^\s*Doc-tests ", line):
            current = None
            continue
        m = re.match(r"^### ([A-Za-z0-9_-]+) exit=(-?\d+)$", line)
        if m:
            out["exits"].append((m.group(1), int(m.group(2))))
            current = None
            continue
        m = re.match(r"^### ([A-Za-z0-9_-]+)$", line)
        if m:
            current = m.group(1)
            continue
        m = re.match(r"^test (\S+) \.\.\. (ok|FAILED|ignored)\b", line)
        if m:
            # A result outside any binary's output (a doc test) is kept under None: a failure there
            # is never declared, and a pass there of a declared test's name counts as its pass.
            if m.group(2) != "ignored":
                out["failed" if m.group(2) == "FAILED" else "passed"].add((current, m.group(1)))
            continue
        m = re.match(r"^test result: FAILED\. \d+ passed; (\d+) failed;", line)
        if m:
            out["result_failed"].setdefault(current, []).append(int(m.group(1)))
            continue
        if re.match(r"^error: test failed, to rerun pass `[^`]+`$", line):
            out["rerun"].add(current)
            since += 1
            continue
        m = re.match(r"^error: (\d+) targets? failed:$", line)
        if m:
            # (cargo's count, the binaries it reported failed since its previous count)
            out["targets_failed"].append((int(m.group(1)), since))
            since = 0
            continue
        m = re.match(r"^== ([A-Za-z0-9_.-]+): exit (-?\d+)$", line)
        if m:
            out["steps"].append((m.group(1), int(m.group(2))))
    return out


def _names(pairs):
    return ", ".join(f"{t}::{n}" for t, n in sorted(pairs, key=lambda p: (str(p[0]), p[1])))


def check_by_construction(cfg, index, inv, plats):
    """{platform: its rows' `failed_commands_by_construction`} for a runs.json declaration, after
    every check holds (module docstring); otherwise a RunError, so nothing is written."""
    decl = cfg["failures_by_construction"]
    where = "failures_by_construction"
    if not isinstance(decl, dict) or set(decl) != BY_CONSTRUCTION_KEYS:
        raise ev.RunError(f"{where} needs exactly {', '.join(sorted(BY_CONSTRUCTION_KEYS))}")
    # Only the declaration, checked here, excuses a command: a runs.json platform never brings its own.
    forged = sorted(pn for pn, pc in (cfg.get("platforms") or {}).items() if isinstance(pc, dict) and "_by_construction" in pc)
    if forged:
        raise ev.RunError(f"{where}: runs.json platform(s) {forged} carry _by_construction; nothing but the declaration can excuse a command")
    build = decl["build_commit"]
    ruling = BY_CONSTRUCTION.get(build) if isinstance(build, str) else None
    if ruling is None:
        raise ev.RunError(f"{where} names build {build!r}, which no ruling covers (only {', '.join(BY_CONSTRUCTION)})")
    if cfg.get("build_commit") != build:
        raise ev.RunError(f"{where} is bound to build {build}, but this run's build_commit is {cfg.get('build_commit')!r}")
    for key in ("ruling", "cause", "tests"):
        if decl[key] != ruling[key]:
            raise ev.RunError(f"{where}: {key} is not the ruling's own, exactly")
    declared = {(t, n) for t, names in ruling["tests"].items() for n in names}
    targets = set(ruling["tests"])
    for kind, sid, spec, sec in ev.sections(index):
        req = {(t, n) for t, names in inv[kind][sid]["tests"].items() for n in names}
        for by_target in (inv.get("platform_extra", {}).get(sid) or {}).values():
            req |= {(t, n) for t, names in by_target.items() for n in names}
        for by_target in (sec.get("platform_required") or {}).values():
            req |= {(t, n) for t, names in by_target.items() for n in names}
        inside = (declared & req) | {(t, n) for t, n in declared if t in spec and "*" in ev.spec_items(spec[t])}
        if inside:
            raise ev.RunError(f"{where}: {_names(inside)} is a required test of {sid}")
    platforms = decl["platforms"]
    if not isinstance(platforms, dict) or not platforms:
        raise ev.RunError(f"{where}: platforms is not a non-empty map")
    base = Path(cfg.get("artifacts_root", "."))
    fields = {}
    for pname, pd in platforms.items():
        at = f"{where}: {pname}"
        pinned = ruling["commands"].get(pname)
        if pinned is None:
            raise ev.RunError(f"{at}: the ruling pins no test-run command for this platform")
        if pname not in plats:
            raise ev.RunError(f"{at}: this run has no such platform")
        p = plats[pname][0]
        if p.get("unavailable"):
            raise ev.RunError(f"{at}: the platform is unavailable and ran nothing")
        if p.get("run_commit") != build:
            raise ev.RunError(f"{at}: its run_commit is {p.get('run_commit')!r}; it must be {build}")
        # Exactly one excused command: the platform's test-run command, by its pinned text and exit.
        if not isinstance(pd, dict) or set(pd) != {"commands"} or pd["commands"] != pinned:
            raise ev.RunError(f"{at}: commands must be exactly its test-run command {pinned}; every other command must exit 0")
        ((command, code),) = pinned.items()
        codes = p.get("exit_codes") or {}
        if command not in codes:
            raise ev.RunError(f"{at}: {command!r} is not a command its commands logs recorded")
        if codes[command] != code:
            raise ev.RunError(f"{at}: {command!r} exited {codes[command]!r}, not the declared {code}")
        if command in (p.get("blocked_commands") or {}):
            raise ev.RunError(f"{at}: {command!r} is also in blocked_commands")
        extra = sorted(c for c, v in codes.items() if c != command and (type(v) is not int or v != 0))
        if extra:
            raise ev.RunError(f"{at}: other commands exited nonzero: {extra}")
        scans = [by_construction_scan(base / rel) for rel in p.get("logs", [])]
        failed = set().union(*(s["failed"] for s in scans))
        passed = set().union(*(s["passed"] for s in scans))
        if failed - declared:
            raise ev.RunError(f"{at}: undeclared failures: {_names(failed - declared)}")
        passes = {(t, n) for t, n in declared if (t, n) in passed or (None, n) in passed}
        if passes:
            raise ev.RunError(f"{at}: declared tests that passed: {_names(passes)}")
        if declared - failed:
            raise ev.RunError(f"{at}: declared tests that did not fail there: {_names(declared - failed)}")
        exits = sorted((t, c) for s in scans for t, c in s["exits"] if c != 0)
        bad = [(t, c) for t, c in exits if t not in targets or c != TEST_BINARY_EXIT]
        if bad:
            raise ev.RunError(f"{at}: other nonzero binary exits: {bad}")
        rerun = set().union(*(s["rerun"] for s in scans))
        if rerun - targets:
            raise ev.RunError(f"{at}: cargo reports other failed targets: {sorted(rerun - targets, key=str)}")
        for t in sorted(targets):
            if t not in {x for x, _ in exits} and t not in rerun:
                raise ev.RunError(f"{at}: no log records the failing exit of {t}")
            counts = [n for s in scans for n in s["result_failed"].get(t, [])]
            if not counts or any(n != len(ruling["tests"][t]) for n in counts):
                raise ev.RunError(f"{at}: libtest's summary for {t} does not report exactly its {len(ruling['tests'][t])} declared failure(s): {counts}")
        others = sorted({t for s in scans for t in s["result_failed"] if t not in targets}, key=str)
        if others:
            raise ev.RunError(f"{at}: libtest reports failures in {others}")
        if any(n != seen for s in scans for n, seen in s["targets_failed"]):
            raise ev.RunError(f"{at}: cargo's count of failed targets is not the number of binaries it reported failed")
        steps = {}
        for s in scans:
            for step, code in s["steps"]:
                if code != 0:
                    steps[step] = code
        # check.sh (the pinned exit 1) failed in its test and overall steps alone; no other platform's
        # logs hold a failed check.sh step.
        want = CHECK_STEPS_FAILED if code == CHECK_SH_EXIT else {}
        if steps != want:
            raise ev.RunError(f"{at}: check.sh's nonzero steps are {steps}, not exactly {want}")
        field = {"build_commit": build, "ruling": ruling["ruling"], "cause": ruling["cause"],
                 "tests": copy.deepcopy(ruling["tests"]), "commands": dict(pinned)}
        if exits:
            field["binary_exits"] = dict(exits)
        if rerun:
            field["cargo_failed_targets"] = sorted(rerun)
        if steps:
            field["check_steps"] = dict(sorted(steps.items()))
        fields[pname] = field
    return fields


def install_by_construction():
    """Inert without a declaration: only a runs.json that carries `failures_by_construction`
    reaches check_by_construction() and the three wrappers, which exist for that evaluation alone.
    What they excuse lives in `excused`, local to that evaluation and filled only from
    check_by_construction()'s result for the platform objects it checked: nothing a platform
    object carries is read."""
    evaluate = ev.evaluate

    def evaluate_by_construction(cfg, index, inv):
        if "failures_by_construction" not in cfg:
            return evaluate(cfg, index, inv)
        saved = (ev.load_platforms, ev.command_failures, ev.row_for)
        load, failures, row_for = saved
        excused = {}

        def load_platforms(c):
            plats = load(c)
            for pname, field in check_by_construction(c, index, inv, plats).items():
                excused[id(plats[pname][0])] = (plats[pname][0], field)
            return plats

        def excused_for(pconf):
            entry = excused.get(id(pconf))
            return entry[1] if entry is not None and entry[0] is pconf else None

        def command_failures(pconf):
            failed, bad = failures(pconf)
            field = excused_for(pconf)
            if field:
                failed = [c for c in failed if c not in field["commands"]]
            return failed, bad

        def row_for_by_construction(index_, platform, pconf, logs, tests, obs=None, guard=None):
            row = row_for(index_, platform, pconf, logs, tests, obs, guard)
            field = excused_for(pconf)
            if row and field:
                row["failed_commands_by_construction"] = copy.deepcopy(field)
            return row

        ev.load_platforms, ev.command_failures, ev.row_for = load_platforms, command_failures, row_for_by_construction
        try:
            return evaluate(cfg, index, inv)
        finally:
            ev.load_platforms, ev.command_failures, ev.row_for = saved

    ev.evaluate = evaluate_by_construction


install_by_construction()


# --- named failures count against their rows (C4; ruling (B) of 2026-12-01; opt-in) -------------

NAMED_FAILURES_KEY = "named_failures_by_row"
_SECTION_END = re.compile(r"^### (\S+) exit=(-?\d+)$")
_SECTION = re.compile(r"^### (\S+)$")
_FAILED_TEST = re.compile(r"^test (\S+) \.\.\. FAILED$")
_RESULT = re.compile(r"^test result: (ok|FAILED)\. \d+ passed; (\d+) failed\b")


def named_failures(text):
    """{(target, test)} when `text` is harness output whose every failure is a named FAILED test
    (module docstring), else None."""
    sections, cur = {}, None
    for line in text.splitlines():
        m = _SECTION_END.match(line)
        if m:
            sec = sections.get(m.group(1))
            if sec is None or sec["exit"] is not None:
                return None
            sec["exit"], cur = int(m.group(2)), None
            continue
        m = _SECTION.match(line)
        if m:
            if m.group(1) in sections:
                return None
            cur = m.group(1)
            sections[cur] = {"failed": set(), "results": [], "exit": None}
            continue
        m = _FAILED_TEST.match(line)
        if m:
            if cur is None:
                return None
            sections[cur]["failed"].add(m.group(1))
            continue
        m = _RESULT.match(line)
        if m and cur is None:
            if m.group(1) == "FAILED":
                return None  # a failure outside every `### <target>` section names no test (RC-01)
            continue
        if m:
            sections[cur]["results"].append((m.group(1), int(m.group(2))))
    if not sections:
        return None
    out = set()
    for target, sec in sections.items():
        if sec["exit"] is None or len(sec["results"]) != 1:
            return None
        word, nfailed = sec["results"][0]
        if sec["exit"] == 0:
            if word != "ok" or nfailed or sec["failed"]:
                return None
        elif sec["exit"] != 101 or word != "FAILED" or not sec["failed"] or nfailed != len(sec["failed"]):
            return None
        out |= {(target, n) for n in sec["failed"]}
    return out


# The commands that run test binaries (the remote and native runners' "every test binary ...", a
# `cargo test` that is not `--no-run`). Only they can be excused by a named failure: a scan, leak,
# cleanup or metadata command that failed is never attributed to a test (RC-01).
_TEST_RUNNER = re.compile(r"^(?:remote: )?every test binary\b|^(?:[A-Za-z_][A-Za-z0-9_]*=\S* )*cargo test\b(?!.*--no-run\b)")


def attributed_commands(cfg, pconf, known=None):
    """{command: sorted qualified tests} for a platform's failed commands whose every failure is a
    named test (module docstring); a command that failed any other way is left out, and so is a
    command that is not a test runner, or one that named a test outside `known` (the tests some
    row of this platform requires, when given): such a failure matches no row, so it stays
    platform-wide (RC-01)."""
    base = Path(cfg.get("artifacts_root", "."))
    logs = [Path(rel) for rel in pconf.get("logs", [])]
    found, other = {}, set()
    for rel in pconf.get("commands_logs", []):
        codes = ev.parse_commands(base / rel)
        bad = [c for c, v in codes.items() if type(v) is not int or v != 0]
        if not bad:
            continue
        beside = [log for log in logs if log.parent == Path(rel).parent]
        if not beside and (base / Path(rel).parent / "tests.txt").is_file():
            # A rerun's commands log is listed without its log (README: a rerun's log never stands
            # beside the run it repeats): its own tests.txt is read to attribute it, never as results.
            beside = [Path(rel).parent / "tests.txt"]
        tests = None
        if len(bad) == 1 and len(beside) == 1 and _TEST_RUNNER.search(bad[0]):
            tests = named_failures((base / beside[0]).read_text(encoding="utf-8", errors="replace"))
        if tests and known is not None and any(f"{t}::{n}" not in known for t, n in tests):
            tests = None
        if not tests:
            other.update(bad)
            continue
        found.setdefault(bad[0], set()).update(f"{t}::{n}" for t, n in tests)
    return {c: sorted(t) for c, t in found.items() if c not in other}


def install_named_failures():
    """Inert without the runs.json key. What is attributed is held per evaluation, keyed by the
    platform objects load_platforms returned, and never read from a platform object."""
    evaluate = ev.evaluate

    def evaluate_named(cfg, index, inv):
        if not cfg.get(NAMED_FAILURES_KEY):
            return evaluate(cfg, index, inv)
        if cfg[NAMED_FAILURES_KEY] is not True:
            raise ev.RunError(f"{NAMED_FAILURES_KEY} must be true or absent")
        if "failures_by_construction" in cfg:
            raise ev.RunError(f"{NAMED_FAILURES_KEY} is refused beside failures_by_construction")
        saved = (ev.load_platforms, ev.command_failures, ev.row_for)
        load, failures, row_for = saved
        held = {}

        def known_tests(pname):
            # Every test some row of this platform requires: the sections rows_for() reads (a
            # procedure platform only in the sections that declare it, or declare none).
            proc = (index.get("platforms", {}).get(pname, {}).get("runs") == "procedure")
            out = set()
            for kind, sid, _, sec in ev.sections(index):
                declared = sec.get("declared_platforms", [])
                if proc and declared and pname not in declared:
                    continue
                out |= {f"{t}::{n}" for t, n in ev.required(index, inv, kind, sid, pname)}
            return out

        def load_platforms(c):
            plats = load(c)
            for pname, (p, _) in plats.items():
                if not p.get("unavailable"):
                    att = attributed_commands(c, p, known_tests(pname))
                    if att:
                        held[id(p)] = (p, att)
            return plats

        def attributed(pconf):
            entry = held.get(id(pconf))
            return entry[1] if entry is not None and entry[0] is pconf else {}

        def command_failures(pconf):
            failed, bad = failures(pconf)
            att = attributed(pconf)
            return [c for c in failed if c not in att], bad

        def row_for_named(index_, platform, pconf, logs, tests, obs=None, guard=None):
            row = row_for(index_, platform, pconf, logs, tests, obs, guard)
            att = attributed(pconf)
            if not row or not att:
                return row
            mine = {f"{t}::{n}" for t, n in tests}
            for command, named in sorted(att.items()):
                hit = sorted(set(named) & mine)
                if hit:
                    row.setdefault("failed_commands", [])
                    if command not in row["failed_commands"]:
                        row["failed_commands"].append(command)
                    if row["status"] in ("verified", "blocked"):
                        row["status"] = "in_progress"
                        row.pop("blocked_on", None)
                else:
                    row.setdefault("failed_commands_not_counted", {})[command] = (
                        "every failure it reported is a named test this row does not require: " + ", ".join(named))
            return row

        ev.load_platforms, ev.command_failures, ev.row_for = load_platforms, command_failures, row_for_named
        try:
            return evaluate(cfg, index, inv)
        finally:
            ev.load_platforms, ev.command_failures, ev.row_for = saved

    ev.evaluate = evaluate_named


install_named_failures()


# --- static checks (no build) ----------------------------------------------------------------


def workspace_targets():
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=ROOT, check=True, capture_output=True, text=True).stdout)
    names = set()
    for pkg in meta["packages"]:
        for t in pkg["targets"]:
            if "test" in t["kind"]:
                names.add(t["name"])
            elif "lib" in t["kind"]:
                names.add(t["name"].replace("-", "_") + "-unit")
            elif "bin" in t["kind"]:
                names.add(t["name"] + "-unit")
    return names


def source_fn_names():
    names = set()
    for base in ("crates", "tests"):
        for p in (ROOT / base).rglob("*.rs"):
            if "target" in p.parts:
                continue
            names.update(re.findall(r"\bfn\s+([A-Za-z0-9_]+)\s*[(<]", p.read_text(encoding="utf-8", errors="replace")))
    return names


def source_problems(index):
    problems = []
    targets = workspace_targets()
    fns = source_fn_names()
    scen = index.get("scenario_targets", {})
    macro = set(index.get("macro_tests") or {})
    for kind, sid, spec, sec in ev.sections(index):
        for target, raw in spec.items():
            if target in scen:
                for item in ev.spec_items(raw):
                    if item not in scen[target].get("steps", {}):
                        problems.append(f"{sid}: {target}::{item} is not a step of the scenario")
                continue
            if target not in targets:
                problems.append(f"{sid}: {target} is not a workspace test target")
                continue
            for item in ev.spec_items(raw):
                if ev.is_pattern(item) or f"{target}::{item}" in macro:
                    continue
                if ev.leaf(item) not in fns:
                    problems.append(f"{sid}: {target}::{item}: no fn {ev.leaf(item)} in crates/ or tests/")
        for plat, by_target in (sec.get("platform_required") or {}).items():
            for target, names in by_target.items():
                if target in scen:
                    continue
                for n in names:
                    if f"{target}::{n}" not in macro and ev.leaf(n) not in fns:
                        problems.append(f"{sid}: platform_required {plat} {target}::{n}: no fn {ev.leaf(n)}")
    return problems


def observation_problems(raw, expanded):
    """⟨M08 phase B⟩ tests/native/m02/run-macos.sh reads `observation_targets` from the case index
    file itself (jq, no reuse expansion), and stops when the list is empty: the index's own list
    must hold every observation target its references pull in."""
    own = raw.get("observation_targets") or []
    return [f"observation_targets: {t} is pulled in by a reference but not in the index's own list, "
            "which tests/native/m02/run-macos.sh reads" for t in expanded.get("observation_targets") or []
            if t not in own]


def cmd_static(argv):
    mode = "--check-sources" if "--check-sources" in argv else "--check-index"
    if "--config" not in argv:
        print(f"{mode} needs --config", file=sys.stderr)
        return 2
    cfg = ev.load_json(argv[argv.index("--config") + 1])
    index = ev.load_json(cfg["case_index"])
    problems = ev.check_index(index)
    problems += observation_problems(json.loads(Path(cfg["case_index"]).read_text(encoding="utf-8")), index)
    for rid, meta in (cfg.get("records") or {}).items():
        try:
            supplementary_entries(meta, f"record {rid}")
        except ValueError as e:
            problems.append(str(e))
    if mode == "--check-sources":
        problems += source_problems(index)
    for kind in ("groups", "exit_claims"):
        for sid, sec in (index.get(kind) or {}).items():
            n = sum(1 if isinstance(v, str) else len(v) for v in (sec.get("tests") or {}).values())
            dropped = [f"{r['index'].split('/')[-2]}#{r['group']}: {', '.join(r['dropped_platforms'] + r['dropped_scenario_targets'])}"
                       for r in sec.get("reused", []) if r["dropped_platforms"] or r["dropped_scenario_targets"]]
            print(f"{kind} {sid}: {len(sec.get('tests') or {})} targets, {n} items, "
                  f"{len(sec.get('blocked_rows') or [])} index rows, {len(sec.get('linked_records') or [])} linked, "
                  f"declared {','.join(sec.get('declared_platforms', [])) or '-'}"
                  + (f"; dropped: {'; '.join(dropped)}" if dropped else ""))
    for p in problems:
        print(f"case index: {p}", file=sys.stderr)
    print(f"{mode}: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--check-index" in args or "--check-sources" in args:
        sys.exit(cmd_static(args))
    skip = m05.skip_targets()
    if skip:
        if "--write" in args:
            print("HM_SKIP_TARGETS is set: records are never written from a reduced case index", file=sys.stderr)
            sys.exit(2)
        m05.install_skip(skip)
        m06.install_skip_listing(skip)
    sys.exit(ev.main())
