#!/usr/bin/env python3
"""M08-U8: the M08 additions to the generator, over synthetic inputs; run by tests/native/m08/selftest.sh.

Reaches no host, builds nothing and writes nothing outside a temporary directory (never into
tests/evidence/). Phase A has no required inventory yet (it is generated at the candidate), so
these tests build a small synthetic case index, its inventory (m02-evidence.py's own
build_inventory with a stand-in lister) and synthetic logs, and run the real generator
(m08-evidence.py, over m07 to m02) on them.

What is pinned:
  * reuse by reference: an earlier index's group expands into the section with its tests (a
    whole target wins over names), its declared platforms through platform_map, a platform this
    index does not declare dropped and named, its blocked rows with where they came from (none
    with rows false), its scenario target and platform_only entries for the targets it pulls in;
    M01's form (no platforms; reasons in platform_only_rationale) counts as macos, linux and
    windows; a missing index or group is an error; ⟨phase B⟩ a renamed test is read under its new
    name with its platform_only, child and platform_required entries, and a stale or unreasoned
    rename is an error;
  * ⟨C4+⟩ an exact name only a platform scan has (a `#[cfg(windows)]` test on the macOS build host)
    resolves from that scan's test list into platform_extra and platform_only for that platform
    alone; a name no scan has still resolves to nothing, and one two scanned tests match is
    ambiguous;
  * the index checks refuse a linked record outside tests/evidence/m08-*.json and an account
    outside developer, fresh-account and clean-machine, and ⟨phase B⟩ an observation target a
    reference pulls in that the index's own list (what run-macos.sh reads) lacks;
  * a linked row: not_started while its record does not exist, in_progress while the record is at
    another build, the record's own status at this build, never more;
  * ⟨phase B⟩ a record entry's own environment joins that record's environment only, and its
    supplementary, pre-candidate runs are cited in that record only, each with its standing and no
    row; a malformed or dangling citation stops the run and fails the static check;
  * a full run: every exit-record row is labelled `<platform> · <section>` (one per section and
    platform), the case records keep plain labels, every row of a platform carries its runs.json
    account, and the exit record carries the claim audit and the gate ledger and stays below
    verified while an audit row is not mapped; ⟨phase B, Q9⟩ tools/release/matrix.py's own
    selector takes exactly one exit row for `<platform label> · <section>`, and its support check
    accepts that row for a matrix row naming the platform's prefix and account (the binding form
    `matrix.py --check --candidate` reads);
  * the claim audit's checks: a sentence without an entry, a stale entry, a basis test that its
    section does not require or that no source defines, a step that is not its scenario's, an
    unknown state, and any lock_continuity claims-table entry (M04-F4) are problems;
  * failures by construction (C1 only): a declared run leaves its rows verified, each carrying
    failed_commands_by_construction. Each of these is refused, with nothing written:
      - a run of any other build, or a declared platform whose run_commit is absent or not C1;
      - a declaration that does not restate the ruling;
      - a declared command other than the platform's one pinned test-run command (a canary or
        leak scan at exit 1 beside check.sh), or a platform the ruling does not pin;
      - a runs.json platform that carries its own _by_construction;
      - an undeclared failure;
      - a declared test that passed (a headerless pass counts), that did not fail, or that a
        section requires;
      - an extra nonzero command, an extra nonzero binary exit, or an extra nonzero check.sh step;
      - a libtest count other than the declared one, or another failed target cargo reports.
    A _by_construction planted on a platform object after loading excuses nothing. Without a
    declaration nothing changes.
  * named failures by row (C4, ruling (B); opt-in `named_failures_by_row`): a failed command whose
    every failure is a named FAILED test counts only against the rows that require one (the others
    list it as not counted); a crash or an unnamed libtest failure stays platform-wide, as it does
    without the key; a missing test is still blocked on its missing capability or incomplete.
    ⟨W-RC1, RC-01⟩ A named failure no row of the platform requires, a FAILED libtest result
    outside every section, and a failed command that is not a test runner (a scan) also stay
    platform-wide.
"""

import copy
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name, path):
    argv = sys.argv
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.argv = [path.name]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


m08 = load("m08_evidence_st", HERE / "m08-evidence.py")
ev = m08.ev
ca = load("claim_audit_st", HERE / "claim_audit.py")

PLATS = {
    "macos": {"label": "macos-arm64 (synthetic)", "runs": "cargo"},
    "linux": {"label": "linux-x86_64 (synthetic)", "runs": "cargo"},
    "windows": {"label": "windows-11-x86_64 (synthetic)", "runs": "cargo"},
}


def base_index():
    return {"description": "synthetic", "build_host": "macos", "observation_targets": [],
            "platforms": {p: dict(v) for p, v in PLATS.items()}, "build_host_paths": {}, "platform_only": {},
            "macro_tests": {}, "child_entries": {}, "scenario_targets": {}, "groups": {}, "exit_claims": {}}


def earlier_index():
    idx = base_index()
    idx["platforms"]["wsl-distro"] = {"label": "wsl (synthetic)", "runs": "scenario"}
    idx["scenario_targets"] = {"wsl_s": {"platforms": ["wsl-distro"], "source": "x", "steps": {"s1": "one"}},
                               "mac_s": {"platforms": ["macos"], "source": "x", "steps": {"m1": "one"}}}
    idx["platform_only"] = {"t_a::only_unix": {"platforms": ["macos", "linux"], "rationale": "cfg(unix)"},
                            "t_other::z": {"platforms": ["macos"], "rationale": "not pulled"}}
    idx["groups"]["E1"] = {"title": "earlier", "requirement_ids": ["R-SE-05"], "declared_platforms": ["macos", "linux", "windows", "wsl-distro"],
                           "tests": {"t_a": ["x", "only_unix"], "t_b": "*", "wsl_s": ["s1"], "mac_s": ["m1"]},
                           "blocked_rows": [{"platform": "second account", "status": "blocked", "blocked_on": "B2"}]}
    idx["groups"]["E2"] = {"title": "another", "requirement_ids": ["R-SE-06"], "declared_platforms": ["macos"],
                           "tests": {"t_a": "*"}}
    return idx


class Reuse(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="m08st")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "e.json").write_text(json.dumps(earlier_index()))

    def expand(self, sec):
        idx = base_index()
        idx["groups"]["R"] = sec
        return m08.expand_reuse(idx, self.root)

    def test_reuse_expands_tests_platforms_rows_scenarios_and_platform_only(self):
        out = self.expand({"reuse": [{"index": "e.json", "group": "E1"}]})
        sec = out["groups"]["R"]
        self.assertEqual(sec["tests"]["t_a"], ["x", "only_unix"])
        self.assertEqual(sec["tests"]["t_b"], "*")
        self.assertEqual(sec["declared_platforms"], ["linux", "macos", "windows"])
        self.assertEqual(sec["reused"][0]["dropped_platforms"], ["wsl-distro"])
        self.assertEqual(sec["reused"][0]["dropped_scenario_targets"], ["wsl_s"])
        self.assertNotIn("wsl_s", sec["tests"])
        self.assertIn("mac_s", out["scenario_targets"])
        self.assertEqual(sec["blocked_rows"][0]["blocked_on"], "B2")
        self.assertEqual(sec["blocked_rows"][0]["reused_from"], "e.json#E1")
        self.assertIn("t_a::only_unix", out["platform_only"])
        self.assertNotIn("t_other::z", out["platform_only"])
        self.assertEqual(sec["requirement_ids"], ["R-SE-05"])

    def test_reuse_with_rows_false_copies_no_rows_and_a_whole_target_wins(self):
        out = self.expand({"tests": {"t_a": ["own"]}, "reuse": [{"index": "e.json", "group": "E1", "rows": False},
                                                               {"index": "e.json", "group": "E2", "rows": False}]})
        sec = out["groups"]["R"]
        self.assertEqual(sec.get("blocked_rows", []), [])
        self.assertEqual(sec["tests"]["t_a"], "*")

    def test_reuse_platform_map_renames_or_drops(self):
        out = self.expand({"reuse": [{"index": "e.json", "group": "E1", "platform_map": {"windows": None, "wsl-distro": None}}]})
        self.assertEqual(out["groups"]["R"]["declared_platforms"], ["linux", "macos"])

    def test_an_m01_index_counts_as_three_platforms_and_keeps_only_reasoned_entries(self):
        m01 = {"groups": {"A": {"tests": {"t_m": ["q"]}, "platform_only": {"t_m::q": ["macos"], "t_m::r": ["linux"]},
                                "platform_only_rationale": {"t_m::q": "cfg(target_os = macos)"}}}}
        (self.root / "m01.json").write_text(json.dumps(m01))
        out = self.expand({"reuse": [{"index": "m01.json", "group": "A"}]})
        self.assertEqual(out["groups"]["R"]["declared_platforms"], ["linux", "macos", "windows"])
        self.assertIn("t_m::q", out["platform_only"])
        self.assertNotIn("t_m::r", out["platform_only"])

    def test_a_renamed_test_is_read_under_its_new_name_with_its_entries(self):
        e = earlier_index()
        e["child_entries"] = {"t_a::only_unix": {"note": "child"}}
        e["groups"]["E1"]["platform_required"] = {"linux": {"t_a": ["only_unix"]}}
        (self.root / "e.json").write_text(json.dumps(e))
        out = self.expand({"reuse": [{"index": "e.json", "group": "E1", "renamed": {"t_a::only_unix": "only_unix_v2"},
                                      "renamed_reason": "abc1234 renamed it"}]})
        sec = out["groups"]["R"]
        self.assertEqual(sec["tests"]["t_a"], ["x", "only_unix_v2"])
        self.assertEqual(sec["platform_required"]["linux"]["t_a"], ["only_unix_v2"])
        self.assertIn("t_a::only_unix_v2", out["platform_only"])
        self.assertNotIn("t_a::only_unix", out["platform_only"])
        self.assertIn("t_a::only_unix_v2", out["child_entries"])
        self.assertEqual(sec["reused"][0]["renamed"], {"t_a::only_unix": "only_unix_v2"})
        self.assertEqual(sec["reused"][0]["renamed_reason"], "abc1234 renamed it")

    def test_a_stale_or_unreasoned_rename_is_an_error(self):
        for ref in ({"renamed": {"t_a::absent": "new"}, "renamed_reason": "r"},
                    {"renamed": {"t_b::x": "new"}, "renamed_reason": "r"},
                    {"renamed": {"t_a::x": "new"}},
                    {"renamed": {"t_a::x": "new"}, "renamed_reason": " "},
                    {"renamed": {"x": "new"}, "renamed_reason": "r"},
                    {"renamed": {}, "renamed_reason": "r"}):
            with self.assertRaises(m08.ReuseError, msg=str(ref)):
                self.expand({"reuse": [dict({"index": "e.json", "group": "E1"}, **ref)]})

    def test_a_missing_index_or_group_is_an_error(self):
        with self.assertRaises(m08.ReuseError):
            self.expand({"reuse": [{"index": "absent.json", "group": "E1"}]})
        with self.assertRaises(m08.ReuseError):
            self.expand({"reuse": [{"index": "e.json", "group": "NOPE"}]})
        with self.assertRaises(m08.ReuseError):
            self.expand({"reuse": [{"index": "e.json"}]})


class ScanExact(unittest.TestCase):
    """⟨C4+⟩ An exact name only a platform scan has (m08-evidence.py install_scan_exact)."""

    def setUp(self):
        self.index = base_index()
        self.index["groups"]["W"] = {"declared_platforms": ["macos", "linux", "windows"], "tests": {
            "t-unit": ["shared", "windows::tests::win_full", "win_leaf"]}}
        self.listed = {"t-unit": ["shared", "unix_only"]}
        self.scans = {
            "linux": {"t-unit": {"present": 2, "absent": [], "extra": []}},
            "windows": {"t-unit": {"present": 1, "absent": ["unix_only"],
                                   "extra": ["windows::tests::win_full", "fs::tests::win_leaf"]}}}

    def build(self, index=None, scans=None):
        return ev.build_inventory(index or self.index, lambda t: self.listed.get(t, []), "macos",
                                  self.scans if scans is None else scans, "d")

    def test_a_name_only_the_windows_scan_has_resolves_there_alone(self):
        inv = self.build()
        self.assertEqual(inv["groups"]["W"]["tests"], {"t-unit": ["shared"]})
        self.assertEqual(inv["platform_extra"]["W"], {"windows": {"t-unit": ["fs::tests::win_leaf",
                                                                             "windows::tests::win_full"]}})
        self.assertEqual(inv["platform_only"]["t-unit::windows::tests::win_full"], ["windows"])
        self.assertEqual(inv["platform_only"]["t-unit::fs::tests::win_leaf"], ["windows"])
        self.assertEqual(ev.check_inventory(self.index, inv), [])
        self.assertEqual([n for _, n in ev.required(self.index, inv, "groups", "W", "windows")],
                         ["shared", "fs::tests::win_leaf", "windows::tests::win_full"])
        self.assertEqual([n for _, n in ev.required(self.index, inv, "groups", "W", "linux")], ["shared"])

    def test_a_name_no_scan_has_still_refuses(self):
        self.index["groups"]["W"]["tests"]["t-unit"].append("windows::tests::nowhere")
        with self.assertRaises(ev.InventoryError) as e:
            self.build()
        self.assertIn("W: t-unit::windows::tests::nowhere resolves to no test on the build host or a scanned platform",
                      str(e.exception))
        self.assertNotIn("win_full", str(e.exception))
        with self.assertRaises(ev.InventoryError) as e:
            self.build(scans={})
        self.assertIn("t-unit::win_leaf resolves to no test", str(e.exception))

    def test_a_name_two_scanned_tests_end_with_is_ambiguous(self):
        self.scans["windows"]["t-unit"]["extra"].append("other::tests::win_leaf")
        with self.assertRaises(ev.InventoryError) as e:
            self.build()
        self.assertIn("W: t-unit::win_leaf is ambiguous on the scanned platforms (2 tests)", str(e.exception))


class IndexChecks(unittest.TestCase):
    def test_linked_records_and_accounts_are_checked(self):
        idx = base_index()
        idx["groups"]["G"] = {"linked_records": [{"platform": "p", "record": "tests/evidence/m07-x.json"},
                                                 {"platform": "q", "record": "tests/evidence/m08-ok.json", "account": "root"},
                                                 {"record": "tests/evidence/m08-ok.json"}],
                              "blocked_rows": [{"platform": "r", "status": "blocked", "blocked_on": "B2", "account": "admin"}]}
        problems = m08.m08_index_problems(idx)
        self.assertEqual(len(problems), 4, problems)

    def test_the_own_observation_list_must_hold_every_pulled_in_target(self):
        raw = {"observation_targets": ["t_a"]}
        self.assertEqual(m08.observation_problems(raw, {"observation_targets": ["t_a"]}), [])
        problems = m08.observation_problems(raw, {"observation_targets": ["t_a", "t_b"]})
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("t_b", problems[0])
        self.assertEqual(len(m08.observation_problems({"observation_targets": []}, {"observation_targets": ["t_a"]})), 1)


class Linked(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="m08st")
        self.addCleanup(self.tmp.cleanup)
        self.saved = m08.ROOT
        m08.ROOT = Path(self.tmp.name)
        self.addCleanup(setattr, m08, "ROOT", self.saved)
        (m08.ROOT / "tests" / "evidence").mkdir(parents=True)

    def put(self, status, build, blocked_on=None):
        rec = {"status": status, "build_commit": build}
        if blocked_on:
            rec["blocked_on"] = blocked_on
        (m08.ROOT / "tests/evidence/m08-l.json").write_text(json.dumps(rec))

    def test_linked_row_follows_its_record_at_this_build_only(self):
        link = {"platform": "linked", "record": "tests/evidence/m08-l.json"}
        self.assertEqual(m08.linked_row(link, "a" * 40)["status"], "not_started")
        self.put("verified", "b" * 40)
        row = m08.linked_row(link, "a" * 40)
        self.assertEqual(row["status"], "in_progress")
        self.assertIn("linked_record_not_at_this_build", row)
        self.put("verified", "a" * 40)
        self.assertEqual(m08.linked_row(link, "a" * 40)["status"], "verified")
        self.put("blocked", "a" * 40, "B15")
        row = m08.linked_row(link, "a" * 40)
        self.assertEqual((row["status"], row["blocked_on"]), ("blocked", "B15"))
        self.put("passed", "a" * 40)
        self.assertEqual(m08.linked_row(link, "a" * 40)["status"], "in_progress")


def run_index():
    idx = base_index()
    idx["groups"]["G1"] = {"title": "g1", "requirement_ids": ["R-SE-05"], "declared_platforms": ["macos", "linux", "windows"],
                           "tests": {"t_a": ["x", "y"]}}
    idx["groups"]["G2"] = {"title": "g2", "requirement_ids": ["R-SE-06"], "declared_platforms": ["macos"],
                           "tests": {"t_b": ["z"]},
                           "linked_records": [{"platform": "linked row", "record": "tests/evidence/m08-st-absent.json"}]}
    idx["exit_claims"]["X"] = {"groups": ["G1", "G2"],
                               "linked_records": [{"platform": "soak", "record": "tests/evidence/m08-st-absent2.json"}]}
    return idx


class FullRun(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="m08st")
        self.addCleanup(self.tmp.cleanup)
        d = self.dir = Path(self.tmp.name)
        (d / "src" / "tests").mkdir(parents=True)
        (d / "src" / "tests" / "a.rs").write_text("fn a() {}\n")
        index = run_index()
        listed = {"t_a": ["x", "y"], "t_b": ["z"]}
        inv = ev.build_inventory(index, lambda t: listed.get(t, []), "macos", None, ev.sources_digest(d / "src"))
        (d / "case-index.json").write_text(json.dumps(index))
        (d / "required-inventory.json").write_text(json.dumps(inv))
        cfg = {
            "case_index": str(d / "case-index.json"), "required_inventory": str(d / "required-inventory.json"),
            "sources_root": str(d / "src"), "summary_out": str(d / "summary.json"), "artifacts_root": str(d),
            "build_commit": "0" * 40, "artifact_digest": "a" * 64, "started_at": "2026-11-30T00:00:00+00:00",
            "environment": {"build_host": {"uname": "synthetic"}}, "commands": ["synthetic"],
            "evidence_paths": ["synthetic"], "common_limitations": ["synthetic"], "extra_rows": {}, "platforms": {},
            "records": {
                "G1": {"case_id": "G1", "path": str(d / "out" / "m08-g1.json"), "requirement_ids": ["R-SE-05"],
                       "summary": "synthetic g1", "limitations": [], "environment": {"observer": "synthetic caps"},
                       "supplementary_pre_candidate": [{"what": "a synthetic rehearsal",
                                                        "artifacts": "tests/native/m08/README.md"}]},
                "X": {"case_id": m08.EXIT_CASE_ID, "path": str(d / "out" / "m08-exit-claims.json"),
                      "requirement_ids": ["R-SE-05"], "summary": "synthetic exit", "limitations": []},
            },
        }
        accounts = {"macos": "developer", "linux": "developer", "windows": "fresh-account"}
        for p, meta in PLATS.items():
            tests = {"t_a": {"x": "ok", "y": "ok"}, **({"t_b": {"z": "ok"}} if p == "macos" else {})}
            lines = []
            for target, res in tests.items():
                lines.append(f"### {target}")
                lines += [f"test {n} ... {r}" for n, r in res.items()]
            (d / f"{p}.log").write_text("\n".join(lines) + "\n")
            (d / f"{p}.commands").write_text("exit 0: synthetic\n")
            (d / f"{p}.facts").write_text("os=synthetic\n")
            cfg["platforms"][p] = {"label": meta["label"], "account": accounts[p], "logs": [f"{p}.log"],
                                   "commands_logs": [f"{p}.commands"], "facts": [f"{p}.facts"], "artifact_digest": "b" * 64}
        (d / "out").mkdir()
        (d / "runs.json").write_text(json.dumps(cfg))

    def run_gen(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                rc = ev.main(["--config", str(self.dir / "runs.json"), *args])
            except SystemExit as e:
                rc = e.code
        summary = json.loads((self.dir / "summary.json").read_text()) if (self.dir / "summary.json").exists() else None
        return rc, summary, err.getvalue()

    def test_exit_rows_are_labelled_by_section_and_carry_accounts(self):
        rc, summary, err = self.run_gen()
        self.assertIsNotNone(summary, err)
        g1 = summary["groups"]["G1"]["rows"]
        self.assertEqual(sorted(r["platform"] for r in g1), sorted(m["label"] for m in PLATS.values()))
        self.assertTrue(all(r["status"] == "verified" for r in g1), g1)
        self.assertEqual({r["platform"]: r.get("account") for r in g1}[PLATS["windows"]["label"]], "fresh-account")
        x = summary["exit_claims"]["X"]["rows"]
        labels = [r["platform"] for r in x]
        self.assertEqual(len(labels), len(set(labels)), labels)
        self.assertTrue(all(m08.LABEL_SEP in lab for lab in labels), labels)
        self.assertIn(f"{PLATS['macos']['label']}{m08.LABEL_SEP}G1", labels)
        self.assertIn(f"linked row{m08.LABEL_SEP}G2", labels)
        self.assertIn(f"soak{m08.LABEL_SEP}X", labels)
        linked = {r["platform"]: r for r in x}
        self.assertEqual(linked[f"soak{m08.LABEL_SEP}X"]["status"], "not_started")
        self.assertEqual(summary["exit_claims"]["X"]["status"], "not_started")

    def test_the_exit_record_carries_the_audit_and_stays_below_verified_while_a_row_is_open(self):
        rc, summary, err = self.run_gen("--write")
        recs = {p.name: json.loads(p.read_text()) for p in (self.dir / "out").iterdir()}
        self.assertIn("m08-exit-claims.json", recs, err)
        ex = recs["m08-exit-claims.json"]
        self.assertIn("claim_audit", ex["observed_result"])
        self.assertIn("gate_ledger", ex["observed_result"])
        self.assertNotEqual(ex["status"], "verified")
        if ex["observed_result"]["claim_audit"]["open"]:
            self.assertIn("claim_audit_gate", ex["observed_result"])
        self.assertEqual(recs["m08-g1.json"]["status"], "verified")
        self.assertEqual(recs["m08-g1.json"]["environment"]["observer"], "synthetic caps")
        self.assertEqual(recs["m08-g1.json"]["environment"]["build_host"], {"uname": "synthetic"})
        self.assertNotIn("observer", ex["environment"])
        self.assertTrue(all(m08.LABEL_SEP not in r["platform"] for r in recs["m08-g1.json"]["observed_result"]["rows"]))
        g1 = recs["m08-g1.json"]["observed_result"]
        self.assertEqual(g1["supplementary_pre_candidate"], [
            {"what": "a synthetic rehearsal", "artifacts": "tests/native/m08/README.md",
             "standing": m08.SUPPLEMENTARY_STANDING}])
        self.assertFalse(any("synthetic rehearsal" in json.dumps(r) for r in g1["rows"]))
        self.assertNotIn("supplementary_pre_candidate", ex["observed_result"])

    def test_a_malformed_or_dangling_supplementary_citation_stops_the_run(self):
        cfg = json.loads((self.dir / "runs.json").read_text())
        for bad in ([{"what": "x"}], [{"what": "x", "artifacts": "tests/native/m08/no-such-README.md"}],
                    [{"what": "x", "artifacts": "tests/native/m08/README.md", "standing": "verified"}], []):
            cfg["records"]["G1"]["supplementary_pre_candidate"] = bad
            (self.dir / "runs.json").write_text(json.dumps(cfg))
            rc, _, err = self.run_gen("--write")
            self.assertEqual(rc, 2, (bad, err))
            self.assertIn("supplementary_pre_candidate", err)
            self.assertFalse((self.dir / "out" / "m08-g1.json").exists(), bad)
            with self.assertRaises(ValueError):
                m08.supplementary_entries(cfg["records"]["G1"], "G1")


    def test_a_matrix_binding_selects_one_labelled_exit_row(self):
        rc, summary, err = self.run_gen("--write")
        ex = json.loads((self.dir / "out" / "m08-exit-claims.json").read_text())
        matrix = load("matrix_st", HERE.parents[2] / "tools" / "release" / "matrix.py")
        label = PLATS["windows"]["label"]
        row = matrix.selected_subrow(ex, f"{label}{m08.LABEL_SEP}G1")
        self.assertEqual((row["platform"], row["status"], row["account"]),
                         (f"{label}{m08.LABEL_SEP}G1", "verified", "fresh-account"))
        binding = [{"record": "m08-exit-claims.json", "platform": f"{label}{m08.LABEL_SEP}G1"}]
        matrix.support_matches_row({"platform": "windows-11-x86_64", "account": "fresh-account"}, binding,
                                   {"m08-exit-claims.json": ex})
        with self.assertRaises(ValueError):  # the account kind is the row's own
            matrix.support_matches_row({"platform": "windows-11-x86_64", "account": "clean-machine"}, binding,
                                       {"m08-exit-claims.json": ex})
        with self.assertRaises(ValueError):  # a platform label alone matches one row per section
            matrix.selected_subrow(ex, label)


C1 = "8ea666d728baa52aa0a8ac3b588a227af61d8bc8"
DOMAIN, ADAPTER = "heimdall_domain-unit", "integration_managed_adapter"
PINNED = m08.BY_CONSTRUCTION[C1]["commands"]
(CHECK_SH,), (REMOTE,), (NATIVE,) = PINNED["macos"], PINNED["linux"], PINNED["windows"]


def bc_declaration():
    ruling = m08.BY_CONSTRUCTION[C1]
    return {"build_commit": C1, "ruling": ruling["ruling"], "cause": ruling["cause"],
            "tests": copy.deepcopy(ruling["tests"]),
            "platforms": {p: {"commands": dict(PINNED[p])} for p in PLATS}}


class ByConstruction(unittest.TestCase):
    """The declared failures by construction (the orchestrator's ruling (A), bound to C1): the four
    tests fail on every platform and nothing else does, so the rows are verified and carry
    failed_commands_by_construction; every deviation is a RunError and nothing is written."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="m08st")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir / "src" / "tests").mkdir(parents=True)
        (self.dir / "src" / "tests" / "a.rs").write_text("fn a() {}\n")
        (self.dir / "out").mkdir()
        self.four = m08.BY_CONSTRUCTION[C1]["tests"]
        self.listed = {"t_a": ["x", "y"], DOMAIN: ["claims::tests::other"] + self.four[DOMAIN],
                       ADAPTER: ["revoke_ok"] + self.four[ADAPTER]}
        self.section = {"t_a": ["x", "y"], DOMAIN: ["claims::tests::other"], ADAPTER: ["revoke_ok"]}
        # Every platform's results by target: all pass but the four.
        self.results = {p: {"t_a": {"x": "ok", "y": "ok"},
                            DOMAIN: {"claims::tests::other": "ok", **{n: "FAILED" for n in self.four[DOMAIN]}},
                            ADAPTER: {"revoke_ok": "ok", **{n: "FAILED" for n in self.four[ADAPTER]}}} for p in PLATS}
        self.exits = {p: {} for p in PLATS}      # extra `### <target> exit=N` overrides (linux, windows)
        self.counts = {p: {} for p in PLATS}     # libtest summary `N failed` overrides by target
        self.reruns = set()                      # targets macOS's cargo also reports failed
        self.headerless = {p: [] for p in PLATS}  # lines before any binary's output
        self.steps = {"fmt": 0, "test": 101}     # check.sh's steps before `overall` (macos)
        self.commands = {"macos": {CHECK_SH: 1, "canary scan": 0, "leak scan": 0},
                         "linux": {"stage": 0, REMOTE: 101, "canary scan": 0},
                         "windows": {"clone": 0, NATIVE: 101, "canary scan": 0}}
        self.run_commits = {p: C1 for p in PLATS}  # None leaves run_commit out
        self.platform_keys = {p: {} for p in PLATS}  # extra keys on a runs.json platform
        self.decl = bc_declaration()
        self.build = C1

    def harness_log(self, p):
        lines = list(self.headerless[p])
        for target, res in self.results[p].items():
            lines.append(f"### {target}")
            lines += [f"test {n} ... {r}" for n, r in res.items()]
            nf = sum(r == "FAILED" for r in res.values())
            word = "FAILED" if nf else "ok"
            lines.append(f"test result: {word}. {len(res) - nf} passed; {self.counts[p].get(target, nf)} failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s")
            lines.append(f"### {target} exit={self.exits[p].get(target, 101 if nf else 0)}")
        return lines

    def cargo_log(self):
        src = {"t_a": ("../../tests/a.rs", "t_a"), DOMAIN: ("unittests src/lib.rs", "heimdall_domain"),
               ADAPTER: ("../../tests/integration/managed_adapter.rs", ADAPTER)}
        rerun = {"t_a": "-p heimdall --test t_a", DOMAIN: "-p heimdall-domain --lib",
                 ADAPTER: "-p heimdall-adapters --test integration_managed_adapter"}
        lines = list(self.headerless["macos"])
        for step, code in self.steps.items():
            lines.append(f"== {step}: synthetic")
            if step == "test":
                failed = []
                for target, res in self.results["macos"].items():
                    lines.append(f"     Running {src[target][0]} (target/debug/deps/{src[target][1]}-0123abcd)")
                    lines += [f"test {n} ... {r}" for n, r in res.items()]
                    nf = sum(r == "FAILED" for r in res.values())
                    lines.append(f"test result: {'FAILED' if nf else 'ok'}. {len(res) - nf} passed; {self.counts['macos'].get(target, nf)} failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s")
                    if nf or target in self.reruns:
                        lines.append(f"error: test failed, to rerun pass `{rerun[target]}`")
                        failed.append(rerun[target])
                if failed:
                    lines.append(f"error: {len(failed)} targets failed:")
                    lines += [f"    `{r}`" for r in failed]
            lines.append(f"== {step}: exit {code}")
        lines.append("== overall: exit " + ("1" if any(self.steps.values()) else "0"))
        return lines

    def write(self):
        d = self.dir
        index = base_index()
        index["groups"]["G1"] = {"title": "g1", "requirement_ids": ["R-AU-04"], "declared_platforms": list(PLATS),
                                 "tests": self.section}
        inv = ev.build_inventory(index, lambda t: self.listed.get(t, []), "macos", None, ev.sources_digest(d / "src"))
        (d / "case-index.json").write_text(json.dumps(index))
        (d / "required-inventory.json").write_text(json.dumps(inv))
        cfg = {
            "case_index": str(d / "case-index.json"), "required_inventory": str(d / "required-inventory.json"),
            "sources_root": str(d / "src"), "summary_out": str(d / "summary.json"), "artifacts_root": str(d),
            "build_commit": self.build, "artifact_digest": "a" * 64, "started_at": "2026-11-30T00:00:00+00:00",
            "environment": {"build_host": {"uname": "synthetic"}}, "commands": ["synthetic"],
            "evidence_paths": ["synthetic"], "common_limitations": ["synthetic"], "extra_rows": {}, "platforms": {},
            "records": {"G1": {"case_id": "G1", "path": str(d / "out" / "m08-g1.json"), "requirement_ids": ["R-AU-04"],
                               "summary": "synthetic g1", "limitations": []}},
        }
        if self.decl is not None:
            cfg["failures_by_construction"] = self.decl
        for p, meta in PLATS.items():
            lines = self.cargo_log() if p == "macos" else self.harness_log(p)
            (d / f"{p}.log").write_text("\n".join(lines) + "\n")
            (d / f"{p}.commands").write_text("".join(f"exit {v}: {k}\n" for k, v in self.commands[p].items()))
            (d / f"{p}.facts").write_text("os=synthetic\n")
            cfg["platforms"][p] = {"label": meta["label"], "account": "developer", "logs": [f"{p}.log"],
                                   "commands_logs": [f"{p}.commands"], "facts": [f"{p}.facts"], "artifact_digest": "b" * 64,
                                   **({"run_commit": self.run_commits[p]} if self.run_commits[p] else {}),
                                   **self.platform_keys[p]}
        (d / "runs.json").write_text(json.dumps(cfg))

    def run_gen(self, *args):
        self.write()
        summary_path = self.dir / "summary.json"
        if summary_path.exists():
            summary_path.unlink()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                rc = ev.main(["--config", str(self.dir / "runs.json"), *args])
            except SystemExit as e:
                rc = e.code
        summary = json.loads(summary_path.read_text()) if summary_path.exists() else None
        return rc, summary, err.getvalue()

    def refused(self, *phrases):
        rc, summary, err = self.run_gen("--write")
        self.assertEqual(rc, 2, err)
        self.assertIn("failures_by_construction", err)
        for phrase in phrases:
            self.assertIn(phrase, err)
        self.assertIsNone(summary, "a refused declaration writes no summary")
        self.assertEqual(list((self.dir / "out").iterdir()), [], "a refused declaration writes no record")

    def test_declared_failures_leave_the_rows_verified_and_on_record(self):
        hooks = (ev.load_platforms, ev.command_failures, ev.row_for)
        rc, summary, err = self.run_gen("--write")
        self.assertEqual(rc, 0, err)
        self.assertEqual(hooks, (ev.load_platforms, ev.command_failures, ev.row_for), "the wrappers outlive the run")
        rows = {r["platform"]: r for r in summary["groups"]["G1"]["rows"]}
        ruling = m08.BY_CONSTRUCTION[C1]
        for p, meta in PLATS.items():
            r = rows[meta["label"]]
            self.assertEqual(r["status"], "verified", r)
            self.assertNotIn("failed_commands", r)
            f = r["failed_commands_by_construction"]
            self.assertEqual((f["build_commit"], f["ruling"], f["cause"], f["tests"]),
                             (C1, ruling["ruling"], ruling["cause"], ruling["tests"]))
            self.assertEqual(f["commands"], self.decl["platforms"][p]["commands"])
        mac = rows[PLATS["macos"]["label"]]["failed_commands_by_construction"]
        self.assertEqual(mac["check_steps"], {"overall": 1, "test": 101})
        self.assertEqual(mac["cargo_failed_targets"], [DOMAIN, ADAPTER])
        lin = rows[PLATS["linux"]["label"]]["failed_commands_by_construction"]
        self.assertEqual(lin["binary_exits"], {DOMAIN: 101, ADAPTER: 101})
        rec = json.loads((self.dir / "out" / "m08-g1.json").read_text())
        self.assertEqual(rec["status"], "verified")
        self.assertTrue(all("failed_commands_by_construction" in r for r in rec["observed_result"]["rows"]))

    def test_without_a_declaration_the_path_is_inert(self):
        self.decl = None
        hooks = (ev.load_platforms, ev.command_failures, ev.row_for)
        rc, summary, err = self.run_gen()
        self.assertEqual(rc, 0, err)
        self.assertEqual(hooks, (ev.load_platforms, ev.command_failures, ev.row_for))
        for r in summary["groups"]["G1"]["rows"]:
            self.assertEqual(r["status"], "in_progress", r)
            self.assertNotIn("failed_commands_by_construction", r)
            self.assertTrue(r["failed_commands"], r)

    def test_a_run_of_any_other_build_is_refused(self):
        self.build = "c3" + "0" * 38          # a candidate C3 or C4 run carrying C1's declaration
        self.refused("is bound to build " + C1)
        self.decl["build_commit"] = self.build   # a declaration naming that build: no ruling covers it
        self.refused("which no ruling covers")

    def test_the_declaration_must_restate_the_ruling_exactly(self):
        self.decl["cause"] += " (edited)"
        self.refused("cause is not the ruling's own")
        self.decl = bc_declaration()
        self.decl["tests"][ADAPTER].append("revoke_ok")
        self.refused("tests is not the ruling's own")

    def test_an_undeclared_failure_anywhere_is_refused(self):
        self.listed[DOMAIN].append("claims::tests::fifth")
        self.results["linux"][DOMAIN]["claims::tests::fifth"] = "FAILED"
        self.refused("linux: undeclared failures: heimdall_domain-unit::claims::tests::fifth")

    def test_a_declared_test_that_passed_is_refused(self):
        self.results["windows"][ADAPTER]["report_with_the_real_claim_table_reports_verified_with_record"] = "ok"
        self.refused("windows: declared tests that passed: integration_managed_adapter::report_with_the_real_claim_table")

    def test_a_declared_test_inside_a_required_section_is_refused(self):
        self.section[ADAPTER] = ["revoke_ok", "report_with_the_real_claim_table_reports_verified_with_record"]
        self.refused("is a required test of G1")
        self.section[ADAPTER] = ["revoke_ok"]
        self.section[DOMAIN] = "*"
        self.refused("heimdall_domain-unit::claims::tests::real_table_applies_only_within_its_ranges is a required test of G1")

    def test_an_extra_nonzero_command_is_refused(self):
        self.commands["windows"]["canary scan"] = 1
        self.refused("windows: other commands exited nonzero: ['canary scan']")
        self.commands["windows"]["canary scan"] = 0
        self.commands["linux"][REMOTE] = 1
        self.refused(f"linux: {REMOTE!r} exited 1, not the declared 101")

    def test_an_extra_nonzero_binary_exit_or_check_step_is_refused(self):
        self.exits["linux"]["t_a"] = 101
        self.refused("linux: other nonzero binary exits: [('t_a', 101)]")
        self.exits["linux"] = {}
        self.exits["windows"][ADAPTER] = 134
        self.refused("windows: other nonzero binary exits: [('integration_managed_adapter', 134)]")
        self.exits["windows"] = {}
        self.steps["clippy"] = 1
        self.refused("macos: check.sh's nonzero steps are")

    def test_only_the_pinned_test_run_command_can_be_declared(self):
        # Review finding 1: check.sh's steps must not excuse a second exit-1 command beside it.
        for scan in ("canary scan", "leak scan"):
            self.commands["macos"][scan] = 1
            self.decl["platforms"]["macos"]["commands"][scan] = 1
            self.refused("macos: commands must be exactly its test-run command")
            self.commands["macos"][scan] = 0
            self.decl = bc_declaration()
        self.decl["platforms"]["linux"]["commands"] = {"stage": 101}
        self.refused("linux: commands must be exactly its test-run command")
        self.decl = bc_declaration()
        self.decl["platforms"]["wsl-distro"] = {"commands": {REMOTE: 101}}
        self.refused("wsl-distro: the ruling pins no test-run command")

    def test_a_runs_json_platform_carrying_by_construction_is_refused(self):
        # Review finding 2, the second safeguard: no platform object brings its own excuse.
        self.decl["platforms"] = {"macos": self.decl["platforms"]["macos"]}
        self.listed[DOMAIN].append("claims::tests::fifth")
        self.results["linux"][DOMAIN]["claims::tests::fifth"] = "FAILED"
        self.platform_keys["linux"] = {"_by_construction": {"commands": {REMOTE: 101}}}
        self.refused("runs.json platform(s) ['linux'] carry _by_construction")

    def test_only_the_declaration_can_excuse_a_platform(self):
        # Review finding 2: a `_by_construction` that reaches a platform object by any other route
        # than runs.json (here, after loading) is never read; only the checked declaration excuses.
        self.decl["platforms"] = {"macos": self.decl["platforms"]["macos"]}
        self.listed[DOMAIN].append("claims::tests::fifth")
        self.results["linux"][DOMAIN]["claims::tests::fifth"] = "FAILED"
        forged = {"build_commit": C1, "commands": {REMOTE: 101}}
        load = ev.load_platforms

        def load_and_plant(cfg):
            plats = load(cfg)
            plats["linux"][0]["_by_construction"] = forged
            return plats
        ev.load_platforms = load_and_plant
        self.addCleanup(setattr, ev, "load_platforms", load)
        rc, summary, err = self.run_gen()
        self.assertEqual(rc, 0, err)
        rows = {r["platform"]: r for r in summary["groups"]["G1"]["rows"]}
        lin = rows[PLATS["linux"]["label"]]
        self.assertNotEqual(lin["status"], "verified", lin)
        self.assertIn(REMOTE, lin.get("failed_commands", []), lin)
        self.assertNotIn("failed_commands_by_construction", lin)
        self.assertEqual(rows[PLATS["macos"]["label"]]["status"], "verified")

    def test_run_commit_must_be_present_and_be_c1(self):
        self.run_commits["linux"] = None
        self.refused(f"linux: its run_commit is None; it must be {C1}")
        self.run_commits["linux"] = "c3" + "0" * 38
        self.refused(f"linux: its run_commit is 'c3{'0' * 38}'; it must be {C1}")

    def test_a_declared_test_absent_from_a_log_is_refused(self):
        del self.results["windows"][ADAPTER]["wsl_mode_b_binding_reads_every_claim_field_unknown_on_a_qualifying_windows_host"]
        self.refused("windows: declared tests that did not fail there: "
                     "integration_managed_adapter::wsl_mode_b_binding_reads_every_claim_field_unknown_on_a_qualifying_windows_host")

    def test_a_libtest_count_other_than_the_declared_is_refused(self):
        self.counts["linux"][DOMAIN] = 2
        self.refused("linux: libtest's summary for heimdall_domain-unit does not report exactly its 1 declared failure(s): [2]")

    def test_cargo_reporting_another_failed_target_is_refused(self):
        self.reruns.add("t_a")
        self.refused("macos: cargo reports other failed targets: ['t_a']")

    def test_a_headerless_pass_of_a_declared_test_is_refused(self):
        self.headerless["linux"] = ["test claims::tests::real_table_applies_only_within_its_ranges ... ok"]
        self.refused("linux: declared tests that passed: heimdall_domain-unit::claims::tests::real_table_applies_only_within_its_ranges")


class NamedFailures(unittest.TestCase):
    """⟨C4, ruling (B)⟩ With `named_failures_by_row`, a failed command whose every failure is a named
    FAILED test counts only against the rows that require one; any other failure stays
    platform-wide; a missing test is still caught. One platform (linux) in two batch directories."""

    CMD = "remote: every test binary (synthetic)"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="m08nf")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir / "src").mkdir()
        (self.dir / "src" / "a.rs").write_text("fn a() {}\n")
        self.sections = {"G1": {"t_a": ["x"]}, "G2": {"t_b": ["y"]}}
        self.listed = {"t_a": ["x"], "t_b": ["y"]}
        # batch -> (target, {test: result}, exit, failed count override)
        self.batches = {"b1": ("t_a", {"x": "FAILED"}, 101, None), "b2": ("t_b", {"y": "ok"}, 0, None)}
        self.key = True
        self.caps = None
        self.cmds = {}  # batch -> the failed command's text (default CMD)

    def run_gen(self):
        d = self.dir
        index = base_index()
        index["platforms"] = {"linux": dict(PLATS["linux"])}
        for gid, tests in self.sections.items():
            index["groups"][gid] = {"title": gid, "requirement_ids": ["R-SE-05"], "declared_platforms": ["linux"], "tests": tests}
        inv = ev.build_inventory(index, lambda t: self.listed.get(t, []), "macos", None, ev.sources_digest(d / "src"))
        (d / "case-index.json").write_text(json.dumps(index))
        (d / "required-inventory.json").write_text(json.dumps(inv))
        logs, cmds = [], []
        for b, (target, res, code, count) in self.batches.items():
            (d / b).mkdir(exist_ok=True)
            nf = sum(r == "FAILED" for r in res.values())
            lines = [f"### {target}"] + [f"test {n} ... {r}" for n, r in res.items()]
            lines.append(f"test result: {'FAILED' if code else 'ok'}. {len(res) - nf} passed; {nf if count is None else count} failed; 0 ignored")
            lines.append(f"### {target} exit={code}")
            (d / b / "tests.txt").write_text("\n".join(lines) + "\n")
            (d / b / "commands.txt").write_text(f"exit 0: stage\nexit {101 if code else 0}: {self.cmds.get(b, self.CMD)}\n")
            logs.append(f"{b}/tests.txt")
            cmds.append(f"{b}/commands.txt")
        plat = {"label": PLATS["linux"]["label"], "logs": logs, "commands_logs": cmds, "facts": []}
        if self.caps:
            plat["missing_capabilities"] = self.caps
        cfg = {"case_index": str(d / "case-index.json"), "required_inventory": str(d / "required-inventory.json"),
               "sources_root": str(d / "src"), "summary_out": str(d / "summary.json"), "artifacts_root": str(d),
               "build_commit": None, "platforms": {"linux": plat}, "extra_rows": {}, "records": {}}
        if self.key:
            cfg[m08.NAMED_FAILURES_KEY] = True
        (d / "runs.json").write_text(json.dumps(cfg))
        out, err = io.StringIO(), io.StringIO()
        hooks = (ev.load_platforms, ev.command_failures, ev.row_for)
        with redirect_stdout(out), redirect_stderr(err):
            ev.main(["--config", str(d / "runs.json")])
        self.assertEqual(hooks, (ev.load_platforms, ev.command_failures, ev.row_for), "the wrappers outlive the run")
        summary = json.loads((d / "summary.json").read_text())
        return {gid: summary["groups"][gid]["rows"][0] for gid in self.sections}

    def test_a_named_failure_counts_only_against_its_rows(self):
        rows = self.run_gen()
        self.assertEqual(rows["G1"]["status"], "in_progress")
        self.assertEqual(rows["G1"]["failed_commands"], [self.CMD])
        self.assertEqual(rows["G2"]["status"], "verified", rows["G2"])
        self.assertNotIn("failed_commands", rows["G2"])
        self.assertIn("t_a::x", rows["G2"]["failed_commands_not_counted"][self.CMD])

    def test_without_the_key_a_failure_stays_platform_wide(self):
        self.key = False
        rows = self.run_gen()
        self.assertEqual(rows["G2"]["status"], "in_progress")
        self.assertEqual(rows["G2"]["failed_commands"], [self.CMD])

    def test_an_unnamed_failure_stays_platform_wide(self):
        for batch in (("t_a", {"x": "ok"}, 139, None),      # a crash after its tests
                      ("t_a", {"x": "FAILED"}, 101, 2)):    # libtest counts a failure it does not name
            with self.subTest(batch=batch):
                self.batches["b1"] = batch
                rows = self.run_gen()
                self.assertEqual(rows["G2"]["status"], "in_progress", rows["G2"])
                self.assertEqual(rows["G2"]["failed_commands"], [self.CMD])
                self.assertNotIn("failed_commands_not_counted", rows["G2"])

    def test_a_missing_test_is_still_missing(self):
        self.listed["t_b"] = ["y", "z"]
        self.sections["G2"] = {"t_b": ["y", "z"]}
        self.caps = {"t_b::z": "the fixture host"}
        rows = self.run_gen()
        self.assertEqual(rows["G2"]["status"], "blocked", rows["G2"])
        self.assertEqual(rows["G2"]["not_run_on_this_platform"], ["t_b::z"])
        self.caps = None
        rows = self.run_gen()
        self.assertEqual(rows["G2"]["status"], "in_progress")
        self.assertEqual(rows["G2"]["incomplete_run"], ["t_b::z"])

    def test_the_key_is_refused_beside_a_by_construction_declaration(self):
        with self.assertRaises(ev.RunError):
            ev.evaluate({m08.NAMED_FAILURES_KEY: True, "failures_by_construction": {}}, {}, {})
        with self.assertRaises(ev.RunError):
            ev.evaluate({m08.NAMED_FAILURES_KEY: "yes"}, {}, {})

    def test_the_parser_reads_only_harness_output(self):
        self.assertEqual(m08.named_failures("### t\ntest a ... FAILED\ntest result: FAILED. 0 passed; 1 failed;\n### t exit=101\n"), {("t", "a")})
        self.assertIsNone(m08.named_failures("test a ... FAILED\n"), "a FAILED line outside a section")
        self.assertIsNone(m08.named_failures("### t\ntest result: ok. 1 passed; 0 failed;\n"), "no trailer")
        # ⟨W-RC1, RC-01⟩ a FAILED libtest result outside every section names no test
        self.assertIsNone(m08.named_failures("test result: FAILED. 0 passed; 1 failed\n### t1\ntest a ... FAILED\n"
                                             "test result: FAILED. 0 passed; 1 failed\n### t1 exit=101\n"),
                          "a FAILED result outside a section")

    def test_a_named_failure_no_row_requires_stays_platform_wide(self):
        # ⟨W-RC1, RC-01⟩ t_a::w is in no section on linux: removing the command would count it
        # against zero rows, so every row keeps it.
        self.batches["b1"] = ("t_a", {"x": "ok", "w": "FAILED"}, 101, None)
        rows = self.run_gen()
        for gid in ("G1", "G2"):
            self.assertEqual(rows[gid]["status"], "in_progress", rows[gid])
            self.assertEqual(rows[gid]["failed_commands"], [self.CMD])
            self.assertNotIn("failed_commands_not_counted", rows[gid])

    def test_only_a_test_runner_command_is_attributed(self):
        # ⟨W-RC1, RC-01⟩ a failed scan beside a log with a named FAILED test is not the test's
        # failure: it stays platform-wide; a `cargo test` command is a runner, `--no-run` is not.
        scan = "leak scan: saved files still naming the host, user or a home (1)"
        self.cmds["b1"] = scan
        rows = self.run_gen()
        self.assertEqual(rows["G2"]["status"], "in_progress", rows["G2"])
        self.assertEqual(rows["G2"]["failed_commands"], [scan])
        self.assertNotIn("failed_commands_not_counted", rows["G2"])
        self.assertTrue(m08._TEST_RUNNER.search("HM_DOCKER_TESTS=1 cargo test -p x --test y -- --ignored"))
        self.assertTrue(m08._TEST_RUNNER.search("every test binary natively, each under its timeout"))
        self.assertFalse(m08._TEST_RUNNER.search("cargo test --workspace --locked --no-run (native)"))
        self.assertFalse(m08._TEST_RUNNER.search("canary-prefix scan over saved output (count = 1)"))


class ClaimAuditChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="m08st")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "docs").mkdir()
        (self.root / "docs" / "l.md").write_text("# T\n\n- One claim. Two claim.\n")
        index = base_index()
        index["scenario_targets"] = {"scen": {"platforms": ["macos"], "steps": {"st": "x"}}}
        index["groups"]["S"] = {"tests": {"t_a": ["real_test"], "scen": ["st"]}}
        saved = (ca.expanded_index, ca.claims_table, dict(ca._SOURCE_NAMES))
        ca.expanded_index = lambda root=None: (m08, index)
        self.claims = [{"field": "existing_connections", "value": "graceful_dedicated_connections",
                        "platform": {"os": "macos", "arch": "aarch64"}, "record": "r.json", "record_commit": "c"}]
        ca.claims_table = lambda root=None: (self.claims, [])
        ca._SOURCE_NAMES["names"] = {"real_test"}

        def restore():
            ca.expanded_index, ca.claims_table = saved[0], saved[1]
            ca._SOURCE_NAMES.clear()
            ca._SOURCE_NAMES.update(saved[2])
        self.addCleanup(restore)

    def audit(self, entries):
        return {"docs": ["docs/l.md"], "entries": entries,
                "claims": [{"key": "existing_connections=graceful_dedicated_connections@macos-aarch64", "record_now": "r.json",
                            "record_commit_now": "c", "basis": [{"section": "S"}], "state": "open"}],
                "residuals": [], "gate_ledger": []}

    def entry(self, i, text, basis=None, state="intended", kind="behaviour"):
        return {"id": f"E{i}", "doc": "docs/l.md", "text": text, "kind": kind, "state": state,
                "basis": basis if basis is not None else [{"section": "S", "tests": ["t_a::real_test"]}]}

    def test_a_complete_audit_has_no_problem(self):
        p = ca.check(self.root, None, self.audit([self.entry(1, "One claim."), self.entry(2, "Two claim.")]))
        self.assertEqual(p, [])

    def test_an_uncovered_sentence_and_a_stale_entry_are_problems(self):
        p = ca.check(self.root, None, self.audit([self.entry(1, "One claim."), self.entry(2, "Gone claim.")]))
        self.assertTrue(any("no audit entry" in x for x in p), p)
        self.assertTrue(any("stale" in x for x in p), p)

    def test_a_basis_outside_its_section_or_the_sources_is_a_problem(self):
        bad = [self.entry(1, "One claim.", [{"section": "S", "tests": ["t_a::other_test"]}]),
               self.entry(2, "Two claim.", [{"section": "S", "tests": ["scen::nostep"]}, {"section": "NOPE"}])]
        ca._SOURCE_NAMES["names"] = {"real_test"}
        p = ca.check(self.root, None, self.audit(bad))
        self.assertTrue(any("not required by section" in x for x in p), p)
        self.assertTrue(any("no section 'NOPE'" in x for x in p), p)
        index_tests = {"t_a": "*", "scen": ["st", "nostep"]}
        ca.expanded_index = lambda root=None: (m08, dict(base_index(), scenario_targets={"scen": {"steps": {"st": ""}}},
                                                         groups={"S": {"tests": index_tests}}))
        p = ca.check(self.root, None, self.audit(bad[:1] + [self.entry(2, "Two claim.", [{"section": "S", "tests": ["scen::nostep"]}])]))
        self.assertTrue(any("no test function other_test" in x for x in p), p)
        self.assertTrue(any("not a step of the scenario" in x for x in p), p)

    def test_an_unknown_state_and_a_lock_continuity_entry_are_problems(self):
        self.claims.append({"field": "lock_continuity", "value": "x", "platform": {"os": "macos", "arch": "aarch64"},
                            "record": "r.json", "record_commit": "c"})
        p = ca.check(self.root, None, self.audit([self.entry(1, "One claim.", state="done"), self.entry(2, "Two claim.")]))
        self.assertTrue(any("state 'done'" in x for x in p), p)
        self.assertTrue(any("lock_continuity" in x and "M04-F4" in x for x in p), p)


if __name__ == "__main__":
    unittest.main(verbosity=1)
