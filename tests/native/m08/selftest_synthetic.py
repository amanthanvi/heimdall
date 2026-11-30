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
    windows; a missing index or group is an error;
  * the index checks refuse a linked record outside tests/evidence/m08-*.json and an account
    outside developer, fresh-account and clean-machine;
  * a linked row: not_started while its record does not exist, in_progress while the record is at
    another build, the record's own status at this build, never more;
  * a full run: every exit-record row is labelled `<platform> · <section>` (one per section and
    platform), the case records keep plain labels, every row of a platform carries its runs.json
    account, and the exit record carries the claim audit and the gate ledger and stays below
    verified while an audit row is not mapped;
  * the claim audit's checks: a sentence without an entry, a stale entry, a basis test that its
    section does not require or that no source defines, a step that is not its scenario's, an
    unknown state, and any lock_continuity claims-table entry (M04-F4) are problems.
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

    def test_a_missing_index_or_group_is_an_error(self):
        with self.assertRaises(m08.ReuseError):
            self.expand({"reuse": [{"index": "absent.json", "group": "E1"}]})
        with self.assertRaises(m08.ReuseError):
            self.expand({"reuse": [{"index": "e.json", "group": "NOPE"}]})
        with self.assertRaises(m08.ReuseError):
            self.expand({"reuse": [{"index": "e.json"}]})


class IndexChecks(unittest.TestCase):
    def test_linked_records_and_accounts_are_checked(self):
        idx = base_index()
        idx["groups"]["G"] = {"linked_records": [{"platform": "p", "record": "tests/evidence/m07-x.json"},
                                                 {"platform": "q", "record": "tests/evidence/m08-ok.json", "account": "root"},
                                                 {"record": "tests/evidence/m08-ok.json"}],
                              "blocked_rows": [{"platform": "r", "status": "blocked", "blocked_on": "B2", "account": "admin"}]}
        problems = m08.m08_index_problems(idx)
        self.assertEqual(len(problems), 4, problems)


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
                       "summary": "synthetic g1", "limitations": []},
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
        self.assertTrue(all(m08.LABEL_SEP not in r["platform"] for r in recs["m08-g1.json"]["observed_result"]["rows"]))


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
