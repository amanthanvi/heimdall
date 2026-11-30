#!/usr/bin/env python3
"""M08 A33: the update-artifact scan (m08-plan section 7.3, row "update artifacts").

Usage (from the repository root; standard library only; nothing it reads is executed):
  python3 -I tests/native/m08/a33/artifact-scan.py --archive <archive> [--archive <archive>]...
      --journey <kept dir> [--install-ps1-output <file>]... --out <new dir> [--repo <root>]

Inputs:
  --archive             a release archive (.tar.gz or .zip), read member by member in memory,
                        never unpacked to disk. Pass the candidate archives, and the previous
                        build's archive the journey updated from.
  --journey             a finished lifecycle journey kept by `journey.sh --keep <dir>` (started by
                        `run-journey.sh --keep <dir> --canaries <file>`): its installer output, the
                        account's home after the journey, the uninstall report, the run's canary
                        file and its fixture keys.
  --install-ps1-output  a file holding install.ps1's captured stdout and stderr from a PC run
                        (UTF-8 or UTF-16; repeatable).
  --repo                the checkout whose product source states the residue table (default: this one).

What it scans, and for what (a33lib.py has the needles):
  * the archives' files; the previous-binary copy the update kept; every migration backup and
    earlier store generation; every other artifact uninstall lists as remaining; the install
    scripts' captured output;
  * for this run's canaries (M03's kinds: an unrelated environment value, the provider key's
    comment; and section 7.3's: a fixture session's command and output, `heimdall run`'s
    argument vector and output, a comment in the user's own SSH configuration), in raw, UTF-16,
    hex and base64 forms; any other canary-shaped value; the bare canary prefix (data files);
    the run's fixture private keys (M03's K_ca rule: the armoured text, each body line carrying
    seed bytes, the seed and private field encoded); private-key armour in any casing, spacing
    or split over two lines, the PuTTY and PEM-encryption headers and the openssh-key-v1 magic.
    SQLite files are also read through SQLite, from a copy with their write-ahead log.
  * The canary in the user's SSH configuration may be in residue whose sensitivity the product
    states as `secret_material` (the snapshots of the user's files); anywhere else it is a hit.

It lists the residue uninstall reports, each with the sensitivity the product states and the
source line of that statement (crates/heimdall/src/uninstall_cmd.rs RESIDUE), and checks that every
migration backup and previous-binary copy on disk is listed.

Output: <out>/result.json (machine-readable) and <out>/artifact-scan.log (redacted), both mode
0600 in a new directory; on stdout a `### a33-artifact-scan` header and `test <step> ...
ok|FAILED|skipped (...)` lines. A hit names
the file and the needle's name, never a value or a key byte; the harness refuses its own output
if it holds one. Exit code: 0 when no step failed; 1 when one did; 2 on a usage error, an input it
cannot use, or the leak guard.
"""

import argparse
import hashlib
import importlib.util
import re
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
NAME = "artifact-scan"
BACKUP_NAME = re.compile(r"^state\.db\.v\d+\.backup")


def load():
    spec = importlib.util.spec_from_file_location("a33lib", HERE / "a33lib.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = load()


def kept_label(path, keep):
    try:
        return "journey:" + path.relative_to(keep).as_posix()
    except ValueError:
        return "journey:<outside the kept directory>"


def with_sidecars(files):
    out = []
    for f in files:
        out.append(f)
        for suffix in ("-wal", "-journal", "-shm"):
            side = Path(str(f) + suffix)
            if side.is_file() and side not in files:
                out.append(side)
    return out


def main(argv):
    ap = argparse.ArgumentParser(prog="artifact-scan.py", add_help=True)
    ap.add_argument("--archive", action="append", default=[])
    ap.add_argument("--journey", required=True)
    ap.add_argument("--install-ps1-output", action="append", default=[])
    ap.add_argument("--out", required=True)
    ap.add_argument("--repo", default=str(HERE.parents[3]))
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    out = Path(a.out)
    try:
        out.mkdir(mode=0o700)
    except OSError as e:
        print(f"{NAME}: --out must be a new directory ({type(e).__name__})", file=sys.stderr)
        return 2
    try:
        return run(a, out)
    except L.SetupError as e:
        print(f"{NAME}: refused: {e}", file=sys.stderr)
        L.write_private(out / "result.json", '{"harness": "artifact-scan", "exit_code": 2, "error": "setup"}\n')
        return 2
    except Exception as e:  # noqa: BLE001 - an unexpected input is exit 2, never a traceback that could quote it
        tb = e.__traceback__
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        where = f"{Path(tb.tb_frame.f_code.co_filename).name}:{tb.tb_lineno}" if tb is not None else "?"
        print(f"{NAME}: internal error {type(e).__name__} at {where}; nothing was judged", file=sys.stderr)
        if not (out / "result.json").exists():
            L.write_private(out / "result.json", '{"harness": "artifact-scan", "exit_code": 2, "error": "internal"}\n')
        return 2


def run(a, out):
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    keep = Path(a.journey).resolve()
    repo = Path(a.repo).resolve()
    kept = keep / "KEPT"
    if not kept.is_file() or L.KEEP_FORMAT not in kept.read_text(encoding="utf-8", errors="replace"):
        raise L.SetupError("--journey is not a directory kept by journey.sh --keep")
    if not a.archive:
        raise L.SetupError("at least one --archive is required")
    canary_file = keep / "needles" / "canaries.env"
    if not canary_file.is_file():
        raise L.SetupError("the journey kept no canary file: run it with --canaries")
    values, plan = L.read_canaries(canary_file)
    if not values:
        raise L.SetupError("the canary file holds no canary")
    needles = L.canary_needles(values) + [L.marker_needle()]
    keys, controls = [], []
    keydir = keep / "needles" / "keys"
    for k in sorted(keydir.glob("*.key")) if keydir.is_dir() else []:
        try:
            keys.append(L.key_needle("fixture private key " + k.stem, k.read_text(encoding="ascii")))
        except (ValueError, UnicodeDecodeError) as e:
            raise L.SetupError(f"fixture key {k.stem}: {e}") from None
        pub = k.with_suffix(".pub")
        if k.stem == "journey-k0" and pub.is_file():
            controls.append(L.public_control("the provider key's public blob", pub.read_text(encoding="ascii")))
    if not any(k.name.endswith("journey-k0") for k in keys):
        raise L.SetupError("the journey kept no fixture key journey-k0")
    needles += keys
    guard = L.Guard(needles + controls, roots=[keep, repo, Path(a.out).resolve()] + [Path(p).resolve() for p in a.archive + a.install_ps1_output])
    facts = L.read_facts(keep / "facts.txt")
    steps = L.Steps()
    log = [f"{NAME}: started {started}"]
    result = {"harness": NAME, "format": 1, "started_at": started, "inputs": {}, "needles": {}, "categories": {},
              "residue": [], "unlisted_residue": [], "expected_hits": [], "controls": []}
    result["needles"] = {
        "canaries": [{"name": n.name, "class": n.cls, "planted_in": n.note, "forms": len(n.forms)} for n in needles if n.kind == "canary"],
        "marker": "the bare canary prefix (data files only; the product's redactor carries it as a constant)",
        "keys": [{"name": n.name, "type": n.note, "forms": len(n.forms)} for n in keys],
        "generic": ["any other canary-shaped value (verify_artifact.py's shape)",
                    "private-key armour (normalized, also split over two lines), PuTTY and PEM-encryption headers",
                    "the openssh-key-v1 magic, raw and base64 at any alignment",
                    "executables: verify_artifact.py's private key block rule only"],
        "plan": plan,
    }
    cats = {}

    def cat(name):
        if name not in cats:
            cats[name] = L.FileScan(needles, guard.label_ok)
        return cats[name]

    # 1. The archives.
    exe_digests = {}
    result["inputs"]["archives"] = []
    for p in a.archive:
        path = Path(p)
        if not path.is_file():
            raise L.SetupError("an --archive is not a file")
        digest = L.sha256_file(path)
        members = L.archive_members(path)
        label_base = "archive " + path.name
        files = 0
        for member, data, kind in members:
            label = f"{label_base}: {member}"
            if data is None:
                cat("archives").links.append(guard.label_ok(label) and label or "<withheld>")
                continue
            exe, _ = cat("archives").blob(label, data)
            files += 1
            if exe:
                exe_digests[hashlib.sha256(data).hexdigest()] = label
        result["inputs"]["archives"].append({"name": path.name, "sha256": digest, "files": files})
        log.append(f"input: archive {path.name} sha256 {digest} ({files} files)")

    # 2. The journey's residue, by the uninstall report.
    residue_table = L.residue_table(repo)
    sens_docs = L.sensitivity_docs(repo)
    remaining = L.uninstall_remaining(keep)
    have_report = remaining is not None
    listed_paths, residue_problems = [], []
    if not have_report:
        residue_problems.append("the kept uninstall report has no data.remaining list")
        remaining = []
    for item in remaining:
        kind = str(item.get("kind", ""))
        display = str(item.get("path_display", ""))
        sens = item.get("sensitivity")
        entry = {"kind": L.ident(kind), "path_display": display if guard.label_ok(display) else "<withheld>",
                 "sensitivity": sens, "files": 0, "hits": 0}
        table = residue_table.get(kind)
        if table:
            entry["product_description"] = table["description"]
            entry["source"] = table["source"]
            entry["table_sensitivity"] = table["sensitivity"]
            doc = sens_docs.get(table["sensitivity"])
            if doc:
                entry["sensitivity_doc"] = doc["doc"]
                entry["sensitivity_source"] = doc["source"]
            if sens != table["sensitivity"]:
                residue_problems.append(f"{entry['kind']} {entry['path_display']}: reported sensitivity {sens!r}, "
                                        f"the product's table says {table['sensitivity']!r} ({table['source']})")
        else:
            residue_problems.append(f"{entry['kind']}: not a kind of the product's residue table")
        if not sens:
            residue_problems.append(f"{entry['kind']} {entry['path_display']}: no sensitivity stated")
        path = L.display_to_keep(display, keep, facts)
        if path is None or not (path.exists() or path.is_symlink()):
            residue_problems.append(f"{entry['kind']} {entry['path_display']}: not found in the kept home")
            result["residue"].append(entry)
            continue
        listed_paths.append(path)
        if kind in ("migration_backup", "earlier_store_generation"):
            category = "migration backups"
        elif kind == "previous_binary":
            category = "previous binary"
        else:
            category = "other residue"
        fs = cat(category)
        before, before_exp = len(fs.hits), len(fs.expected)
        # The user's own configuration (the config canary) is expected only in residue the
        # product states as secret_material: the snapshots of the user's files.
        allowed = [n for n in needles if n.cls == "config"] if sens == "secret_material" else []
        for f in with_sidecars(L.walk_files(path)):
            fs.path(kept_label(f, keep), f, allowed=allowed)
            entry["files"] += 1
        for h in fs.expected[before_exp:]:
            result["expected_hits"].append(dict(h, why="config canary in residue whose stated sensitivity is secret_material"))
        entry["hits"] = len(fs.hits) - before
        result["residue"].append(entry)
        if kind == "previous_binary" and path.is_file():
            result.setdefault("previous_binaries", []).append({"label": kept_label(path, keep), "sha256": L.sha256_file(path)})

    # Backup-like files on disk that no listed item covers: still scanned, and a failure.
    def covered(p):
        return any(p == q or q in p.parents for q in listed_paths)

    roots = [keep / "home" / ".local" / "state" / "heimdall", keep / "heimdall-home"]
    candidates = []
    for r in roots:
        if r.is_dir():
            for f in L.walk_files(r):
                if BACKUP_NAME.match(f.name) or "backups" in f.relative_to(r).parts[:-1]:
                    candidates.append(f)
    for bindir in (keep / "home" / ".local" / "bin", keep / "heimdall-home" / "bin"):
        if bindir.is_dir():
            candidates += [f for f in bindir.iterdir() if f.name.startswith("heimdall.previous")]
    for f in sorted(set(candidates)):
        if covered(f):
            continue
        label = kept_label(f, keep)
        result["unlisted_residue"].append(guard.label_ok(label) and label or "<withheld>")
        category = "previous binary" if f.name.startswith("heimdall.previous") else (
            "migration backups" if BACKUP_NAME.match(f.name) else "other residue")
        for g in with_sidecars(L.walk_files(f)):
            cat(category).path(kept_label(g, keep), g)
        if category == "previous binary" and f.is_file():
            result.setdefault("previous_binaries", []).append({"label": label, "sha256": L.sha256_file(f)})

    # 3. The install scripts' captured output.
    inst = keep / "installer"
    sh_outputs = sorted(inst.glob("*.out")) if inst.is_dir() else []
    for f in sh_outputs:
        cat("install.sh output").path(kept_label(f, keep), f)
    for p in a.install_ps1_output:
        f = Path(p)
        if not f.is_file():
            raise L.SetupError("an --install-ps1-output is not a file")
        cat("install.ps1 output").path("install.ps1 output: " + f.name, f)
    result["inputs"]["journey"] = {"kept": L.KEEP_FORMAT, "facts": {k: facts[k] for k in sorted(facts)
                                                                    if k in ("journey", "build", "archives", "old_archive_sha256",
                                                                             "new_archive_sha256", "old_exe_sha256", "new_exe_sha256",
                                                                             "kept_at")},
                                   "install_sh_outputs": len(sh_outputs)}
    result["inputs"]["install_ps1_outputs"] = len(a.install_ps1_output)

    # 4. Controls: the scan reads real content (M03's public-blob control).
    control_hits = []
    state_files = [f for path in listed_paths for f in with_sidecars(L.walk_files(path))
                   if f.is_file() and not f.is_symlink()]
    for c in controls:
        found = 0
        for f in state_files:
            try:
                data = f.read_bytes()
            except OSError:
                continue
            hit = L.control_found(data, c)
            if not hit and L.is_sqlite(data):
                try:
                    hit = any(L.control_found(v, c) for _t, _c, v in L.sqlite_cells(f))
                except (L.sqlite3.DatabaseError, OSError):
                    hit = False  # a damaged copy is a failed control, not a crash
            found += bool(hit)
        control_hits.append({"control": c.name, "found_in": found})
    result["controls"] = control_hits
    config_expected = "config_comment" in values
    config_found = any(h["needle"] == "config_comment" for h in result["expected_hits"])

    # 5. Steps.
    def summary(category):
        fs = cats.get(category)
        if fs is None:
            return None
        return {"files_read": fs.read, "bytes": fs.bytes, "hits": fs.hits, "not_scanned": fs.not_scanned,
                "links_not_followed": len(fs.links)}

    for category in ("archives", "previous binary", "migration backups", "other residue", "install.sh output",
                     "install.ps1 output"):
        s = summary(category)
        if s is not None:
            result["categories"][category] = s

    not_scanned = [n for fs in cats.values() for n in fs.not_scanned]
    complete_why = []
    if not_scanned:
        complete_why.append(f"{len(not_scanned)} file(s) could not be read (incomplete coverage)")
    if not sh_outputs:
        complete_why.append("the journey kept no install.sh output")
    if not have_report:
        complete_why.append("the journey kept no uninstall report with a remaining list")
    steps.add("a33_scan_inputs_complete", not complete_why, "; ".join(complete_why))

    def hits_step(step, category, need_files, absent_why):
        fs = cats.get(category)
        if fs is None or fs.read == 0:
            if need_files:
                steps.add(step, False, absent_why)
            else:
                steps.add(step, None, absent_why)
            return
        names = sorted({h["needle"] for h in fs.hits})
        steps.add(step, not fs.hits, f"{len(fs.hits)} hit(s): " + ", ".join(names) if fs.hits else "")

    hits_step("a33_archives_hold_no_canary_or_private_key", "archives", True, "no archive file was read")
    hits_step("a33_previous_binary_holds_no_canary_or_private_key", "previous binary", True,
              "no previous-binary copy to scan (the journey must update from an older archive)")
    prev = result.get("previous_binaries", [])
    known = set(exe_digests) | {facts.get("old_exe_sha256", "")} - {""}
    if not prev:
        steps.add("a33_previous_binary_is_an_archive_executable", False, "no previous-binary copy")
    else:
        bad = [p["label"] for p in prev if p["sha256"] not in known]
        steps.add("a33_previous_binary_is_an_archive_executable", not bad,
                  "not byte-identical to a scanned archive's executable or the journey's older executable: " + ", ".join(bad))
    hits_step("a33_migration_backups_hold_no_canary_or_private_key", "migration backups", True,
              "no migration backup to scan (the journey must cross a state schema change)")
    hits_step("a33_other_residue_matches_its_stated_sensitivity", "other residue", True, "no other residue was listed")
    hits_step("a33_install_sh_output_holds_no_canary_or_private_key", "install.sh output", True,
              "no install.sh output was kept")
    hits_step("a33_install_ps1_output_holds_no_canary_or_private_key", "install.ps1 output", False,
              "no install.ps1 output was given (an input file from a PC run)")
    listed_why = list(residue_problems)
    if result["unlisted_residue"]:
        listed_why.append(f"{len(result['unlisted_residue'])} backup or previous-binary file(s) on disk not listed by uninstall")
    if not any(e["kind"] in ("migration_backup", "earlier_store_generation") for e in result["residue"]):
        listed_why.append("uninstall lists no migration backup")
    steps.add("a33_backups_listed_as_residue_with_their_sensitivity", not listed_why, "; ".join(listed_why))
    control_why = []
    if not controls:
        control_why.append("no public-key control (the journey kept no journey-k0.pub)")
    for c in control_hits:
        if c["found_in"] == 0:
            control_why.append(f"{c['control']} was not found in any listed residue (the scan may not read the store)")
    if config_expected and not config_found:
        control_why.append("the user-configuration canary was not found in any secret_material residue "
                           "(the snapshot of the user's SSH configuration)")
    steps.add("a33_scan_controls", not control_why, "; ".join(control_why))

    # 6. The log.
    for category, s in result["categories"].items():
        log.append(f"category {category}: {s['files_read']} file(s), {s['bytes']} bytes, {len(s['hits'])} hit(s), "
                   f"{len(s['not_scanned'])} not read, {s['links_not_followed']} link(s) not followed")
        for h in s["hits"]:
            log.append(f"  hit: {h['file']}: {h['needle']} ({h['form']}, offset {h['offset']})")
        for n in s["not_scanned"]:
            log.append(f"  not read: {n['file']}: {n['why']}")
    log.append("residue (as uninstall lists it; sensitivity as the product states it):")
    for e in result["residue"]:
        log.append(f"  {e['kind']} {e['path_display']}: sensitivity {e.get('sensitivity')}; "
                   f"\"{e.get('product_description', '?')}\" ({e.get('source', 'no source')}; "
                   f"class: {e.get('sensitivity_doc', '?')} {e.get('sensitivity_source', '')}); "
                   f"{e['files']} file(s), {e['hits']} hit(s)")
    for u in result["unlisted_residue"]:
        log.append(f"  NOT LISTED: {u}")
    for p in residue_problems:
        log.append(f"  problem: {p}")
    for h in result["expected_hits"]:
        log.append(f"expected (stated sensitivity): {h['file']}: {h['needle']} ({h['form']})")
    for c in control_hits:
        log.append(f"control: {c['control']}: found in {c['found_in']} file(s)")
    result["steps"] = steps.items
    result["exit_code"] = 1 if steps.failed() else 0
    result["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stdout = ["### a33-artifact-scan"] + steps.lines() + [f"{NAME}: {'FAIL' if steps.failed() else 'PASS'}"]
    log += stdout
    return L.finish(out, NAME, result, log, stdout, guard)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
