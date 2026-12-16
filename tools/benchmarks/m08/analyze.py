#!/usr/bin/env python3
"""Judge benchmark and soak runs against ADR-0014 section 6 (m08-plan U5).

Usage: python3 -I tools/benchmarks/m08/analyze.py <run directory>      (holds S/ and L/)
       python3 -I tools/benchmarks/m08/analyze.py --benchmark <run directory>
           [--prepare-stage <staged archive directory>]
       python3 -I tools/benchmarks/m08/analyze.py --self-test
Exit code: 0 when no check failed; 1 when one did; 2 on a usage error.

Windows scale with the run's length D, so a rehearsal exercises the same arithmetic as the
72-hour run: "early" is D/12 to D/6 (hours 6 to 12 of 72), "final" is the last D/12 (the
last 6 hours), and the slope is fitted from D/6 to the end. **A result on a run shorter
than 72 hours is a rehearsal of the harness, never an A34 result**, and the report says so.

Checks (the section 6.2 items this harness version can see):
  2  memory, lane S: median(final) <= median(early) * 1.10 + 4 MiB; slope <= 0.1 MiB/h
     (scaled: the allowed total rise over the fitted span is 6 MiB); maximum <= 150 MiB
  3  descriptors and threads, lane S: max(final) <= max(early) + 4 and + 2
  4  files: the account's file count at the end <= the count at D/3 + 8; and, by kind, the
     database, its write-ahead log and other files must have stopped growing by the final
     quarter (its maximum within 5 % and 64 KiB of the third quarter's); logs <= 17 MiB
  5  retries: no two connection attempts during an sshd outage closer than 1 s, and no
     unrequested attempts beyond 12 per outage
  1  duration and gaps: every gap between samples above 3 ticks is listed
  8  no panic line; both lanes ended DONE
Lane L restarts its runtime, so its memory series is checked per process lifetime for the
maximum only.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import statistics
import sys
import tempfile

MIB = 1024.0
REPO = Path(__file__).resolve().parents[3]

LATENCY_BUDGETS = {
    "inspect_warm": {"max_p95_ms": 100, "min_samples": 200},
    "ensure_warm": {"max_p95_ms": 250, "min_samples": 200},
    "tui_first_useful_frame": {"max_p95_ms": 750, "min_samples": 50},
    "key_to_frame": {"max_p95_ms": 100, "min_samples": 200, "slow_provider": True,
                     "measurement": "slow_store.key_to_frame_slow_store",
                     "bus_delay_ms": 50, "min_unlock_multiple": 10},
}
BENCH_BUDGETS = {
    "destinations": 100, **LATENCY_BUDGETS, "max_errors_per_latency_metric": 0,
    "idle_cpu": {"less_than_percent_of_one_core": 0.5, "min_windows": 3,
                 "min_window_seconds": 300, "min_settle_seconds": 600},
    "idle_memory": {"max_mib": 150},
    # Every adopted agent sits behind its own request-logging proxy (review M09 RC-02): the
    # primary agent.sock (hmb000..hmb099, profile bench) and slow.sock (hmbslow, profile slow).
    "idle_polling": {"max_unrequested_attempts_per_provider": 0,
                     "providers": ["sshd", "agent_proxy_agent", "agent_proxy_slow"],
                     "agent_proxies": {"agent_proxy_agent": "agent.sock", "agent_proxy_slow": "slow.sock"},
                     "positive_control": "exit 0, delta > 0 and connections_delta > 0 for every provider"},
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")


def prepare_benchmark(out, stage):
    record = read_json(stage / "BUILD-RECORD.json")
    if (record.get("schema") != "heimdall-build-record/1" or record.get("profile") != "release"
            or record.get("target") not in ("aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu")
            or not re.fullmatch("[0-9a-f]{40}", str(record.get("commit")))):
        raise ValueError("expected a Linux release build record")
    with (stage / "heimdall").open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    outputs = record.get("outputs", [])
    if not any(item.get("path") == "heimdall" and item.get("sha256") == digest for item in outputs):
        raise ValueError("staged executable digest differs from its build record")
    write_json(out / "build.json", {
        **{key: record[key] for key in ("commit", "target", "features", "tree_clean", "toolchain")},
        "binary_sha256": digest,
    })


def nonnegative(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def slow_store_proven(control):
    """Shared by the probe and the evidence writer. Never trust a slow_provider flag alone."""
    if not isinstance(control, dict):
        return False
    budget = LATENCY_BUDGETS["key_to_frame"]
    before, after = control.get("requests_before"), control.get("requests_after")
    delta = control.get("requests_delta")
    baseline, fast = control.get("baseline_ms"), control.get("baseline_samples_ms")
    count, slow = control.get("successful_unlocks"), control.get("successful_unlock_ms")
    # C6R-03 (ruling 85): the baseline and the samples are timed on one monotonic clock, named by the probe.
    return (control.get("clock") == "time.perf_counter"
            and control.get("delay_ms") == budget["bus_delay_ms"]
            and type(before) is int and type(after) is int and 0 <= before < after
            and type(delta) is int and delta == after - before
            and isinstance(fast, list) and 1 <= len(fast) <= 3 and all(nonnegative(ms) and ms > 0 for ms in fast)
            and nonnegative(baseline) and baseline == statistics.median(fast)
            and type(count) is int and isinstance(slow, list) and count == len(slow) > 0
            and all(nonnegative(ms) for ms in slow)
            and max(slow) >= budget["min_unlock_multiple"] * baseline)


def judge_benchmark(metrics):
    destinations = metrics.get("destinations")
    checks = {"destinations": "unmeasured" if destinations is None else
              "pass" if destinations == BENCH_BUDGETS["destinations"] else "fail"}
    for name, budget in LATENCY_BUDGETS.items():
        row = metrics.get(name, {})
        if budget.get("slow_provider"):
            # bench.json's fast ensures and quiet row are informational, even at the candidate.
            probe = metrics.get("slow_store")
            row = probe.get("key_to_frame_slow_store") if isinstance(probe, dict) else None
            if (not isinstance(row, dict) or row.get("slow_provider") is not True
                    or not slow_store_proven(row.get("control"))):
                checks[name] = "unmeasured"
                continue
        if not row:
            checks[name] = "unmeasured"
            continue
        p50, p95 = row.get("p50_ms"), row.get("p95_ms")
        samples, errors = row.get("samples"), row.get("errors")
        ok = (nonnegative(p50) and nonnegative(p95) and p50 <= p95 <= budget["max_p95_ms"] and type(samples) is int
              and samples >= budget["min_samples"] and type(errors) is int and errors == 0)
        checks[name] = "pass" if ok else "fail"

    idle = metrics.get("idle", {})
    windows = idle.get("windows", [])
    method = BENCH_BUDGETS["idle_cpu"]
    settle = idle.get("settle_s")
    enough = (len(windows) >= method["min_windows"] and nonnegative(settle)
              and settle >= method["min_settle_seconds"]
              and all(nonnegative(w.get("seconds")) and w["seconds"] >= method["min_window_seconds"]
                      for w in windows))
    for name, field, bound, inclusive in (
            ("idle_cpu", "cpu_percent_of_one_core", method["less_than_percent_of_one_core"], False),
            ("idle_memory", "rss_mib", BENCH_BUDGETS["idle_memory"]["max_mib"], True)):
        values = [w.get(field) for w in windows]
        if not enough or not all(nonnegative(v) for v in values):
            checks[name] = "unmeasured"
        else:
            checks[name] = "pass" if all(v < bound or (inclusive and v == bound) for v in values) else "fail"
    polls = idle.get("unrequested_polls", {})
    budget = BENCH_BUDGETS["idle_polling"]
    # Every provider the budget names, and any further one the run monitored.
    proxies = idle.get("agent_proxies") if isinstance(idle.get("agent_proxies"), dict) else {}
    providers = budget["providers"] + sorted(set(proxies) - set(budget["providers"]))
    counts = [polls.get(provider) for provider in providers]
    # The positive control (ruled 2026-12-01): one requested event per counter after the windows.
    # A counter that did not move on it may be blind, so its zero proves nothing: unmeasured. So
    # is a control that failed (exit != 0) or whose connection counter did not move, and a run
    # in which an adopted agent was not behind its proxy (review M09 RC-02).
    control = idle.get("positive_control", {})
    controls = [control.get(provider) if isinstance(control.get(provider), dict) else {} for provider in providers]
    if (not enough or not all(type(count) is int and count >= 0 for count in counts)
            or any(proxies.get(name) != sock for name, sock in budget["agent_proxies"].items())
            or not all(type(c.get(key)) is int and c[key] > 0 for c in controls for key in ("delta", "connections_delta"))
            or not all(type(c.get("exit")) is int and c["exit"] == 0 for c in controls)):
        checks["idle_polling"] = "unmeasured"
    else:
        checks["idle_polling"] = "pass" if not any(counts) else "fail"
    return checks


def benchmark_evidence(out):
    build = read_json(out / "build.json")
    host = read_json(out / "host.json")
    container_end = read_json(out / "host-end.json")
    run_path, bench_path = out / "run.json", out / "bench" / "bench.json"
    run = read_json(run_path) if run_path.is_file() else {}
    metrics = read_json(bench_path) if bench_path.is_file() else {}
    checked_binary = run.get("binary_sha256") == build["binary_sha256"]
    metrics.pop("slow_store", None)
    # Only the separate Secret Service probe can supply this row. Bind it to the same
    # staged binary and architecture and require the probe itself to have finished.
    probe = out / "slow-store"
    probe_paths = ("slow-store/run.json", "slow-store/end.json", "slow-store/slow-store.json")
    has_probe = all((out / path).is_file() for path in probe_paths)
    if checked_binary and has_probe:
        source = read_json(probe / "run.json")
        code = read_json(probe / "end.json").get("exit")
        if (type(code) is int and code == 0 and source.get("binary_sha256") == build["binary_sha256"]
                and source.get("arch") == run.get("arch") == build["target"].split("-")[0]):
            metrics["slow_store"] = read_json(probe / "slow-store.json")
    checks = judge_benchmark(metrics)
    passed = checked_binary and container_end["container_exit"] == 0 and all(v == "pass" for v in checks.values())
    limitations = ["Container benchmark only; the native platform rows and soak require separate evidence."]
    if build["target"] == "aarch64-unknown-linux-gnu":
        limitations.append("Arm64 rehearsal only. The candidate measurement requires the Linux x86-64 release archive.")
    if checks["key_to_frame"] == "unmeasured":
        limitations.append("No matching successful Secret Service probe with proven slow unlocks during key samples.")
    if checks["idle_polling"] == "unmeasured":
        limitations.append("The fixture sshd and every adopted agent's proxy did not all report idle polling counts, an adopted agent was not proxied, or a counter's positive control failed or did not move it.")
    if not checked_binary:
        limitations.append("The container did not report the recorded executable digest.")
    evidence = {
        "case_id": "A34-benchmark",
        "status": "verified" if passed else "implemented_unverified",
        "requirement_ids": ["R-QU-03"],
        "build_commit": build["commit"],
        "artifact_digest": run.get("binary_sha256"),
        "environment": {"target": build["target"], "host": host,
                        "container": {key: run.get(key) for key in ("arch", "kernel", "cpus_seen", "mem_total_kib")}},
        "provider_versions": [],
        "started_at": metrics.get("started_at") or host["host_started_at"],
        "commands_or_harness": ("tools/benchmarks/m08/run-secret-service-probe.sh --mode slow and "
                                if has_probe else "") + "tools/benchmarks/m08/run-bench.sh and analyze.py --benchmark",
        "observed_result": {
            "result": "pass" if passed else "fail", "container_exit": container_end["container_exit"],
            "budgets": BENCH_BUDGETS, "measurements": metrics, "checks": checks, "build": build,
        },
        "evidence_paths": [path for path in ("host.json", "host-end.json", "build.json",
                                            "run.json", "bench/bench.json", "host-load.ndjson", *probe_paths)
                           if (out / path).is_file()],
        "limitations": limitations,
    }
    write_json(out / "evidence.json", evidence)
    return evidence


def benchmark_main(argv):
    parser = argparse.ArgumentParser(description="Prepare or analyze a benchmark evidence record")
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--prepare-stage", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.prepare_stage:
            prepare_benchmark(args.run_dir, args.prepare_stage)
            return 0
        evidence = benchmark_evidence(args.run_dir)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"benchmark analysis: could not read or write evidence ({type(exc).__name__})", file=sys.stderr)
        return 2
    result = evidence["observed_result"]
    print(f"benchmark analysis: {result['result']} (evidence.json), key_to_frame: {result['checks']['key_to_frame']}")
    return 0 if evidence["observed_result"]["result"] == "pass" else 1


def load(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def slope_per_hour(points):
    """Least-squares slope of (seconds, value) in value per hour."""
    n = len(points)
    if n < 3:
        return 0.0
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    den = sum((p[0] - mx) ** 2 for p in points)
    return 0.0 if den == 0 else sum((p[0] - mx) * (p[1] - my) for p in points) / den * 3600


def merge_root(samples, root):
    """Fill a sample's missing `fds` from the root-side sampler: the same pid, nearest time."""
    for s in samples:
        if s.get("pid") and s.get("fds") is None:
            near = [r for r in root if r.get("pid") == s["pid"]]
            if near:
                s["fds"] = min(near, key=lambda r: abs(r["t"] - s["t"]))["fds"]
    return samples


def judge(samples, events, status, lane, tick):
    fails, notes = [], []
    if not samples:
        return ["no samples"], notes
    D = samples[-1]["t"]
    live = [s for s in samples if s.get("pid") and "rss_kib" in s]
    gaps = [(a["t"], round(b["t"] - a["t"], 1)) for a, b in zip(samples, samples[1:]) if b["t"] - a["t"] > 3 * tick]
    for at, g in gaps:
        notes.append(f"gap of {g} s after t={at}")
    if any(s.get("panic_in_log") for s in samples):
        fails.append("a panic line in a Heimdall log")
    if (status or {}).get("state") != "DONE":
        fails.append(f"the lane ended {(status or {}).get('state')}: {(status or {}).get('reason')}")
    if live:
        peak = max(s["rss_kib"] for s in live) / MIB
        notes.append(f"resident memory peak {peak:.1f} MiB over {len(live)} samples")
        if peak > 150:
            fails.append(f"resident memory peak {peak:.1f} MiB above 150 MiB")
    if lane == "S" and live:
        early = [s for s in live if D / 12 <= s["t"] <= D / 6]
        final = [s for s in live if s["t"] >= D - D / 12]
        if early and final:
            me = statistics.median(s["rss_kib"] for s in early) / MIB
            mf = statistics.median(s["rss_kib"] for s in final) / MIB
            notes.append(f"resident memory median early {me:.1f} MiB, final {mf:.1f} MiB")
            if mf > me * 1.10 + 4:
                fails.append(f"memory grew: final median {mf:.1f} MiB > early {me:.1f} * 1.10 + 4")
            span = [(s["t"], s["rss_kib"] / MIB) for s in live if s["t"] >= D / 6]
            sl = slope_per_hour(span)
            hours = max((D - D / 6) / 3600, 1e-9)
            notes.append(f"memory slope {sl:.3f} MiB/h over {hours:.2f} h")
            # 0.1 MiB/h over the 60 fitted hours of a 72-hour run is 6 MiB in total.
            if sl * hours > 6.0:
                fails.append(f"memory slope {sl:.3f} MiB/h rises more than 6 MiB over the fitted span")
            for key, allow in (("fds", 4), ("threads", 2)):
                if any(s.get(key) is None for s in early + final):
                    fails.append(f"{key} were not measured for every sample")
                    continue
                if max(s[key] for s in final) > max(s[key] for s in early) + allow:
                    fails.append(f"{key} grew: final max {max(s[key] for s in final)} > early max {max(s[key] for s in early)} + {allow}")
    # Item 4, by kind of file. A ceiling is a size that stops growing: the final quarter's
    # maximum is at most 5 % (and 64 KiB) above the third quarter's maximum.
    kinds = sorted({k for s in samples for k in (s.get("bytes") or {})})
    for k in kinds:
        series = [(s["t"], s["bytes"][k]) for s in samples if s.get("bytes")]
        q3 = [v for t, v in series if D / 2 <= t < 3 * D / 4]
        q4 = [v for t, v in series if t >= 3 * D / 4]
        if not q3 or not q4:
            continue
        first, last, peak = series[0][1], series[-1][1], max(v for _, v in series)
        rate = slope_per_hour(series) / 1024.0
        plateau = max(q4) <= max(q3) * 1.05 + 65536
        notes.append(f"{k}: {first} -> {last} bytes, peak {peak}, slope {rate:.1f} KiB/h, "
                     f"{'ceiling reached' if plateau else 'STILL GROWING in the final quarter'}")
        if k in ("db", "wal", "other") and not plateau:
            fails.append(f"{k} is still growing in the final quarter ({max(q3)} -> {max(q4)} bytes)")
        if k == "log" and peak > 17 * 1024 * 1024:
            fails.append(f"logs peaked at {peak} bytes, above two 8 MiB generations")
    third = [s for s in samples if s["t"] >= D / 3]
    if third and samples[-1]["home_files"] > third[0]["home_files"] + 8:
        fails.append(f"file count grew from {third[0]['home_files']} to {samples[-1]['home_files']}")
    for e in events:
        if e.get("event") == "sshd_outage_attempts":
            if e.get("min_gap_s") is not None and e["min_gap_s"] < 1.0 and e.get("unrequested", 0) > 0:
                fails.append(f"connection attempts {e['min_gap_s']} s apart during an sshd outage")
            if e.get("unrequested", 0) > 12:
                fails.append(f"{e['unrequested']} unrequested attempts in one sshd outage")
    return fails, notes


def soak_duration(samples, status):
    """Return the duration in seconds and whether this lane completed a full soak."""
    tick = status.get("tick_s", 60)
    planned = status.get("planned_s")
    # workload.py samples inside the tick, then sleeps even after the last sample.
    # Match its tick count so an early stop cannot inherit the planned duration.
    observed = samples[-1]["t"] + tick if samples else 0
    complete = status.get("state") == "DONE"
    if planned is not None:
        expected = max(1, planned // tick)
        complete = (complete and len(samples) >= expected
                    and status.get("totals", {}).get("ticks", len(samples)) >= expected)
    duration = planned if complete and planned is not None else observed
    return duration, complete and duration >= 72 * 3600


def analyze(run_dir, lanes="SL"):
    bad = 0
    run_path = Path(run_dir) / "run.json"
    run = read_json(run_path) if run_path.is_file() else {}
    for lane in lanes:
        d = os.path.join(run_dir, lane)
        try:
            samples, events = load(os.path.join(d, "samples.ndjson")), load(os.path.join(d, "events.ndjson"))
            if os.path.isfile(os.path.join(d, "root-samples.ndjson")):
                samples = merge_root(samples, load(os.path.join(d, "root-samples.ndjson")))
            with open(os.path.join(d, "status.json"), encoding="utf-8") as fh:
                status = json.load(fh)
        except OSError:
            print(f"lane {lane}: FAIL no output")
            bad += 1
            continue
        # The lane records its own configuration. entry.sh also records it in run.json.
        status = {**run, **status}
        fails, notes = judge(samples, events, status, lane, status.get("tick_s", 60))
        seconds, full_soak = soak_duration(samples, status)
        hours = seconds / 3600
        kind = "soak" if full_soak else "REHEARSAL (not an A34 result)"
        print(f"lane {lane}: {'FAIL' if fails else 'pass'} | {kind}, {hours:.2f} h, {len(samples)} samples | totals {json.dumps(status.get('totals'))}")
        for n in notes:
            print(f"  note: {n}")
        for f in fails:
            print(f"  FAIL: {f}")
        bad += bool(fails)
    return 1 if bad else 0


def benchmark_self_test():
    """Exercise the normal evidence writer with recorded inputs and synthetic measurements."""
    schema = read_json(REPO / "tests/evidence/record.schema.json")
    validate = runpy.run_path(str(REPO / "tests/g02/minischema.py"))["validate"]
    metrics = {"destinations": 100, "started_at": "2026-11-26T00:00:00Z"}
    for name, budget in LATENCY_BUDGETS.items():
        metrics[name] = {"p50_ms": budget["max_p95_ms"] / 2, "p95_ms": budget["max_p95_ms"],
                         "samples": budget["min_samples"], "errors": 0}
    control = {"clock": "time.perf_counter", "delay_ms": 50, "baseline_samples_ms": [55, 47, 50], "baseline_ms": 50,
               "requests_before": 8, "requests_after": 19, "requests_delta": 11,
               "successful_unlocks": 2, "successful_unlock_ms": [450, 500]}
    slow_row = {**metrics["key_to_frame"], "slow_provider": True, "control": control}
    # A miss here must have no effect on the budget. Only the probe's row counts.
    metrics["key_to_frame"]["p95_ms"] = 101
    metrics["idle"] = {"settle_s": 600, "windows": [
        {"seconds": 300, "cpu_percent_of_one_core": 0.49, "rss_mib": 150} for _ in range(3)
    ], "unrequested_polls": {"sshd": 0, "agent_proxy_agent": 0, "agent_proxy_slow": 0},
        "agent_proxies": {"agent_proxy_agent": "agent.sock", "agent_proxy_slow": "slow.sock"},
        "positive_control": {name: {"exit": 0, "delta": 1, "connections_delta": 1}
                             for name in ("sshd", "agent_proxy_agent", "agent_proxy_slow")}}
    idle_ok = json.loads(json.dumps(metrics["idle"]))
    stage_record = {"schema": "heimdall-build-record/1", "profile": "release",
                    "target": "aarch64-unknown-linux-gnu", "commit": "a" * 40,
                    "features": "--no-default-features", "tree_clean": True, "toolchain": {}}
    binary = b"synthetic benchmark artifact bytes"
    digest = hashlib.sha256(binary).hexdigest()
    stage_record["outputs"] = [{"path": "heimdall", "sha256": digest}]
    bad = 0
    with tempfile.TemporaryDirectory(prefix="hm-benchmark-evidence-") as tmp:
        out = Path(tmp)
        (out / "bench").mkdir()
        (out / "heimdall").write_bytes(binary)
        write_json(out / "BUILD-RECORD.json", stage_record)
        prepare_benchmark(out, out)
        write_json(out / "host.json", {"host_started_at": metrics["started_at"], "host_os": "fixture"})
        write_json(out / "host-end.json", {"container_exit": 0})
        write_json(out / "run.json", {"binary_sha256": digest, "arch": "aarch64"})
        bench_path = out / "bench/bench.json"
        probe = out / "slow-store"
        probe.mkdir()
        unmeasured = {"key_to_frame": "unmeasured"}
        invalid_controls = {
            "no bus requests during samples": {"requests_after": 8, "requests_delta": 0},
            "no successful unlock during samples": {"successful_unlocks": 0, "successful_unlock_ms": []},
            "unlock below ten times baseline": {"successful_unlock_ms": [450, 499.99]},
            "no baseline": {"baseline_samples_ms": [], "baseline_ms": None},
            "inconsistent baseline": {"baseline_ms": 1},
            "wrong bus delay": {"delay_ms": 500},
            "a baseline on another clock": {"clock": "date +%s%N"},
            "no clock named": {"clock": None},
        }
        cases = [
            ("budget equality and proven slow work at ten times baseline", "pass", {"key_to_frame": "pass"}),
            *((name, "fail", unmeasured) for name in invalid_controls),
            ("a slow-store latency miss", "fail", {"key_to_frame": "fail"}),
            ("probe reports no slow work", "fail", unmeasured),
            ("probe digest mismatch", "fail", unmeasured),
            ("probe failed", "fail", unmeasured),
            ("strict CPU bound and latency miss", "fail", {"idle_cpu": "fail", "ensure_warm": "fail"}),
            ("fast-work and missing polls", "fail", {"key_to_frame": "unmeasured", "idle_polling": "unmeasured"}),
            ("a blind counter is unmeasured, never a pass", "fail", {"idle_polling": "unmeasured"}),
            ("an unrequested poll fails", "fail", {"idle_polling": "fail"}),
            ("an unrequested poll on agent.sock fails", "fail", {"idle_polling": "fail"}),
            ("C3's world: agent.sock not proxied, only slow.sock monitored", "fail", {"idle_polling": "unmeasured"}),
            ("agent.sock not declared as proxied", "fail", {"idle_polling": "unmeasured"}),
            ("a positive control that exited non-zero", "fail", {"idle_polling": "unmeasured"}),
            ("a positive control with connections_delta 0", "fail", {"idle_polling": "unmeasured"}),
            ("digest mismatch", "fail", {}),
            ("container failure without metrics", "fail", {"inspect_warm": "unmeasured"}),
        ]
        for name, expected, checks in cases:
            write_json(bench_path, metrics)
            write_json(probe / "run.json", {"binary_sha256": "b" * 64 if name == "probe digest mismatch" else digest,
                                           "arch": "aarch64"})
            write_json(probe / "end.json", {"exit": 1 if name == "probe failed" else 0})
            # Keep slow_provider true even with invalid proof: the analyzer must check it.
            row = {**slow_row, "control": {**control, **invalid_controls.get(name, {})}}
            if name == "a slow-store latency miss":
                row["p95_ms"] = 100.01
            if name == "probe reports no slow work":
                row["slow_provider"] = False
            write_json(probe / "slow-store.json", {"key_to_frame_slow_store": row})
            if name == "strict CPU bound and latency miss":
                metrics["idle"]["windows"][0]["cpu_percent_of_one_core"] = 0.5
                metrics["ensure_warm"]["p95_ms"] = 250.01
                write_json(bench_path, metrics)
                metrics["idle"]["windows"][0]["cpu_percent_of_one_core"] = 0.49
                metrics["ensure_warm"]["p95_ms"] = 250
            if name == "fast-work and missing polls":
                (probe / "slow-store.json").unlink()
                metrics["idle"].pop("unrequested_polls")
                write_json(bench_path, metrics)
            if name == "a blind counter is unmeasured, never a pass":
                metrics["idle"]["positive_control"]["agent_proxy_slow"]["delta"] = 0
                write_json(bench_path, metrics)
            if name == "an unrequested poll fails":
                metrics["idle"]["unrequested_polls"]["sshd"] = 1
                write_json(bench_path, metrics)
                metrics["idle"]["unrequested_polls"]["sshd"] = 0
            if name == "an unrequested poll on agent.sock fails":
                metrics["idle"]["unrequested_polls"]["agent_proxy_agent"] = 1
                write_json(bench_path, metrics)
            if name == "C3's world: agent.sock not proxied, only slow.sock monitored":
                # bench.json as C3's collector wrote it: one proxy (slow.sock) named agent_proxy.
                c3 = {key: value for key, value in metrics["idle"].items() if key != "agent_proxies"}
                c3["unrequested_polls"] = {"sshd": 0, "agent_proxy": 0}
                c3["positive_control"] = {"sshd": {"exit": 0, "delta": 1},
                                          "agent_proxy": {"exit": 0, "delta": 2, "connections_delta": 1}}
                write_json(bench_path, {**metrics, "idle": c3})
            if name == "agent.sock not declared as proxied":
                metrics["idle"]["agent_proxies"] = {"agent_proxy_slow": "slow.sock"}
                write_json(bench_path, metrics)
            if name == "a positive control that exited non-zero":
                metrics["idle"]["positive_control"]["agent_proxy_agent"]["exit"] = 255
                write_json(bench_path, metrics)
            if name == "a positive control with connections_delta 0":
                metrics["idle"]["positive_control"]["agent_proxy_agent"]["connections_delta"] = 0
                write_json(bench_path, metrics)
            metrics["idle"] = json.loads(json.dumps(idle_ok))
            if name == "digest mismatch":
                write_json(out / "run.json", {"binary_sha256": "b" * 64, "arch": "aarch64"})
            if name == "container failure without metrics":
                write_json(out / "run.json", {"binary_sha256": digest, "arch": "aarch64"})
                write_json(out / "host-end.json", {"container_exit": 1})
                bench_path.unlink()
            benchmark_evidence(out)
            record = read_json(out / "evidence.json")
            result = record["observed_result"]
            if (validate(schema, record) or record["build_commit"] != stage_record["commit"]
                    or record["environment"]["target"] != stage_record["target"]
                    or result["budgets"] != BENCH_BUDGETS or result["result"] != expected
                    or any(result["checks"][row] != value for row, value in checks.items())):
                bad += 1
                print(f"self-test FAILED: benchmark {name}")
    return len(cases), bad


def self_test():
    def series(n, rss, fds=20, threads=4, files=50, tick=60):
        return [{"t": i * tick, "tick": i, "pid": 7, "rss_kib": rss(i), "fds": fds if isinstance(fds, int) else fds(i),
                 "threads": threads, "home_files": files if isinstance(files, int) else files(i), "panic_in_log": False}
                for i in range(n)]
    done = {"state": "DONE", "tick_s": 60}
    cases = [
        ("plateau passes", series(720, lambda i: 40000 + (i % 7) * 30), [], done, None),
        ("leak fails", series(720, lambda i: 40000 + i * 40), [], done, "memory"),
        ("descriptor leak fails", series(720, lambda i: 40000, fds=lambda i: 20 + i // 20), [], done, "fds grew"),
        ("file growth fails", series(720, lambda i: 40000, files=lambda i: 50 + i // 10), [], done, "file count grew"),
        ("tight retry loop fails", series(720, lambda i: 40000),
         [{"event": "sshd_outage_attempts", "unrequested": 40, "min_gap_s": 0.01}], done, "apart during an sshd outage"),
        ("a failed lane fails", series(720, lambda i: 40000), [], {"state": "FAILED", "reason": "x", "tick_s": 60}, "ended FAILED"),
        ("over the absolute bound fails", series(720, lambda i: 200 * 1024), [], done, "above 150 MiB"),
    ]
    bad = 0
    for name, samples, events, status, expect in cases:
        fails, _ = judge(samples, events, status, "S", 60)
        ok = (not fails) if expect is None else any(expect in f for f in fails)
        if not ok:
            bad += 1
            print(f"self-test FAILED: {name}: {fails}")
    grow = series(720, lambda i: 40000)
    for i, x in enumerate(grow):
        x["bytes"] = {"db": 100000 + i * 2000, "wal": 4000000 if i > 100 else i * 40000, "log": 50000 + i * 100}
    fails, notes = judge(grow, [], done, "S", 60)
    if not any("db is still growing" in f for f in fails) or any("wal is still growing" in f for f in fails):
        bad += 1
        print(f"self-test FAILED: per-kind growth: {fails}")
    gap = series(100, lambda i: 40000)
    for s in gap[50:]:
        s["t"] += 900
    _, notes = judge(gap, [], done, "S", 60)
    if not any("gap of" in n for n in notes):
        bad += 1
        print("self-test FAILED: a gap is not reported")
    full = series(4320, lambda i: 40000)
    planned = {**done, "planned_s": 72 * 3600}
    duration_cases = [
        ("72 hours at 60 s ticks", full, planned, True),
        ("last tick included without a plan", full, done, True),
        ("one tick short without a plan", full[:-1], done, False),
        ("one tick short of the plan", full[:-1], planned, False),
        ("last sleep interrupted", full, {**planned, "state": "RUNNING"}, False),
        ("a short plan with clock drift", full, {**done, "planned_s": 259199}, False),
    ]
    for name, samples, status, expected in duration_cases:
        if soak_duration(samples, status)[1] != expected:
            bad += 1
            print(f"self-test FAILED: soak duration: {name}")
    bench_cases, bench_bad = benchmark_self_test()
    bad += bench_bad
    print(f"analyze self-test: {len(cases) + 2 + len(duration_cases) + bench_cases} cases, {bad} failed")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--benchmark"]:
        return benchmark_main(argv[1:])
    lanes = "SL"
    if len(argv) == 3 and argv[1] == "--lanes" and argv[2] in ("SL", "S", "L"):
        lanes, argv = argv[2], argv[:1]
    if len(argv) != 1 or not os.path.isdir(argv[0]):
        print(__doc__)
        return 2
    return analyze(argv[0], lanes)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
