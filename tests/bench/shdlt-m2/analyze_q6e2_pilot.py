"""Summarize Q6-E.2 credibility evidence without treating trace as performance data."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics


SAMPLES = ("warmup", "measured_0", "measured_1")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def relative_gap(first, second):
    center = statistics.median((first, second))
    return abs(first - second) / center if center else None


def classify(measured, floor):
    if any(value <= 10 * floor for value in measured):
        return "BELOW_RESOLUTION"
    spread = relative_gap(*measured)
    return "PERFORMANCE_REPORT_ONLY" if spread is None or spread > .25 else "PILOT_REPORTABLE"


def analyze(manifest):
    if manifest.get("status") != "PASS" or len(manifest.get("runs", [])) != 18:
        raise ValueError("pilot manifest incomplete")
    rows = []
    for run in manifest["runs"]:
        path = Path(run["output"]) / "results.json"
        if run["status"] != "PASS" or sha256(path) != run["result_sha256"]:
            raise ValueError("run failure or result hash drift")
        outer = json.loads(path.read_text())
        inner = outer["inner"]
        samples = inner["samples"]
        if (outer["status"] != "PASS" or inner["status"] != "PASS" or
                inner.get("shutdown_exit_code") != 0 or
                [sample["sample"] for sample in samples] != list(SAMPLES) or
                any(sample["status"] != "PASS" for sample in samples)):
            raise ValueError("run or sample did not close")
        probe = inner["clock_probe"]
        distribution = probe["empty_window_ns"]
        if len(distribution) != 4096 or probe["resolution_ns"] <= 0:
            raise ValueError("clock probe incomplete")
        floor = max(probe["resolution_ns"], percentile(distribution, .99))
        measured = [sample["workload"]["workload_elapsed_ns"] for sample in samples[1:]]
        backend = run["backend"]
        status = classify(measured, floor)
        evidence = "OFF_NO_SESSION_REQUESTED"
        if backend != "off":
            if run["trace"]:
                if any(sample.get("trace", {}).get("trace_status") != "COLLECTED"
                       for sample in samples):
                    raise ValueError("required trace is missing")
                evidence = "TRACE_CONFIRMED"
            else:
                if any(sample.get("trace") or sample["collection_status"]["physical_events"] !=
                       "NOT_COLLECTED" for sample in samples):
                    raise ValueError("counter-only source contains trace")
                family = ("dirty_wp_fast", "dirty_wp_initial") if backend == "wp" else (
                    "dirty_harvest_entries",)
                if all(sum(value for key, value in sample["session"]["dirty_counter_delta"].items()
                           if key.endswith(family)) > 0 for sample in samples):
                    evidence = "CONFIG_COUNTER_CORROBORATED"
                else:
                    evidence = "UNCONFIRMED"
            if any(sample["session"]["projection"]["target_pages"] !=
                   samples[0]["session"]["projection"]["target_pages"]
                   for sample in samples):
                raise ValueError("target bitmap differs across sessions")
        elif any(sample["session"] is not None or sample.get("trace") for sample in samples):
            raise ValueError("OFF unexpectedly opened tracking")
        rows.append({"case": run["case"], "backend": backend,
                     "trace": run["trace"], "outer_shdlt": run["outer_shdlt"],
                     "run_id": run["run_id"], "clock_resolution_ns": probe["resolution_ns"],
                     "empty_window_p50_ns": statistics.median(distribution),
                     "empty_window_p99_ns": percentile(distribution, .99),
                     "empty_window_max_ns": max(distribution), "noise_floor_ns": floor,
                     "workload_warmup_ns": samples[0]["workload"]["workload_elapsed_ns"],
                     "workload_measured_ns": measured,
                     "workload_median_ns": statistics.median(measured),
                     "relative_spread": relative_gap(*measured),
                     "credibility": status, "backend_evidence": evidence,
                     "qmp_capture_active_ns": [sample["session"]["projection"]["capture_active_elapsed_ns"]
                                               if backend != "off" else None
                                               for sample in samples],
                     "qmp_start_operation_ns": [sample["session"]["start_operation_time_ns"]
                                                if backend != "off" else None
                                                for sample in samples],
                     "qmp_stop_operation_ns": [sample["session"]["stop_operation_time_ns"]
                                               if backend != "off" else None
                                               for sample in samples],
                     "run_wall_seconds": run["end_unix"] - run["start_unix"],
                     "host_before": run["host_before"], "host_after": run["host_after"]})
    for case in ("unique-1", "unique-128", "repeat-4096"):
        for backend in ("wp", "shdlt"):
            counter = next(row for row in rows if row["case"] == case and
                           row["backend"] == backend and not row["trace"])
            traced = next(row for row in rows if row["case"] == case and
                          row["backend"] == backend and row["trace"])
            shift = relative_gap(counter["workload_median_ns"],
                                 traced["workload_median_ns"])
            counter["trace_perturbation"] = ("FLAGGED" if shift is None or shift > .25
                                              else "NOT_FLAGGED")
            counter["trace_relative_shift"] = shift
            traced["performance_role"] = "DIAGNOSTIC_ONLY"
            counter["performance_role"] = "PILOT"
        off = [row for row in rows if row["case"] == case and row["backend"] == "off"]
        if {row["outer_shdlt"] for row in off} != {"on", "off"}:
            raise ValueError("OFF capability controls missing")
        gap = relative_gap(*(row["workload_median_ns"] for row in off))
        comparable = (gap is not None and gap <= .25 and
                      all(row["credibility"] == "PILOT_REPORTABLE" for row in off))
        for row in off:
            row["off_capability_relative_gap"] = gap
            row["off_reference_status"] = "COMPARABLE_PILOT" if comparable else "NOT_COMPARABLE"
            row["performance_role"] = "REFERENCE_ONLY"
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pilot", type=Path)
    args = parser.parse_args()
    manifest_path = args.pilot / "manifest.json"
    rows = analyze(json.loads(manifest_path.read_text()))
    policy = {"schema": "m2-q6-e2-measurement-policy-v1",
              "status": "PASS", "samples_per_condition": list(SAMPLES),
              "primary_clock": "L2_CLOCK_MONOTONIC_RAW",
              "noise_floor": "max(clock_getres, empty-window p99)",
              "below_resolution": "any measured ROI <= 10 * noise floor",
              "performance_report_only": "two measured relative spread > 25%",
              "trace_perturbation": "counter-vs-trace median relative shift > 25%",
              "off_comparability": "both contexts reportable and median relative gap <= 25%",
              "trace_performance_role": "DIAGNOSTIC_ONLY",
              "off_performance_role": "REFERENCE_ONLY",
              "formal_samples": "1 warmup + 5 measured; pilot is not formal data",
              "formal_off_outer_capability": "wp-capability/shdlt=off only if comparable pilot",
              "session_order": "start; stats; GO/DONE; stop; stats; VERIFY; RESET",
              "timeout_policy": "retain existing 900s L1 boot, 900s L2 login, 1200s DONE; "
                                "environmental retry only after VM and disk are released",
              "separate_clock_domains": ["L2_CLOCK_MONOTONIC_RAW", "L1_CLOCK_MONOTONIC",
                                         "QEMU_CLOCK_REALTIME"],
              "cross_clock_subtraction": False,
              "jit_startup_evidence": "warmup vs measured and fresh-process wall history only; "
                                      "direct JIT time NOT_COLLECTED"}
    summary = {"schema": "m2-q6-e2-pilot-summary-v1", "status": "PASS",
               "manifest_sha256": sha256(manifest_path), "processes": len(rows),
               "active_sessions": 36, "off_sessions": 18, "rows": rows}
    for name, value in (("measurement-policy.json", policy),
                        ("pilot-summary.json", summary)):
        path = args.pilot / name
        if path.exists():
            raise FileExistsError(path)
        path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": "PASS", "processes": len(rows),
                      "pilot": str(args.pilot)}))


if __name__ == "__main__":
    main()
