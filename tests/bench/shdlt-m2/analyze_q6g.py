"""Read-only Q6-G audit of the frozen Linux/QMP experiment (no VM launch)."""

import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re
import statistics

import q6d_contract as contract
import run_q6f_formal as formal


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    return json.loads(Path(path).read_text())


def stats(values):
    if not values:
        return None
    median = statistics.median(values)
    q1, _, q3 = statistics.quantiles(values, method="inclusive") if len(values) > 1 else [median] * 3
    return dict(n=len(values), median=median, min=min(values), max=max(values),
                mad=statistics.median(abs(value - median) for value in values),
                q1=q1, q3=q3, iqr=q3 - q1)


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def pair_metrics(wp, shdlt, eligible):
    # Raw arithmetic is retained for reproducibility, never promoted by the report.
    return {"raw_runtime_gain_ns": wp - shdlt,
            "runtime_gain_ns": wp - shdlt if eligible else None,
            "runtime_speedup": ratio(wp, shdlt) if eligible else None,
            "performance_status": "REPORTABLE" if eligible else "PERFORMANCE_REPORT_ONLY"}


def check_schedule(runs, names):
    expected = formal.schedule(names)
    require(len(runs) == len(expected), "series count differs")
    require(len({r["run_id"] for r in runs}) == len(runs), "duplicate run ID")
    for index, (run, item) in enumerate(zip(runs, expected)):
        require(all(run[k] == item[k] for k in ("block", "case", "backend", "trace")),
                "launch order, case, backend or trace differs")
        require(run["exit_code"] == 0 and run["end_unix"] > run["start_unix"], "failed series")
        if index:
            require(runs[index - 1]["end_unix"] <= run["start_unix"], "overlapping processes")


def normalized_command(command, run_id, directory, outer):
    result = [x.replace(run_id, "RUN_ID").replace(str(directory), "OUTPUT") for x in command]
    if outer:
        cpu = result.index("-cpu") + 1
        require("shdlt=" in result[cpu], "missing outer capability")
        result[cpu] = re.sub(r"shdlt=(on|off)", "shdlt=BACKEND_CAPABILITY", result[cpu])
    return result


def audit_serial(raw, inner, selection, oracle):
    mapping = contract.parse_ready(raw, selection["operations"])
    require(mapping == inner["mapping"], "raw mapping differs")
    done = list(contract.DONE.finditer(raw))
    require(len(done) == 6, "raw DONE count differs")
    require(raw.count(b"Q6C_VERIFY_END status=PASS") == 6, "raw VERIFY count differs")
    require(raw.count(b"Q6C_RESET_READY") == 5, "RESET count differs")
    require(b"Q6C_ERROR" not in raw and b"Power down" in raw, "payload failure or missing shutdown")
    for index, (match, sample) in enumerate(zip(done, inner["samples"])):
        require(sample["sample"] == formal.SAMPLES[index], "sample order differs")
        require(contract.parse_done(match[0], selection["operations"]) == sample["workload"],
                "raw workload counter differs")
        end = done[index + 1].start() if index + 1 < len(done) else len(raw)
        expected = [value if value is not None else 0 for value in
                    oracle["expected_final_value_by_run"][sample["sample"]]]
        contract.parse_verify(raw[match.end():end], expected)


def audit_qmp(raw, inner):
    pending, replies, off_absence = {}, [], 0
    for line in raw.splitlines():
        row = json.loads(line)
        if "send" in row:
            request = row["send"]
            require(request["id"] not in pending, "duplicate QMP ID")
            pending[request["id"]] = request
        if "receive" in row and "id" in row["receive"]:
            reply = row["receive"]
            request = pending.pop(reply["id"])
            if "error" in reply:
                require(inner["backend_requested"] == "off" and
                        request["execute"] == "x-query-dirty-log-session" and
                        reply["error"] == {"class": "GenericError", "desc": "no dirty-log session"},
                        "unexpected QMP error")
                off_absence += 1
                continue
            replies.append((request["execute"], reply["return"]))
    require(not pending, "QMP replies incomplete")
    require(("query-kvm", {"enabled": True, "present": True}) in replies, "KVM not enabled")
    if inner["backend_requested"] == "off":
        require(off_absence == 6, "OFF must prove session absence six times")
        require(not any("dirty-log-session" in name for name, _ in replies), "OFF session activity")
    else:
        for sample in inner["samples"]:
            session = sample["session"]
            for key in ("start", "stop"):
                require(any(value == session[key] for _, value in replies), "session missing in QMP raw")


def analyze(output):
    require(not output.exists(), "output exists; refusing overwrite")
    build = formal.BUILD
    source = build / "q6-f-formal/20261102-v1"
    hashes = {}

    def check(path, expected=None):
        path = Path(path)
        actual = hashes.setdefault(str(path), formal.sha256(path)) if str(path) not in hashes else hashes[str(path)]
        require(expected is None or actual == expected, f"SHA drift: {path}")
        return actual

    manifest = load(source / "manifest.json")
    result = load(source / "results.json")
    eligibility = load(source / "pair-eligibility.json")
    require(manifest["status"] == result["status"] == "PASS", "formal campaign not PASS")
    for path, sha in manifest["input_sha256"].items():
        check(path, sha)
    for name in ("manifest.json", "results.json", "pair-eligibility.json"):
        check(source / name)
    check(source / "pair-eligibility.json", manifest["pair_eligibility_sha256"])
    frozen = formal.load_inputs()
    names = [c["name"] for c in frozen["cases"]]
    check_schedule(manifest["runs"], names)
    inputs, oracles, workloads = {}, {}, []
    for case in frozen["cases"]:
        directory = build / "q6-b-inputs" / case["name"]
        for name, sha in case["files"].items():
            check(directory / name, sha)
        selection, oracle = load(directory / "input.json"), load(directory / "oracle.json")
        inputs[case["name"]], oracles[case["name"]] = selection, oracle
        workloads.append({**case, "selection": selection,
                          "actual_page_switches": oracle["actual_page_switches"],
                          "actual_run_lengths": oracle["actual_run_lengths"],
                          "actual_run_mean": oracle["burst_x_actual_mean"],
                          "burst": load(directory / "burst.json") if (directory / "burst.json").exists() else None})

    gate = load(build / "q6-e1-9p-20261102-final-audit/results.json")
    require(gate["status"] == "PASS" and gate["counts"]["runs"] == 36, "gate incomplete")
    gate_results = {}
    for path, sha in gate["source_manifests"].items():
        check(path, sha)
        for run in load(path).get("runs", []):
            if run.get("status") == "PASS":
                p = Path(run["output"]) / "results.json"
                gate_results[check(p, run["results_sha256"])] = str(p)
    for row in gate["rows"]:
        require(row["result_sha256"] in gate_results, "gate row missing raw result")
    pilot = load(formal.PILOT / "manifest.json")
    require(pilot["status"] == "PASS" and len(pilot["runs"]) == 18, "pilot incomplete")
    for run in pilot["runs"]:
        require(run["status"] == "PASS", "pilot run failed")
        check(Path(run["output"]) / "results.json", run["result_sha256"])

    series, samples = {}, []
    outer_contract, inner_contract, inner_binaries = None, None, None
    previous_disk = manifest["disk_sha256_initial"]
    for run in manifest["runs"]:
        directory = Path(run["output"])
        check(directory / "results.json", run["result_sha256"])
        checked = formal.validate_result(run, run["case"])
        require(checked == run["analysis"], "formal classification changed")
        outer = load(directory / "results.json")
        inner = outer["inner"]
        require(outer["disk_sha256_before"] == previous_disk, "disk chain discontinuity")
        previous_disk = run["disk_sha256_after"]
        for path, sha in outer["input_sha256"].items():
            check(path, sha)
        require(load(directory / "inner/results.json") == inner, "inner/outer snapshot differs")
        for name in ("results.json", "serial.log", "qmp.jsonl", "qemu.log"):
            check(directory / "inner" / name)
        selection, oracle = inputs[run["case"]], oracles[run["case"]]
        require(run["sequence_sha256"] == selection["sequence_sha256"] and
                run["operations"] == selection["operations"] and
                run["workload_seed"] == selection["workload_seed"], "run input mismatch")
        for path, sha in inner["input_sha256"].items():
            filename = Path(path).name
            if filename in ("input.json", "oracle.json", "page_ids.bin"):
                check(build / "q6-b-inputs" / run["case"] / filename, sha)
            elif filename in ("q6d-l2-payload", "q6d-clock-probe"):
                check(build / "q6-d-contract" / filename, sha)
            else:
                check(Path("/mnt/files/nfs") / path.lstrip("/"), sha)
        stable = {Path(k).name: v for k, v in inner["input_sha256"].items()
                  if Path(k).name not in ("input.json", "oracle.json", "page_ids.bin")}
        require(inner_binaries is None or inner_binaries == stable, "inner binary drift")
        inner_binaries = stable
        expected_capability = "on" if run["backend"] == "shdlt" else "off"
        require(outer["outer_shdlt"] == expected_capability and
                f"shdlt={expected_capability}" in outer["outer_command"][outer["outer_command"].index("-cpu") + 1],
                "wrong outer capability")
        oc = normalized_command(outer["outer_command"], run["run_id"], directory, True)
        ic = normalized_command(inner["qemu_command"], run["run_id"], directory, False)
        require(outer_contract is None or outer_contract == oc, "outer config drift")
        require(inner_contract is None or inner_contract == ic, "inner config drift")
        outer_contract, inner_contract = oc, ic
        audit_serial((directory / "inner/serial.log").read_bytes(), inner, selection, oracle)
        audit_qmp((directory / "inner/qmp.jsonl").read_text(), inner)
        require("riscv_clocksource" in inner["l2_clocksource_output"], "clocksource missing")
        boot_ids = set(re.findall(r"bootid=([a-f0-9-]+)", inner["l2_clocksource_output"]))
        require(len(boot_ids) <= 1, "L2 boot identity changed")
        rows = []
        for index, sample in enumerate(inner["samples"]):
            active, session = run["backend"] != "off", sample["session"]
            if active:
                projection = contract.validate_session(session["start"], session["stop"],
                                                       inner["mapping"], run["backend"], checked["dirty_pages"])
                require(projection == session["projection"], "bitmap projection differs")
                delta = contract.counter_deltas(session["stats_before_go"]["dirty"], session["stats_after_stop"]["dirty"])
                require(delta == session["dirty_counter_delta"], "counter arithmetic differs")
                require(session["start"]["id"] == index + 1, "session sequence differs")
            row = dict(case=run["case"], block=run["block"], backend=run["backend"],
                       run_id=run["run_id"], sample=sample["sample"], repetition=index - 1,
                       warmup=index == 0, operations=selection["operations"],
                       distinct_dirty_pages=selection["distinct_dirty_pages"],
                       sequence_sha256=selection["sequence_sha256"],
                       workload_seed=selection["workload_seed"],
                       value_prefix=selection["value_prefix_by_run"][sample["sample"]],
                       value_bias=selection["value_bias"],
                       workload_ns=sample["workload"]["workload_elapsed_ns"],
                       session_ns=session["projection"]["capture_active_elapsed_ns"] if active else None,
                       start_ns=session["start_operation_time_ns"] if active else None,
                       stop_ns=session["stop_operation_time_ns"] if active else None,
                       session_id=session["start"]["id"] if active else None,
                       target_pages=session["projection"]["target_pages"] if active else None,
                       background_gap_pfns=session["projection"]["background_gap_pfns"] if active else None,
                       vm_vcpu_counter_delta=session["dirty_counter_delta"] if active else None,
                       backend_effective_original=sample["backend_effective"],
                       backend_evidence=checked["backend_evidence"],
                       credibility=checked["credibility"],
                       host_boot_id=run["host_before"]["boot_id"], outer_process_id=outer["outer_pid"],
                       l2_boot_id=next(iter(boot_ids), None), payload_process_id=None,
                       mapping=inner["mapping"], clock_domains=inner["clock_domains"],
                       target_fault_count=None, target_log_count=None, trace_lost_events=None,
                       harvest_ns=None, rearm_ns=None, pause_ns=None, epoch_ns=None,
                       collection_status={**sample["collection_status"],
                                          "payload_process_id": "NOT_COLLECTED",
                                          "target_events": "NOT_COLLECTED", "trace_lost_events": "NOT_COLLECTED",
                                          "pause_ns": "NOT_APPLICABLE", "epoch_ns": "NOT_APPLICABLE"})
            rows.append(row)
            samples.append(row)
        series[(run["block"], run["case"], run["backend"])] = (run, rows)
    require(previous_disk == manifest["disk_sha256_final"], "final disk chain differs")

    pairs = []
    for block in ("E0", "E1"):
        for case in names:
            wr, ws = series[(block, case, "wp")]
            sr, ss = series[(block, case, "shdlt")]
            eligible = all(r["analysis"]["credibility"] == "PILOT_REPORTABLE" for r in (wr, sr))
            for rep, (w, s) in enumerate(zip(ws[1:], ss[1:])):
                require(all(w[k] == s[k] for k in ("sequence_sha256", "workload_seed", "operations",
                                                  "value_prefix", "value_bias", "target_pages")), "pair contract differs")
                pairs.append(dict(block=block, case=case, repetition=rep, wp_run_id=wr["run_id"],
                                  shdlt_run_id=sr["run_id"], wp_workload_ns=w["workload_ns"],
                                  shdlt_workload_ns=s["workload_ns"], eligible=eligible,
                                  **pair_metrics(w["workload_ns"], s["workload_ns"], eligible)))
    require(len(pairs) == 170 and sum(p["eligible"] for p in pairs) == eligibility["reportable_pairs"],
            "pair cardinality/eligibility differs")
    for old, new in zip(eligibility["pairs"], pairs):
        require(all(old[k] == new["eligible" if k == "eligible_for_performance_pair" else k]
                    for k in old), "frozen pair data differs")

    summaries = []
    for case in names:
        for block in ("E0", "E1", "COMBINED", "OFF"):
            for backend in (("off",) if block == "OFF" else ("wp", "shdlt")):
                selected = [r for r in samples if r["case"] == case and r["backend"] == backend
                            and not r["warmup"] and (block == "COMBINED" or r["block"] == block)]
                summaries.append(dict(case=case, block=block, backend=backend,
                                      statistics_scope="DESCRIPTIVE_RAW_ONLY",
                                      **{key: stats([r[key] for r in selected if r[key] is not None])
                                         for key in ("workload_ns", "session_ns", "start_ns", "stop_ns")}))
    reference = []
    for row in (r for r in samples if not r["warmup"] and r["backend"] != "off"):
        off = series[("OFF", row["case"], "off")][1][row["repetition"] + 1]
        compatible = eligibility["off_capability_comparability"][row["case"]] == "COMPARABLE_PILOT"
        eligible = compatible and row["credibility"] == off["credibility"] == "PILOT_REPORTABLE"
        reference.append({"case": row["case"], "block": row["block"], "backend": row["backend"],
                          "repetition": row["repetition"], "off_run_id": off["run_id"],
                          "role": "REFERENCE_ONLY", "capability_compatibility": eligibility["off_capability_comparability"][row["case"]],
                          "eligible": eligible, "workload_delta_ns": row["workload_ns"] - off["workload_ns"] if eligible else None,
                          "relative_overhead": ratio(row["workload_ns"], off["workload_ns"]) - 1 if eligible and off["workload_ns"] else None})
    output.mkdir(parents=True)
    for name, data in {"inputs.json": {"schema": "m2-q6-g-inputs-v1", "input_sha256": hashes,
                                      "outer_execution_contract": outer_contract, "inner_execution_contract": inner_contract,
                                      "gate": gate["counts"], "formal_manifest": str(source / "manifest.json")},
                       "workload-manifest.json": workloads, "samples.json": samples,
                       "paired-samples.json": pairs, "reference-samples.json": reference,
                       "summary.json": {"groups": summaries, "credibility_counts": dict(Counter(r["analysis"]["credibility"] for r in manifest["runs"])),
                                        "pair_performance": {"eligible": sum(p["eligible"] for p in pairs),
                                                             "runtime_gain_ns": stats([p["runtime_gain_ns"] for p in pairs if p["eligible"]]),
                                                             "runtime_speedup": stats([p["runtime_speedup"] for p in pairs if p["eligible"]])}},
                       "analysis-results.json": {"status": "PASS_WITH_PERFORMANCE_LIMITS", "series": 85,
                                                 "raw_samples": len(samples), "active_measured": 340,
                                                 "reference_measured": 85, "logical_pairs": len(pairs),
                                                 "eligible_performance_pairs": sum(p["eligible"] for p in pairs),
                                                 "gate_result_hashes_checked": len(gate["rows"]),
                                                 "pilot_results_checked": len(pilot["runs"]),
                                                 "new_vm_runs": 0}}.items():
        formal.atomic_json(output / name, data)
    with (output / "paired-samples.csv").open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(pairs[0]))
        writer.writeheader()
        writer.writerows(pairs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    analyze(args.output)
