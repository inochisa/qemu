"""Run the frozen Q6-F Linux/QMP formal matrix, one series at a time."""

import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import pexpect
import re
import statistics
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
ROOT = Path("/mnt/files/inochi/cache/fpga/spinal/VexiiRiscv/shdlt")
BUILD = ROOT / "build/m2-q6-20261101"
QEMU = Path("/home/inochi/code/qemu/specs")
NFS_HOME = Path("/mnt/files/nfs/home/inochi")
PILOT = BUILD / "q6-e-pilot/20261102-rerun1"
SAMPLES = ("warmup", *(f"measured_{i}" for i in range(5)))
EXPECTED_BACKENDS = {"wp": "dirty_wp_fast", "shdlt": "dirty_harvest_entries"}


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, int(len(ordered) * fraction + 0.999999999) - 1)]


def classify(measured, floor):
    if len(measured) != 5 or floor <= 0:
        raise ValueError("formal credibility needs five measured values and a positive floor")
    median = statistics.median(measured)
    if any(value <= 10 * floor for value in measured):
        return "BELOW_RESOLUTION"
    if median == 0 or (max(measured) - min(measured)) / median > 0.25:
        return "PERFORMANCE_REPORT_ONLY"
    return "PILOT_REPORTABLE"


def schedule(case_names):
    if len(case_names) != 17 or len(set(case_names)) != 17:
        raise ValueError("Q6-F requires the 17 frozen inputs exactly once")
    series = []
    for block, order in (("E0", ("wp", "shdlt")),
                         ("E1", ("shdlt", "wp"))):
        for case in case_names:
            for backend in order:
                series.append({"block": block, "case": case,
                               "backend": backend, "outer_shdlt": None,
                               "trace": False})
    for case in case_names:
        series.append({"block": "OFF", "case": case, "backend": "off",
                       "outer_shdlt": "off", "trace": False})
    if len(series) != 85:
        raise AssertionError("Q6-F schedule cardinality changed")
    return series


def validate_disk(l1_disk):
    disk = Path(l1_disk)
    if (disk.parent != Path("/home/inochi") or not disk.name.startswith("arch-test-q6f-") or
            not re.fullmatch(r"[A-Za-z0-9_.-]+", disk.name)):
        raise ValueError("formal disk must be a dedicated Q6-F file in /home/inochi")
    host_disk = NFS_HOME / disk.name
    info = json.loads(subprocess.check_output(
        ["qemu-img", "info", "--output=json", str(host_disk)], text=True))
    if (info.get("format") != "qcow2" or info.get("backing-filename") !=
            "arch-test.qcow2" or info.get("format-specific", {}).get("data", {}).get(
                "corrupt", False)):
        raise ValueError("Q6-F overlay must be a clean qcow2 over arch-test.qcow2")
    check = subprocess.run(["qemu-img", "check", str(host_disk)], text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           check=False)
    if check.returncode:
        raise ValueError(f"Q6-F overlay check failed: {check.stdout}")
    return host_disk, info


def command(item, index, args):
    case_index = args.case_names.index(item["case"]) + 1
    run_id = f"q6f-{item['block'].lower()}-{case_index:02d}-{item['backend']}-{args.run_tag}"
    output = args.output / "series" / f"{index:03d}-{item['block'].lower()}-{item['case']}-{item['backend']}"
    cmd = [sys.executable, str(HERE / "run_q6d_outer.py"),
           "--backend", item["backend"], "--run-id", run_id,
           "--case-dir", str(BUILD / "q6-b-inputs" / item["case"]),
           "--payload", str(BUILD / "q6-d-contract/q6d-l2-payload"),
           "--clock-probe", str(BUILD / "q6-d-contract/q6d-clock-probe"),
           "--outer-qemu", str(QEMU / "build/qemu-system-riscv64"),
           "--kernel", "/mnt/chroots/linux-kvm/arch/riscv/boot/Image",
           "--firmware", "/mnt/files/inochi/build/fw_dynamic.bin",
           "--disk", args.disk, "--output", str(output), "--samples", *SAMPLES]
    if item["backend"] == "off":
        cmd.extend(("--outer-shdlt", "off"))
    if len(run_id) > 40:
        raise ValueError("Q6-F run ID exceeds the runner limit")
    return cmd, run_id, output


def host_state():
    return {"loadavg": os.getloadavg(),
            "cpu_pressure": Path("/proc/pressure/cpu").read_text(),
            "io_pressure": Path("/proc/pressure/io").read_text(),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}


def validate_result(run, case):
    result_path = Path(run["output"]) / "results.json"
    if not result_path.is_file() or sha256(result_path) != run.get("result_sha256"):
        raise ValueError("series result missing or hash changed")
    outer = json.loads(result_path.read_text())
    inner = outer.get("inner", {})
    samples = inner.get("samples", [])
    if (run.get("status") != "PASS" or outer.get("status") != "PASS" or
            inner.get("status") != "PASS" or outer.get("inner_shutdown_confirmed") is not True or
            outer.get("l1_running") is not False or inner.get("shutdown_exit_code") != 0 or
            [sample.get("sample") for sample in samples] != list(SAMPLES) or
            any(sample.get("status") != "PASS" for sample in samples)):
        raise ValueError("series, sample, or normal shutdown did not close")
    if (outer.get("case") != case or inner.get("case") != case or
            outer.get("backend_requested") != run["backend"] or
            inner.get("backend_requested") != run["backend"]):
        raise ValueError("series input identity mismatch")
    case_dir = BUILD / "q6-b-inputs" / case
    sequence = (case_dir / "page_ids.bin").read_bytes()
    expected = {int.from_bytes(sequence[index:index + 2], "little")
                for index in range(0, len(sequence), 2)}
    active = run["backend"] != "off"
    for sample in samples:
        if sample.get("workload", {}).get("completed") != len(sequence) // 2:
            raise ValueError("sample operation count differs from frozen input")
        if active:
            session = sample.get("session")
            if not session or session.get("projection", {}).get("target_pages") != sorted(expected):
                raise ValueError("active sample target bitmap differs from frozen oracle")
            counters = session.get("dirty_counter_delta", {})
            family = EXPECTED_BACKENDS[run["backend"]]
            if sum(value for key, value in counters.items() if key.endswith(family)) <= 0:
                raise ValueError("requested backend lacks counter corroboration")
            if sample.get("trace") or sample.get("collection_status", {}).get(
                    "physical_events") != "NOT_COLLECTED":
                raise ValueError("formal run unexpectedly contains detailed trace")
        elif sample.get("session") is not None:
            raise ValueError("OFF sample unexpectedly opened a dirty-log session")
    probe = inner.get("clock_probe", {})
    distribution = probe.get("empty_window_ns", [])
    if len(distribution) != 4096 or probe.get("resolution_ns", 0) <= 0:
        raise ValueError("clock probe incomplete")
    floor = max(probe["resolution_ns"], percentile(distribution, .99))
    measured = [sample["workload"]["workload_elapsed_ns"] for sample in samples[1:]]
    credibility = classify(measured, floor)
    return {"status": "PASS", "credibility": credibility,
            "clock_resolution_ns": probe["resolution_ns"],
            "noise_floor_ns": floor, "workload_warmup_ns":
            samples[0]["workload"]["workload_elapsed_ns"],
            "workload_measured_ns": measured,
            "workload_median_ns": statistics.median(measured),
            "dirty_pages": sorted(expected),
            "target_event_attribution": "NOT_COLLECTED",
            "backend_evidence": ("OFF_NO_SESSION_REQUESTED" if not active else
                                 "CONFIG_COUNTER_CORROBORATED")}


def load_inputs():
    manifest_path = BUILD / "q6-b-inputs/manifest.json"
    manifest = json.loads(manifest_path.read_text())
    cases = manifest.get("cases", [])
    if manifest.get("case_count") != 17 or len(cases) != 17:
        raise ValueError("frozen Q6-B input manifest is not complete")
    for case in cases:
        directory = BUILD / "q6-b-inputs" / case["name"]
        for name, expected_hash in case["files"].items():
            if sha256(directory / name) != expected_hash:
                raise ValueError(f"Q6-B input hash drift: {case['name']}/{name}")
        if case["sequence_sha256"] != case["files"]["page_ids.bin"]:
            raise ValueError("sequence hash does not match input manifest")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--disk", required=True,
                        help="L1 path to the dedicated qcow2 overlay")
    parser.add_argument("--run-tag", default="1102f1")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9-]{1,10}", args.run_tag):
        parser.error("invalid run tag")
    if args.output.exists():
        raise FileExistsError(args.output)
    inputs = load_inputs()
    args.case_names = [case["name"] for case in inputs["cases"]]
    plan = schedule(args.case_names)
    prior = BUILD / "q6-e1-9p-20261102-final-audit/results.json"
    q6e2_results = PILOT / "pilot-summary.json"
    policy_path = PILOT / "measurement-policy.json"
    gate = json.loads(prior.read_text())
    pilot_manifest = json.loads((PILOT / "manifest.json").read_text())
    pilot_summary = json.loads(q6e2_results.read_text())
    policy = json.loads(policy_path.read_text())
    if (gate.get("status") != "PASS" or gate.get("counts", {}).get("runs") != 36 or
            pilot_manifest.get("status") != "PASS" or len(pilot_manifest.get("runs", [])) != 18 or
            pilot_summary.get("status") != "PASS" or policy.get("status") != "PASS"):
        raise ValueError("Q6-E.1 or Q6-E.2 is not a closed PASS")
    pilot_hashes = pilot_manifest.get("input_sha256", {})
    pilot_bound = [BUILD / "q6-b-inputs/manifest.json",
                   BUILD / "q6-d-contract/q6d-l2-payload",
                   BUILD / "q6-d-contract/q6d-clock-probe",
                   QEMU / "build/qemu-system-riscv64",
                   Path("/mnt/chroots/linux-kvm/arch/riscv/boot/Image"),
                   Path("/mnt/files/inochi/build/fw_dynamic.bin"),
                   HERE / "run_q6d_outer.py", HERE / "run_q6d_l2.py",
                   HERE / "q6d_contract.py"]
    if any(pilot_hashes.get(str(path)) != sha256(path) for path in pilot_bound):
        raise ValueError("Q6-F execution input differs from the successful Q6-E.2 pilot")
    host_disk, disk_info = validate_disk(args.disk)
    source_paths = [Path(__file__), HERE / "run_q6d_outer.py", HERE / "run_q6d_l2.py",
                    HERE / "q6d_contract.py", HERE / "q6e_contract.py",
                    BUILD / "q6-d-contract/q6d-l2-payload",
                    BUILD / "q6-d-contract/q6d-clock-probe",
                    QEMU / "build/qemu-system-riscv64",
                    Path("/mnt/chroots/linux-kvm/arch/riscv/boot/Image"),
                    Path("/mnt/files/inochi/build/fw_dynamic.bin"),
                    BUILD / "q6-b-inputs/manifest.json", prior,
                    PILOT / "manifest.json", q6e2_results, policy_path]
    if any(not path.is_file() for path in source_paths):
        raise FileNotFoundError("a frozen Q6-F input is missing")
    password = getpass.getpass("L1 SSH/sudo password: ")
    args.output.mkdir(parents=True)
    samples_manifest = {"schema": "m2-q6-f-formal-v1", "status": "RUNNING",
                       "expected_series": 85, "expected_active_series": 68,
                       "expected_off_series": 17, "samples_per_series": list(SAMPLES),
                       "disk_l1_path": args.disk, "disk_host_path": str(host_disk),
                       "disk_info_before": disk_info,
                       "disk_sha256_initial": sha256(host_disk),
                       "disk_check_before": subprocess.check_output(
                           ["qemu-img", "check", str(host_disk)], text=True),
                       "q6b_case_file_sha256": {
                           case["name"]: case["files"] for case in inputs["cases"]},
                       "input_sha256": {str(path): sha256(path) for path in source_paths},
                       "qemu_head": subprocess.check_output(
                           ["git", "-C", str(QEMU), "rev-parse", "HEAD"], text=True).strip(),
                       "pilot_policy_sha256": sha256(policy_path),
                       "schedule": [], "runs": []}
    for index, item in enumerate(plan, 1):
        cmd, run_id, output = command(item, index, args)
        case_record = next(case for case in inputs["cases"] if case["name"] == item["case"])
        item.update({"pattern": case_record["pattern"],
                     "operations": case_record["operations"],
                     "distinct_dirty_pages": case_record["distinct_dirty_pages"],
                     "workload_seed": case_record["workload_seed"],
                     "sequence_sha256": case_record["sequence_sha256"]})
        samples_manifest["schedule"].append({**item, "index": index,
                                             "run_id": run_id, "command": cmd})
    atomic_json(args.output / "manifest.json", samples_manifest)
    for index, item in enumerate(plan, 1):
        cmd, run_id, output = command(item, index, args)
        run = {**item, "index": index, "run_id": run_id, "command": cmd,
               "output": str(output), "status": "RUNNING",
               "start_unix": time.time(), "host_before": host_state()}
        samples_manifest["runs"].append(run)
        atomic_json(args.output / "manifest.json", samples_manifest)
        print(f"START {index}/85 {item['block']} {item['case']} {item['backend']}",
              flush=True)
        with (args.output / f"{run_id}.controller.log").open("w") as log:
            child = pexpect.spawn(cmd[0], cmd[1:], encoding="utf-8", timeout=30)
            child.logfile_read = log
            try:
                child.expect("L1 SSH/sudo password:")
                child.setecho(False)
                child.sendline(password)
                while True:
                    try:
                        child.expect(pexpect.EOF, timeout=30)
                        break
                    except pexpect.TIMEOUT:
                        print(f"WAIT {index}/85 {int(time.time()-run['start_unix'])}s",
                              flush=True)
                child.close()
            except Exception as error:
                run["end_unix"] = time.time()
                run["host_after"] = host_state()
                run["status"] = "FAIL"
                run["controller_error"] = repr(error)
                samples_manifest["status"] = "FAIL"
                atomic_json(args.output / "manifest.json", samples_manifest)
                raise SystemExit(1) from error
        run["end_unix"] = time.time()
        run["host_after"] = host_state()
        run["exit_code"] = child.exitstatus
        run["disk_sha256_after"] = sha256(host_disk)
        result_path = output / "results.json"
        run["result_sha256"] = sha256(result_path) if result_path.is_file() else None
        run["status"] = "PASS" if child.exitstatus == 0 and run["result_sha256"] else "FAIL"
        if run["status"] == "PASS":
            try:
                run["analysis"] = validate_result(run, item["case"])
            except Exception as error:
                run["status"] = "FAIL"
                run["validation_error"] = repr(error)
        atomic_json(args.output / "manifest.json", samples_manifest)
        print(f"END {index}/85 {run['status']} {int(run['end_unix']-run['start_unix'])}s",
              flush=True)
        if run["status"] != "PASS":
            samples_manifest["status"] = "FAIL"
            atomic_json(args.output / "manifest.json", samples_manifest)
            raise SystemExit(1)
    samples_manifest["disk_sha256_final"] = sha256(host_disk)
    disk_check = subprocess.run(["qemu-img", "check", str(host_disk)], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                check=False)
    samples_manifest["disk_check"] = disk_check.stdout
    samples_manifest["disk_check_exit_code"] = disk_check.returncode
    if samples_manifest["disk_check_exit_code"] != 0:
        samples_manifest["status"] = "FAIL"
        atomic_json(args.output / "manifest.json", samples_manifest)
        raise SystemExit("final overlay qemu-img check failed")
    active = [run for run in samples_manifest["runs"] if run["backend"] != "off"]
    off = [run for run in samples_manifest["runs"] if run["backend"] == "off"]
    pairs = []
    series_pairs = []
    for block in ("E0", "E1"):
        for case in args.case_names:
            members = [run for run in active if run["block"] == block and run["case"] == case]
            if len(members) != 2 or {run["backend"] for run in members} != {"wp", "shdlt"}:
                raise ValueError("formal WP/SHDLT series pair did not close")
            wp = next(run for run in members if run["backend"] == "wp")
            shdlt = next(run for run in members if run["backend"] == "shdlt")
            series_pair = {"block": block, "case": case,
                           "wp_run_id": wp["run_id"], "shdlt_run_id": shdlt["run_id"],
                           "eligibility": {run["backend"]: run["analysis"]["credibility"]
                                           for run in members}}
            series_pairs.append(series_pair)
            for repetition in range(5):
                pairs.append({"block": block, "case": case, "repetition": repetition,
                              "wp_run_id": wp["run_id"], "shdlt_run_id": shdlt["run_id"],
                              "wp_workload_ns": wp["analysis"]["workload_measured_ns"][repetition],
                              "shdlt_workload_ns": shdlt["analysis"]["workload_measured_ns"][repetition],
                              "eligible_for_performance_pair": all(
                                  run["analysis"]["credibility"] == "PILOT_REPORTABLE"
                                  for run in members)})
    samples_manifest["status"] = "PASS"
    off_pilot = {row["case"]: row["off_reference_status"] for row in pilot_summary["rows"]
                 if row["backend"] == "off" and row["outer_shdlt"] == "off"}
    eligibility = {
        "schema": "m2-q6-f-pair-eligibility-v1", "series_pairs": len(series_pairs),
        "measured_pairs": len(pairs),
        "reportable_pairs": sum(pair["eligible_for_performance_pair"] for pair in pairs),
        "series_pair_status": series_pairs, "pairs": pairs,
        "off_reference_series": len(off),
        "off_reference_role": "REFERENCE_ONLY",
        "off_capability_comparability": {
            case: off_pilot.get(case, "NOT_PILOTED") for case in args.case_names}}
    atomic_json(args.output / "pair-eligibility.json", eligibility)
    samples_manifest["counts"] = {"series": 85, "active_series": len(active),
                                  "off_series": len(off), "active_raw": 408,
                                  "active_measured": 340, "off_raw": 102,
                                  "off_measured": 85, "series_pairs": len(series_pairs),
                                  "measured_pairs": len(pairs)}
    samples_manifest["pair_eligibility_sha256"] = sha256(
        args.output / "pair-eligibility.json")
    atomic_json(args.output / "results.json", {
        "schema": "m2-q6-f-formal-results-v1", "status": "PASS",
        "counts": samples_manifest["counts"],
        "reportable_pairs": eligibility["reportable_pairs"],
        "below_resolution_series": sum(run["analysis"]["credibility"] ==
                                        "BELOW_RESOLUTION" for run in samples_manifest["runs"]),
        "performance_report_only_series": sum(
            run["analysis"]["credibility"] == "PERFORMANCE_REPORT_ONLY"
            for run in samples_manifest["runs"]),
        "manifest_sha256_before_results": sha256(args.output / "manifest.json"),
        "pair_eligibility_sha256": samples_manifest["pair_eligibility_sha256"]})
    atomic_json(args.output / "manifest.json", samples_manifest)


if __name__ == "__main__":
    main()
