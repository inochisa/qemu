#!/usr/bin/env python3
"""Freeze Q6-D's local timing and offline controller evidence."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from audit_q6c import disassemble, indexed_gitlinks, mnemonics


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def timing_order(disassembly):
    lines = disassembly.splitlines()
    starts = [index for index, line in enumerate(lines) if "<__clock_gettime>" in line]
    loops = [index for index, line in enumerate(lines) if "<q6_store_loop" in line]
    fences = [index for index, line in enumerate(lines) if re.search(r"\bfence\s+rw,rw", line)]
    if len(starts) != 2 or len(loops) != 1 or not any(
            starts[0] < loops[0] < fence < starts[1] for fence in fences):
        raise ValueError("workload clock/store/fence control-flow order differs")
    return {"clock_calls": 2, "store_loop_calls": 1,
            "completion_fences_between_store_and_end_clock": sum(
                loops[0] < fence < starts[1] for fence in fences)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    workspace = args.workspace.resolve()
    source = Path(__file__).resolve().parent
    output = workspace / "build/m2-q6-20261101/q6-d-contract"
    old = workspace / "build/m2-q6-20261101/q6-c-payloads"
    q6b = workspace / "build/m2-q6-20261101/q6-b-inputs"
    binary = output / "q6d-l2-payload"
    for name in ("inputs.json", "static-audit.json", "results.json",
                 "main-timing.dis", "store-loop.dis", "q6d-tests.log"):
        if (output / name).exists():
            raise ValueError(f"refusing to overwrite {name}")
    old_manifest = json.loads((old / "manifest.json").read_text())
    old_results = json.loads((old / "results.json").read_text())
    if old_results["status"] != "PASS" or sha(old / "manifest.json") != old_results["manifest_sha256"]:
        raise ValueError("Q6-C evidence changed")
    if sha(old / "q6c-l2-payload") != old_manifest["binary_sha256"]["l2_payload"]:
        raise ValueError("Q6-C ELF changed")
    if indexed_gitlinks(workspace) != old_manifest["gitlinks_index"]:
        raise ValueError("indexed gitlinks changed")
    frozen = json.loads((q6b / "results.json").read_text())
    if frozen["status"] != "PASS" or frozen["case_count"] != 17:
        raise ValueError("Q6-B frozen inputs unavailable")
    for name, digest in frozen["artifact_sha256"].items():
        if sha(q6b / name) != digest:
            raise ValueError(f"Q6-B input changed: {name}")
    symbols = subprocess.check_output(["riscv64-linux-gnu-objdump", "-t", str(binary)], text=True)
    match = re.search(r"\b(q6_store_loop(?:\.constprop\.\d+)?)\s*$", symbols, re.M)
    if not match:
        raise ValueError("store loop symbol missing")
    new_loop = disassemble(binary, match[1])
    old_loop = (old / "l2-loop.dis").read_text()
    if mnemonics(new_loop) != mnemonics(old_loop) or mnemonics(new_loop).count("sd") != 1:
        raise ValueError("Q6-D target store loop changed")
    main_text = disassemble(binary, "main")
    timing = timing_order(main_text)
    (output / "main-timing.dis").write_text(main_text)
    (output / "store-loop.dis").write_text(new_loop)
    env = {**os.environ, "Q6B_INPUT_ROOT": str(q6b)}
    test = subprocess.run([sys.executable, "-m", "unittest", "discover",
                           "-s", str(source), "-p", "test_q6d_contract.py", "-v"],
                          env=env, text=True, capture_output=True)
    (output / "q6d-tests.log").write_text(test.stdout + test.stderr)
    count = re.search(r"Ran ([0-9]+) tests", test.stderr)
    if test.returncode or not count or int(count[1]) < 10 or "OK" not in test.stderr:
        raise ValueError("Q6-D offline tests failed")
    qemu_root = source.parents[2]
    files = [source / name for name in
             ("payload.c", "workload.h", "mapping.h", "q6d_contract.py",
              "run_q6d_l2.py", "run_q6d_outer.py", "test_q6d_contract.py",
              "audit_q6d.py")]
    inputs = {"schema": "m2-q6-d-inputs-v1", "q6_b_results_sha256": sha(q6b / "results.json"),
              "q6_c_manifest_sha256": sha(old / "manifest.json"),
              "q6_c_results_sha256": sha(old / "results.json"),
              "qemu_head": subprocess.check_output(
                  ["git", "-C", str(qemu_root), "rev-parse", "HEAD"], text=True).strip(),
              "gitlinks_index": old_manifest["gitlinks_index"],
              "source_sha256": {str(path): sha(path) for path in files},
              "q6d_l2_binary_sha256": sha(binary),
              "clock_domains": ["L2_CLOCK_MONOTONIC_RAW", "QEMU_CLOCK_REALTIME",
                                "L1_CLOCK_MONOTONIC"],
              "q6d_execution_status": "OFFLINE_ONLY"}
    save(output / "inputs.json", inputs)
    static = {"schema": "m2-q6-d-static-audit-v1", "timing_order": timing,
              "guest_loop_mnemonics_match_q6c": True,
              "guest_loop_store_count": 1,
              "main_timing_dis_sha256": sha(output / "main-timing.dis"),
              "store_loop_dis_sha256": sha(output / "store-loop.dis")}
    save(output / "static-audit.json", static)
    results = {"schema": "m2-q6-d-results-v1", "status": "PASS",
               "stop_point": "M2_Q6_E_FUNCTIONAL_GATE_READY", "offline_tests": int(count[1]),
               "live_vm_runs": 0, "dirty_log_sessions": 0,
               "runtime_clocksource_verified": False,
               "inputs_sha256": sha(output / "inputs.json"),
               "static_audit_sha256": sha(output / "static-audit.json"),
               "test_log_sha256": sha(output / "q6d-tests.log")}
    save(output / "results.json", results)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
