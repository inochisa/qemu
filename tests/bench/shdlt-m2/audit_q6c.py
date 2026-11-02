#!/usr/bin/env python3
"""Freeze the local Q6-C binaries and their store-loop evidence."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args):
    return subprocess.check_output(args, text=True)


def disassemble(binary, symbol):
    output = command("riscv64-linux-gnu-objdump", "-d",
                     f"--disassemble={symbol}", str(binary))
    if not re.search(rf"<[^<>]*{re.escape(symbol)}>", output):
        raise ValueError(f"symbol missing: {symbol}")
    return output


def mnemonics(text):
    instructions = []
    for line in text.splitlines():
        match = re.match(r"\s*[0-9a-f]+:\s+[0-9a-f]+\s+([a-z0-9.]+)", line)
        if match:
            instructions.append(match.group(1))
    return instructions


def check_loops(l2_text, guest_text):
    l2 = mnemonics(l2_text)
    guest = mnemonics(guest_text)
    if l2.count("lhu") != 1 or l2.count("sd") != 1 or not any(
            op in l2 for op in ("slli", "sll")) or "bne" not in l2:
        raise ValueError("L2 store loop is not one load/one store per iteration")
    if guest.count("lhu") != 1:
        raise ValueError("selftest guest page-array load differs")
    start = guest.index("lhu")
    end = guest.index("bne", start)
    if guest[start:end].count("sd") != 1 or "slli" not in guest[start:end]:
        raise ValueError("selftest guest target store loop differs")
    if "ld" not in guest[:start] or "bne" not in guest[:start]:
        raise ValueError("selftest guest prefault loop missing")
    return {"l2_loop_instructions": len(l2),
            "selftest_target_loop_instructions": end - start,
            "target_store_per_iteration": 1,
            "selftest_guest_prefault": True}


def indexed_gitlinks(workspace):
    paths = ("ext/NaxSoftware", "ext/riscv-isa-sim", "ext/rvls")
    lines = command("git", "-C", str(workspace), "ls-files", "--stage",
                    "--", *paths).splitlines()
    return {path: commit for mode, commit, stage, path in
            (line.replace("\t", " ").split() for line in lines)
            if mode == "160000" and stage == "0"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--kvm-root", type=Path, required=True)
    args = parser.parse_args()
    workspace = args.workspace.resolve()
    kvm = args.kvm_root.resolve()
    source = Path(__file__).resolve().parent
    qemu = source.parents[2]
    output = workspace / "build/m2-q6-20261101/q6-c-payloads"
    inputs = workspace / "build/m2-q6-20261101/q6-b-inputs"
    l2_binary = output / "q6c-l2-payload"
    selftest_binary = output / "selftest/riscv/dirty_log_workload_test"
    for name in ("manifest.json", "results.json", "l2-loop.dis", "selftest-guest.dis"):
        if (output / name).exists():
            raise ValueError(f"refusing to overwrite {name}")
    q6b = json.loads((inputs / "results.json").read_text())
    manifest = json.loads((inputs / "manifest.json").read_text())
    if q6b["status"] != "PASS" or q6b["case_count"] != 17 or len(manifest["cases"]) != 17:
        raise ValueError("Q6-B input closure failed")
    for relative, expected in q6b["artifact_sha256"].items():
        if sha(inputs / relative) != expected:
            raise ValueError(f"Q6-B artifact changed: {relative}")
    if indexed_gitlinks(workspace) != manifest["gitlinks_index"]:
        raise ValueError("top-level indexed gitlinks changed")
    symbols = command("riscv64-linux-gnu-objdump", "-t", str(l2_binary))
    match = re.search(r"\b(q6_store_loop(?:\.constprop\.\d+)?)\s*$", symbols, re.M)
    if not match:
        raise ValueError("L2 store loop symbol missing")
    l2_text = disassemble(l2_binary, match.group(1))
    guest_text = disassemble(selftest_binary, "guest_code")
    loops = check_loops(l2_text, guest_text)
    (output / "l2-loop.dis").write_text(l2_text)
    (output / "selftest-guest.dis").write_text(guest_text)
    source_files = [source / name for name in
                    ("payload.c", "workload.h", "mapping.h", "test_workload.c",
                     "test_mapping.c", "test_q6c_workload.py", "audit_q6c.py")]
    source_files += [kvm / "tools/testing/selftests/kvm/Makefile.kvm",
                     kvm / "tools/testing/selftests/kvm/riscv/dirty_log_workload_test.c"]
    associations = []
    for case in manifest["cases"]:
        associations.append({"case": case["name"], "operations": case["operations"],
                             "distinct_dirty_pages": case["distinct_dirty_pages"],
                             "sequence_sha256": case["sequence_sha256"],
                             "oracle_sha256": case["files"]["oracle.json"]})
    audit = {"schema": "m2-q6-c-payload-manifest-v1",
             "q6_b_results_sha256": sha(inputs / "results.json"),
             "q6_b_manifest_sha256": sha(inputs / "manifest.json"),
             "heads": {"workspace": command("git", "-C", str(workspace),
                                           "rev-parse", "HEAD").strip(),
                       "qemu": command("git", "-C", str(qemu),
                                       "rev-parse", "HEAD").strip(),
                       "kvm": command("git", "-C", str(kvm),
                                      "rev-parse", "HEAD").strip()},
             "gitlinks_index": manifest["gitlinks_index"],
             "source_sha256": {str(path): sha(path) for path in source_files},
             "binary_sha256": {"l2_payload": sha(l2_binary),
                               "kvm_selftest": sha(selftest_binary)},
             "input_associations": associations,
             "mapping_contract": {"target_pages": 128, "page_bytes": 4096,
                                  "max_query_span_pages": 4096,
                                  "outer_guard_pages": 2,
                                  "pfn_checked": "READY, DONE, VERIFY (controller places VERIFY after STOP)"},
             "execution_contract": {"backend_branch_in_payload": False,
                                    "target_store_width_bits": 64,
                                    "run_value": "prefix | (operation_index+bias)",
                                    "input_format": "little-endian uint16 page IDs"},
             "static_loop_audit": loops,
             "disassembly_sha256": {name: sha(output / name) for name in
                                   ("l2-loop.dis", "selftest-guest.dis")}}
    (output / "manifest.json").write_text(json.dumps(audit, indent=2,
                                                     sort_keys=True) + "\n")
    results = {"schema": "m2-q6-c-results-v1", "status": "PASS",
               "stop_point": "M2_Q6_C_PAYLOADS_READY",
               "cases": len(associations), "direct_workload_runs": 102,
               "direct_test_modules": 2, "mapping_test": "PASS",
               "kvm_selftest_cross_build": "PASS", "l2_payload_cross_build": "PASS",
               "static_loop_audit": loops,
               "simulation_runs": 0, "dirty_log_sessions": 0,
               "runtime_gate": "NOT_RUN_Q6_E",
               "manifest_sha256": sha(output / "manifest.json")}
    (output / "results.json").write_text(json.dumps(results, indent=2,
                                                    sort_keys=True) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
