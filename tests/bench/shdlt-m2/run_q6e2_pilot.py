"""Run the bounded Q6-E.2 Linux/QMP credibility pilot, one VM at a time."""

import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import pexpect
import re
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
ROOT = Path("/mnt/files/inochi/cache/fpga/spinal/VexiiRiscv/shdlt")
BUILD = ROOT / "build/m2-q6-20261101"
QEMU = Path("/home/inochi/code/qemu/specs")
CASES = (("unique-1", "u1"), ("unique-128", "u128"),
         ("repeat-4096", "r4096"))
SAMPLES = ("warmup", "measured_0", "measured_1")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, data):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def schedule():
    for case, short in CASES:
        for trace in (False, True):
            for backend in ("wp", "shdlt"):
                yield case, short, backend, trace, None
        for capability in ("off", "on"):
            yield case, short, "off", False, capability


def host_state():
    return {"loadavg": os.getloadavg(),
            "affinity": sorted(os.sched_getaffinity(0)),
            "cpu_pressure": Path("/proc/pressure/cpu").read_text(),
            "io_pressure": Path("/proc/pressure/io").read_text(),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}


def check_disk(disk):
    if Path(disk).parent != Path("/home/inochi"):
        raise ValueError("pilot disk must be in L1 /home/inochi")
    host_disk = Path("/mnt/files/nfs/home/inochi") / Path(disk).name
    info = json.loads(subprocess.check_output(
        ["qemu-img", "info", "--output=json", str(host_disk)], text=True))
    if info.get("format") != "qcow2" or info.get("backing-filename") != "arch-test.qcow2":
        raise ValueError("pilot overlay backing must resolve in both host and L1")
    return host_disk


def command(item, output, disk, probe, tag="1102"):
    case, short, backend, trace, capability = item
    kind = "t" if trace else "c"
    run_id = f"q6e2-{short}-{backend}-{kind}{capability or ''}-{tag}"
    cmd = [sys.executable, str(HERE / "run_q6d_outer.py"),
           "--backend", backend, "--run-id", run_id,
           "--case-dir", str(BUILD / "q6-b-inputs" / case),
           "--payload", str(BUILD / "q6-d-contract/q6d-l2-payload"),
           "--clock-probe", str(probe),
           "--outer-qemu", str(QEMU / "build/qemu-system-riscv64"),
           "--kernel", "/mnt/chroots/linux-kvm/arch/riscv/boot/Image",
           "--firmware", "/mnt/files/inochi/build/fw_dynamic.bin",
           "--disk", disk, "--output", str(output), "--samples", *SAMPLES]
    if trace:
        cmd.append("--gate-trace")
    if capability:
        cmd.extend(("--outer-shdlt", capability))
    if len(run_id) > 40:
        raise ValueError("run ID too long")
    return cmd, run_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--disk", default="/home/inochi/arch-test-q6e2-pilot-20261102.qcow2")
    parser.add_argument("--run-tag", default="1102")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,10}", args.run_tag):
        parser.error("invalid run tag")
    prior = BUILD / "q6-e1-9p-20261102-final-audit/results.json"
    gate = json.loads(prior.read_text())
    if gate.get("status") != "PASS" or gate.get("counts", {}).get("runs") != 36:
        raise ValueError("Q6-E.1 functional gate is not closed")
    host_disk = check_disk(args.disk)
    probe = BUILD / "q6-d-contract/q6d-clock-probe"
    required = (probe, BUILD / "q6-d-contract/q6d-l2-payload",
                BUILD / "q6-b-inputs/manifest.json",
                QEMU / "build/qemu-system-riscv64",
                Path("/mnt/chroots/linux-kvm/arch/riscv/boot/Image"),
                Path("/mnt/files/inochi/build/fw_dynamic.bin"),
                HERE / "run_q6d_outer.py", HERE / "run_q6d_l2.py",
                HERE / "q6d_contract.py", HERE / "q6e_trace.py",
                HERE / "q6e_contract.py", HERE / "clock_probe.c")
    if any(not path.is_file() for path in required):
        raise FileNotFoundError("pilot input missing")
    if args.output.exists():
        raise FileExistsError(args.output)
    items = list(schedule())
    if len(items) != 18 or len({command(item, args.output, args.disk, probe, args.run_tag)[1]
                                for item in items}) != 18:
        raise ValueError("pilot matrix is not unique")
    password = getpass.getpass("L1 SSH/sudo password: ")
    args.output.mkdir(parents=True)
    manifest = {"schema": "m2-q6-e2-pilot-v1", "status": "RUNNING",
                "samples_per_process": list(SAMPLES), "expected_processes": 18,
                "q6e1_result_sha256": sha256(prior), "disk": args.disk,
                "disk_sha256_before": sha256(host_disk),
                "input_sha256": {str(path): sha256(path) for path in required},
                "qemu_head": subprocess.check_output(
                    ["git", "-C", str(QEMU), "rev-parse", "HEAD"], text=True).strip(),
                "runs": []}
    save(args.output / "manifest.json", manifest)
    for index, item in enumerate(items, 1):
        case, _, backend, trace, capability = item
        output = args.output / f"{index:02d}-{case}-{backend}-{'trace' if trace else 'counter'}-{capability or 'default'}"
        cmd, run_id = command(item, output, args.disk, probe, args.run_tag)
        run = {"case": case, "backend": backend, "trace": trace,
               "outer_shdlt": capability or ("on" if backend == "shdlt" else "off"),
               "run_id": run_id, "command": cmd, "output": str(output),
               "start_unix": time.time(), "host_before": host_state(),
               "status": "RUNNING"}
        manifest["runs"].append(run)
        save(args.output / "manifest.json", manifest)
        print(f"START {index}/18 {case} {backend} trace={trace} cap={capability}", flush=True)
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
                        print(f"WAIT {index}/18 {int(time.time() - run['start_unix'])}s", flush=True)
                child.close()
            finally:
                if child.isalive():
                    child.close(force=False)
        run["end_unix"] = time.time()
        run["host_after"] = host_state()
        run["exit_code"] = child.exitstatus
        result_path = output / "results.json"
        result = json.loads(result_path.read_text()) if result_path.is_file() else {}
        run["result_sha256"] = sha256(result_path) if result else None
        run["status"] = ("PASS" if child.exitstatus == 0 and
                         result.get("status") == "PASS" and
                         result.get("inner_shutdown_confirmed") is True and
                         result.get("l1_running") is False else "FAIL")
        save(args.output / "manifest.json", manifest)
        print(f"END {index}/18 {run['status']} {int(run['end_unix']-run['start_unix'])}s", flush=True)
        if run["status"] != "PASS":
            manifest["status"] = "FAIL"
            save(args.output / "manifest.json", manifest)
            raise SystemExit(1)
    manifest["status"] = "PASS"
    save(args.output / "manifest.json", manifest)


if __name__ == "__main__":
    main()
