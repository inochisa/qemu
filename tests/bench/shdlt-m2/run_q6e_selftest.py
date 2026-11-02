"""Run one Q6-E KVM selftest case in a fresh L1; preserve trace and shutdown."""

import argparse
import getpass
import json
from pathlib import Path
import pexpect
import re
import subprocess

from q6d_contract import PAGE_SIZE
from q6e_contract import validate_target_trace
from run_q6d_l2 import load_case
from run_q6d_outer import atomic_json, outer_command, remote, sha256


HERE = Path(__file__).resolve().parent
BEGIN = re.compile(r"Q6E_SESSION_BEGIN stage=(\d+) ns=(\d+) target_gpa=0x([0-9a-f]+) slot=(\d+)")
END = re.compile(r"Q6E_SESSION_END stage=(\d+) ns=(\d+) dirty_pages=(\d+)")


def check_sessions(transcript, trace, capture, backend, expected_pages):
    begins, ends = list(BEGIN.finditer(transcript)), list(END.finditer(transcript))
    if (len(begins) != 2 or len(ends) != 2 or
            "PASS sessions=2" not in transcript):
        raise ValueError("selftest sessions did not close")
    result = []
    for stage, (begin, end) in enumerate(zip(begins, ends), 1):
        if (int(begin[1]) != stage or int(end[1]) != stage or
                int(begin[2]) >= int(end[2]) or
                int(end[3]) != len(expected_pages) or
                int(begin[3], 16) % PAGE_SIZE or int(begin[4]) != 1):
            raise ValueError("selftest session identity or dirty count differs")
        record = {"stage": stage, "start_ns": int(begin[2]), "end_ns": int(end[2]),
                  "target_gpa": int(begin[3], 16), "target_slot": 1,
                  "dirty_pages": int(end[3])}
        if backend != "off":
            pfns = [record["target_gpa"] // PAGE_SIZE + page for page in range(128)]
            record["trace"] = validate_target_trace(
                trace, capture, record["start_ns"], record["end_ns"],
                backend, pfns, expected_pages, slot=1)
        result.append(record)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("wp", "shdlt", "off"), required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--selftest", type=Path, required=True)
    parser.add_argument("--outer-qemu", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,40}", args.run_id):
        parser.error("unsafe run ID")
    selection, pages, expected_pages = load_case(args.case_dir, ["warmup"])
    for path in (args.selftest, args.outer_qemu, args.kernel, args.firmware,
                 HERE / "q6e_trace.py"):
        if not path.is_file():
            parser.error(f"missing frozen input: {path}")
    args.output.mkdir(parents=True, exist_ok=False)
    password = getpass.getpass("L1 SSH/sudo password: ")
    ssh_socket = f"/tmp/q6e-{args.run_id}-ssh.sock"
    outer_qmp = f"/tmp/q6e-{args.run_id}-outer.qmp"
    if Path(ssh_socket).exists() or Path(outer_qmp).exists():
        raise FileExistsError("run socket already exists")
    command = outer_command(args.backend, args.run_id, args.output,
                            args.outer_qemu, args.kernel, args.firmware,
                            ssh_socket, outer_qmp)
    result = {"schema": "m2-q6-e-selftest-v1", "status": "RUNNING",
              "backend_requested": args.backend, "case": selection["name"],
              "run_id": args.run_id, "outer_command": command,
              "input_sha256": {str(path): sha256(path) for path in
                               (args.selftest, args.outer_qemu, args.kernel,
                                args.firmware, HERE / "q6e_trace.py",
                                args.case_dir / "input.json",
                                args.case_dir / "oracle.json",
                                args.case_dir / "page_ids.bin")}}
    atomic_json(args.output / "results.json", result)
    log = (args.output / "outer-qemu.log").open("wb")
    vm = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                          start_new_session=True)
    ssh = ["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o",
           f"ProxyCommand=nc -U {ssh_socket}", "inochi@q6e-vm"]
    scp = ["scp", *ssh[1:-1]]
    remote_dir = f"/home/inochi/q6-m2/{args.run_id}"
    trace_id = args.run_id
    trace_started = False
    try:
        import time
        deadline = time.monotonic() + 900
        while True:
            if vm.poll() is not None:
                raise RuntimeError(f"L1 exited during boot: {vm.returncode}")
            try:
                remote([*ssh, "true"], "ssh-ready", args.output, password, 20)
                break
            except Exception:
                if time.monotonic() >= deadline:
                    raise TimeoutError("L1 SSH boot timeout")
                time.sleep(5)
        remote([*ssh, "test -f /home/inochi/arch-test.qcow2 || exit 2; "
                "if fuser /home/inochi/arch-test.qcow2 >/dev/null 2>&1; "
                "then echo Q6E_IMAGE_BUSY; exit 1; fi"],
               "disk-not-in-use", args.output, password)
        remote([*ssh, f"mkdir -p {remote_dir}"], "mkdir", args.output, password)
        for source in (args.selftest, HERE / "q6e_trace.py",
                       args.case_dir / "page_ids.bin"):
            remote([*scp, str(source), f"inochi@q6e-vm:{remote_dir}/{source.name}"],
                   f"copy-{source.name}", args.output, password)
        remote([*ssh, f"sha256sum {remote_dir}/{args.selftest.name} "
                f"{remote_dir}/page_ids.bin"], "remote-sha", args.output, password)
        if args.backend != "off":
            remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: python3 "
                    f"{remote_dir}/q6e_trace.py begin --run-id {trace_id}"],
                   "trace-begin", args.output, password)
            trace_started = True
        try:
            transcript = remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: "
                                 f"{remote_dir}/{args.selftest.name} "
                                 f"{remote_dir}/page_ids.bin {selection['operations']} "
                                 f"{selection['value_prefix_by_run']['warmup']} "
                                 f"{selection['value_bias']} "
                                 f"{'logging' if args.backend != 'off' else 'off'}"],
                                "selftest", args.output, password, 1800)
        finally:
            if trace_started:
                remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: python3 "
                        f"{remote_dir}/q6e_trace.py end --run-id {trace_id}"],
                       "trace-end", args.output, password)
                trace_started = False
        if args.backend != "off":
            for suffix in ("trace", "trace.json"):
                remote([*scp, f"inochi@q6e-vm:/tmp/q6e-{trace_id}.{suffix}",
                        str(args.output / f"selftest.{suffix}")],
                       f"copy-trace-{suffix}", args.output, password)
            trace = (args.output / "selftest.trace").read_text()
            capture = json.loads((args.output / "selftest.trace.json").read_text())
        else:
            trace, capture = None, None
        result["sessions"] = check_sessions(transcript, trace, capture,
                                            args.backend, expected_pages)
        result["sequence_sha256"] = selection["sequence_sha256"]
        result["backend_effective"] = (args.backend.upper() if args.backend != "off"
                                       else "OFF_NO_SESSION_REQUESTED")
        result["status"] = "PASS"
    except Exception as error:
        result["status"] = "FAIL"
        result["error"] = repr(error)
    finally:
        if trace_started:
            try:
                remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: python3 "
                        f"{remote_dir}/q6e_trace.py end --run-id {trace_id}"],
                       "trace-cleanup", args.output, password)
            except Exception as error:
                result["trace_cleanup_error"] = repr(error)
        if vm.poll() is None:
            try:
                remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: systemctl poweroff"],
                       "l1-poweroff", args.output, password, 120,
                       allow_disconnect=True)
                result["l1_exit_code"] = vm.wait(timeout=300)
            except Exception as error:
                result["l1_shutdown_error"] = repr(error)
        result["l1_running"] = vm.poll() is None
        if result.get("l1_exit_code") != 0 or result.get("l1_running"):
            result["status"] = "FAIL"
        atomic_json(args.output / "results.json", result)
        log.close()
    print(json.dumps({"status": result["status"], "output": str(args.output),
                      "l1_running": result["l1_running"]}), flush=True)
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
