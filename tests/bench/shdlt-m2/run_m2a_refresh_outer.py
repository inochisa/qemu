"""Run one A1 periodic-refresh fixture through fresh L1 and L2 guests."""

import argparse
import getpass
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

from run_q6d_outer import NFS_HOME, atomic_json, outer_command, remote, sha256


HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("wp", "shdlt"), required=True)
    parser.add_argument("--vcpus", type=int, choices=(1, 2), default=1)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--outer-qemu", type=Path, required=True)
    parser.add_argument("--inner-qemu", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--uboot", type=Path, required=True)
    parser.add_argument("--disk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,40}", args.run_id):
        parser.error("unsafe run ID")
    if args.disk.parent != Path("/home/inochi") or not re.fullmatch(
            r"[a-zA-Z0-9_.-]+", args.disk.name):
        parser.error("L2 disk must be a fresh overlay in /home/inochi")
    try:
        inner_remote = Path("/home/inochi") / args.inner_qemu.relative_to(NFS_HOME)
        uboot_host = NFS_HOME / args.uboot.relative_to("/home/inochi")
    except ValueError:
        parser.error("inner QEMU must be under NFS home; U-Boot under L1 home")
    host_disk = NFS_HOME / args.disk.name
    sources = [args.payload, args.outer_qemu, args.inner_qemu,
               args.kernel, args.firmware, uboot_host,
               HERE / "run_m2a_refresh_l2.py", HERE / "run_q6d_l2.py",
               HERE / "q6d_contract.py", HERE / "q6e_contract.py",
               HERE / "q6e_trace.py"]
    for path in (*sources, host_disk):
        if not path.is_file():
            parser.error(f"missing input: {path}")
    if args.output.exists():
        raise FileExistsError(args.output)
    args.output.mkdir(parents=True)
    password = getpass.getpass("L1 SSH/sudo password: ")
    ssh_socket = f"/tmp/q6a-{args.run_id}-ssh.sock"
    outer_qmp = f"/tmp/q6a-{args.run_id}-outer.qmp"
    if Path(ssh_socket).exists() or Path(outer_qmp).exists():
        raise FileExistsError("run socket already exists")
    command = outer_command(args.backend, args.run_id, args.output,
                            args.outer_qemu, args.kernel, args.firmware,
                            ssh_socket, outer_qmp)
    results = {"schema": "m2-a1-periodic-outer-v1", "status": "RUNNING",
               "backend_requested": args.backend, "run_id": args.run_id,
               "vcpus": args.vcpus,
               "disk": str(args.disk), "disk_sha256_before": sha256(host_disk),
               "outer_command": command,
               "input_sha256": {str(path): sha256(path) for path in sources}}
    atomic_json(args.output / "results.json", results)
    qemu_log = (args.output / "outer-qemu.log").open("wb")
    vm = subprocess.Popen(command, stdout=qemu_log, stderr=subprocess.STDOUT,
                          start_new_session=True)
    ssh = ["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o",
           f"ProxyCommand=nc -U {ssh_socket}", "inochi@q6a-vm"]
    scp = ["scp", *ssh[1:-1]]
    inner_shutdown = False
    try:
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
        remote([*ssh, f"test -f {args.disk} || exit 2; "
                "command -v fuser >/dev/null || exit 2; "
                f"if fuser {args.disk} >/dev/null 2>&1; "
                "then echo Q6A_IMAGE_BUSY; exit 1; fi"],
               "disk-not-in-use", args.output, password)
        remote_dir = f"/home/inochi/q6-m2/{args.run_id}"
        remote([*ssh, f"mkdir -p {remote_dir}"], "mkdir", args.output, password)
        base = f"inochi@q6a-vm:{remote_dir}"
        for source in (HERE / "run_m2a_refresh_l2.py", HERE / "run_q6d_l2.py",
                       HERE / "q6d_contract.py", HERE / "q6e_contract.py",
                       HERE / "q6e_trace.py", args.payload):
            remote([*scp, str(source), f"{base}/{source.name}"],
                   f"copy-{source.name}", args.output, password)
        inner = (f"python3 {remote_dir}/run_m2a_refresh_l2.py "
                 f"--backend {args.backend} --vcpus {args.vcpus} "
                 f"--run-id {args.run_id} "
                 f"--payload {remote_dir}/{args.payload.name} "
                 f"--qemu {inner_remote} "
                 f"--uboot {args.uboot} --disk {args.disk} "
                 f"--trace-helper {remote_dir}/q6e_trace.py "
                 f"--output {remote_dir}/inner-results")
        remote([*ssh[:-1], "-tt", ssh[-1], inner], "inner-controller",
               args.output, password, 3600, allow_disconnect=True)
        nfs_result = NFS_HOME / "q6-m2" / args.run_id / "inner-results" / "results.json"
        if not nfs_result.is_file():
            raise RuntimeError("inner result absent; L2 ownership unconfirmed")
        inner_result = json.loads(nfs_result.read_text())
        results["inner"] = inner_result
        inner_shutdown = inner_result.get("shutdown_exit_code") == 0
        if not inner_shutdown:
            raise RuntimeError("L2 has not shut down normally")
        shutil.copytree(nfs_result.parent, args.output / "inner")
        remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: systemctl poweroff"],
               "l1-poweroff", args.output, password, 120, allow_disconnect=True)
        results["l1_exit_code"] = vm.wait(timeout=300)
        if results["l1_exit_code"] != 0 or "reboot: Power down" not in (
                args.output / "l1.console").read_text(errors="replace"):
            raise RuntimeError("L1 did not power down normally")
        if inner_result.get("status") != "PASS":
            raise RuntimeError("L2 periodic fixture failed")
        results["status"] = "PASS"
    except Exception as error:
        results["status"] = "FAIL"
        results["error"] = repr(error)
    finally:
        results["outer_pid"] = vm.pid
        results["l1_running"] = vm.poll() is None
        results["inner_shutdown_confirmed"] = inner_shutdown
        atomic_json(args.output / "results.json", results)
        qemu_log.close()
    print(json.dumps({"status": results["status"],
                      "output": str(args.output),
                      "l1_running": results["l1_running"]}), flush=True)
    if results["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
