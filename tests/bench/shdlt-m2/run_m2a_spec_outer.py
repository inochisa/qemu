"""Run one SPEC ref capture in a fresh L1/L2 pair and preserve official output."""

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
ROOT = Path("/mnt/files/inochi/cache/fpga/spinal/VexiiRiscv/shdlt")
SOURCES = (HERE / "run_m2a_spec_l2.py", HERE / "run_m2a_spec_guest.sh",
           HERE / "run_q6d_l2.py", HERE / "q6d_contract.py",
           HERE / "ring_session.py")
BASE_SHA256 = "82fda26b735e18f19b726ebee87bd293f5133e5fae9c5f7e73a997ff87cf2ead"


def check_scope():
    cgroup = Path("/proc/self/cgroup").read_text().strip()
    if not re.search(r"/bench.slice/bench-test\d+\.scope$", cgroup):
        raise RuntimeError(f"not in dedicated bench scope: {cgroup}")
    if Path("/sys/fs/cgroup/bench.slice/cpuset.cpus.partition").read_text().strip() != "root":
        raise RuntimeError("bench.slice is not a root partition")
    if Path("/sys/fs/cgroup/bench.slice/cpuset.cpus.effective").read_text().strip() != "16-31,48-63":
        raise RuntimeError("bench.slice CPU set changed")
    return cgroup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("off", "wp", "shdlt"), required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--application-timeout", type=int, default=10800,
                        help="seconds before a long-run advisory; does not stop SPEC")
    parser.add_argument("--refresh-interval-ms", type=int)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]{1,40}", args.run_id):
        parser.error("invalid run ID")
    if (args.backend == "off" and args.refresh_interval_ms is not None) or (
            args.backend != "off" and
            (args.refresh_interval_ms is None or args.refresh_interval_ms <= 0)):
        parser.error("WP/SHDLT require a positive refresh interval; OFF forbids it")
    scope = check_scope()
    base = NFS_HOME / "arch-test.qcow2"
    disk = NFS_HOME / f"arch-test-{args.run_id}.qcow2"
    remote_dir = NFS_HOME / "m2a" / args.run_id
    if args.output.exists() or disk.exists() or remote_dir.exists():
        raise FileExistsError("output, overlay or remote directory already exists")
    if subprocess.run(["fuser", str(base)], capture_output=True).returncode == 0:
        raise RuntimeError("L2 backing image is in use")
    if sha256(base) != BASE_SHA256:
        raise RuntimeError("L2 backing image changed")
    qemu = Path("/home/inochi/code/qemu/specs/build/qemu-system-riscv64")
    kernel = ROOT / "build/m2-applications-20261103/m2-a-build-prep-20261103.vza88J/l1-Image"
    firmware = Path("/mnt/files/inochi/build/fw_dynamic.bin")
    inner_qemu = NFS_HOME / "m2a-refresh-qemu/bin/qemu-system-riscv64"
    uboot = NFS_HOME / ".cache/kvm-fstab-fix.aIms8z/u-boot-kvm.elf"
    for path in (base, qemu, kernel, firmware, inner_qemu, uboot, *SOURCES):
        if not path.is_file():
            raise FileNotFoundError(path)
    args.output.mkdir(parents=True)
    subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2",
                    "-b", base.name, disk.name], cwd=NFS_HOME, check=True)
    result = {"schema": "m2-a-spec-outer-v1", "status": "RUNNING",
              "run_id": args.run_id, "backend_requested": args.backend,
              "scope": scope, "overlay": str(disk),
              "base_identity": {"path": str(base), "size": base.stat().st_size,
                                "mtime_ns": base.stat().st_mtime_ns,
                                "sha256": BASE_SHA256},
              "input_sha256": {str(path): sha256(path) for path in
                               (qemu, kernel, firmware, inner_qemu, uboot, *SOURCES)}}
    atomic_json(args.output / "results.json", result)
    remote_dir.mkdir(parents=True)
    control = remote_dir / "control"
    control.mkdir()
    control.chmod(0o777)
    shutil.copy2(HERE / "run_m2a_spec_guest.sh", control / "guest.sh")
    password = getpass.getpass("L1 SSH/sudo password: ")
    ssh_socket = f"/tmp/m2a-{args.run_id}-ssh.sock"
    outer_qmp = f"/tmp/m2a-{args.run_id}-outer.qmp"
    if Path(ssh_socket).exists() or Path(outer_qmp).exists():
        raise FileExistsError("run socket already exists")
    command = outer_command(args.backend, args.run_id, args.output, qemu,
                            kernel, firmware, ssh_socket, outer_qmp)
    result["outer_command"] = command
    atomic_json(args.output / "results.json", result)
    with (args.output / "outer-qemu.log").open("wb") as qemu_log:
        vm = subprocess.Popen(command, stdout=qemu_log, stderr=subprocess.STDOUT,
                              start_new_session=True)
        ssh = ["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null", "-o",
               f"ProxyCommand=nc -U {ssh_socket}", "inochi@q6d-vm"]
        scp = ["scp", *ssh[1:-1]]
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
            destination = f"inochi@q6d-vm:/home/inochi/m2a/{args.run_id}/"
            for source in (HERE / "run_m2a_spec_l2.py", HERE / "run_q6d_l2.py",
                           HERE / "q6d_contract.py", HERE / "ring_session.py"):
                remote([*scp, str(source), destination], f"copy-{source.name}",
                       args.output, password)
            inner = (f"cd /home/inochi/m2a/{args.run_id} && python3 run_m2a_spec_l2.py "
                     f"--backend {args.backend} --run-id {args.run_id} "
                     "--qemu /home/inochi/m2a-refresh-qemu/bin/qemu-system-riscv64 "
                     "--uboot /home/inochi/.cache/kvm-fstab-fix.aIms8z/u-boot-kvm.elf "
                     f"--disk /home/inochi/{disk.name} "
                     f"--control /home/inochi/m2a/{args.run_id}/control "
                     f"--output /home/inochi/m2a/{args.run_id}/inner-results "
                     f"--application-timeout {args.application_timeout}"
                     + (f" --refresh-interval-ms {args.refresh_interval_ms}"
                        if args.refresh_interval_ms is not None else ""))
            result["inner_command"] = inner
            atomic_json(args.output / "results.json", result)
            remote([*ssh[:-1], "-tt", ssh[-1], inner], "inner-controller",
                   args.output, password, None,
                   allow_disconnect=True)
            inner_path = remote_dir / "inner-results/results.json"
            if not inner_path.is_file():
                raise RuntimeError("L2 result absent; ownership unconfirmed")
            inner_result = json.loads(inner_path.read_text())
            result["inner"] = inner_result
            result["inner_shutdown_confirmed"] = inner_result.get("shutdown_exit_code") == 0
            if not result["inner_shutdown_confirmed"]:
                raise RuntimeError("L2 not normally shut down; retain L1")
            shutil.copytree(inner_path.parent, args.output / "inner")
            shutil.copytree(control, args.output / "control")
            remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: systemctl poweroff"],
                   "l1-poweroff", args.output, password, 120, allow_disconnect=True)
            result["l1_exit_code"] = vm.wait(timeout=300)
            if result["l1_exit_code"] != 0 or "reboot: Power down" not in (
                    args.output / "l1.console").read_text(errors="replace"):
                raise RuntimeError("L1 did not power down normally")
            check = subprocess.run(["qemu-img", "check", str(disk)],
                                   capture_output=True, text=True)
            result["overlay_check"] = {"exit_code": check.returncode,
                                       "output": check.stdout + check.stderr}
            if check.returncode != 0 or inner_result.get("status") != "PASS":
                raise RuntimeError("SPEC run, capture or overlay check failed")
            result["status"] = "PASS"
        except Exception as error:
            result["status"] = "FAIL"
            result["error"] = repr(error)
        finally:
            for source, destination in ((remote_dir / "inner-results", args.output / "inner"),
                                        (control, args.output / "control")):
                if source.is_dir() and not destination.exists():
                    shutil.copytree(source, destination)
            result["l1_running"] = vm.poll() is None
            atomic_json(args.output / "results.json", result)
    print(json.dumps({"status": result["status"], "output": str(args.output),
                      "l1_running": result["l1_running"]}), flush=True)
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
