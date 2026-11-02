"""Launch one Q6 L1, stage one case, run L2, and shut down in order."""

import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import pexpect
import re
import shutil
import subprocess
import time


HERE = Path(__file__).resolve().parent
NFS_HOME = Path("/mnt/files/nfs/home/inochi")


def outer_command(backend, run_id, output, outer_qemu, kernel, firmware,
                  ssh_socket, outer_qmp, outer_shdlt=None):
    shdlt = outer_shdlt or ("on" if backend == "shdlt" else "off")
    return [str(outer_qemu), "-name", f"q6d-{run_id}-outer",
            "-machine", "virt", "-accel", "tcg,thread=multi", "-cpu",
            f"rv64,sv57=off,smstateen=off,svadu=on,svade=on,shdlt={shdlt}",
            "-smp", "8", "-m", "32G", "-bios", str(firmware),
            "-kernel", str(kernel), "-append",
            "console=ttyS0,115200n8 earlycon ignore_loglevel "
            "nfsroot=10.0.2.2:/,vers=4.2,sync,proto=tcp rw ip=dhcp "
            "root=/dev/nfs init=/lib/systemd/systemd kvm.dirty_log_observe=1",
            "-netdev", f"user,id=net0,hostfwd=unix:{ssh_socket}-:22",
            "-device", "virtio-net-pci,mac=52:54:00:12:34:56,netdev=net0",
            "-object", "rng-random,filename=/dev/urandom,id=rng0",
            "-device", "virtio-rng-pci,rng=rng0", "-display", "none",
            "-serial", f"file:{output / 'l1.console'}", "-monitor", "none",
            "-qmp", f"unix:{outer_qmp},server=on,wait=off", "-no-reboot"]


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def atomic_json(path, value):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def frozen_case_files(directory):
    manifest = json.loads((directory.parent / "manifest.json").read_text())
    matches = [item for item in manifest["cases"] if item["name"] == directory.name]
    if len(matches) != 1:
        raise ValueError("case missing or repeated in frozen manifest")
    names = tuple(sorted(matches[0]["files"]))
    if not {"input.json", "oracle.json", "page_ids.bin"}.issubset(names) or any(
            name not in ("input.json", "oracle.json", "page_ids.bin", "burst.json")
            for name in names):
        raise ValueError("invalid frozen case file list")
    for name in names:
        if sha256(directory / name) != matches[0]["files"][name]:
            raise ValueError(f"frozen case file changed: {name}")
    return names


def remote(command, label, output, password, timeout=600, allow_disconnect=False):
    child = pexpect.spawn(command[0], command[1:], encoding="utf-8", timeout=timeout)
    transcript = ""
    prompts = 0
    try:
        while True:
            match = child.expect([r"(?i)password:", "Q6D_SUDO_PASSWORD:", pexpect.EOF])
            transcript += child.before
            if match == 2:
                break
            prompts += 1
            if prompts > 2:
                raise RuntimeError(f"{label}: repeated password prompts")
            child.setecho(False)
            child.sendline(password)
        child.close()
        (output / f"{label}.log").write_text(transcript.replace(password, "[redacted]"))
        if child.exitstatus != 0 and not allow_disconnect:
            raise RuntimeError(f"{label}: exit {child.exitstatus}")
        return transcript
    finally:
        if child.isalive():
            child.close(force=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("wp", "shdlt", "off"), required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--outer-qemu", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--disk", type=Path, default=Path("/home/inochi/arch-test.qcow2"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--samples", nargs="+", default=["warmup", *(f"measured_{i}" for i in range(5))])
    parser.add_argument("--gate-trace", action="store_true")
    parser.add_argument("--outer-shdlt", choices=("on", "off"))
    parser.add_argument("--clock-probe", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,40}", args.run_id):
        parser.error("run-id must be short and filename-safe")
    if any(sample not in ("warmup", *(f"measured_{i}" for i in range(5)))
           for sample in args.samples) or len(set(args.samples)) != len(args.samples):
        parser.error("invalid or duplicate sample")
    if args.gate_trace and args.backend == "off":
        parser.error("OFF cannot claim active-backend trace")
    if args.outer_shdlt and args.backend != "off":
        parser.error("outer capability override is only for OFF")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", args.case_dir.name) or not re.fullmatch(
            r"[a-zA-Z0-9_.-]+", args.payload.name):
        parser.error("case and payload names must be shell-safe")
    if args.clock_probe and not re.fullmatch(r"[a-zA-Z0-9_.-]+", args.clock_probe.name):
        parser.error("clock probe name must be shell-safe")
    if args.clock_probe and args.clock_probe.parent != args.payload.parent:
        parser.error("clock probe must share the payload staging directory")
    if args.disk.parent != Path("/home/inochi") or not re.fullmatch(
            r"[a-zA-Z0-9_.-]+", args.disk.name):
        parser.error("disk must be a file in /home/inochi")
    host_disk = NFS_HOME / args.disk.name
    if not host_disk.is_file():
        parser.error(f"missing disk: {host_disk}")
    case_files = frozen_case_files(args.case_dir)
    sources = [args.payload, args.outer_qemu, args.kernel, args.firmware,
               HERE / "run_q6d_l2.py", HERE / "q6d_contract.py",
               *([args.clock_probe] if args.clock_probe else []),
               *([HERE / "q6e_trace.py", HERE / "q6e_contract.py"]
                 if args.gate_trace else []),
               args.case_dir.parent / "manifest.json",
               *(args.case_dir / name for name in case_files)]
    for source in sources:
        if not source.is_file():
            parser.error(f"missing input: {source}")
    args.output.mkdir(parents=True, exist_ok=False)
    password = getpass.getpass("L1 SSH/sudo password: ")
    ssh_socket = f"/tmp/q6d-{args.run_id}-ssh.sock"
    outer_qmp = f"/tmp/q6d-{args.run_id}-outer.qmp"
    if Path(ssh_socket).exists() or Path(outer_qmp).exists():
        raise FileExistsError("run socket already exists")
    command = outer_command(args.backend, args.run_id, args.output,
                            args.outer_qemu, args.kernel, args.firmware,
                            ssh_socket, outer_qmp, args.outer_shdlt)
    result = {"schema": "m2-q6-d-outer-v1", "status": "RUNNING",
              "backend_requested": args.backend, "run_id": args.run_id,
              "outer_shdlt": args.outer_shdlt or ("on" if args.backend == "shdlt" else "off"),
              "case": args.case_dir.name, "samples": args.samples,
              "disk": str(args.disk), "disk_sha256_before": sha256(host_disk),
              "outer_command": command,
              "input_sha256": {str(path): sha256(path) for path in sources}}
    atomic_json(args.output / "results.json", result)
    qemu_log = (args.output / "outer-qemu.log").open("wb")
    vm = subprocess.Popen(command, stdout=qemu_log, stderr=subprocess.STDOUT,
                          start_new_session=True)
    ssh = ["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o",
           f"ProxyCommand=nc -U {ssh_socket}", "inochi@q6d-vm"]
    scp = ["scp", *ssh[1:-1]]
    inner_shutdown_confirmed = False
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
                "then echo Q6D_IMAGE_BUSY; exit 1; fi"],
               "disk-not-in-use", args.output, password)
        remote([*ssh, f"mkdir -p /home/inochi/q6-m2/{args.run_id}/inputs/{args.case_dir.name}"],
               "mkdir", args.output, password)
        base = f"inochi@q6d-vm:/home/inochi/q6-m2/{args.run_id}"
        for source in (HERE / "run_q6d_l2.py", HERE / "q6d_contract.py",
                       *([HERE / "q6e_trace.py", HERE / "q6e_contract.py"]
                       if args.gate_trace else []), args.payload,
                       *([args.clock_probe] if args.clock_probe else [])):
            remote([*scp, str(source), f"{base}/{source.name}"],
                   f"copy-{source.name}", args.output, password)
        remote([*scp, str(args.case_dir.parent / "manifest.json"),
                f"{base}/inputs/manifest.json"], "copy-manifest", args.output, password)
        for name in case_files:
            remote([*scp, str(args.case_dir / name),
                    f"{base}/inputs/{args.case_dir.name}/{name}"],
                   f"copy-{name}", args.output, password)
        remote_dir = f"/home/inochi/q6-m2/{args.run_id}"
        sample_args = " ".join(args.samples)
        inner = (f"python3 {remote_dir}/run_q6d_l2.py --backend {args.backend} "
                 f"--run-id {args.run_id} --case-dir {remote_dir}/inputs/{args.case_dir.name} "
                 f"--payload {remote_dir}/{args.payload.name} "
                 "--qemu /home/inochi/q4-scope-fix-qemu/bin/qemu-system-riscv64 "
                 "--uboot /home/inochi/.cache/kvm-fstab-fix.aIms8z/u-boot-kvm.elf "
                 f"--disk {args.disk} "
                 f"--output {remote_dir}/inner-results --samples {sample_args}"
                 + (f" --clock-probe {remote_dir}/{args.clock_probe.name}"
                    if args.clock_probe else "")
                 + (f" --gate-trace --trace-helper {remote_dir}/q6e_trace.py"
                    if args.gate_trace else ""))
        remote([*ssh[:-1], "-tt", ssh[-1], inner], "inner-controller",
               args.output, password, 9000, allow_disconnect=True)
        nfs_result = NFS_HOME / "q6-m2" / args.run_id / "inner-results" / "results.json"
        if not nfs_result.is_file():
            raise RuntimeError("inner results absent; L2 ownership unconfirmed")
        inner_result = json.loads(nfs_result.read_text())
        result["inner"] = inner_result
        inner_shutdown_confirmed = inner_result.get("shutdown_exit_code") == 0
        if not inner_shutdown_confirmed:
            raise RuntimeError("L2 has not shut down normally; retain L1 for recovery")
        shutil.copytree(nfs_result.parent, args.output / "inner")
        remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: systemctl poweroff"],
               "l1-poweroff", args.output, password, 120, allow_disconnect=True)
        result["l1_exit_code"] = vm.wait(timeout=300)
        if result["l1_exit_code"] != 0 or "reboot: Power down" not in (
                args.output / "l1.console").read_text(errors="replace"):
            raise RuntimeError("L1 did not power down normally")
        if inner_result.get("status") != "PASS":
            raise RuntimeError("L2 series failed; evidence preserved")
        result["status"] = "PASS"
    except Exception as error:
        result["status"] = "FAIL"
        result["error"] = repr(error)
    finally:
        result["outer_pid"] = vm.pid
        result["l1_running"] = vm.poll() is None
        result["inner_shutdown_confirmed"] = inner_shutdown_confirmed
        atomic_json(args.output / "results.json", result)
        qemu_log.close()
    print(json.dumps({"status": result["status"], "output": str(args.output),
                      "l1_running": result["l1_running"]}), flush=True)
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
