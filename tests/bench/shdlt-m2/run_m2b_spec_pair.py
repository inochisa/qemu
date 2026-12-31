"""Run two fresh, identical SPEC L2s concurrently inside one fresh L1."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import getpass
import json
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
QEMU_ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
from run_m2a_spec_l2 import (SPEC_BENCHMARKS, signal,
                             vcpu_counter_total)  # noqa: E402
from run_m2a_spec_outer import (BASE_SHA256, ROOT, check_scope)  # noqa: E402
from run_q6d_outer import (NFS_HOME, atomic_json, outer_command, remote, sha256)  # noqa: E402
from m2b_identity import parse_identities  # noqa: E402
from m2b_observer import (check_observer, observer_available, observer_deltas,
                          observer_snapshot, identity_key, snapshot_contexts)  # noqa: E402

COMPONENTS = ("502.gcc_r", "505.mcf_r", "520.omnetpp_r", "519.lbm_r",
              "531.deepsjeng_r")
INTERVAL_MS = 10_000
L1_HARTS = ((2, 3), (4, 5))


def finish_identity_capture(capture, control, vcpus):
    capture("end")
    evidence = json.loads((control / "identity-capture.json").read_text())
    if (evidence.get("status") != "PASS" or
            evidence.get("method") != "trace_pipe" or
            evidence.get("reader", {}).get("status") != "PASS" or
            evidence.get("reader", {}).get("drained") is not True or
            evidence.get("trace_sha256") != sha256(control / "identity.trace")):
        raise RuntimeError("identity capture incomplete or inconsistent")
    return parse_identities((control / "identity.trace").read_text(), vcpus)


def cleanup_identity_capture(capture, result):
    try:
        capture("end", cleanup=True)
    except Exception as error:
        result["identity_cleanup_error"] = repr(error)


class OuterQmp:
    def __init__(self, path, output):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(120)
        self.sock.connect(str(path))
        self.stream = self.sock.makefile("rb")
        self.log = output.open("w", buffering=1)
        self.ident = 0
        if "QMP" not in json.loads(self.stream.readline()):
            raise RuntimeError("outer QMP greeting absent")
        self.command("qmp_capabilities")

    def command(self, name, arguments=None):
        self.ident += 1
        request = {"execute": name, "id": self.ident}
        if arguments is not None:
            request["arguments"] = arguments
        self.log.write(json.dumps({"send": request, "time_ns": time.monotonic_ns()}) + "\n")
        self.sock.sendall(json.dumps(request).encode() + b"\n")
        while True:
            reply = json.loads(self.stream.readline())
            self.log.write(json.dumps({"receive": reply, "time_ns": time.monotonic_ns()}) + "\n")
            if "event" in reply:
                continue
            if reply.get("id") != self.ident or "error" in reply:
                raise RuntimeError(f"outer QMP {name}: {reply}")
            return reply["return"]

    def close(self):
        self.stream.close()
        self.sock.close()
        self.log.close()


def repetition_pair(values):
    pair = tuple(values)
    if pair not in ((0, 1), (2, 3)):
        raise ValueError("a pair must be repetitions 0/1 or 2/3")
    return pair


def pair_metrics(records):
    a, b = records
    starts = (a["go_l1_ns"], b["go_l1_ns"])
    ends = (a["post_l1_ns"], b["post_l1_ns"])
    if any(type(value) is not int for value in (*starts, *ends)):
        raise ValueError("missing L1 ROI boundaries")
    overlap = max(0, min(ends) - max(starts))
    shorter = min(end - start for start, end in zip(starts, ends))
    if shorter <= 0:
        raise ValueError("invalid L1 ROI")
    return {"overlap_fraction_shorter_roi": overlap / shorter,
            "pair_makespan_seconds": (max(ends) - min(starts)) / 1e9,
            "roi_seconds": [(end - start) / 1e9
                            for start, end in zip(starts, ends)]}


def ssh_command(ssh, command):
    return [*ssh, command]


def rsf_runtime(control, benchmark):
    files = list((control / "official-results").glob("*.rsf"))
    if len(files) != 1:
        raise RuntimeError("expected exactly one official SPEC raw report")
    suite_key = benchmark.replace(".", "_")
    pattern = re.compile(
        rf"^spec\.cpu2017\.results\.{re.escape(suite_key)}\.base\.000\.copytime000:\s*([0-9.]+)\s*$",
        re.MULTILINE)
    matches = pattern.findall(files[0].read_text())
    if len(matches) != 1:
        raise RuntimeError(f"SPEC runtime absent or ambiguous for {benchmark}")
    return float(matches[0])


def check_inner(record, backend, affinity, collection="bitmap"):
    expected = {"off": "OFF_NO_SESSION", "wp": "WP", "shdlt": "SHDLT"}[backend]
    inner = record.get("inner", {})
    if (inner.get("status") != "PASS" or
            inner.get("backend_effective") != expected or
            inner.get("spec_validation_status") != "PASS" or
            inner.get("runcpu_status") != "PASS" or
            inner.get("shutdown_exit_code") != 0):
        raise RuntimeError(f"L2 result did not pass: {record.get('run_id')}")
    version = "v4" if collection == "ring" else "v3"
    if (inner.get("schema") != f"m2-b-spec-l2-{version}" or
            inner.get("collection", "bitmap") != collection or
            inner.get("vcpu_count") != 2 or
            inner.get("observer_sync") is not True or
            [item.get("l1_hart") for item in inner.get("vcpu_affinity", [])] != list(affinity)):
        raise RuntimeError("L2 dual-vCPU affinity contract changed")
    if backend != "off" and inner.get("epoch_coverage", {}).get("coverage") != "PASS":
        raise RuntimeError("periodic refresh did not cover the SPEC ROI")


def pair_self_test():
    assert repetition_pair((0, 1)) == (0, 1)
    assert repetition_pair((2, 3)) == (2, 3)
    for invalid in ((0, 2), (1, 2), (2, 3, 4)):
        try:
            repetition_pair(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid repetition pair accepted: {invalid}")
    metrics = pair_metrics(({"go_l1_ns": 0, "post_l1_ns": 100},
                            {"go_l1_ns": 10, "post_l1_ns": 110}))
    assert metrics["overlap_fraction_shorter_roi"] == 0.9
    assert ssh_command(["ssh", "host"], "true") == ["ssh", "host", "true"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark", choices=COMPONENTS)
    parser.add_argument("--backend", choices=("off", "shdlt", "wp"))
    parser.add_argument("--collection", choices=("bitmap", "ring"),
                        default="bitmap")
    parser.add_argument("--repetitions", nargs=2, type=int)
    parser.add_argument("--run-prefix", default="m2b-1107")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--application-timeout", type=int, default=21_600,
                        help="seconds before a progress advisory; does not stop SPEC")
    parser.add_argument("--inner-qemu", type=Path,
                        help="explicit independent multi-vCPU QEMU installation")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        pair_self_test()
        print("self-test PASS", flush=True)
        return
    if args.benchmark is None or args.backend is None or args.repetitions is None:
        parser.error("benchmark, backend and repetitions are required")
    if args.collection == "ring" and args.backend == "off":
        parser.error("ring requires WP or SHDLT")
    try:
        reps = repetition_pair(args.repetitions)
    except ValueError as error:
        parser.error(str(error))
    if (args.output is None or args.inner_qemu is None or
            not re.fullmatch(r"[a-z0-9-]{1,14}", args.run_prefix)):
        parser.error("output, inner-qemu and a short lowercase run prefix are required")
    if args.application_timeout <= 0:
        parser.error("application timeout advisory must be positive")

    scope = check_scope()
    base = NFS_HOME / "arch-test.qcow2"
    outer_qemu = QEMU_ROOT / "build/qemu-system-riscv64"
    kernel = ROOT / "build/m2-applications-20261103/m2-a-build-prep-20261103.vza88J/l1-Image"
    firmware = Path("/mnt/files/inochi/build/fw_dynamic.bin")
    inner_qemu = args.inner_qemu.resolve()
    try:
        guest_inner_qemu = Path("/home/inochi") / inner_qemu.relative_to(NFS_HOME.resolve())
    except ValueError as error:
        raise ValueError("inner QEMU must be installed in NFS home") from error
    uboot = NFS_HOME / ".cache/kvm-fstab-fix.aIms8z/u-boot-kvm.elf"
    guest_script = HERE / "run_m2a_spec_guest.sh"
    l2_sources = (HERE / "run_m2a_spec_l2.py", HERE / "run_q6d_l2.py",
                  HERE / "q6d_contract.py", HERE / "m2b_identity.py",
                  HERE / "ring_session.py")
    inputs = (Path(__file__), guest_script, *l2_sources,
              HERE / "run_m2a_spec_outer.py", HERE / "run_q6d_outer.py",
              HERE / "m2b_observer.py",
              outer_qemu, kernel, firmware, inner_qemu, uboot, base)
    for path in inputs:
        if not path.is_file():
            raise FileNotFoundError(path)
    if args.output.exists():
        raise FileExistsError(args.output)
    if subprocess.run(["fuser", str(base)], capture_output=True).returncode == 0:
        raise RuntimeError("base image is already in use")
    if sha256(base) != BASE_SHA256:
        raise RuntimeError("base image hash changed")

    slug = args.benchmark.replace(".", "-").removesuffix("_r")
    run_ids = [f"{args.run_prefix}-{slug}-{args.backend}-r{rep}" for rep in reps]
    l1_id = f"{run_ids[0]}-l1"
    disks = [NFS_HOME / f"arch-test-{run_id}.qcow2" for run_id in run_ids]
    remote_dirs = [NFS_HOME / "m2b" / run_id for run_id in run_ids]
    sockets = (Path(f"/tmp/m2b-{l1_id}-ssh.sock"),
               Path(f"/tmp/m2b-{l1_id}-outer.qmp"))
    if any(path.exists() for path in (*disks, *remote_dirs, *sockets)):
        raise FileExistsError("pair output, overlay, remote directory or socket exists")

    args.output.mkdir(parents=True)
    password = getpass.getpass("L1 SSH/sudo password: ")
    result = {"schema": "m2-b-spec-two-l2-pair-v3", "status": "RUNNING",
              "benchmark": args.benchmark, "backend": args.backend,
              "repetitions": list(reps), "run_ids": run_ids, "l1_id": l1_id,
              "vcpu_count_per_l2": 2, "spec_copies_per_l2": 1,
              "inner_qemu_guest_path": str(guest_inner_qemu),
              "l1_harts_by_run": dict(zip(run_ids, L1_HARTS)),
              "observer": {"status": "PENDING", "instrumented": True,
                           "scope": "VM_VCPU", "consistency": "APPROXIMATE",
                           "window": "baseline-before-GO to per-L2 snapshot-after-STOP",
                           "physical_semantics": "completed physical logger writes",
                           "commit_semantics": "successful CAS and INDEX increment",
                           "query": "x-query-shdlt-observer"},
              "refresh_interval_ms": INTERVAL_MS if args.backend != "off" else None,
              "scope": scope, "started_ns": time.time_ns(), "runs": {},
              "input_sha256": {str(path): sha256(path) for path in inputs},
              "base_identity": {"path": str(base), "size": base.stat().st_size,
                                "sha256": BASE_SHA256}}
    if args.collection == "ring":
        result.update(schema="m2-b-spec-two-l2-pair-v4", collection="ring")
    atomic_json(args.output / "results.json", result)
    for run_id, disk, remote_dir in zip(run_ids, disks, remote_dirs):
        subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2",
                        "-b", base.name, disk.name], cwd=NFS_HOME, check=True)
        control = remote_dir / "control"
        control.mkdir(parents=True)
        control.chmod(0o777)
        shutil.copy2(guest_script, control / "guest.sh")
        for source in l2_sources:
            shutil.copy2(source, remote_dir / source.name)
        result["runs"][run_id] = {"state": "PREPARED", "overlay": str(disk),
                                   "remote_dir": str(remote_dir)}
    atomic_json(args.output / "results.json", result)

    command = outer_command(args.backend, l1_id, args.output, outer_qemu,
                            kernel, firmware, str(sockets[0]), str(sockets[1]))
    result["outer_command"] = command
    atomic_json(args.output / "results.json", result)
    ssh = ["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o",
           f"ProxyCommand=nc -U {sockets[0]}", "inochi@q6d-vm"]
    scp = ["scp", *ssh[1:-1]]
    vm = None
    qmp = None
    ssh_ready = False
    launched = set()
    registered = []
    identity_capture = False
    identities = {run_id: [] for run_id in run_ids}
    with (args.output / "outer-qemu.log").open("wb") as outer_log:
        try:
            vm = subprocess.Popen(command, stdout=outer_log, stderr=subprocess.STDOUT,
                                  start_new_session=True)
            deadline = time.monotonic() + 900
            ssh_attempt = 0
            while True:
                if vm.poll() is not None:
                    raise RuntimeError(f"L1 exited during boot: {vm.returncode}")
                ssh_attempt += 1
                try:
                    remote([*ssh, "true"], f"ssh-ready-{ssh_attempt:03d}",
                           args.output, password, 20)
                    ssh_ready = True
                    break
                except Exception:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("L1 SSH boot timeout")
                    time.sleep(5)

            qmp = OuterQmp(sockets[1], args.output / "outer-qmp.jsonl")
            observer_available(qmp)
            cpus = qmp.command("query-cpus-fast")
            if {cpu["cpu-index"] for cpu in cpus} != set(range(8)):
                raise RuntimeError("outer L1 topology is not eight CPUs")
            result["observer"]["status"] = "PREPARING"
            atomic_json(args.output / "results.json", result)

            for run_id, remote_dir in zip(run_ids, remote_dirs):
                destination = f"inochi@q6d-vm:/home/inochi/m2b/{run_id}/"
                for source in l2_sources:
                    remote([*scp, str(source), destination],
                           f"stage-{run_id}-{source.name}", args.output, password)
                probe = shlex.join(["test", "-f", f"/home/inochi/m2b/{run_id}/run_m2a_spec_l2.py"])
                remote(ssh_command(ssh, probe), f"probe-{run_id}",
                       args.output, password)

            def capture_identity(action, *, cleanup=False):
                command = shlex.join([
                    "sudo", "-S", "-p", "Q6D_SUDO_PASSWORD:", "python3",
                    f"/home/inochi/m2b/{run_ids[0]}/m2b_identity.py", action,
                    "--run-id", l1_id,
                    "--output", f"/home/inochi/m2b/{run_ids[0]}/control"])
                label = f"identity-{action}" + ("-cleanup" if cleanup else "")
                return remote(ssh_command(ssh, command), label,
                              args.output, password)

            if args.backend == "shdlt":
                capture_identity("begin")
                identity_capture = True

            for run_id in run_ids:
                result["runs"][run_id]["state"] = "RUNNING"
            result["pair_launch_ns"] = time.time_ns()
            atomic_json(args.output / "results.json", result)

            def run_one(run_id, disk, remote_dir, affinity):
                cmd = ["python3", "run_m2a_spec_l2.py", "--backend", args.backend,
                       "--collection", args.collection,
                       "--benchmark", args.benchmark, "--run-id", run_id,
                       "--qemu", str(guest_inner_qemu),
                       "--uboot", "/home/inochi/.cache/kvm-fstab-fix.aIms8z/u-boot-kvm.elf",
                       "--disk", f"/home/inochi/{disk.name}",
                       "--control", f"/home/inochi/m2b/{run_id}/control",
                       "--output", f"/home/inochi/m2b/{run_id}/inner-results",
                       "--application-timeout", str(args.application_timeout),
                       "--vcpu-affinity", *(str(hart) for hart in affinity),
                       "--observer-sync"]
                if args.backend != "off":
                    cmd += ["--refresh-interval-ms", str(INTERVAL_MS)]
                remote_command = (f"cd /home/inochi/m2b/{run_id} && " + shlex.join(cmd))
                record = {"run_id": run_id, "state": "RUNNING",
                          "dispatch_ns": time.time_ns(), "command": remote_command}
                launched.add(run_id)
                try:
                    remote([*ssh[:-1], "-tt", ssh[-1], remote_command],
                           f"controller-{run_id}", args.output, password,
                           None, allow_disconnect=True)
                except Exception as error:
                    record["remote_error"] = repr(error)
                inner_path = remote_dir / "inner-results"
                result_path = inner_path / "results.json"
                if result_path.is_file():
                    inner = json.loads(result_path.read_text())
                    record["inner"] = inner
                    record["state"] = inner.get("status", "UNKNOWN")
                    target = args.output / run_id
                    target.mkdir()
                    shutil.copytree(remote_dir / "control", target / "control")
                    shutil.copytree(inner_path, target / "inner")
                    if inner.get("application_validation") == "PASS":
                        record["spec_reported_seconds"] = rsf_runtime(
                            target / "control", args.benchmark)
                else:
                    record["state"] = "MISSING_INNER_RESULT"
                if record.get("inner", {}).get("shutdown_exit_code") == 0:
                    check = subprocess.run(["qemu-img", "check", str(disk)],
                                           capture_output=True, text=True)
                    record["overlay_check"] = {"exit_code": check.returncode,
                                                "output": check.stdout + check.stderr}
                    record["overlay_sha256"] = sha256(disk)
                else:
                    record["overlay_check"] = {"status": "NOT_RUN_L2_NOT_SHUTDOWN"}
                return record

            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(run_one, run_id, disk, remote_dir, affinity)
                           for run_id, disk, remote_dir, affinity in
                           zip(run_ids, disks, remote_dirs, L1_HARTS)]
                try:
                    ready = set()
                    deadline = time.monotonic() + 2400
                    while len(ready) != len(run_ids):
                        for run_id, remote_dir, future in zip(run_ids, remote_dirs, futures):
                            marker = remote_dir / "control/observer-ready.json"
                            if marker.exists():
                                if json.loads(marker.read_text()).get("run_id") != run_id:
                                    raise RuntimeError("wrong observer-ready identity")
                                ready.add(run_id)
                            elif future.done():
                                raise RuntimeError(f"L2 exited before observer-ready: {run_id}")
                        if time.monotonic() >= deadline:
                            raise TimeoutError("dual-vCPU SPEC observer-ready timeout")
                        if len(ready) < len(run_ids):
                            time.sleep(0.5)
                    if identity_capture:
                        control = remote_dirs[0] / "control"
                        vcpus = {run_id: json.loads(
                            (directory / "control/observer-ready.json").read_text())["vcpus"]
                            for run_id, directory in zip(run_ids, remote_dirs)}
                        identities = finish_identity_capture(capture_identity, control, vcpus)
                        identity_capture = False
                        for filename in ("identity.trace", "identity-capture.json",
                                         "identity-reader.log"):
                            shutil.copy2(control / filename, args.output / filename)
                        result["observer"]["identity_evidence_sha256"] = {
                            name: sha256(args.output / name)
                            for name in ("identity.trace", "identity-capture.json",
                                         "identity-reader.log")}
                        for contexts in identities.values():
                            for identity in contexts:
                                qmp.command("x-shdlt-observer-register", {"context": identity})
                                registered.append(identity)
                    result["observer"]["identities"] = identities
                    before = observer_snapshot(qmp)
                    # Require the new registration to be visible before GO.
                    expected = {identity_key(identity) for contexts in identities.values()
                                for identity in contexts}
                    if set(snapshot_contexts(before)) != expected:
                        raise RuntimeError("observer registration does not match L2 identities")
                    result["observer"]["before"] = before
                    result["observer"]["baseline_ns"] = time.monotonic_ns()
                    result["observer"]["status"] = "ARMED"
                    for run_id, remote_dir in zip(run_ids, remote_dirs):
                        signal(remote_dir / "control", "observer-go.json", run_id, "pre")
                    ended = set()
                    while len(ended) != len(run_ids):
                        for run_id, remote_dir, future in zip(
                                run_ids, remote_dirs, futures):
                            if run_id in ended:
                                continue
                            marker = remote_dir / "control/observer-end-ready.json"
                            if marker.exists():
                                terminal = json.loads(marker.read_text())
                                if (terminal.get("run_id") != run_id or
                                        terminal.get("logging_stopped") is not True):
                                    raise RuntimeError("wrong observer-end identity")
                                snapshot = observer_snapshot(qmp)
                                result["observer"].setdefault("ends", {})[run_id] = {
                                    "snapshot_ns": time.monotonic_ns(),
                                    "snapshot": snapshot,
                                    "inner_boundary": terminal}
                                atomic_json(args.output / "results.json", result)
                                for identity in identities[run_id]:
                                    qmp.command("x-shdlt-observer-unregister", {"context": identity})
                                    registered.remove(identity)
                                signal(remote_dir / "control", "observer-end-ack.json",
                                       run_id, "post")
                                ended.add(run_id)
                            elif future.done():
                                raise RuntimeError(f"L2 exited before observer end: {run_id}")
                        if len(ended) < len(run_ids):
                            time.sleep(0.5)
                    records = []
                    for run_id, future in zip(run_ids, futures):
                        record = future.result()
                        result["runs"][run_id] = record
                        atomic_json(args.output / "results.json", result)
                        records.append(record)
                    if args.backend == "shdlt":
                        result["observer"]["valid_entries_by_l2"] = {
                            run_id: vcpu_counter_total(
                                record["inner"]["session"]["dirty_counter_delta"],
                                "dirty_harvest_entries")
                            for run_id, record in zip(run_ids, records)
                        }
                        if any(not count for count in result["observer"]["valid_entries_by_l2"].values()):
                            raise RuntimeError("an SHDLT L2 has no valid harvested logger entries")
                    # Only judge counts after both official SPEC archives exist.
                    result["observer"]["l2_totals"] = {}
                    for run_id in run_ids:
                        terminal = result["observer"]["ends"][run_id]["snapshot"]
                        deltas = observer_deltas(before, terminal, identities[run_id])
                        result["observer"]["l2_totals"][run_id] = check_observer(
                            deltas, args.backend)
                    result["observer"]["status"] = "PASS"
                    atomic_json(args.output / "results.json", result)
                except Exception:
                    for remote_dir, run_id in zip(remote_dirs, run_ids):
                        control = remote_dir / "control"
                        # A completed benchmark must still validate and archive.
                        if (control / "observer-end-ready.json").exists():
                            ack = control / "observer-end-ack.json"
                            if not ack.exists():
                                signal(control, ack.name, run_id, "post")
                        elif not (control / "post.done.json").exists():
                            atomic_json(control / "observer-abort.json", {"run_id": run_id})
                            atomic_json(control / "abort.json", {"run_id": run_id})
                    for run_id, remote_dir, future in zip(run_ids, remote_dirs, futures):
                        try:
                            record = future.result()
                        except Exception as error:
                            record = {"run_id": run_id, "state": "FAIL",
                                      "error": repr(error)}
                            inner_path = remote_dir / "inner-results/results.json"
                            if inner_path.is_file():
                                record["inner"] = json.loads(inner_path.read_text())
                        result["runs"][run_id] = record
                        atomic_json(args.output / "results.json", result)
                    raise
            for record, affinity in zip(records, L1_HARTS):
                check_inner(record, args.backend, affinity, args.collection)
                if record.get("overlay_check", {}).get("exit_code") != 0:
                    raise RuntimeError(f"overlay check failed: {record['run_id']}")
            result["pair_metrics"] = pair_metrics([record["inner"] for record in records])
            if result["pair_metrics"]["overlap_fraction_shorter_roi"] < 0.90:
                raise RuntimeError("L2 SPEC ROIs did not overlap by at least 90%")
            result["resource_after_pair"] = remote(
                ssh_command(ssh, "cat /proc/loadavg /proc/pressure/cpu /proc/pressure/memory /proc/pressure/io"),
                "resource-after-pair", args.output, password)
            if sha256(base) != BASE_SHA256:
                raise RuntimeError("backing image changed during pair")
            result["status"] = "PASS"
        except (Exception, KeyboardInterrupt) as error:
            result["status"] = "FAIL"
            result["error"] = repr(error)
            if result["observer"]["status"] != "PASS":
                result["observer"]["status"] = "FAIL"
        finally:
            if identity_capture:
                cleanup_identity_capture(capture_identity, result)
            if qmp is not None:
                try:
                    for identity in registered:
                        run_id = identity["run-id"]
                        inner = result.get("runs", {}).get(run_id, {}).get("inner", {})
                        if (run_id not in result["observer"].get("ends", {}) and
                                inner.get("shutdown_exit_code") != 0 and
                                inner.get("session", {}).get("stop", {}).get("state") != "closed"):
                            result.setdefault("observer_contexts_retained", []).append(identity)
                            result["status"] = "FAIL"
                            continue
                        qmp.command("x-shdlt-observer-unregister", {"context": identity})
                except Exception as error:
                    result["observer_shutdown_error"] = repr(error)
                    result["status"] = "FAIL"
                qmp.close()
            safe_to_poweroff = (ssh_ready and all(
                run_id not in launched or
                result.get("runs", {}).get(run_id, {}).get("inner", {}).get(
                    "shutdown_exit_code") == 0 for run_id in run_ids))
            if vm is not None and vm.poll() is None and safe_to_poweroff:
                try:
                    remote([*ssh, "sudo -S -p Q6D_SUDO_PASSWORD: systemctl poweroff"],
                           "l1-poweroff", args.output, password, 120,
                           allow_disconnect=True)
                    result["l1_exit_code"] = vm.wait(timeout=300)
                    result["l1_normal_shutdown"] = (
                        result["l1_exit_code"] == 0 and "reboot: Power down" in
                        (args.output / "l1.console").read_text(errors="replace"))
                    if not result["l1_normal_shutdown"]:
                        result["status"] = "FAIL"
                        result.setdefault("error", "L1 did not power off normally")
                except Exception as error:
                    result["status"] = "FAIL"
                    result["l1_shutdown_error"] = repr(error)
            result["l1_running"] = vm is not None and vm.poll() is None
            result["finished_ns"] = time.time_ns()
            atomic_json(args.output / "results.json", result)
    print(json.dumps({"status": result["status"], "output": str(args.output),
                      "l1_running": result["l1_running"]}), flush=True)
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
