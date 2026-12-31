"""Run one official SPEC ref command group inside one managed L2 KVM VM."""

import argparse
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import time

from q6d_contract import counter_deltas
from run_q6d_l2 import L2Runner, atomic_json, sha256
import ring_session

SPEC_BENCHMARKS = (
    "502.gcc_r", "505.mcf_r", "519.lbm_r", "520.omnetpp_r",
    "531.deepsjeng_r",
)


def wait_file(runner, path, timeout, drain_qmp=False, advisory=False):
    deadline = time.monotonic() + timeout
    while True:
        if path.name.startswith("observer-") and (path.parent / "observer-abort.json").exists():
            raise RuntimeError("outer observer aborted")
        if path.exists():
            return json.loads(path.read_text())
        if (path.name in ("pre.ready.json", "post.done.json") and
                (path.parent / "run.complete.json").exists()):
            raise RuntimeError(f"SPEC exited before {path.name}")
        if runner.process.poll() is not None:
            raise RuntimeError(f"L2 exited while waiting for {path.name}")
        if deadline is not None and time.monotonic() >= deadline:
            if not advisory:
                raise TimeoutError(f"waiting for {path.name}")
            runner.results.setdefault("wait_advisories", []).append({
                "file": path.name, "threshold_seconds": timeout,
                "time_ns": time.monotonic_ns()})
            atomic_json(runner.out / "results.json", runner.results)
            deadline = None
        readers = [runner.master]
        if drain_qmp:
            readers.append(runner.sock)
        ready = select.select(readers, [], [], 1)[0]
        if runner.master in ready:
            runner.console.write(os.read(runner.master, 65536))
        if drain_qmp and runner.sock in ready:
            event = json.loads(runner.stream.readline())
            runner.qmp_log.write(json.dumps({"clock": "L1_MONOTONIC",
                                              "time_ns": time.monotonic_ns(),
                                              "receive": event}) + "\n")
            if event.get("event") != runner.window_event:
                raise RuntimeError("unexpected QMP message during SPEC")
            runner.results.setdefault("epoch_events", []).append(event["data"])


def signal(control, name, run_id, stage, **fields):
    path = control / name
    if path.exists():
        raise FileExistsError(path)
    atomic_json(path, {"run_id": run_id, "stage": stage,
                       "clock": "L1_MONOTONIC", "time_ns": time.monotonic_ns(),
                       **fields})


def pin_vcpus(cpus, affinity):
    if len(cpus) != len(affinity) or {cpu.get("cpu-index") for cpu in cpus} != set(range(len(affinity))):
        raise RuntimeError("L2 vCPU topology does not match affinity contract")
    pinned = []
    for cpu in sorted(cpus, key=lambda item: item["cpu-index"]):
        thread_id = cpu.get("thread-id")
        core = affinity[cpu["cpu-index"]]
        if type(thread_id) is not int or thread_id <= 0:
            raise RuntimeError("L2 vCPU has no host thread ID")
        os.sched_setaffinity(thread_id, {core})
        if os.sched_getaffinity(thread_id) != {core}:
            raise RuntimeError("L2 vCPU affinity did not take effect")
        pinned.append({"vcpu": cpu["cpu-index"], "l1_hart": core,
                       "l1_thread_id": thread_id})
    return pinned


def vcpu_counter_total(counters, name):
    return sum(value for key, value in counters.items()
               if key.startswith("vcpu/") and key.endswith("/" + name))


def check_vcpu_threads(cpus, registered):
    actual = {(cpu["cpu-index"], cpu["thread-id"]) for cpu in cpus}
    expected = {(cpu["vcpu"], cpu["l1_thread_id"]) for cpu in registered}
    if len(actual) != len(cpus) or actual != expected:
        raise RuntimeError("vCPU lifetime/topology changed during observation")


def expected_backend_counters(backend, counters):
    if backend == "wp":
        return (vcpu_counter_total(counters, "dirty_wp_initial") +
                vcpu_counter_total(counters, "dirty_wp_fast")) > 0
    if backend == "shdlt":
        return vcpu_counter_total(counters, "dirty_harvest_entries") > 0
    return True


def require_periodic_armed(started, interval_ms):
    if (started.get("state") != "armed" or
            type(started.get("id")) is not int or
            started.get("refresh-policy") != "periodic-time" or
            started.get("refresh-interval-ms") != interval_ms or
            started.get("ram-pages", 0) <= 4096):
        raise RuntimeError("full-RAM periodic dirty session did not arm")
    return started["id"]


def validate_epoch_stream(events, stopped, started, session_id, interval_ms,
                          go_ns, done_ns):
    interval_ns = interval_ms * 1_000_000
    if (not isinstance(events, list) or len(events) < 2 or
            type(go_ns) is not int or type(done_ns) is not int or
            done_ns <= go_ns):
        raise RuntimeError("periodic epoch stream does not cover the run")
    if (stopped.get("state") != "closed" or stopped.get("id") != session_id or
            stopped.get("epoch-count") != len(events) or
            stopped.get("refresh-policy") != "periodic-time" or
            stopped.get("refresh-interval-ms") != interval_ms or
            stopped.get("ram-pages") != started.get("ram-pages") or
            stopped.get("missed-deadlines") != 0):
        raise RuntimeError("periodic session stop metadata is inconsistent")

    periodic = []
    for index, event in enumerate(events, 1):
        summary = event.get("summary", {})
        if event.get("id") != session_id or summary.get("epoch") != index:
            raise RuntimeError("periodic epoch identity/order is invalid")
        if summary.get("skipped-deadlines") != 0:
            raise RuntimeError("periodic session skipped a deadline")
        requested = summary.get("requested-ns")
        started_ns = summary.get("started-ns")
        ended_ns = summary.get("ended-ns")
        if (any(type(value) is not int for value in
                (requested, started_ns, ended_ns)) or
                started_ns < requested or ended_ns < started_ns):
            raise RuntimeError("periodic epoch timestamps are invalid")
        if any(type(summary.get(key)) is not int or summary[key] < 0
               for key in ("collect-ns", "rearm-ns", "pause-ns")):
            raise RuntimeError("periodic epoch cost fields are invalid")
        trigger = summary.get("trigger")
        if index == len(events):
            if trigger != "stop" or stopped.get("last-epoch") != summary:
                raise RuntimeError("final epoch is not the matching stop epoch")
        else:
            if trigger != "periodic-time":
                raise RuntimeError("non-final epoch was not periodic")
            if requested != started["armed-ns"] + index * interval_ns:
                raise RuntimeError("periodic epoch deadline sequence is discontinuous")
            periodic.append(requested)

    after_go = [requested for requested in periodic if requested >= go_ns]
    if (not after_go or after_go[0] > go_ns + interval_ns or
            periodic[-1] < done_ns - interval_ns):
        raise RuntimeError("periodic epochs do not cover GO-to-DONE window")
    return {"periodic_epochs": len(periodic),
            "first_periodic_deadline_ns": periodic[0],
            "last_periodic_deadline_ns": periodic[-1],
            "go_l1_ns": go_ns, "done_l1_ns": done_ns,
            "coverage": "PASS"}


class SpecRunner(L2Runner):
    def archive_spec(self):
        self.archive_attempted = True
        self.send(f"sh /mnt/m2actl/guest.sh archive {self.args.run_id} "
                  f"{self.args.benchmark} && "
                  "echo M2A_ARCHIVED || echo M2A_ARCHIVE_FAILED")
        archived = self.serial_until(
            rb"M2A_(?:ARCHIVED|ARCHIVE_FAILED)\r*\n",
            max(600, self.args.application_timeout))
        if b"M2A_ARCHIVE_FAILED" in archived:
            self.results["archive_status"] = "FAIL"
            raise RuntimeError("SPEC official result archive failed")
        self.serial_until(rb"\]# ", 120)
        self.results["official"] = wait_file(
            self, self.args.control / "archive.json", 30)
        self.results["archive_status"] = "PASS"
        self.results["spec_validation_status"] = self.results["official"]["status"]
        self.results["application_validation"] = (
            "PASS" if self.results["runcpu_status"] == "PASS" and
            self.results["spec_validation_status"] == "PASS" else "FAIL")

    def run_spec(self):
        args, control = self.args, self.args.control
        ring = getattr(args, "collection", "bitmap") == "ring"
        self.window_event = ring_session.EVENT if ring else "X_DIRTY_LOG_EPOCH"
        accel = "kvm"
        if ring:
            accel += f",dirty-ring-size={ring_session.RING_SIZE}"
        self.spec_launched = False
        qmp_path = Path(f"/tmp/m2a-{args.run_id}.qmp")
        if qmp_path.exists():
            raise FileExistsError(qmp_path)
        command = [str(args.qemu), "-name", f"m2a-{args.run_id}",
                   "-machine", "virt", "-accel", accel, "-cpu", "host",
                   "-smp", str(len(args.vcpu_affinity) if getattr(args, "vcpu_affinity", None) else 1),
                   "-m", "2G", "-bios", "none", "-kernel",
                   str(args.uboot), "-drive",
                   f"file={args.disk},format=qcow2,if=virtio", "-nic", "none",
                   "-virtfs", f"local,path={control},mount_tag=m2actl,security_model=none",
                   "-display", "none", "-monitor", "none", "-serial", "stdio",
                   "-qmp", f"unix:{qmp_path},server=on,wait=off", "-no-reboot"]
        self.results["qemu_command"] = command
        atomic_json(self.out / "results.json", self.results)
        self.stderr = (self.out / "qemu.log").open("wb")
        self.console = (self.out / "serial.log").open("wb", buffering=0)
        self.qmp_log = (self.out / "qmp.jsonl").open("w", buffering=1)
        master, slave = os.openpty()
        self.master = master
        self.process = subprocess.Popen(command, stdin=slave, stdout=slave,
                                        stderr=self.stderr, start_new_session=True)
        os.close(slave)
        self.serial_until(rb"login: ", 900)
        self.send("root")
        self.serial_until(rb"\]# ", 120)
        self.shell_ready = True
        self.send("stty -echo; mkdir -p /mnt/m2actl && mount -t 9p -o "
                  "trans=virtio,version=9p2000.L m2actl /mnt/m2actl && "
                  "echo M2A_CONTROL_READY")
        self.serial_until(rb"M2A_CONTROL_READY\r*\n", 120)
        self.serial_until(rb"\]# ", 120)
        self.send(f"sh /mnt/m2actl/guest.sh prepare {args.run_id} "
                  f"{args.benchmark} && "
                  "echo M2A_PREPARED || echo M2A_PREPARE_FAILED")
        prepared = self.serial_until(rb"M2A_(?:PREPARED|PREPARE_FAILED)\r*\n", 120)
        if b"M2A_PREPARE_FAILED" in prepared:
            raise RuntimeError("SPEC guest preparation failed")
        self.serial_until(rb"\]# ", 120)
        self.results["prepared"] = wait_file(self, control / "prepared.json", 30)
        if self.results["prepared"].get("benchmark") != args.benchmark:
            raise RuntimeError("prepared SPEC benchmark identity mismatch")
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(120)
        self.sock.connect(str(qmp_path))
        self.stream = self.sock.makefile("rb")
        if "QMP" not in json.loads(self.stream.readline()):
            raise RuntimeError("QMP greeting absent")
        self.qmp("qmp_capabilities")
        if self.qmp("query-kvm") != {"enabled": True, "present": True}:
            raise RuntimeError("inner QEMU is not using KVM")
        if getattr(args, "vcpu_affinity", None):
            self.results["vcpu_affinity"] = pin_vcpus(
                self.qmp("query-cpus-fast"), args.vcpu_affinity)
        self.results["stats_schema"] = self.qmp("query-stats-schemas", {"provider": "kvm"})
        self.send(f"sh /mnt/m2actl/guest.sh run {args.run_id} {args.benchmark} "
                  "> /mnt/m2actl/launcher.log 2>&1 < /dev/null & echo M2A_LAUNCHED")
        self.spec_launched = True
        self.serial_until(rb"M2A_LAUNCHED\r*\n", 120)
        self.serial_until(rb"\]# ", 120)
        self.results["pre_hook"] = wait_file(self, control / "pre.ready.json", 1800)
        if self.results["pre_hook"]["run_id"] != args.run_id:
            raise RuntimeError("wrong SPEC pre-hook identity")
        if (control / "run.complete.json").exists():
            raise RuntimeError("SPEC finished before START/GO")
        if args.backend != "off":
            started = self.qmp("x-dirty-log-start", {
                "expected-backend": args.backend,
                **({"collection": "ring"} if ring else {}),
                "gpa-start": 0x80000000, "page-count": 4096,
                "refresh-policy": "periodic-time",
                "refresh-interval-ms": args.refresh_interval_ms})
            self.active_session = require_periodic_armed(started,
                                                         args.refresh_interval_ms)
            if ring:
                ring_session.check_start(started, args.backend,
                                         args.refresh_interval_ms)
            self.results["session"] = {"start": started,
                                        "stats_before_go": self.stats()}
        else:
            try:
                self.qmp("x-query-dirty-log-session")
            except RuntimeError as error:
                if "no dirty-log session" not in str(error):
                    raise
            else:
                raise RuntimeError("OFF unexpectedly has a dirty session")
        if getattr(args, "observer_sync", False):
            signal(control, "observer-ready.json", args.run_id, "pre",
                   vcpus=self.results["vcpu_affinity"])
            ready = wait_file(self, control / "observer-go.json", 2400,
                              drain_qmp=args.backend != "off")
            if ready.get("run_id") != args.run_id:
                raise RuntimeError("wrong outer observer GO identity")
        if ring:
            self.results["session"]["roi_before_go"] = ring_session.sample(self)
        signal(control, "go.json", args.run_id, "pre")
        self.results["go_l1_ns"] = time.monotonic_ns()
        self.results["post_hook"] = wait_file(self, control / "post.done.json",
                                               args.application_timeout,
                                               drain_qmp=args.backend != "off",
                                               advisory=True)
        self.results["post_l1_ns"] = time.monotonic_ns()
        if self.results["post_hook"]["run_id"] != args.run_id:
            raise RuntimeError("wrong SPEC post-hook identity")
        capture_error = None
        try:
            if args.backend != "off":
                session = self.results["session"]
                session_id = self.active_session
                if ring:
                    session["roi_after_post"] = ring_session.sample(self)
                stopped = self.qmp("x-dirty-log-stop", {"id": session_id})
                session["stop"] = stopped
                if stopped.get("state") != "closed":
                    raise RuntimeError("dirty session did not close")
                self.active_session = None
                if self.qmp("x-query-dirty-log-session") != stopped:
                    raise RuntimeError("dirty session stop state changed")
            else:
                self.results["backend_effective"] = "OFF_NO_SESSION"
            self.results["stop_l1_ns"] = time.monotonic_ns()
            if args.backend != "off":
                self.results["session"]["stats_after_stop"] = self.stats()
                self.results["stats_after_stop_l1_ns"] = time.monotonic_ns()
            if getattr(args, "observer_sync", False):
                # In this kernel buffers live from vCPU creation to destruction.
                # Reject topology replacement before consuming the final sample.
                check_vcpu_threads(self.qmp("query-cpus-fast"),
                                   self.results["vcpu_affinity"])
                signal(control, "observer-end-ready.json", args.run_id, "post",
                       logging_stopped=True, stop_l1_ns=self.results["stop_l1_ns"],
                       post_l1_ns=self.results["post_l1_ns"])
                ready = wait_file(self, control / "observer-end-ack.json", 120)
                if ready.get("run_id") != args.run_id:
                    raise RuntimeError("wrong outer observer END identity")
        except Exception as error:
            capture_error = error
            self.results["capture_error"] = repr(error)
            if self.active_session is not None:
                try:
                    self.results["abort"] = self.qmp(
                        "x-dirty-log-abort", {"id": self.active_session})
                    self.active_session = None
                except Exception as abort_error:
                    self.results["abort_error"] = repr(abort_error)
        finally:
            self.results.setdefault("stop_l1_ns", time.monotonic_ns())
            signal(control, "release.json", args.run_id, "post")
        self.results["run_complete"] = wait_file(
            self, control / "run.complete.json", 900, advisory=True)
        self.results["runcpu_status"] = (
            "PASS" if self.results["run_complete"]["exit_code"] == 0 else "FAIL")
        self.archive_spec()
        if capture_error is None and args.backend != "off":
            try:
                self.qmp_log.flush()
                epoch_events = [item["receive"]["data"] for item in
                                (json.loads(line) for line in
                                 (self.out / "qmp.jsonl").read_text().splitlines())
                                if item.get("receive", {}).get("event") ==
                                self.window_event]
                self.results["epoch_events"] = epoch_events
                if ring:
                    self.results["epoch_coverage"] = ring_session.validate_ring(
                        self.results, args.refresh_interval_ms)
                else:
                    self.results["epoch_coverage"] = validate_epoch_stream(
                        epoch_events, stopped, session["start"], session_id,
                        args.refresh_interval_ms, self.results["go_l1_ns"],
                        self.results["post_l1_ns"])
                session["dirty_counter_delta"] = counter_deltas(
                    session["stats_before_go"]["dirty"],
                    session["stats_after_stop"]["dirty"])
                if not expected_backend_counters(args.backend,
                                                 session["dirty_counter_delta"]):
                    raise RuntimeError("requested dirty backend has no observed work")
                self.results["backend_effective"] = args.backend.upper()
            except Exception as error:
                capture_error = error
                self.results["capture_error"] = repr(error)
        if capture_error is not None:
            self.results["capture_status"] = "FAIL"
            raise capture_error
        self.results["capture_status"] = "PASS"
        if self.results["runcpu_status"] != "PASS":
            raise RuntimeError("official SPEC run failed")
        if self.results["official"]["status"] != "PASS":
            raise RuntimeError("official SPEC validation or score absent")

    def finish_spec(self):
        if self.active_session is not None and self.sock is not None:
            try:
                self.results["abort"] = self.qmp("x-dirty-log-abort",
                                                  {"id": self.active_session})
                self.active_session = None
            except Exception as error:
                self.results["abort_error"] = repr(error)
        if (getattr(self, "spec_launched", False) and
                not (self.args.control / "run.complete.json").exists()):
            if (self.args.control / "post.done.json").exists():
                if not (self.args.control / "release.json").exists():
                    signal(self.args.control, "release.json", self.args.run_id, "post")
            else:
                atomic_json(self.args.control / "abort.json", {"run_id": self.args.run_id})
            try:
                wait_file(self, self.args.control / "run.complete.json", 600)
            except Exception as error:
                self.results["benchmark_cleanup_error"] = repr(error)
        completed = (self.args.control / "run.complete.json").exists()
        if (completed and self.shell_ready and
                not getattr(self, "archive_attempted", False) and
                self.process.poll() is None):
            try:
                self.results["run_complete"] = json.loads(
                    (self.args.control / "run.complete.json").read_text())
                self.results["runcpu_status"] = (
                    "PASS" if self.results["run_complete"]["exit_code"] == 0
                    else "FAIL")
                self.archive_spec()
            except Exception as error:
                self.results["archive_error"] = repr(error)
        if (self.shell_ready and (completed or not getattr(self, "spec_launched", False))
                and self.process.poll() is None):
            try:
                self.send("sync; shutdown -h now")
                deadline = time.monotonic() + 300
                while self.process.poll() is None and time.monotonic() < deadline:
                    if select.select([self.master], [], [], 1)[0]:
                        self.console.write(os.read(self.master, 65536))
            except Exception as error:
                self.results["shutdown_error"] = repr(error)
        if self.process is not None:
            try:
                self.results["shutdown_exit_code"] = self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.results["shutdown_exit_code"] = None
        for handle in (self.stream, self.sock, self.qmp_log,
                       self.console, self.stderr):
            if handle:
                handle.close()
        if self.master is not None:
            os.close(self.master)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("off", "wp", "shdlt"), required=True)
    parser.add_argument("--collection", choices=("bitmap", "ring"),
                        default="bitmap")
    parser.add_argument("--benchmark", choices=SPEC_BENCHMARKS,
                        default="531.deepsjeng_r")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--uboot", type=Path, required=True)
    parser.add_argument("--disk", type=Path, required=True)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--application-timeout", type=int, default=10800,
                        help="seconds before a long-run advisory; does not stop SPEC")
    parser.add_argument("--refresh-interval-ms", type=int)
    parser.add_argument("--vcpu-affinity", type=int, nargs="+",
                        help="L1 harts assigned to L2 vCPUs in CPU-index order")
    parser.add_argument("--observer-sync", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]{1,40}", args.run_id):
        parser.error("invalid run ID")
    if args.application_timeout <= 0:
        parser.error("application timeout advisory must be positive")
    if (args.backend == "off" and args.refresh_interval_ms is not None) or (
            args.backend != "off" and
            (args.refresh_interval_ms is None or args.refresh_interval_ms <= 0)):
        parser.error("WP/SHDLT require a positive refresh interval; OFF forbids it")
    if args.vcpu_affinity is not None and (len(args.vcpu_affinity) != 2 or
            len(set(args.vcpu_affinity)) != 2 or any(cpu < 0 for cpu in args.vcpu_affinity)):
        parser.error("dual-vCPU affinity requires two distinct nonnegative L1 harts")
    if args.observer_sync and args.vcpu_affinity is None:
        parser.error("observer synchronization requires pinned dual-vCPU mode")
    if args.collection == "ring" and (args.backend == "off" or
                                      not args.observer_sync):
        parser.error("ring requires a tracked, pinned two-vCPU observer run")
    for path in (args.qemu, args.uboot, args.disk, args.control / "guest.sh"):
        if not path.is_file():
            parser.error(f"missing input: {path}")
    if args.output.exists():
        raise FileExistsError(args.output)
    args.output.mkdir(parents=True)
    results = {"schema": "m2-b-spec-l2-v3" if args.observer_sync else "m2-a-spec-l2-v1",
               "status": "RUNNING", "vcpu_count": len(args.vcpu_affinity or (0,)),
               "observer_sync": args.observer_sync,
               "run_id": args.run_id, "benchmark": args.benchmark,
               "backend_requested": args.backend,
               "backend_effective": "UNCONFIRMED", "application_validation": "PENDING",
               "capture_status": "PENDING",
               "logging_scope": "GLOBAL" if args.backend != "off" else "NOT_APPLICABLE",
               "bitmap_scope": "DIAGNOSTIC_RANGE" if args.backend != "off" else "NOT_APPLICABLE",
               "input_sha256": {str(path): sha256(path) for path in
                                (args.qemu, args.uboot, args.control / "guest.sh")}}
    if args.collection == "ring":
        results.update(schema="m2-b-spec-l2-v4", collection="ring",
                       bitmap_scope="NOT_APPLICABLE")
    atomic_json(args.output / "results.json", results)
    runner = SpecRunner(args, args.output, results)
    try:
        runner.run_spec()
        results["status"] = "PASS"
    except (Exception, KeyboardInterrupt) as error:
        results["status"] = "FAIL"
        results["error"] = repr(error)
    finally:
        runner.finish_spec()
        if results.get("shutdown_exit_code") != 0:
            results["status"] = "FAIL"
        atomic_json(args.output / "results.json", results)
    print(json.dumps({"status": results["status"], "output": str(args.output),
                      "l2_running": results.get("shutdown_exit_code") is None}), flush=True)
    if results["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
