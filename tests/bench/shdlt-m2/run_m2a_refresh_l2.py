"""One short periodic dirty-log fixture in a managed L2 KVM VM."""

import argparse
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import time

from q6d_contract import counter_deltas
from q6e_contract import check_loss, events, number
from run_q6d_l2 import L2Runner, atomic_json, sha256


INTERVAL_MS = 1000
RAM_FIRST_PFN = 0x80000000 // 4096
RAM_LAST_PFN = 0x100000000 // 4096


def validate_ready(text):
    match = re.search(rb"Q6A_READY inside_pfn=(\d+) outside_pfn=(\d+) "
                      rb"diagnostic_first_pfn=(\d+) diagnostic_pages=(\d+)\r*\n", text)
    if not match or text.count(b"Q6A_READY ") != 1:
        raise ValueError("refresh payload READY missing or duplicated")
    inside, outside, start, count = map(int, match.groups())
    if (count != 4096 or start != inside or
            not RAM_FIRST_PFN <= inside < start + count <= RAM_LAST_PFN or
            not RAM_FIRST_PFN <= outside < RAM_LAST_PFN or
            start <= outside < start + count):
        raise ValueError("fixture pages do not straddle 4096-page diagnostic range")
    return {"inside_pfn": inside, "outside_pfn": outside,
            "diagnostic_first_pfn": start, "diagnostic_pages": count}


def validate_epochs(summaries, backend, mapping, trace_text, capture,
                    vcpus=1):
    check_loss(capture)
    if len(summaries) != 4 or [item.get("epoch") for item in summaries] != [1, 2, 3, 4]:
        raise ValueError("three periodic epochs and STOP tail required")
    if [item.get("trigger") for item in summaries] != ["periodic-time"] * 3 + ["stop"]:
        raise ValueError("epoch trigger or ordering differs")
    pfns = {mapping["inside_pfn"], mapping["outside_pfn"]}
    trace_events = events(trace_text, summaries[0]["requested-ns"] -
                          INTERVAL_MS * 1000000, summaries[-1]["ended-ns"])
    vm_ids = set()
    previous_end = summaries[0]["requested-ns"] - INTERVAL_MS * 1000000
    name = "kvm_dirty_wp" if backend == "wp" else "kvm_dirty_harvest"

    for item in summaries:
        start, end = item["started-ns"], item["ended-ns"]
        if (item["requested-ns"] > start or start > end or
                previous_end > start or item["dirty-pages"] < 2 or
                item["pause-ns"] < 0 or item["collect-ns"] < 0 or
                item["rearm-ns"] < 0):
            raise ValueError("epoch timing, full-RAM count, or ordering invalid")
        if item["trigger"] == "periodic-time" and (
                item["skipped-deadlines"] or
                start - item["requested-ns"] >= INTERVAL_MS * 1000000):
            raise ValueError("one-second periodic schedule was not sustained")
        hits = [event for event in trace_events if event["name"] == name and
                previous_end < event["time_ns"] < start and
                (name != "kvm_dirty_harvest" or number(event, "kind") == 1) and
                number(event, "gfn", 16) in pfns]
        if len(hits) != 2 or {number(event, "gfn", 16) for event in hits} != pfns:
            raise ValueError(f"epoch {item['epoch']} captured "
                             f"{[number(event, 'gfn', 16) for event in hits]}; "
                             f"expected {sorted(pfns)}")
        if vcpus == 2 and {number(event, "gfn", 16): number(event, "vcpu")
                           for event in hits} != {
                               mapping["inside_pfn"]: 0,
                               mapping["outside_pfn"]: 1}:
            raise ValueError("fixture writes did not originate on both vCPUs")
        vm_ids.update(number(event, "vm") for event in hits)
        rearmed = [event for event in trace_events if
                   event["name"] == "kvm_dirty_rearm" and
                   start <= event["time_ns"] <= end and
                   number(event, "kind") == 1 and
                   number(event, "gfn", 16) in pfns]
        if len(rearmed) != 2 or {number(event, "gfn", 16) for event in rearmed} != pfns:
            raise ValueError(f"epoch {item['epoch']} rearmed "
                             f"{[number(event, 'gfn', 16) for event in rearmed]}; "
                             f"expected {sorted(pfns)}")
        vm_ids.update(number(event, "vm") for event in rearmed)
        previous_end = end
    if len(vm_ids) != 1:
        raise ValueError("dirty events belong to multiple VMs")
    vm_id = vm_ids.pop()
    wrong_name = "kvm_dirty_harvest" if backend == "wp" else "kvm_dirty_wp"
    for event in trace_events:
        if number(event, "vm") != vm_id:
            continue
        if (event["name"] == wrong_name and
                number(event, "gfn", 16) in pfns and
                (wrong_name != "kvm_dirty_harvest" or number(event, "kind") == 1)):
            raise ValueError("fixture page used the wrong dirty backend")
    enabled = [event for event in trace_events if
               event["name"] == "kvm_dirty_backend" and
               number(event, "vm") == vm_id and
               number(event, "ctrl", 16) & 1]
    if (backend == "shdlt") != bool(enabled):
        raise ValueError("actual logger-enable trace differs from backend")
    return {"vm_id": vm_id, "inside_pfn": mapping["inside_pfn"],
            "outside_pfn": mapping["outside_pfn"], "periodic_epochs": 3,
            "final_partial_epochs": 1, "trace_status": "COLLECTED"}


class RefreshRunner(L2Runner):
    def trace(self, action, trace_id):
        command = ["sudo", "-S", "-p", "Q6D_SUDO_PASSWORD:", "python3",
                   str(self.args.trace_helper), action, "--run-id", trace_id]
        if action == "begin":
            command += ["--gfn", hex(self.results["mapping"]["inside_pfn"]),
                        "--gfn", hex(self.results["mapping"]["outside_pfn"])]
        subprocess.run(command, check=True)

    def wait_epoch(self, session_id, number_expected):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            self.sock.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                reply = json.loads(self.stream.readline())
            except socket.timeout as error:
                raise TimeoutError("periodic epoch event did not arrive") from error
            self.qmp_log.write(json.dumps({"clock": "L1_MONOTONIC",
                                          "time_ns": time.monotonic_ns(),
                                          "receive": reply}) + "\n")
            if reply.get("event") != "X_DIRTY_LOG_EPOCH":
                raise RuntimeError("unexpected QMP message while waiting for epoch")
            data = reply["data"]
            if data.get("id") != session_id or data["summary"].get("epoch") != number_expected:
                raise ValueError("epoch event identity or order differs")
            self.sock.settimeout(120)
            return data["summary"]
        raise TimeoutError("periodic epoch event did not arrive")

    def run_refresh(self):
        qmp_path = Path(f"/tmp/q6a-{self.args.run_id}.qmp")
        if qmp_path.exists():
            raise FileExistsError(qmp_path)
        command = [str(self.args.qemu), "-name", f"q6a-{self.args.run_id}",
                   "-machine", "virt", "-accel", "kvm", "-cpu", "host",
                   "-smp", str(self.args.vcpus), "-m", "2G", "-bios", "none", "-kernel",
                   str(self.args.uboot), "-drive",
                   f"file={self.args.disk},format=qcow2,if=virtio", "-nic", "none",
                   "-virtfs", f"local,path={self.args.payload.parent},mount_tag=q6input,security_model=none,readonly=on",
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
        self.serial_until(rb"\]# ")
        self.shell_ready = True
        self.send("PS2='' ; stty -echo; cat /sys/devices/system/clocksource/clocksource0/current_clocksource")
        self.results["l2_clocksource_output"] = self.serial_until(rb"\]# ").decode(errors="replace")
        self.send("mkdir -p /run/q6input && mount -t 9p -o trans=virtio,version=9p2000.L,ro q6input /run/q6input && echo Q6D_INPUT_READY || echo Q6D_ERROR input mount failed")
        self.serial_until(rb"Q6D_INPUT_READY\r*\n", 120)
        self.serial_until(rb"\]# ")
        self.stage_input(self.args.payload, "/run/q6a-payload", True)
        self.send("umount /run/q6input && echo Q6D_INPUT_DETACHED || echo Q6D_ERROR input unmount failed")
        self.serial_until(rb"Q6D_INPUT_DETACHED\r*\n", 120)
        self.serial_until(rb"\]# ")
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(120)
        self.sock.connect(str(qmp_path))
        self.stream = self.sock.makefile("rb")
        if "QMP" not in json.loads(self.stream.readline()):
            raise RuntimeError("QMP greeting missing")
        self.qmp("qmp_capabilities")
        if self.qmp("query-kvm") != {"enabled": True, "present": True}:
            raise RuntimeError("inner QEMU is not using KVM")
        self.results["stats_schema"] = self.qmp("query-stats-schemas", {"provider": "kvm"})
        self.send("/run/q6a-payload")
        self.payload_running = True
        ready = self.serial_until(rb"Q6A_READY [^\r\n]+\r*\n")
        mapping = validate_ready(ready)
        self.results["mapping"] = mapping
        self.trace("begin", self.args.run_id)
        self.active_trace = self.args.run_id
        before = self.stats()
        started = self.qmp("x-dirty-log-start", {
            "expected-backend": self.args.backend,
            "gpa-start": mapping["diagnostic_first_pfn"] * 4096,
            "page-count": mapping["diagnostic_pages"],
            "refresh-policy": "periodic-time",
            "refresh-interval-ms": INTERVAL_MS})
        if (started.get("state") != "armed" or
                started.get("refresh-policy") != "periodic-time" or
                started.get("refresh-interval-ms") != INTERVAL_MS or
                started.get("ram-pages", 0) <= 4096):
            raise ValueError("full-RAM periodic session did not arm")
        self.active_session = started["id"]
        summaries = []
        for sequence in range(1, 4):
            self.send(f"WRITE {sequence}")
            self.serial_until(rb"Q6A_WRITE_DONE sequence=" + str(sequence).encode() +
                              rb" [^\r\n]+\r*\n", 120)
            summaries.append(self.wait_epoch(self.active_session, sequence))
        self.send("WRITE 4")
        self.serial_until(rb"Q6A_WRITE_DONE sequence=4 [^\r\n]+\r*\n", 120)
        stopped = self.qmp("x-dirty-log-stop", {"id": self.active_session})
        self.active_session = None
        if (stopped.get("state") != "closed" or stopped.get("epoch-count") != 4 or
                stopped.get("last-epoch", {}).get("trigger") != "stop" or
                self.qmp("x-query-dirty-log-session") != stopped):
            raise ValueError("STOP did not close a four-epoch session")
        summaries.append(stopped["last-epoch"])
        bits = bytes.fromhex(stopped["dirty-bitmap"])
        if not bits[0] & 1 or stopped["dirty-count"] < 1:
            raise ValueError("final partial diagnostic bitmap omitted fixture page")
        time.sleep(1.2)
        if self.qmp("x-query-dirty-log-session") != stopped:
            raise ValueError("session changed after STOP")
        after = self.stats()
        self.results["dirty_counter_delta"] = counter_deltas(
            before["dirty"], after["dirty"])
        expected_counter = "dirty_harvest_entries" if self.args.backend == "shdlt" else "dirty_wp_"
        if sum(value for key, value in self.results["dirty_counter_delta"].items()
               if expected_counter in key) < 8:
            raise ValueError("KVM dirty backend counters did not observe four epochs")
        self.trace("end", self.active_trace)
        self.active_trace = None
        stem = Path(f"/tmp/q6e-{self.args.run_id}")
        trace_path = stem.with_suffix(".trace")
        capture_path = stem.with_suffix(".trace.json")
        trace_text = trace_path.read_text()
        capture = json.loads(capture_path.read_text())
        shutil.copy2(trace_path, self.out / "trace.txt")
        shutil.copy2(capture_path, self.out / "trace.json")
        self.results["session"] = {"start": started, "epochs": summaries,
                                   "stop": stopped, "stats_before": before,
                                   "stats_after": after}
        self.results["trace"] = validate_epochs(summaries, self.args.backend,
                                                 mapping, trace_text, capture,
                                                 self.args.vcpus)
        self.send("VERIFY")
        verified = self.serial_until(rb"Q6A_VERIFY status=PASS [^\r\n]+\r*\n")
        if (b"inside=0x7136000000000004" not in verified or
                b"outside=0x5e9a000000000004" not in verified):
            raise ValueError("final fixture data differs")
        self.send("QUIT")
        self.serial_until(rb"Q6A_EXIT\r*\n")
        self.serial_until(rb"\]# ")
        self.payload_running = False

    def finish_refresh(self):
        if self.active_session is not None and self.sock is not None:
            try:
                self.results["abort"] = self.qmp("x-dirty-log-abort", {"id": self.active_session})
            except Exception as error:
                self.results["abort_error"] = repr(error)
        if self.active_trace:
            try:
                self.trace("end", self.active_trace)
            except Exception as error:
                self.results["trace_cleanup_error"] = repr(error)
        if self.payload_running and self.process and self.process.poll() is None:
            try:
                self.seen = b""
                self.send("ABORT")
                self.serial_until(rb"(?:Q6A_EXIT|\]# )", 120)
                self.payload_running = False
            except Exception as error:
                self.results["payload_cleanup_error"] = repr(error)
        if self.shell_ready and not self.payload_running and self.process and self.process.poll() is None:
            try:
                self.send("sync; shutdown -h now")
                deadline = time.monotonic() + 300
                while self.process.poll() is None and time.monotonic() < deadline:
                    if select.select([self.master], [], [], 1)[0]:
                        self.console.write(os.read(self.master, 65536))
            except Exception as error:
                self.results["shutdown_error"] = repr(error)
        if self.process:
            try:
                self.results["shutdown_exit_code"] = self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.results["shutdown_exit_code"] = None
        for handle in (self.stream, self.sock, self.qmp_log, self.console, self.stderr):
            if handle:
                handle.close()
        if self.master is not None:
            os.close(self.master)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("wp", "shdlt"), required=True)
    parser.add_argument("--vcpus", type=int, choices=(1, 2), default=1)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--uboot", type=Path, required=True)
    parser.add_argument("--disk", type=Path, required=True)
    parser.add_argument("--trace-helper", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,40}", args.run_id):
        parser.error("invalid run ID")
    for path in (args.payload, args.qemu, args.uboot, args.disk, args.trace_helper):
        if not path.is_file():
            parser.error(f"missing input: {path}")
    args.output.mkdir(parents=True, exist_ok=False)
    results = {"schema": "m2-a1-periodic-l2-v1", "status": "RUNNING",
               "backend_requested": args.backend, "refresh_interval_ms": INTERVAL_MS,
               "vcpus": args.vcpus,
               "clock_domains": {"qmp": "L1_MONOTONIC", "guest": "L2_MONOTONIC_RAW"},
               "input_sha256": {str(path): sha256(path) for path in
                                (args.payload, args.qemu, args.uboot,
                                 args.trace_helper)}}
    atomic_json(args.output / "results.json", results)
    runner = RefreshRunner(args, args.output, results)
    try:
        runner.run_refresh()
        results["status"] = "PASS"
    except (Exception, KeyboardInterrupt) as error:
        results["status"] = "FAIL"
        results["error"] = repr(error)
    finally:
        runner.finish_refresh()
        if results.get("shutdown_exit_code") != 0:
            results["status"] = "FAIL"
        atomic_json(args.output / "results.json", results)
    print(json.dumps({"status": results["status"], "output": str(args.output)}), flush=True)
    if results["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
