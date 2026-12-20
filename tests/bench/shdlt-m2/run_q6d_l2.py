"""Run one local Q6 L2 series; live use starts in Q6-E, not Q6-D."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import time

from q6d_contract import (SampleState, counter_deltas, dirty_counters,
                          parse_done, parse_ready, parse_verify,
                          validate_session)


SAMPLES = ("warmup", *(f"measured_{i}" for i in range(5)))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def atomic_json(path, value):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def load_case(directory, samples):
    manifest = json.loads((directory.parent / "manifest.json").read_text())
    match = [item for item in manifest["cases"] if item["name"] == directory.name]
    if len(match) != 1:
        raise ValueError("case missing or repeated in frozen manifest")
    for name, digest in match[0]["files"].items():
        if sha256(directory / name) != digest:
            raise ValueError(f"frozen case file changed: {name}")
    selection = json.loads((directory / "input.json").read_text())
    oracle = json.loads((directory / "oracle.json").read_text())
    sequence = (directory / "page_ids.bin").read_bytes()
    operations = selection["operations"]
    if (selection["schema"] != "m2-q6-b-input-v1" or
            selection["tracked_pages"] != 128 or not 1 <= operations <= 4096 or
            len(sequence) != operations * 2 or
            hashlib.sha256(sequence).hexdigest() != selection["sequence_sha256"] or
            oracle["distinct_dirty_pages"] != selection["distinct_dirty_pages"] or
            len(set(samples)) != len(samples) or
            any(sample not in SAMPLES for sample in samples)):
        raise ValueError("case input or selected samples invalid")
    pages = [int.from_bytes(sequence[i:i + 2], "little")
             for i in range(0, len(sequence), 2)]
    if any(page >= 128 for page in pages) or len(set(pages)) != oracle["distinct_dirty_pages"]:
        raise ValueError("case page sequence differs")
    expected_pages = set(pages)
    for sample in samples:
        prefix = selection["value_prefix_by_run"][sample]
        bias = selection["value_bias"]
        values = [0] * 128
        for index, page in enumerate(pages):
            values[page] = prefix | (index + bias)
        if values != [value if value is not None else 0 for value in
                      oracle["expected_final_value_by_run"][sample]]:
            raise ValueError("case final-value oracle differs")
    return selection, pages, expected_pages


def parse_clock_probe(text):
    match = re.search(rb"Q6P_CLOCK ([^\r\n]+)", text)
    if not match or text.count(b"Q6P_CLOCK ") != 1:
        raise ValueError("clock probe missing or repeated")
    probe = json.loads(match[1])
    if (probe.get("clock") != "CLOCK_MONOTONIC_RAW" or
            type(probe.get("resolution_ns")) is not int or
            probe["resolution_ns"] <= 0 or
            not isinstance(probe.get("empty_window_ns"), list) or
            len(probe["empty_window_ns"]) != 4096 or
            any(type(value) is not int or value < 0
                for value in probe["empty_window_ns"])):
        raise ValueError("invalid clock probe distribution")
    return probe


class L2Runner:
    def __init__(self, args, output, results):
        self.args = args
        self.out = output
        self.results = results
        self.process = None
        self.master = None
        self.console = None
        self.stderr = None
        self.qmp_log = None
        self.sock = None
        self.stream = None
        self.seen = b""
        self.qmp_id = 0
        self.active_session = None
        self.active_trace = None
        self.payload_running = False
        self.payload_state = None
        self.shell_ready = False

    def serial_until(self, pattern, timeout=600):
        deadline = time.monotonic() + timeout
        while True:
            match = re.search(pattern, self.seen)
            if match:
                data = self.seen[:match.end()]
                self.seen = self.seen[match.end():]
                return data
            error = re.search(rb"(?:Q6A_ERROR|Q6C_ERROR|Q6D_ERROR)[^\r\n]*\r*\n", self.seen)
            if error:
                raise RuntimeError(error.group().decode(errors="replace").strip())
            if self.process.poll() is not None:
                raise RuntimeError(f"L2 exited with {self.process.returncode}")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"serial wait for {pattern!r}")
            if select.select([self.master], [], [], 1)[0]:
                chunk = os.read(self.master, 65536)
                self.console.write(chunk)
                self.seen += chunk
                if len(self.seen) > 1_000_000:
                    raise RuntimeError("serial parser buffer exceeded")

    def send(self, message):
        os.write(self.master, message.encode() + b"\n")

    def qmp(self, command, arguments=None):
        self.qmp_id += 1
        request = {"execute": command, "id": self.qmp_id}
        if arguments is not None:
            request["arguments"] = arguments
        self.qmp_log.write(json.dumps({"clock": "L1_MONOTONIC", "time_ns": time.monotonic_ns(),
                                       "send": request}) + "\n")
        self.sock.sendall(json.dumps(request).encode() + b"\n")
        while True:
            reply = json.loads(self.stream.readline())
            self.qmp_log.write(json.dumps({"clock": "L1_MONOTONIC", "time_ns": time.monotonic_ns(),
                                           "receive": reply}) + "\n")
            if reply.get("id") != self.qmp_id:
                if "event" in reply:
                    continue
                raise RuntimeError("unexpected QMP reply ID")
            if "error" in reply:
                raise RuntimeError(f"QMP {command}: {reply['error']}")
            return reply["return"]

    def stage_input(self, source, destination, executable=False):
        relative = source.relative_to(self.args.payload.parent)
        self.send(f"cp /run/q6input/{relative} {destination} && "
                  f"chmod {'700' if executable else '600'} {destination} && "
                  f"sha256sum {destination} || echo Q6D_ERROR input stage failed")
        self.serial_until(sha256(source).encode() + rb"\s+" + destination.encode())
        self.serial_until(rb"\]# ")

    def stats(self):
        raw = {target: self.qmp("query-stats", {"target": target})
               for target in ("vm", "vcpu")}
        return {"raw": raw,
                "dirty": {key: value for target, items in raw.items()
                          for key, value in dirty_counters(items, target).items()}}

    def trace(self, action, trace_id):
        subprocess.run(["sudo", "-S", "-p", "Q6D_SUDO_PASSWORD:", "python3",
                        str(self.args.trace_helper), action, "--run-id", trace_id],
                       check=True)

    def run_sample(self, sample, selection, pages, expected_pages, mapping):
        tracking = self.args.backend != "off"
        state = SampleState(tracking)
        prefix = selection["value_prefix_by_run"][sample]
        bias = selection["value_bias"]
        record = {"sample": sample, "status": "RUNNING", "backend_requested": self.args.backend,
                  "backend_effective": "UNCONFIRMED" if tracking else "OFF_NO_SESSION_REQUESTED",
                  "logging_scope":
                  "GLOBAL" if tracking else "NOT_APPLICABLE", "session": None,
                  "harvest_elapsed_ns": None, "rearm_elapsed_ns": None,
                  "collection_status": {
                      "session": "COLLECTED" if tracking else "NOT_APPLICABLE",
                      "harvest_elapsed_ns": "NOT_COLLECTED" if tracking else "NOT_APPLICABLE",
                      "rearm_elapsed_ns": "NOT_COLLECTED" if tracking else "NOT_APPLICABLE",
                      "physical_events": "NOT_COLLECTED"}}
        self.results["samples"].append(record)
        atomic_json(self.out / "results.json", self.results)
        if tracking:
            if getattr(self.args, "gate_trace", False):
                trace_id = f"{self.args.run_id}-{sample}"
                trace_start_ns = time.monotonic_ns()
                self.trace("begin", trace_id)
                self.active_trace = trace_id
            start_request = time.monotonic_ns()
            start = self.qmp("x-dirty-log-start", {"expected-backend": self.args.backend,
                                                   "gpa-start": mapping["gpa_start"],
                                                   "page-count": mapping["page_count"]})
            start_reply = time.monotonic_ns()
            if start.get("state") != "armed" or not isinstance(start.get("id"), int):
                raise ValueError("session did not arm")
            self.active_session = start["id"]
            state.step("armed")
            before = self.stats()
            record["session"] = {"start": start, "start_operation_time_ns":
                                  start_reply - start_request,
                                  "stats_before_go": before}
        else:
            try:
                self.qmp("x-query-dirty-log-session")
            except RuntimeError as error:
                if "no dirty-log session" not in str(error):
                    raise
            else:
                raise ValueError("OFF has an existing dirty-log session")
        self.send(f"GO {prefix:x} {bias}")
        self.payload_state = "go"
        state.step("go")
        done_text = self.serial_until(rb"Q6D_DONE completed=[^\r\n]+\r*\n", 1200)
        self.payload_running = True
        done = parse_done(done_text, selection["operations"])
        self.payload_state = "done"
        state.step("done")
        record["workload"] = done
        if tracking:
            stop_request = time.monotonic_ns()
            stop = self.qmp("x-dirty-log-stop", {"id": self.active_session})
            stop_reply = time.monotonic_ns()
            if self.qmp("x-query-dirty-log-session") != stop:
                raise ValueError("saved session result differs")
            state.step("stopped")
            self.active_session = None
            after = self.stats()
            projection = validate_session(start, stop, mapping, self.args.backend,
                                          expected_pages)
            record["session"].update({"stop": stop,
                                      "stop_operation_time_ns": stop_reply - stop_request,
                                      "stats_after_stop": after,
                                      "dirty_counter_delta": counter_deltas(
                                          before["dirty"], after["dirty"]),
                                      "projection": projection})
            if self.active_trace:
                from q6e_contract import validate_target_trace

                trace_id = self.active_trace
                self.trace("end", trace_id)
                self.active_trace = None
                trace_end_ns = time.monotonic_ns()
                stem = Path(f"/tmp/q6e-{trace_id}")
                trace_path = stem.with_suffix(".trace")
                capture_path = stem.with_suffix(".trace.json")
                trace_text = trace_path.read_text()
                capture = json.loads(capture_path.read_text())
                record["trace"] = validate_target_trace(
                    trace_text, capture, trace_start_ns, trace_end_ns,
                    self.args.backend, mapping["pfns"], expected_pages)
                record["backend_effective"] = record["trace"]["backend_effective"]
                record["collection_status"]["physical_events"] = "COLLECTED"
                shutil.copy2(trace_path, self.out / f"{sample}.trace")
                shutil.copy2(capture_path, self.out / f"{sample}.trace.json")
        values = [0] * 128
        for index, page in enumerate(pages):
            values[page] = prefix | (index + bias)
        self.send("VERIFY")
        verified = self.serial_until(rb"Q6C_VERIFY_END status=PASS\r*\n")
        self.payload_state = "verified"
        parse_verify(verified, values)
        state.step("verified")
        if sample != self.args.samples[-1]:
            self.send("RESET")
            self.serial_until(rb"Q6C_RESET_READY\r*\n")
            self.payload_state = "ready"
            state.step("reset")
        record["status"] = "PASS"
        record["state"] = state.state
        atomic_json(self.out / "results.json", self.results)

    def run(self, selection, pages, expected_pages):
        qmp_path = Path(f"/tmp/q6d-{self.args.run_id}.qmp")
        if qmp_path.exists():
            raise FileExistsError(qmp_path)
        command = [str(self.args.qemu), "-name", f"q6d-{self.args.run_id}",
                   "-machine", "virt", "-accel", "kvm", "-cpu", "host",
                   "-smp", "1", "-m", "2G", "-bios", "none", "-kernel",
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
        self.results["l2_clocksource_output"] = self.serial_until(rb"\]# ").decode(
            errors="replace")
        self.send("mkdir -p /run/q6input && mount -t 9p -o trans=virtio,version=9p2000.L,ro q6input /run/q6input && echo Q6D_INPUT_READY || echo Q6D_ERROR input mount failed")
        self.serial_until(rb"Q6D_INPUT_READY\r*\n", 120)
        self.serial_until(rb"\]# ")
        self.stage_input(self.args.payload, "/run/q6d-payload", True)
        self.stage_input(self.args.case_dir / "page_ids.bin", "/run/q6d-pageids.bin")
        if self.args.clock_probe:
            self.stage_input(self.args.clock_probe, "/run/q6d-clock-probe", True)
        self.send("umount /run/q6input && echo Q6D_INPUT_DETACHED || echo Q6D_ERROR input unmount failed")
        self.serial_until(rb"Q6D_INPUT_DETACHED\r*\n", 120)
        self.serial_until(rb"\]# ")
        if self.args.clock_probe:
            self.send("/run/q6d-clock-probe")
            clock_output = self.serial_until(rb"Q6P_CLOCK [^\r\n]+\r*\n", 120)
            self.results["clock_probe"] = parse_clock_probe(clock_output)
            self.serial_until(rb"\]# ")
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(120)
        self.sock.connect(str(qmp_path))
        self.stream = self.sock.makefile("rb")
        greeting = json.loads(self.stream.readline())
        if "QMP" not in greeting:
            raise RuntimeError("QMP greeting missing")
        self.qmp("qmp_capabilities")
        if self.qmp("query-kvm") != {"enabled": True, "present": True}:
            raise RuntimeError("inner QEMU is not using KVM")
        self.results["stats_schema"] = self.qmp("query-stats-schemas", {"provider": "kvm"})
        self.send(f"/run/q6d-payload /run/q6d-pageids.bin {selection['operations']}")
        self.payload_running = True
        ready = self.serial_until(rb"Q6C_READY_END\r*\n")
        mapping = parse_ready(ready, selection["operations"])
        self.payload_state = "ready"
        self.results["mapping"] = mapping
        atomic_json(self.out / "results.json", self.results)
        for sample in self.args.samples:
            self.run_sample(sample, selection, pages, expected_pages, mapping)
        self.send("QUIT")
        self.serial_until(rb"Q6C_EXIT\r*\n")
        self.serial_until(rb"\]# ")
        self.payload_running = False
        self.payload_state = "exited"

    def finish(self):
        if self.active_trace:
            try:
                self.trace("end", self.active_trace)
            except Exception as error:
                self.results["trace_cleanup_error"] = repr(error)
            self.active_trace = None
        if self.active_session is not None and self.sock is not None:
            try:
                self.results["abort"] = self.qmp("x-dirty-log-abort",
                                                 {"id": self.active_session})
            except Exception as error:
                self.results["abort_error"] = repr(error)
        if self.payload_running and self.process and self.process.poll() is None:
            try:
                if self.payload_state == "go":
                    self.serial_until(rb"Q6D_DONE completed=[^\r\n]+\r*\n", 1200)
                    self.payload_state = "done"
                if self.payload_state == "done":
                    self.send("VERIFY")
                    self.serial_until(rb"Q6C_VERIFY_END status=PASS\r*\n", 120)
                    self.payload_state = "verified"
                if self.payload_state not in ("ready", "verified"):
                    raise RuntimeError("payload not at a safe QUIT boundary")
                self.send("QUIT")
                self.serial_until(rb"Q6C_EXIT\r*\n", 120)
                self.serial_until(rb"\]# ", 120)
                self.payload_running = False
                self.payload_state = "exited"
            except Exception as error:
                self.results["payload_cleanup_error"] = repr(error)
        if self.shell_ready and not self.payload_running and self.process and self.process.poll() is None:
            try:
                self.send("shutdown -h now")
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
    parser.add_argument("--backend", choices=("wp", "shdlt", "off"), required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--uboot", type=Path, required=True)
    parser.add_argument("--disk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--samples", nargs="+", choices=SAMPLES, default=list(SAMPLES))
    parser.add_argument("--gate-trace", action="store_true")
    parser.add_argument("--trace-helper", type=Path)
    parser.add_argument("--clock-probe", type=Path)
    args = parser.parse_args()
    if args.gate_trace and (args.backend == "off" or not args.trace_helper or
                            not args.trace_helper.is_file()):
        parser.error("active gate trace requires a trace helper")
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,40}", args.run_id):
        parser.error("run-id must be a short filename-safe identifier")
    for path in (args.payload, args.qemu, args.uboot, args.disk,
                 *([args.clock_probe] if args.clock_probe else [])):
        if not path.is_file():
            parser.error(f"missing binary or disk: {path}")
    selection, pages, expected_pages = load_case(args.case_dir, args.samples)
    args.output.mkdir(parents=True, exist_ok=False)
    results = {"status": "RUNNING", "schema": "m2-q6-d-series-v1",
               "run_id": args.run_id, "backend_requested": args.backend,
               "backend_effective": "UNCONFIRMED", "case": selection["name"],
               "samples": [], "clock_domains": {"workload": "L2_CLOCK_MONOTONIC_RAW",
                                               "qmp_session": "QEMU_CLOCK_REALTIME",
                                               "controller": "L1_CLOCK_MONOTONIC"},
               "input_sha256": {str(path): sha256(path) for path in
                                (args.payload, args.qemu, args.uboot,
                                 *([args.clock_probe] if args.clock_probe else []),
                                 args.case_dir / "input.json",
                                 args.case_dir / "oracle.json",
                                 args.case_dir / "page_ids.bin")},
               "disk_identity": {"path": str(args.disk),
                                 "size": args.disk.stat().st_size,
                                 "mtime_ns": args.disk.stat().st_mtime_ns}}
    atomic_json(args.output / "results.json", results)
    runner = L2Runner(args, args.output, results)
    try:
        runner.run(selection, pages, expected_pages)
        if args.gate_trace:
            results["backend_effective"] = args.backend.upper()
        results["status"] = "PASS"
    except (Exception, KeyboardInterrupt) as error:
        results["status"] = "FAIL"
        results["error"] = repr(error)
    finally:
        runner.finish()
        if results.get("shutdown_exit_code") != 0:
            results["status"] = "FAIL"
        atomic_json(args.output / "results.json", results)
    print(json.dumps({"status": results["status"], "output": str(args.output)}), flush=True)
    if results["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
