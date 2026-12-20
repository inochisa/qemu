"""Short, isolated KVM identity capture; never enables per-page events."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import time


TRACEFS = Path("/sys/kernel/tracing")
RUNTIME = Path("/run")
CONTROL_TIMEOUT = 600
PPN_MASK = 0x003FFFFFFFFFFC00
IDENTITY_FIELDS = ("run-id", "vm-id", "vcpu-id", "buffer-generation",
                   "buffer-address")
EVENT = re.compile(
    r"-(?P<tid>\d+)\s+(?:\(\s*\d+\)\s+)?\[\d+\].*?"
    r"kvm_dirty_backend:\s+vm=(?P<vm>\d+) vcpu=(?P<vcpu>\d+) "
    r"buffer_gen=(?P<generation>\d+) load=(?P<load>\d+) "
    r"ctrl=(?P<ctrl>[0-9a-fA-F]+) idx=(?P<idx>[0-9a-fA-F]+) "
    r"capacity=(?P<capacity>\d+)")


def parse_identities(text, runs):
    """Map actual QMP vCPU TIDs to KVM buffer identities, not hart IDs."""
    owners = {}
    for run_id, cpus in runs.items():
        if not cpus or len({cpu["vcpu"] for cpu in cpus}) != len(cpus):
            raise ValueError("missing or duplicate vCPU identity")
        for cpu in cpus:
            tid = cpu["l1_thread_id"]
            if type(tid) is not int or tid <= 0 or tid in owners:
                raise ValueError("invalid or duplicate vCPU thread")
            owners[tid] = (run_id, cpu["vcpu"])
    found = {}
    for line in text.splitlines():
        match = EVENT.search(line)
        if not match:
            if "kvm_dirty_backend:" in line:
                raise ValueError("malformed KVM identity event")
            continue
        tid = int(match["tid"])
        if tid not in owners:
            continue
        ctrl = int(match["ctrl"], 16)
        if ctrl == 0:  # put disables the logger; it is not a new identity.
            continue
        run_id, vcpu = owners[tid]
        vm_id, generation = int(match["vm"]), int(match["generation"])
        address = ((ctrl & PPN_MASK) >> 10) << 12
        if (int(match["vcpu"]) != vcpu or vm_id <= 0 or generation <= 0 or
                not address or int(match["capacity"]) <= 0):
            raise ValueError("KVM identity does not match QMP vCPU")
        identity = {"run-id": run_id, "vm-id": vm_id, "vcpu-id": vcpu,
                    "buffer-generation": generation, "buffer-address": address}
        if tid in found and found[tid] != identity:
            raise ValueError("buffer identity changed during preparation")
        found[tid] = identity
    if found.keys() != owners.keys():
        raise ValueError("missing KVM buffer identity for a vCPU")
    result = {run_id: sorted((found[tid] for tid in found
                             if owners[tid][0] == run_id),
                            key=lambda item: item["vcpu-id"]) for run_id in runs}
    vm_ids = []
    for identities in result.values():
        ids = {item["vm-id"] for item in identities}
        if len(ids) != 1:
            raise ValueError("one L2 mapped to multiple KVM VMs")
        vm_ids.extend(ids)
    if (len(set(vm_ids)) != len(vm_ids) or
            len({item["buffer-address"] for item in found.values()}) != len(found)):
        raise ValueError("VM or buffer ownership is not unique")
    return result


def loss_stats(root):
    result = {}
    for path in sorted((root / "per_cpu").glob("cpu*/stats")):
        values = {key.strip(): int(value) for key, value in
                  re.findall(r"^([^:\n]+):\s*(\d+)\s*$", path.read_text(), re.M)}
        for key in ("entries", "overrun", "commit overrun", "dropped events"):
            if key not in values:
                raise RuntimeError("trace loss counters missing")
        result[path.parent.name] = values
    if not result:
        raise RuntimeError("trace CPU statistics missing")
    return result


def write_json(path, value):
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("x") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def process_identity(pid):
    # The start time prevents a stale run from signalling a recycled PID.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {"pid": pid, "start_ticks": int(fields[19])}


def copy_trace(fd, output, stopped):
    total = 0
    while True:
        # Observe stop BEFORE the read: an empty read preceding stop is not a drain.
        stopping = stopped()
        try:
            data = os.read(fd, 65536)
        except BlockingIOError:
            data = b""
        if data:
            if output.write(data) != len(data):
                raise OSError("short identity trace write")
            total += len(data)
        elif stopping:
            return total
        else:
            select.select([fd], [], [], 0.05)


def record_trace(root, state):
    result = {"status": "FAIL", "drained": False}
    try:
        with (state / "identity.trace").open("xb") as output:
            fd = os.open(root / "trace_pipe", os.O_RDONLY | os.O_NONBLOCK)
            try:
                write_json(state / "ready.json", process_identity(os.getpid()))
                result["bytes"] = copy_trace(fd, output,
                                             (state / "stop").exists)
                output.flush()
                os.fsync(output.fileno())
            finally:
                os.close(fd)
        result.update(status="PASS", drained=True)
    except Exception as error:
        result["error"] = repr(error)
        try:
            (root / "tracing_on").write_text("0")
        except Exception as cleanup_error:
            result["cleanup_error"] = repr(cleanup_error)
    write_json(state / "reader-result.json", result)
    return 0 if result["status"] == "PASS" else 1


def begin(root, state):
    state.mkdir(mode=0o700)  # Existing runs and evidence are never overwritten.
    process = None
    created = False
    try:
        root.mkdir()
        created = True
        (root / "tracing_on").write_text("0")
        (root / "current_tracer").write_text("nop")
        (root / "buffer_size_kb").write_text("4096")
        (root / "trace_clock").write_text("mono")
        with (state / "reader.log").open("xb") as log:
            process = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), "_record",
                 "--run-id", root.name.removeprefix("m2b-id-"),
                 "--output", str(state)], stdin=subprocess.DEVNULL,
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        write_json(state / "worker.json", process_identity(process.pid))
        deadline = time.monotonic() + CONTROL_TIMEOUT
        while not (state / "ready.json").exists():
            if process.poll() is not None:
                raise RuntimeError("identity reader exited before ready")
            if time.monotonic() >= deadline:
                raise TimeoutError("identity reader readiness timeout")
            time.sleep(0.05)
        if process.poll() is not None:
            raise RuntimeError("identity reader exited before capture enabled")
        (root / "events/kvm/kvm_dirty_backend/enable").write_text("1")
        (root / "tracing_on").write_text("1")
    except Exception as error:
        write_json(state / "begin-error.json", {"error": repr(error)})
        if created:
            (root / "tracing_on").write_text("0")
        (state / "stop").touch()
        if process is not None:
            try:
                process.wait(timeout=CONTROL_TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        raise


def wait_reader(state):
    worker = json.loads((state / "worker.json").read_text())
    try:
        pidfd = os.pidfd_open(worker["pid"])
    except ProcessLookupError:
        return
    try:
        try:
            if process_identity(worker["pid"]) != worker:
                raise RuntimeError("identity reader PID was reused")
        except FileNotFoundError:
            return
        if not select.select([pidfd], [], [], CONTROL_TIMEOUT)[0]:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            if not select.select([pidfd], [], [], CONTROL_TIMEOUT)[0]:
                raise TimeoutError("identity reader could not be stopped")
            return "identity reader drain timeout"
    finally:
        os.close(pidfd)


def archive_file(source, destination):
    expected = digest(source)
    if destination.exists():
        if digest(destination) != expected:
            raise FileExistsError(f"different identity evidence: {destination}")
        return expected
    temporary = destination.with_name(destination.name + ".partial")
    # A previous failed copy may be retried; the original local file is retained.
    with source.open("rb") as reader, temporary.open("wb") as writer:
        shutil.copyfileobj(reader, writer)
        writer.flush()
        os.fsync(writer.fileno())
    if digest(temporary) != expected:
        raise RuntimeError("identity evidence archive hash mismatch")
    os.chmod(temporary, 0o644)
    os.link(temporary, destination)  # Publish without replacing existing evidence.
    temporary.unlink()
    return expected


def cleanup(root, state):
    if root.exists():
        (root / "events/kvm/kvm_dirty_backend/enable").write_text("0")
        root.rmdir()
    if state.exists():
        for name in ("identity.trace", "reader.log", "worker.json", "ready.json",
                     "reader-result.json", "begin-error.json", "stop",
                     "capture-result.json", "archive-error.json"):
            (state / name).unlink(missing_ok=True)
        state.rmdir()


def end(root, output, state):
    trace_path = output / "identity.trace"
    result_path = output / "identity-capture.json"
    if result_path.exists():
        result = json.loads(result_path.read_text())
        if (result.get("instance") != root.name or
                result.get("trace_sha256") != digest(trace_path) or
                result.get("reader_log_sha256") != digest(output / "identity-reader.log")):
            raise RuntimeError("existing identity evidence does not match run")
    elif not (state / "capture-result.json").exists():
        errors = []
        if (state / "begin-error.json").exists():
            errors.append(json.loads((state / "begin-error.json").read_text())["error"])
        if root.exists():
            (root / "tracing_on").write_text("0")
        (state / "stop").touch()
        # Do not archive or remove state while a reader might still be writing.
        reader_error = wait_reader(state)
        if reader_error:
            errors.append(reader_error)
        reader_path = state / "reader-result.json"
        reader = (json.loads(reader_path.read_text()) if reader_path.exists() else
                  {"status": "FAIL", "error": "identity reader result missing"})
        if reader.get("status") != "PASS" or not reader.get("drained"):
            errors.append(reader.get("error", "identity reader did not drain"))
        elif reader.get("bytes") != (state / "identity.trace").stat().st_size:
            errors.append("identity reader byte count differs")
        counts = loss_stats(root)
        if any(values[name] for values in counts.values()
               for name in ("overrun", "commit overrun", "dropped events")):
            errors.append("identity capture lost events")
        if any(values["entries"] for values in counts.values()):
            errors.append("identity trace buffer was not fully drained")
        result = {"schema": "m2b-identity-capture-v1", "instance": root.name,
                  "method": "trace_pipe", "status": "FAIL" if errors else "PASS",
                  "stats": counts, "reader": reader, "errors": errors}
        write_json(state / "capture-result.json", result)
    if not result_path.exists():
        result = json.loads((state / "capture-result.json").read_text())
        # Never remove the local spool if either archive operation fails.
        try:
            result["trace_sha256"] = archive_file(state / "identity.trace", trace_path)
            result["reader_log_sha256"] = archive_file(
                state / "reader.log", output / "identity-reader.log")
        except Exception as error:
            if not (state / "archive-error.json").exists():
                write_json(state / "archive-error.json", {"error": repr(error)})
            raise
        if (state / "archive-error.json").exists():
            result["status"] = "FAIL"
            result["errors"].append(json.loads((state / "archive-error.json").read_text())["error"])
        write_json(result_path, result)
        os.chmod(result_path, 0o644)
    cleanup_error = None
    try:
        cleanup(root, state)
    except Exception as error:
        cleanup_error = error
    if result["status"] != "PASS":
        raise RuntimeError(f"identity capture failed: {result.get('errors')}; "
                           f"cleanup: {cleanup_error!r}")
    if cleanup_error is not None:
        raise cleanup_error
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("begin", "end", "_record"))
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]{1,64}", args.run_id):
        parser.error("unsafe identity capture ID")
    root = TRACEFS / "instances" / ("m2b-id-" + args.run_id)
    state = RUNTIME / root.name
    if args.action == "begin":
        if any((args.output / name).exists() for name in
               ("identity.trace", "identity-capture.json", "identity-reader.log")):
            parser.error("identity capture output already exists")
        begin(root, state)
    elif args.action == "end":
        end(root, args.output, state)
    else:
        if args.output != state:
            parser.error("wrong identity reader state directory")
        sys.exit(record_trace(root, state))


if __name__ == "__main__":
    main()
