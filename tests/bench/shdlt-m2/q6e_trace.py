"""Bounded L1 tracefs capture for the local Q6-E functional gate."""

import argparse
import json
import os
from pathlib import Path
import re


TRACEFS = Path("/sys/kernel/tracing")
EVENTS = ("kvm_dirty_backend", "kvm_dirty_wp", "kvm_dirty_harvest",
          "kvm_dirty_rearm", "kvm_dirty_hfence", "kvm_dirty_buffer_full")
RUN_ID_PATTERN = r"[a-zA-Z0-9_-]{1,64}"
PFN_EVENTS = ("kvm_dirty_wp", "kvm_dirty_harvest", "kvm_dirty_rearm")


def stats(root):
    result = {}
    for path in sorted((root / "per_cpu").glob("cpu*/stats")):
        values = {}
        for key, value in re.findall(r"^([^:]+):\s*(\d+)\s*$", path.read_text(), re.M):
            values[key] = int(value)
        if "overrun" not in values or "dropped events" not in values:
            raise RuntimeError(f"incomplete trace loss counters: {path}")
        result[path.parent.name] = values
    if not result:
        raise RuntimeError("per-CPU trace loss counters missing")
    return result


def setting(root, name):
    return (root / name).read_text().strip()


def put(root, name, value):
    (root / name).write_text(str(value))


def begin(root, state_path, gfns=None):
    if state_path.exists():
        raise FileExistsError(state_path)
    tracing_on = setting(root, "tracing_on")
    if tracing_on not in ("0", "1") or setting(root, "events/enable") != "0":
        raise RuntimeError("tracefs has an existing event capture")
    clock = setting(root, "trace_clock")
    if "mono" not in [part.strip("[]") for part in clock.split()]:
        raise RuntimeError("trace_clock mono unavailable")
    selected_clock = next((part[1:-1] for part in clock.split()
                           if part.startswith("[") and part.endswith("]")), None)
    if not selected_clock:
        raise RuntimeError("trace clock selection missing")
    enables = {event: setting(root, f"events/kvm/{event}/enable") for event in EVENTS}
    if any(value != "0" for value in enables.values()):
        raise RuntimeError("dirty tracepoints already enabled")
    filters = {event: setting(root, f"events/kvm/{event}/filter")
               for event in PFN_EVENTS} if gfns else {}
    if any(value not in ("none", "0") for value in filters.values()):
        raise RuntimeError("target trace would replace an existing event filter")
    if any(line.strip() and not line.lstrip().startswith("#")
           for line in (root / "trace").read_text().splitlines()):
        raise RuntimeError("existing trace data would be overwritten")
    state = {"clock": selected_clock, "tracing_on": tracing_on,
             "enables": enables, "filters": filters,
             "stats_before": stats(root)}
    state_path.write_text(json.dumps(state, sort_keys=True))
    try:
        put(root, "tracing_on", "0")
        put(root, "trace_clock", "mono")
        put(root, "trace", "")
        if gfns:
            expression = " || ".join(f"gfn == 0x{gfn:x}" for gfn in gfns)
            for event in PFN_EVENTS:
                put(root, f"events/kvm/{event}/filter", expression)
        for event in EVENTS:
            put(root, f"events/kvm/{event}/enable", "1")
        state["stats_before"] = stats(root)
        state_path.write_text(json.dumps(state, sort_keys=True))
        put(root, "tracing_on", "1")
    except Exception:
        end(root, state_path, state_path.with_suffix(".failed.trace"),
            state_path.with_suffix(".failed.json"))
        raise


def end(root, state_path, trace_path, result_path):
    state = json.loads(state_path.read_text())
    put(root, "tracing_on", "0")
    try:
        trace_path.write_text(setting(root, "trace") + "\n")
        result = {"schema": "q6e-trace-v1", "clock": "mono",
                  "stats_before": state["stats_before"], "stats_after": stats(root)}
        result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
        os.chmod(trace_path, 0o644)
        os.chmod(result_path, 0o644)
        put(root, "trace", "")
    finally:
        for event, value in state["enables"].items():
            put(root, f"events/kvm/{event}/enable", value)
        for event in state.get("filters", {}):
            put(root, f"events/kvm/{event}/filter", "0")
        put(root, "trace_clock", state["clock"])
        put(root, "tracing_on", state["tracing_on"])
        state_path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("begin", "end"))
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--tracefs", type=Path, default=TRACEFS)
    parser.add_argument("--gfn", type=lambda value: int(value, 0), action="append")
    args = parser.parse_args()
    if not re.fullmatch(RUN_ID_PATTERN, args.run_id):
        parser.error("unsafe run ID")
    if args.gfn and (args.action != "begin" or len(args.gfn) != 2 or
                     len(set(args.gfn)) != 2 or any(gfn < 0 for gfn in args.gfn)):
        parser.error("target trace requires two distinct nonnegative GFNs at begin")
    stem = Path(f"/tmp/q6e-{args.run_id}")
    state_path = stem.with_suffix(".state.json")
    if args.action == "begin":
        begin(args.tracefs, state_path, args.gfn)
    else:
        end(args.tracefs, state_path, stem.with_suffix(".trace"),
            stem.with_suffix(".trace.json"))


if __name__ == "__main__":
    main()
