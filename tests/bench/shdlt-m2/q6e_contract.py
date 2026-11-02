"""Target-attributed Q6-E gate checks; VM-wide counters stay diagnostic."""

import re


EVENT = re.compile(r"\s(?P<seconds>\d+\.\d+): (?P<name>kvm_dirty_\w+): (?P<body>.*)$")
FIELD = re.compile(r"(?P<key>[a-z_]+)=(?P<value>[0-9a-fA-Fx]+)")


def check_loss(capture):
    if capture.get("clock") != "mono":
        raise ValueError("trace clock is not monotonic")
    before, after = capture["stats_before"], capture["stats_after"]
    if not before or before.keys() != after.keys():
        raise ValueError("trace CPU statistics missing")
    for cpu in before:
        for key in ("overrun", "commit overrun", "dropped events"):
            if key not in before[cpu] or key not in after[cpu] or after[cpu][key] != before[cpu][key]:
                raise ValueError(f"trace loss or reset: {cpu} {key}")


def events(trace, start_ns, end_ns):
    if end_ns <= start_ns:
        raise ValueError("invalid trace interval")
    result = []
    for line in trace.splitlines():
        if "kvm_dirty_" not in line:
            continue
        match = EVENT.search(line)
        if not match:
            raise ValueError(f"unparseable dirty trace event: {line}")
        timestamp = int(float(match["seconds"]) * 1_000_000_000)
        if not start_ns <= timestamp <= end_ns:
            continue
        fields = {item["key"]: item["value"] for item in FIELD.finditer(match["body"])}
        if not fields or "vm" not in fields:
            raise ValueError("dirty trace event lacks VM attribution")
        result.append({"name": match["name"], "time_ns": timestamp, "fields": fields})
    return result


def number(event, key, base=10):
    try:
        return int(event["fields"][key], base)
    except (KeyError, ValueError) as error:
        raise ValueError(f"dirty trace missing {key}") from error


def validate_target_trace(trace, capture, start_ns, end_ns, backend,
                          pfns, expected_pages, slot=None):
    check_loss(capture)
    if backend not in ("wp", "shdlt") or len(pfns) != 128 or len(set(pfns)) != 128:
        raise ValueError("invalid backend or target mapping")
    parsed = events(trace, start_ns, end_ns)
    target = {pfn: page for page, pfn in enumerate(pfns)}
    name = "kvm_dirty_wp" if backend == "wp" else "kvm_dirty_harvest"
    hits = []
    for event in parsed:
        if event["name"] != name:
            continue
        if name == "kvm_dirty_harvest" and number(event, "kind") != 1:
            continue
        pfn = number(event, "gfn", 16)
        if pfn in target:
            if slot is not None and number(event, "slot") != slot:
                raise ValueError("target event has wrong memslot")
            hits.append((target[pfn], number(event, "vm")))
    if len(hits) != len(expected_pages) or {page for page, _ in hits} != set(expected_pages):
        raise ValueError("target first-write/log events missing, extra, or repeated")
    vm_ids = {vm for _, vm in hits}
    if len(vm_ids) != 1:
        raise ValueError("target events belong to multiple VMs")
    vm_id = next(iter(vm_ids))
    for event in parsed:
        if number(event, "vm") != vm_id:
            continue
        if event["name"] == ("kvm_dirty_harvest" if backend == "wp" else "kvm_dirty_wp"):
            if event["name"] == "kvm_dirty_harvest" and number(event, "kind") != 1:
                continue
            if number(event, "gfn", 16) in target:
                raise ValueError("target used unexpected dirty backend")
    enabled = [event for event in parsed
               if event["name"] == "kvm_dirty_backend" and number(event, "vm") == vm_id
               and number(event, "ctrl", 16) & 1]
    if (backend == "shdlt") != bool(enabled):
        raise ValueError("hardware logger enable differs from expected backend")
    return {"backend_effective": backend.upper(), "vm_id": vm_id,
            "target_pages": sorted(page for page, _ in hits),
            "target_event_count": len(hits), "logger_enabled_events": len(enabled),
            "trace_status": "COLLECTED", "loss_events": 0}
