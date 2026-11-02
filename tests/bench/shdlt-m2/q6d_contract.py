"""Q6-D's local, single-vCPU session and payload evidence contract."""

import re


PAGES = 128
PAGE_SIZE = 4096
MAX_SPAN = 4096
READY = re.compile(
    rb"Q6C_READY gva=0x([0-9a-f]+) target_pages=128 operations=([0-9]+) "
    rb"span_first_pfn=([0-9]+) span_pages=([0-9]+)\r*\n")
MAP = re.compile(rb"Q6C_MAP page=([0-9]+) gva=0x([0-9a-f]+) pfn=([0-9]+)\r*\n")
CLOCK = re.compile(rb"Q6D_CLOCK name=CLOCK_MONOTONIC_RAW resolution_ns=([0-9]+)\r*\n")
DONE = re.compile(
    rb"Q6D_DONE completed=([0-9]+) clock=CLOCK_MONOTONIC_RAW "
    rb"start_ns=([0-9]+) end_ns=([0-9]+) elapsed_ns=([0-9]+)\r*\n")
DATA = re.compile(rb"Q6C_DATA page=([0-9]+) value=0x([0-9a-f]{16})\r*\n")


def parse_ready(text, operations):
    clock = CLOCK.search(text)
    ready = READY.search(text)
    if not clock or not ready or not int(clock[1]) or int(ready[2]) != operations:
        raise ValueError("clock or READY contract differs")
    if text.count(b"Q6C_READY_END") != 1:
        raise ValueError("READY terminator missing or repeated")
    base = int(ready[1], 16)
    pfns = [None] * PAGES
    for match in MAP.finditer(text):
        page, gva, pfn = int(match[1]), int(match[2], 16), int(match[3])
        if page >= PAGES or pfns[page] is not None or gva != base + page * PAGE_SIZE or not pfn:
            raise ValueError("mapping is incomplete, repeated, or misaddressed")
        pfns[page] = pfn
    if (base % PAGE_SIZE or any(pfn is None for pfn in pfns) or
            len(set(pfns)) != PAGES or
            min(pfns) != int(ready[3]) or
            max(pfns) - min(pfns) + 1 != int(ready[4]) or
            int(ready[4]) > MAX_SPAN):
        raise ValueError("target mapping is invalid or exceeds the bounded query")
    return {"base_gva": base, "pfns": pfns, "clock_resolution_ns": int(clock[1]),
            "gpa_start": min(pfns) * PAGE_SIZE,
            "page_count": max(pfns) - min(pfns) + 1}


def parse_done(text, operations):
    match = DONE.search(text)
    if not match or text.count(b"Q6D_DONE") != 1:
        raise ValueError("DONE missing or repeated")
    completed, start, end, elapsed = map(int, match.groups())
    if completed != operations or end < start or end - start != elapsed:
        raise ValueError("DONE count or clock interval differs")
    return {"completed": completed, "clock": "CLOCK_MONOTONIC_RAW",
            "start_ns": start, "end_ns": end, "workload_elapsed_ns": elapsed}


def parse_verify(text, expected_values):
    if text.count(b"Q6C_VERIFY_END status=PASS") != 1:
        raise ValueError("VERIFY result missing or repeated")
    values = [None] * PAGES
    for match in DATA.finditer(text):
        page = int(match[1])
        if page >= PAGES or values[page] is not None:
            raise ValueError("VERIFY page duplicated or out of range")
        values[page] = int(match[2], 16)
    if values != expected_values:
        raise ValueError("target data differs from independent oracle")
    return values


def validate_session(start, stop, mapping, backend, expected_pages):
    if (start.get("state") != "armed" or stop.get("state") != "closed" or
            not isinstance(start.get("id"), int) or start["id"] != stop.get("id") or
            start.get("expected-backend") != backend or
            stop.get("expected-backend") != backend or
            start.get("gpa-start") != mapping["gpa_start"] or
            stop.get("gpa-start") != mapping["gpa_start"] or
            start.get("page-count") != mapping["page_count"] or
            stop.get("page-count") != mapping["page_count"] or
            not isinstance(start.get("armed-ns"), int) or
            start["armed-ns"] <= 0 or stop.get("armed-ns") != start["armed-ns"] or
            not isinstance(stop.get("stopped-ns"), int) or
            stop["stopped-ns"] < start["armed-ns"]):
        raise ValueError("QMP session identity, backend, range, or clock differs")
    count = mapping["page_count"]
    try:
        bitmap = bytes.fromhex(stop["dirty-bitmap"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("dirty bitmap missing or invalid") from error
    if (len(bitmap) != (count + 7) // 8 or
            int.from_bytes(bitmap, "little") >> count or
            stop.get("dirty-count") != int.from_bytes(bitmap, "little").bit_count()):
        raise ValueError("bitmap width, tail, or count differs")
    dirty = {mapping["gpa_start"] // PAGE_SIZE + bit for bit in range(count)
             if bitmap[bit // 8] & (1 << (bit % 8))}
    pfns = mapping["pfns"]
    actual = {page for page, pfn in enumerate(pfns) if pfn in dirty}
    if actual != set(expected_pages):
        raise ValueError("target dirty pages differ from actual input sequence")
    return {"target_pages": sorted(actual), "background_gap_pfns": sorted(dirty - set(pfns)),
            "capture_active_elapsed_ns": stop["stopped-ns"] - start["armed-ns"]}


def counter_deltas(before, after):
    if before.keys() != after.keys():
        raise ValueError("counter schema changed")
    result = {}
    for key in before:
        if not isinstance(before[key], int) or not isinstance(after[key], int) or after[key] < before[key]:
            raise ValueError("counter reset, wrap, or invalid value")
        result[key] = after[key] - before[key]
    return result


def dirty_counters(results, target):
    counters = {}
    for item in results:
        if item.get("provider") != "kvm":
            continue
        path = item.get("qom-path", "vm")
        for stat in item.get("stats", []):
            name, value = stat.get("name"), stat.get("value")
            if name and name.startswith("dirty_") and type(value) is int:
                key = f"{target}/{path}/{name}"
                if key in counters:
                    raise ValueError("duplicate dirty counter")
                counters[key] = value
    return counters


def trace_status(requested, captured, lost_events):
    if not requested:
        return "NOT_COLLECTED"
    if not captured or lost_events is None or lost_events != 0:
        raise ValueError("required trace missing or lost events")
    return "COLLECTED"


class SampleState:
    def __init__(self, tracking):
        self.tracking = tracking
        self.state = "ready"

    def step(self, event):
        transitions = {
            "ready": {"armed": "armed"} if self.tracking else {"go": "go"},
            "armed": {"go": "go"},
            "go": {"done": "done"},
            "done": {"stopped": "stopped"} if self.tracking else {"verified": "verified"},
            "stopped": {"verified": "verified"},
            "verified": {"reset": "ready", "quit": "closed"},
        }
        try:
            self.state = transitions[self.state][event]
        except KeyError as error:
            raise ValueError(f"invalid sample transition {self.state} -> {event}") from error
