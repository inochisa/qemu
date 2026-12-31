# SPDX-License-Identifier: GPL-2.0-or-later
"""Checks shared by the live dual-vCPU SPEC controller and offline replay."""

import os
from pathlib import Path
import time

from q6d_contract import counter_deltas

RING_SIZE = 4096
EVENT = "X_DIRTY_RING_WINDOW"
TOTALS = ("entries", "reset-entries", "full-exits", "full-batches",
          "full-entries",
          "background-batches", "background-entries", "sync-batches",
          "sync-entries",
          "syncs", "collect-ns", "reset-ns")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def task_stat(text):
    # Field 2 may contain parentheses. Field 3 starts after the last ')'.
    tid, rest = text.split(" (", 1)
    values = rest.rsplit(")", 1)[1].split()
    return dict(tid=int(tid), utime=int(values[11]), stime=int(values[12]),
                starttime=int(values[19]), guest_time=int(values[40]))


def counters(stats):
    flat = {key: stats[key] for key in TOTALS}
    cpus = stats["vcpus"]
    require(len(cpus) == 2 and {c["cpu-index"] for c in cpus} == {0, 1},
            "ring requires both vCPUs")
    for key in ("entries", "full-exits"):
        for c in cpus:
            flat[f'{c["cpu-index"]}/{key}'] = c[key]
        require(sum(c[key] for c in cpus) == stats[key],
                "ring per-vCPU sum differs")
    require(all(type(v) is int and v >= 0 for v in flat.values()),
            "invalid ring counter")
    require(stats["entries"] == stats["reset-entries"] == sum(
        stats[why + "-entries"] for why in ("full", "background", "sync")),
        "ring harvest, trigger and reset counts differ")
    for why in ("full", "background", "sync"):
        batches, entries = stats[why + "-batches"], stats[why + "-entries"]
        require(batches <= entries and bool(batches) == bool(entries),
                "missing or empty ring batch")
    require(stats["full-batches"] <= stats["full-exits"] and
            stats["sync-batches"] <= stats["syncs"], "ring trigger mismatch")
    return flat


def interface(info, backend, interval_ms):
    require(info.get("collection") == "ring"
            and info.get("ring-size") == RING_SIZE
            and info.get("ring-acq-rel") is True
            and info.get("expected-backend") == backend
            and info.get("refresh-policy") == "periodic-time"
            and info.get("refresh-interval-ms") == interval_ms
            and info.get("manual-protect-enabled") is False
            and info.get("initially-set-enabled") is False
            and info.get("missed-deadlines") == 0
            and info.get("ram-pages", 0) > 4096,
            "ring interface, backend or periodic metadata differs")


def check_start(start, backend, interval_ms):
    interface(start, backend, interval_ms)
    require(start["state"] == "armed" and type(start["id"]) is int
            and start["id"] > 0
            and start["armed-ns"] > 0 and start["epoch-count"] == 0
            and not any(counters(start["ring-stats"]).values()),
            "ring baseline is not clean")


def sample(runner):
    """Sample L1 vCPU tasks and counters at GO/POST without reaping."""
    before = time.monotonic_ns()
    session = runner.qmp("x-query-dirty-log-session")
    require(session["state"] == "armed"
            and session["id"] == runner.active_session,
            "lost active ring session")
    tasks = {}
    for cpu in runner.results["vcpu_affinity"]:
        tid = cpu["l1_thread_id"]
        path = Path(f"/proc/{runner.process.pid}/task/{tid}/stat")
        tasks[str(cpu["vcpu"])] = task_stat(path.read_text())
    vcpu = runner.qmp("query-stats", {"target": "vcpu"})
    kvm = {cpu["qom-path"] + "/" + stat["name"]: stat["value"]
           for cpu in vcpu if cpu["provider"] == "kvm" for stat in cpu["stats"]
           if stat["name"] in ("exits", "dirty_buffer_full", "dirty_wp_fast",
                              "dirty_wp_initial", "dirty_harvest_entries")}
    return {"begin_ns": before, "end_ns": time.monotonic_ns(),
            "clk_tck": os.sysconf("SC_CLK_TCK"), "tasks": tasks, "kvm": kvm,
            "ring": session["ring-stats"]}


def roi_metrics(inner):
    session = inner["session"]
    pre, post = session["roi_before_go"], session["roi_after_post"]
    require(session["start"]["armed-ns"] <= pre["begin_ns"] <= pre["end_ns"]
            <= inner["go_l1_ns"] < inner["post_l1_ns"] <= post["begin_ns"]
            <= post["end_ns"]
            <= session["stop"]["last-ring-window"]["requested-ns"],
            "invalid ring ROI sampling boundary")
    hz = pre["clk_tck"]
    require(type(hz) is int and hz > 0 and hz == post["clk_tck"],
            "invalid clock tick rate")
    expected = {str(cpu["vcpu"]): cpu["l1_thread_id"]
                for cpu in inner["vcpu_affinity"]}
    require(len(inner["vcpu_affinity"]) == 2
            and set(expected) == set(pre["tasks"]) == set(post["tasks"])
            == {"0", "1"}
            and len(set(expected.values())) == 2, "vCPU task set changed")
    total = guest = 0
    for index, tid in expected.items():
        a, b = pre["tasks"][index], post["tasks"][index]
        require(a["tid"] == b["tid"] == tid
                and a["starttime"] == b["starttime"],
                "vCPU task replaced")
        delta = counter_deltas(a, b)
        total += delta["utime"] + delta["stime"]
        guest += delta["guest_time"]
    require(0 < guest <= total, "invalid L1 guest_time accounting")
    before, after = counters(pre["ring"]), counters(post["ring"])
    ring = counter_deltas(before, after)
    require(after["syncs"] == 0 and ring["entries"] > 0,
            "ROI empty or explicitly synced")
    counter_deltas(after, counters(session["stop"]["ring-stats"]))
    kvm = counter_deltas(pre["kvm"], post["kvm"])
    out = {}
    for name in ("exits", "dirty_buffer_full", "dirty_wp_fast",
                 "dirty_wp_initial",
                 "dirty_harvest_entries"):
        values = [value for key, value in kvm.items()
                  if key.endswith("/" + name)]
        require(len(values) == 2, "missing vCPU " + name)
        out[name] = sum(values)
    require(out["dirty_harvest_entries"]
            if inner["backend_requested"] == "shdlt"
            else out["dirty_wp_fast"] + out["dirty_wp_initial"],
            "inactive ROI backend")
    out.update({key.replace("-", "_"): ring[key] for key in TOTALS})
    out.update(elapsed_ns=post["begin_ns"] - pre["begin_ns"], cpu_ticks=total,
               guest_ticks=guest, clk_tck=hz, outside_s=(total-guest) / hz)
    return out


def validate_ring(inner, interval_ms):
    session, events = inner["session"], inner["epoch_events"]
    a, b = session["start"], session["stop"]
    backend = inner["backend_requested"]
    check_start(a, backend, interval_ms)
    interface(b, backend, interval_ms)
    require(b["state"] == "closed" and b["id"] == a["id"]
            and b["armed-ns"] == a["armed-ns"]
            and b["ram-pages"] == a["ram-pages"]
            and b["epoch-count"] == len(events)
            and len(events) >= 2,
            "ring session did not close with complete windows")
    previous = counters(a["ring-stats"])
    boundary = a["armed-ns"]
    go, post = inner["go_l1_ns"], inner["post_l1_ns"]
    complete = pages = duration = 0
    step = interval_ms * 1_000_000
    samples = [(p["begin_ns"], p["end_ns"], counters(p["ring"]))
               for p in (session["roi_before_go"], session["roi_after_post"])]
    for i, event in enumerate(events, 1):
        s = event["summary"]
        final = i == len(events)
        require(event["id"] == a["id"] and s["epoch"] == i
                and s["skipped-deadlines"] == 0
                and s["started-ns"] == boundary < s["ended-ns"]
                and boundary <= s["requested-ns"] <= s["ended-ns"],
                "ring window identity, order or timestamps invalid")
        totals = counters(s["totals"])
        diff = counter_deltas(previous, totals)
        # A QMP snapshot may straddle a timer callback.
        for start, end, sample_totals in samples:
            if s["ended-ns"] < start:
                counter_deltas(totals, sample_totals)
            elif s["ended-ns"] > end:
                counter_deltas(sample_totals, totals)
        unique = s["unique-pages"]
        require(type(unique) is int
                and 0 <= unique <= min(diff["entries"], a["ram-pages"])
                and bool(unique) == bool(diff["entries"]),
                "invalid distinct ring pages")
        if final:
            require(s["trigger"] == "stop" and s == b["last-ring-window"]
                    and s["totals"] == b["ring-stats"] and totals["syncs"] == 1
                    and s["ended-ns"] <= b["stopped-ns"]
                    and boundary >= post - step,
                    "missing or inconsistent final ring drain")
        else:
            require(s["trigger"] == "periodic-time" and totals["syncs"] == 0
                    and s["requested-ns"] == a["armed-ns"] + step * i
                    and s["ended-ns"] < s["requested-ns"] + step,
                    "unexpected periodic drain or gap")
            if go <= boundary and s["ended-ns"] <= post:
                complete += 1
                pages += unique
                duration += s["ended-ns"] - boundary
        previous, boundary = totals, s["ended-ns"]
    require(complete, "no full reporting window in workload")
    return dict(coverage="PASS", periodic_epochs=len(events)-1,
                complete_windows=complete,
                complete_unique_pages=pages, complete_ns=duration,
                roi=roi_metrics(inner))
