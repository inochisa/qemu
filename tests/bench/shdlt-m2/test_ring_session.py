# SPDX-License-Identifier: GPL-2.0-or-later
"""Small deterministic fixtures for the ring collector and archive replay."""
import copy
import unittest

from ring_session import TOTALS, task_stat, validate_ring

SECOND = 1_000_000_000


def totals(n, final=False):
    s = dict.fromkeys(TOTALS, 0)
    tail = 2 if final else 0
    s.update(entries=n, vcpus=[{"cpu-index": i, "entries": n if i == 0 else 0,
                                "full-exits": 0} for i in (0, 1)])
    s.update({"reset-entries": n, "background-batches": (n-tail)//10,
              "background-entries": n-tail, "syncs": int(final),
              "sync-batches": int(final), "sync-entries": tail,
              "collect-ns": n*20, "reset-ns": n*10})
    return s


def fixture(mode="wp"):
    a = {"state": "armed", "id": 5, "collection": "ring",
         "expected-backend": mode,
         "ring-size": 4096, "ring-acq-rel": True, "armed-ns": SECOND,
         "manual-protect-enabled": False, "initially-set-enabled": False,
         "ram-pages": 540672, "epoch-count": 0, "missed-deadlines": 0,
         "refresh-policy": "periodic-time", "refresh-interval-ms": 10000,
         "ring-stats": totals(0)}
    events = []
    for i, end, n in [(1, 11, 10), (2, 21, 20), (3, 26, 22)]:
        events.append({"id": a["id"], "summary": {
            "epoch": i, "trigger": "stop" if i == 3 else "periodic-time",
            "requested-ns": end*SECOND, "started-ns": ((i-1)*10+1)*SECOND,
            "ended-ns": end*SECOND, "skipped-deadlines": 0,
            "unique-pages": 2 if i == 3 else 6, "totals": totals(n, i == 3)}})
    b = {**a, "state": "closed", "epoch-count": 3, "stopped-ns": 27*SECOND,
         "last-ring-window": copy.deepcopy(events[-1]["summary"]),
         "ring-stats": totals(22, True)}

    def sample(n, tick):
        marks = "dirty_wp_fast" if mode == "wp" else "dirty_harvest_entries"
        keys = ("exits", "dirty_buffer_full", "dirty_wp_fast",
                "dirty_wp_initial", "dirty_harvest_entries")
        return dict(ring=totals(n), clk_tck=100,
                    begin_ns=SECOND*tick, end_ns=SECOND*tick+1,
                    tasks={str(i): dict(tid=40+i, starttime=10, utime=n*50,
                                        stime=n*10,
                                        guest_time=n*45) for i in (0, 1)},
                    kvm={f"cpu{i}/"+key: n if key in ("exits", marks) else 0
                         for i in (0, 1) for key in keys})
    return {"backend_requested": mode, "go_l1_ns": SECOND*3,
            "post_l1_ns": SECOND*24,
            "vcpu_affinity": [{"vcpu": i, "l1_thread_id": 40+i}
                              for i in (0, 1)],
            "session": {"start": a, "stop": b, "roi_before_go": sample(0, 2),
                        "roi_after_post": sample(20, 25)},
            "epoch_events": events}


class TestRingSession(unittest.TestCase):
    def test_idle_second_vcpu_and_partial_windows(self):
        for mode in ("wp", "shdlt"):
            result = validate_ring(fixture(mode), 10000)
            self.assertEqual((result["complete_windows"],
                              result["complete_unique_pages"],
                              result["complete_ns"]), (1, 6, 10*SECOND))
            self.assertEqual(result["roi"]["outside_s"], 6)
            self.assertEqual(result["roi"]["entries"], 20)

    def test_task_name_may_contain_spaces_and_closing_parenthesis(self):
        values = " ".join(map(str, range(4, 53)))
        self.assertEqual(task_stat("27 (CPU 0) (KVM)) S " + values),
                         dict(tid=27, utime=14, stime=15, starttime=22,
                              guest_time=43))

    def test_bad_session_rejected(self):
        for key, value in (("collection", "bitmap"), ("ring-acq-rel", False),
                           ("ring-size", 1024),
                           ("expected-backend", "shdlt"),
                           ("missed-deadlines", 1)):
            x = fixture()
            x["session"]["start"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_ring(x, 10000)

    def test_bad_windows_rejected(self):
        for key, value in (("unique-pages", 11), ("ended-ns", 12),
                           ("trigger", "stop"),
                           ("requested-ns", 15), ("skipped-deadlines", 1),
                           ("epoch", 2)):
            x = fixture()
            x["epoch_events"][0]["summary"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_ring(x, 10000)
        for key in ("syncs", "reset-entries", "entries", "full-exits",
                    "background-entries", "full-batches"):
            x = fixture()
            x["epoch_events"][0]["summary"]["totals"][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_ring(x, 10000)

    def test_lost_tail_and_missing_windows(self):
        for i in range(3):
            x = fixture()
            del x["epoch_events"][i]
            with self.assertRaises(ValueError):
                validate_ring(x, 10000)

    def test_snapshot_cannot_trail_an_earlier_report(self):
        x = fixture()
        x["session"]["roi_after_post"]["ring"] = totals(10)
        with self.assertRaises(ValueError):
            validate_ring(x, 10000)

    def test_invalid_cpu_accounting(self):
        for key in ("tid", "starttime", "guest_time"):
            x = fixture()
            x["session"]["roi_after_post"]["tasks"]["0"][key] += 100000
            with self.assertRaises(ValueError):
                validate_ring(x, 10000)
        x = fixture()
        for t in x["session"]["roi_after_post"]["tasks"].values():
            t["guest_time"] = 0
        with self.assertRaises(ValueError):
            validate_ring(x, 10000)


if __name__ == "__main__":
    unittest.main()
