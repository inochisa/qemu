"""Direct checks for the short periodic-refresh fixture contract."""

import unittest
from pathlib import Path
import tempfile

from q6e_trace import EVENTS, PFN_EVENTS, begin, end
from run_m2a_refresh_l2 import validate_epochs, validate_ready


class RefreshContractTest(unittest.TestCase):
    def setUp(self):
        self.mapping = {"inside_pfn": 0x80000, "outside_pfn": 0x82000,
                        "diagnostic_first_pfn": 0x80000,
                        "diagnostic_pages": 4096}
        self.capture = {"clock": "mono", "stats_before": {"cpu0": {
            "overrun": 0, "commit overrun": 0, "dropped events": 0}},
            "stats_after": {"cpu0": {"overrun": 0,
                                      "commit overrun": 0,
                                      "dropped events": 0}}}
        self.summaries = [
            {"epoch": index, "trigger": "stop" if index == 4 else "periodic-time",
             "requested-ns": index * 1_000_000_000 + 1_000_000_000,
             "started-ns": index * 1_000_000_000 + 1_001_000_000,
             "ended-ns": index * 1_000_000_000 + 1_002_000_000,
             "dirty-pages": 2, "pause-ns": 1, "collect-ns": 1,
             "rearm-ns": 1, "skipped-deadlines": 0}
            for index in range(1, 5)]

    def trace(self, backend, omit=None, wrong_vcpu=False):
        lines = []

        def add(time_ns, name, **fields):
            body = " ".join(f"{key}={value}" for key, value in fields.items())
            lines.append(f" task-1 [000] .... {time_ns / 1e9:.9f}: "
                         f"{name}: vm=7 {body}")

        if backend == "shdlt":
            add(1_100_000_000, "kvm_dirty_backend", ctrl="0x1")
        for index, summary in enumerate(self.summaries):
            for pfn in (0x80000, 0x82000):
                if (index, pfn) == omit:
                    continue
                when = summary["started-ns"] - 100_000
                add(when, "kvm_dirty_harvest" if backend == "shdlt" else
                    "kvm_dirty_wp", gfn=f"{pfn:x}", kind=1,
                    vcpu=0 if pfn == 0x80000 or wrong_vcpu else 1)
                add(summary["started-ns"] + 200_000, "kvm_dirty_rearm",
                    gfn=f"{pfn:x}", kind=1)
        return "\n".join(lines)

    def test_ready_requires_outside_page(self):
        text = (b"Q6A_READY inside_pfn=524288 outside_pfn=532480 "
                b"diagnostic_first_pfn=524288 diagnostic_pages=4096\n")
        self.assertEqual(validate_ready(text), self.mapping)
        with self.assertRaises(ValueError):
            validate_ready(text.replace(b"532480", b"524289"))

    def test_both_backends_close_all_epochs(self):
        for backend in ("wp", "shdlt"):
            with self.subTest(backend=backend):
                result = validate_epochs(self.summaries, backend, self.mapping,
                                         self.trace(backend), self.capture)
                self.assertEqual(result["periodic_epochs"], 3)

    def test_missing_repeat_or_loss_fails(self):
        with self.assertRaises(ValueError):
            validate_epochs(self.summaries, "wp", self.mapping,
                            self.trace("wp", omit=(2, 0x82000)), self.capture)
        bad = [dict(item) for item in self.summaries]
        bad[1]["skipped-deadlines"] = 1
        with self.assertRaises(ValueError):
            validate_epochs(bad, "wp", self.mapping,
                            self.trace("wp"), self.capture)
        lost = {**self.capture, "stats_after": {"cpu0": {
            "overrun": 0, "commit overrun": 0, "dropped events": 1}}}
        with self.assertRaises(ValueError):
            validate_epochs(self.summaries, "wp", self.mapping,
                            self.trace("wp"), lost)

    def test_two_vcpu_writers_are_attributed_separately(self):
        for backend in ("wp", "shdlt"):
            with self.subTest(backend=backend):
                validate_epochs(self.summaries, backend, self.mapping,
                                self.trace(backend), self.capture, 2)
                with self.assertRaises(ValueError):
                    validate_epochs(self.summaries, backend, self.mapping,
                                    self.trace(backend, wrong_vcpu=True),
                                    self.capture, 2)

    def test_target_trace_filters_are_restored(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, value in (("tracing_on", "0"), ("trace_clock", "[mono]"),
                                ("trace", "# header\n"), ("events/enable", "0")):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value)
            for event in EVENTS:
                path = root / "events/kvm" / event
                path.mkdir(parents=True)
                (path / "enable").write_text("0")
                if event in PFN_EVENTS:
                    (path / "filter").write_text("none")
            stats = root / "per_cpu/cpu0/stats"
            stats.parent.mkdir(parents=True)
            stats.write_text("overrun: 0\ncommit overrun: 0\ndropped events: 0\n")
            state = root / "state.json"
            begin(root, state, (0x80000, 0x82000))
            self.assertEqual((root / "events/kvm/kvm_dirty_wp/filter").read_text(),
                             "gfn == 0x80000 || gfn == 0x82000")
            end(root, state, root / "saved.trace", root / "saved.json")
            self.assertEqual((root / "events/kvm/kvm_dirty_wp/filter").read_text(), "0")


if __name__ == "__main__":
    unittest.main()
