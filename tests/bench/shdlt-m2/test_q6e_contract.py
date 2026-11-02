"""Direct negative checks for Q6-E's target-attributed gate evidence."""

import json
from pathlib import Path
import re
import tempfile
import unittest

from q6e_contract import validate_target_trace
from q6e_trace import EVENTS, RUN_ID_PATTERN, begin, end
from run_q6e_selftest import check_sessions


CAPTURE = {"clock": "mono", "stats_before": {"cpu0": {
    "overrun": 0, "commit overrun": 0, "dropped events": 0}},
    "stats_after": {"cpu0": {"overrun": 0, "commit overrun": 0,
                              "dropped events": 0}}}
PFNS = list(range(100, 228))


def line(seconds, name, fields):
    return f"qemu-10 [000] ..... {seconds:.6f}: {name}: {fields}\n"


class TraceContract(unittest.TestCase):
    def test_trace_id_accepts_measured_sample_names(self):
        self.assertIsNotNone(re.fullmatch(RUN_ID_PATTERN, "q6e-wp-u1-measured_0"))
        self.assertIsNone(re.fullmatch(RUN_ID_PATTERN, "../unsafe"))

    def test_wp_and_shdlt(self):
        wp = (line(2, "kvm_dirty_wp", "vm=9 vcpu=0 slot=1 gfn=64 fast=1") +
              line(2.1, "kvm_dirty_wp", "vm=9 vcpu=0 slot=1 gfn=65 fast=1"))
        result = validate_target_trace(wp, CAPTURE, 1_000_000_000, 3_000_000_000,
                                       "wp", PFNS, {0, 1}, slot=1)
        self.assertEqual(result["target_event_count"], 2)
        shdlt = (line(1.9, "kvm_dirty_backend", "vm=9 vcpu=0 buffer_gen=1 load=1 ctrl=1 idx=0 capacity=512") +
                 line(2, "kvm_dirty_harvest", "vm=9 vcpu=0 buffer_gen=1 load=1 kind=1 index=0 count=2 slot=1 gfn=64 raw=64000") +
                 line(2.1, "kvm_dirty_harvest", "vm=9 vcpu=0 buffer_gen=1 load=1 kind=1 index=1 count=2 slot=1 gfn=65 raw=65000"))
        self.assertEqual(validate_target_trace(shdlt, CAPTURE, 1_000_000_000,
                         3_000_000_000, "shdlt", PFNS, {0, 1}, slot=1)[
                         "backend_effective"], "SHDLT")
        for invalid in (wp.splitlines(keepends=True)[0], wp + wp.splitlines(keepends=True)[0],
                        wp.replace("slot=1", "slot=2"),
                        wp.replace("vm=9", "vm=8", 1)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_target_trace(invalid, CAPTURE, 1_000_000_000,
                                      3_000_000_000, "wp", PFNS, {0, 1}, slot=1)
        with self.assertRaises(ValueError):
            validate_target_trace(shdlt, CAPTURE, 1_000_000_000,
                                  3_000_000_000, "wp", PFNS, {0, 1})
        lost = json.loads(json.dumps(CAPTURE))
        lost["stats_after"]["cpu0"]["overrun"] = 1
        with self.assertRaises(ValueError):
            validate_target_trace(wp, lost, 1_000_000_000,
                                  3_000_000_000, "wp", PFNS, {0, 1})

    def test_selftest_session_markers(self):
        markers = ("Q6E_SESSION_BEGIN stage=1 ns=1000000000 target_gpa=0x64000 slot=1\n"
                   "Q6E_SESSION_END stage=1 ns=2000000000 dirty_pages=2\n"
                   "Q6E_SESSION_BEGIN stage=2 ns=3000000000 target_gpa=0x64000 slot=1\n"
                   "Q6E_SESSION_END stage=2 ns=4000000000 dirty_pages=2\n"
                   "PASS sessions=2 operations=2 tracking=off dirty_pages=2\n")
        self.assertEqual(len(check_sessions(markers, None, None, "off", {0, 1})), 2)
        with self.assertRaises(ValueError):
            check_sessions(markers.replace("stage=2", "stage=1"), None, None,
                           "off", {0, 1})

    def test_tracefs_restored_and_existing_data_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, value in (("tracing_on", "1"), ("trace_clock", "[local] mono"),
                                ("buffer_size_kb", "1024"), ("trace", "# header\n"),
                                ("events/enable", "0")):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(value)
            for event in EVENTS:
                path = root / "events" / "kvm" / event
                path.mkdir(parents=True)
                (path / "enable").write_text("0")
            stats_file = root / "per_cpu" / "cpu0" / "stats"
            stats_file.parent.mkdir(parents=True)
            stats_file.write_text("overrun: 0\ncommit overrun: 0\ndropped events: 0\n")
            state = root / "state.json"
            begin(root, state)
            (root / "trace").write_text("some captured event\n")
            end(root, state, root / "saved.trace", root / "saved.json")
            self.assertFalse(state.exists())
            self.assertEqual((root / "tracing_on").read_text(), "1")
            self.assertEqual((root / "trace_clock").read_text(), "local")
            self.assertIn("some captured", (root / "saved.trace").read_text())
            (root / "trace").write_text("prior event\n")
            with self.assertRaises(RuntimeError):
                begin(root, state)


if __name__ == "__main__":
    unittest.main()
