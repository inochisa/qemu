"""Q6-G arithmetic and raw-evidence rejection tests; no guest execution."""

import json
from pathlib import Path
import tempfile
import unittest

import analyze_q6g as audit


class AuditTests(unittest.TestCase):
    def test_pair_before_aggregation_and_zero_denominator(self):
        wp, shdlt = [2, 100, 101], [1, 100, 99]
        ratios = [audit.pair_metrics(w, s, True)["runtime_speedup"] for w, s in zip(wp, shdlt)]
        self.assertNotEqual(audit.stats(ratios)["median"], 100 / 99)
        self.assertIsNone(audit.pair_metrics(2, 0, True)["runtime_speedup"])

    def test_low_credibility_does_not_emit_speedup(self):
        result = audit.pair_metrics(1000, 10, False)
        self.assertIsNone(result["runtime_speedup"])
        self.assertIsNone(result["runtime_gain_ns"])
        self.assertEqual(result["raw_runtime_gain_ns"], 990)

    def test_statistics_are_inclusive(self):
        self.assertEqual(audit.stats([1, 2, 3, 4, 9]),
                         dict(n=5, median=3, min=1, max=9, mad=1, q1=2, q3=4, iqr=2))
        self.assertIsNone(audit.stats([]))

    def test_schedule_rejects_missing_duplicate_order_overlap_trace_and_failure(self):
        names = [f"case-{i}" for i in range(17)]
        runs = [{**x, "run_id": str(i), "exit_code": 0, "start_unix": i * 3,
                 "end_unix": i * 3 + 1} for i, x in enumerate(audit.formal.schedule(names))]
        audit.check_schedule(runs, names)
        with self.assertRaises(ValueError):
            audit.check_schedule(runs[:-1], names)
        for field, value in (("run_id", "0"), ("backend", "wp"),
                             ("start_unix", 0), ("trace", True), ("exit_code", 1)):
            wrong = [dict(row) for row in runs]
            wrong[1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.check_schedule(wrong, names)

    def test_output_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "output exists"):
                audit.analyze(Path(directory))

    def test_only_off_absence_error_is_allowed(self):
        def raw(backend_error="no dirty-log session", count=6):
            records = [{"send": {"execute": "query-kvm", "id": 0}},
                       {"receive": {"id": 0, "return": {"enabled": True, "present": True}}}]
            for index in range(1, count + 1):
                records += [{"send": {"execute": "x-query-dirty-log-session", "id": index}},
                            {"receive": {"id": index, "error": {"class": "GenericError", "desc": backend_error}}}]
            return "\n".join(map(json.dumps, records))
        audit.audit_qmp(raw(), {"backend_requested": "off"})
        for text, backend in ((raw("device failed"), "off"), (raw(), "wp"), (raw(count=5), "off")):
            with self.subTest(backend=backend), self.assertRaises(ValueError):
                audit.audit_qmp(text, {"backend_requested": backend})

    def test_raw_serial_changes_rejected(self):
        root = audit.formal.BUILD / "q6-f-formal/20261102-v1/series/001-e0-unique-1-wp"
        inner = audit.load(root / "results.json")["inner"]
        case = audit.formal.BUILD / "q6-b-inputs/unique-1"
        selection, oracle = audit.load(case / "input.json"), audit.load(case / "oracle.json")
        raw = (root / "inner/serial.log").read_bytes()
        audit.audit_serial(raw, inner, selection, oracle)
        for old, new in ((b"completed=1 ", b"completed=2 "),
                         (b"Q6C_VERIFY_END status=PASS", b"Q6C_VERIFY_END status=FAIL"),
                         (b"Q6C_DATA page=0", b"Q6C_DATA page=1"),
                         (b"Q6C_RESET_READY", b"Q6C_RESET_MISSING")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                audit.audit_serial(raw.replace(old, new, 1), inner, selection, oracle)


if __name__ == "__main__":
    unittest.main()
