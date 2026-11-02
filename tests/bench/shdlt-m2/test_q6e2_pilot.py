"""Q6-E.2 pilot matrix and credibility-rule negatives."""

import unittest

from analyze_q6e2_pilot import analyze, classify, percentile, relative_gap
from run_q6e2_pilot import check_disk, command, schedule
from pathlib import Path


class PilotTests(unittest.TestCase):
    def test_matrix_and_launch_identity(self):
        items = list(schedule())
        self.assertEqual(len(items), 18)
        self.assertEqual(sum(backend != "off" for _, _, backend, _, _ in items), 12)
        self.assertEqual(sum(backend == "off" for _, _, backend, _, _ in items), 6)
        self.assertEqual(len({command(item, Path("/tmp/out"), "/home/inochi/d.qcow2",
                                      Path("/tmp/probe"))[1] for item in items}), 18)
        for case in ("unique-1", "unique-128", "repeat-4096"):
            part = [item for item in items if item[0] == case]
            self.assertEqual([(item[2], item[3], item[4]) for item in part],
                             [("wp", False, None), ("shdlt", False, None),
                              ("wp", True, None), ("shdlt", True, None),
                              ("off", False, "off"), ("off", False, "on")])

    def test_noise_spread_and_quantization(self):
        self.assertEqual(percentile([1] * 99 + [5], .99), 1)
        self.assertEqual(classify([10, 11], 1), "BELOW_RESOLUTION")
        self.assertEqual(classify([100, 101], 1), "PILOT_REPORTABLE")
        self.assertEqual(classify([100, 200], 1), "PERFORMANCE_REPORT_ONLY")
        self.assertIsNone(relative_gap(0, 0))

    def test_incomplete_campaign_rejected(self):
        with self.assertRaisesRegex(ValueError, "incomplete"):
            analyze({"status": "PASS", "runs": []})
        with self.assertRaisesRegex(ValueError, "incomplete"):
            analyze({"status": "FAIL", "runs": [{}] * 18})

    def test_overlay_must_have_l1_resolvable_backing(self):
        with self.assertRaisesRegex(ValueError, "L1"):
            check_disk("/tmp/other.qcow2")


if __name__ == "__main__":
    unittest.main()
