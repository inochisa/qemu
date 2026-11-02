"""Direct Q6-B sequence and oracle checks; no guest execution."""

import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

import export_inputs as q6b


class SequenceTests(unittest.TestCase):
    def test_unique_and_repeat_values(self):
        unique = q6b.oracle(q6b.encoded(range(8)), 8, "UNIQUE", 0)
        self.assertEqual(unique["distinct_dirty_pages"], 8)
        self.assertEqual(unique["actual_page_switches"], 7)
        self.assertEqual(unique["expected_final_value_by_run"]["warmup"][7],
                         q6b.VALUE_PREFIX | (0x80 << 16) | 7)
        repeat = q6b.oracle(q6b.encoded([0] * 4096), 4096, "REPEAT", 1)
        self.assertEqual(repeat["distinct_dirty_pages"], 1)
        self.assertEqual(repeat["actual_page_switches"], 0)
        self.assertEqual(repeat["last_write_index_by_page"][0], 4095)
        self.assertEqual(repeat["expected_final_value_by_run"]["measured_4"][0],
                         q6b.VALUE_PREFIX | (1 << 24) | (4 << 16) | 4095)

    def test_sparse_and_bad_page(self):
        result = q6b.oracle(q6b.encoded([0, 63, 64, 127, 0]), 5,
                            "RANDOM_BURST", 4)
        self.assertEqual(result["expected_bitmap"], [1 | (1 << 63),
                                                     1 | (1 << 63)])
        self.assertEqual(result["expected_final_value_by_run"]["warmup"][0], 5)
        with self.assertRaisesRegex(ValueError, "out-of-range"):
            q6b.decoded(struct.pack("<H", 128), 1)
        with self.assertRaisesRegex(ValueError, "byte count"):
            q6b.decoded(b"\x01", 1)

    def test_burst_contract_rejects_bad_sequence(self):
        pages = (0, 0, 1)
        result = q6b.oracle(q6b.encoded(pages), 3, "ROUND_ROBIN_BURST", 3)
        burst = {"actual_run_lengths": [2, 1], "actual_page_switches": 1,
                 "burst_x_actual_mean": 1.5, "requested_lengths": [2, 2],
                 "executed_lengths": [2, 1], "segment_pages": [0, 1],
                 "requested_burst_mean": 2.0, "executed_burst_mean": 1.5,
                 "last_segment_truncated": True}
        q6b.check_burst("ROUND_ROBIN_BURST", burst, pages, result)
        burst["segment_pages"] = [0, 2]
        with self.assertRaisesRegex(ValueError, "reconstruct"):
            q6b.check_burst("ROUND_ROBIN_BURST", burst, pages, result)

    def test_frozen_hash_drift_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            name = "uniform_random-ws2"
            path = workspace / q6b.FROZEN / name / "page_ids.bin"
            path.parent.mkdir(parents=True)
            path.write_bytes(b"drift")
            source = {"files": {"page_ids.bin": {
                "path": str(q6b.FROZEN / name / "page_ids.bin"),
                "sha256": "0" * 64}}}
            with self.assertRaisesRegex(ValueError, "SHA differs"):
                q6b.frozen_file(workspace, source, "page_ids.bin", name)


@unittest.skipUnless(os.environ.get("Q6_WORKSPACE"), "set Q6_WORKSPACE for frozen-data tests")
class FrozenDataTests(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(os.environ["Q6_WORKSPACE"])

    def test_frozen_cases_and_export(self):
        _, _, _, _, cases = q6b.prepare(self.workspace)
        self.assertEqual(len(cases), 17)
        expected = {"UNIFORM_RANDOM": [126, 123, 123],
                    "ROUND_ROBIN_BURST": [114, 112, 115],
                    "RANDOM_BURST": [81, 68, 74]}
        for pattern, counts in expected.items():
            actual = [q6b.oracle(case[4], 512, pattern, case[2])[
                "distinct_dirty_pages"] for case in cases if case[1] == pattern]
            self.assertEqual(actual, counts)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "q6-b-inputs"
            result = q6b.export(self.workspace, output)
            self.assertEqual(result["case_count"], 17)
            self.assertEqual(len(json.loads((output / "manifest.json").read_text())["cases"]), 17)
            for relative, sha in result["artifact_sha256"].items():
                self.assertEqual(q6b.digest((output / relative).read_bytes()), sha)
            with self.assertRaisesRegex(ValueError, "output exists"):
                q6b.export(self.workspace, output)


if __name__ == "__main__":
    unittest.main()
