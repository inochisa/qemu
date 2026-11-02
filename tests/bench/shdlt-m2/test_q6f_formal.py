"""Offline scheduling, overlay and credibility tests for Q6-F."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import run_q6f_formal as q6f


class Q6FTests(unittest.TestCase):
    def setUp(self):
        self.cases = [f"case-{index:02d}" for index in range(17)]

    def test_schedule_has_closed_e0_e1_and_off_blocks(self):
        items = q6f.schedule(self.cases)
        self.assertEqual(len(items), 85)
        self.assertEqual(sum(item["backend"] != "off" for item in items), 68)
        self.assertEqual(sum(item["backend"] == "off" for item in items), 17)
        for offset, block, order in ((0, "E0", ("wp", "shdlt")),
                                     (34, "E1", ("shdlt", "wp"))):
            for index, case in enumerate(self.cases):
                pair = items[offset + index * 2:offset + index * 2 + 2]
                self.assertEqual([(item["block"], item["case"], item["backend"])
                                  for item in pair], [(block, case, backend)
                                                      for backend in order])
        self.assertTrue(all(item["block"] == "OFF" and item["outer_shdlt"] == "off"
                            for item in items[68:]))

    def test_schedule_rejects_incomplete_or_repeated_inputs(self):
        with self.assertRaisesRegex(ValueError, "17 frozen inputs"):
            q6f.schedule(self.cases[:-1])
        with self.assertRaisesRegex(ValueError, "17 frozen inputs"):
            q6f.schedule([*self.cases[:-1], self.cases[0]])

    def test_all_series_commands_have_unique_run_ids_and_counter_only_mode(self):
        args = type("Args", (), {"case_names": self.cases,
                                 "output": Path("/tmp/q6f-test"),
                                 "disk": "/home/inochi/q6f.qcow2",
                                 "run_tag": "test1"})()
        commands = [q6f.command(item, index, args)
                    for index, item in enumerate(q6f.schedule(self.cases), 1)]
        self.assertEqual(len({item[1] for item in commands}), 85)
        for item, (cmd, _, _) in zip(q6f.schedule(self.cases), commands):
            self.assertIn("--samples", cmd)
            sample_index = cmd.index("--samples")
            self.assertEqual(cmd[sample_index + 1:sample_index + 1 + len(q6f.SAMPLES)],
                             list(q6f.SAMPLES))
            self.assertNotIn("--gate-trace", cmd)
            self.assertEqual("--outer-shdlt" in cmd, item["backend"] == "off")

    def test_five_sample_credibility_rules(self):
        self.assertEqual(q6f.classify([100, 102, 103, 104, 105], 1),
                         "PILOT_REPORTABLE")
        self.assertEqual(q6f.classify([10, 100, 101, 102, 103], 1),
                         "BELOW_RESOLUTION")
        self.assertEqual(q6f.classify([100, 100, 100, 100, 126], 1),
                         "PERFORMANCE_REPORT_ONLY")
        with self.assertRaisesRegex(ValueError, "five measured"):
            q6f.classify([100, 101], 1)
        with self.assertRaisesRegex(ValueError, "positive floor"):
            q6f.classify([100] * 5, 0)

    def test_overlay_requires_clean_relative_base(self):
        with tempfile.TemporaryDirectory() as temporary:
            disk = Path(temporary) / "arch-test-q6f-test.qcow2"
            disk.touch()
            with mock.patch.object(q6f, "NFS_HOME", Path(temporary)), mock.patch.object(
                    q6f.subprocess, "check_output", return_value=json.dumps({
                        "format": "qcow2", "backing-filename": "arch-test.qcow2",
                        "format-specific": {"data": {"corrupt": False}}})), mock.patch.object(
                        q6f.subprocess, "run", return_value=mock.Mock(returncode=0,
                                                                       stdout="clean")):
                host_disk, info = q6f.validate_disk("/home/inochi/arch-test-q6f-test.qcow2")
                self.assertEqual(host_disk, disk)
                self.assertEqual(info["backing-filename"], "arch-test.qcow2")
                with mock.patch.object(q6f.subprocess, "check_output",
                                       return_value=json.dumps({
                                           "format": "qcow2",
                                           "backing-filename": "/tmp/arch-test.qcow2"})):
                    with self.assertRaisesRegex(ValueError, "clean qcow2"):
                        q6f.validate_disk("/home/inochi/arch-test-q6f-test.qcow2")
            with self.assertRaisesRegex(ValueError, "dedicated Q6-F"):
                q6f.validate_disk("/home/inochi/arch-test.q6e2-pilot.qcow2")

    def test_frozen_q6b_input_manifest_is_complete(self):
        manifest = q6f.load_inputs()
        self.assertEqual(manifest["case_count"], 17)
        by_name = {case["name"]: case for case in manifest["cases"]}
        self.assertEqual(by_name["unique-1"]["sequence_sha256"],
                         by_name["repeat-1"]["sequence_sha256"])


if __name__ == "__main__":
    unittest.main()
