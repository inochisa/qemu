"""Check Q6-B inputs against the production C store loop."""

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest


ROOT = Path(os.environ.get("Q6C_INPUT_ROOT", "/nonexistent"))
BINARY = os.environ.get("Q6C_TEST_BINARY")


@unittest.skipUnless(BINARY and ROOT.is_dir(), "set Q6C_TEST_BINARY and Q6C_INPUT_ROOT")
class WorkloadTests(unittest.TestCase):
    def test_all_17_cases_and_six_runs(self):
        manifest = json.loads((ROOT / "manifest.json").read_text())
        self.assertEqual(len(manifest["cases"]), 17)
        for case in manifest["cases"]:
            directory = ROOT / case["name"]
            data = (directory / "page_ids.bin").read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), case["sequence_sha256"])
            selection = json.loads((directory / "input.json").read_text())
            oracle = json.loads((directory / "oracle.json").read_text())
            pages = struct.unpack(f"<{selection['operations']}H", data)
            self.assertEqual(len(pages), selection["operations"])
            self.assertEqual(len(set(pages)), oracle["distinct_dirty_pages"])
            for run, prefix in selection["value_prefix_by_run"].items():
                result = subprocess.run(
                    [BINARY, str(directory / "page_ids.bin"),
                     str(selection["operations"]), hex(prefix),
                     str(selection["value_bias"])],
                    capture_output=True, text=True, check=True)
                self.assertIn(f"dirty_pages={oracle['distinct_dirty_pages']}", result.stdout)
                self.assertEqual(oracle["expected_final_value_by_run"][run], [
                    None if page not in pages else
                    prefix | (oracle["last_write_index_by_page"][page] +
                              selection["value_bias"])
                    for page in range(128)])

    def test_invalid_sequence_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "bad.bin"
            for contents, operations in ((b"\x00", 1), (b"\x80\x00", 1),
                                         (b"\x00\x00\x00\x00", 1)):
                bad.write_bytes(contents)
                result = subprocess.run([BINARY, str(bad), str(operations), "0", "1"],
                                        capture_output=True)
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
