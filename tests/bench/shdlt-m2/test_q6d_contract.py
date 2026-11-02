"""Offline Q6-D state, boundary, and target-bitmap negative cases."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace
import tempfile
import unittest

from q6d_contract import (SampleState, counter_deltas, dirty_counters,
                          parse_done, parse_ready, parse_verify,
                          trace_status, validate_session)
from run_q6d_l2 import L2Runner, load_case, parse_clock_probe
from run_q6d_outer import frozen_case_files, outer_command, sha256


ROOT = Path(os.environ.get("Q6B_INPUT_ROOT", "/nonexistent"))


def ready_text(pfns=None):
    pfns = pfns or list(range(100, 228))
    lines = [b"Q6D_CLOCK name=CLOCK_MONOTONIC_RAW resolution_ns=1\n",
             f"Q6C_READY gva=0x10000000 target_pages=128 operations=8 "
             f"span_first_pfn={min(pfns)} span_pages={max(pfns)-min(pfns)+1}\n".encode()]
    lines.extend(f"Q6C_MAP page={page} gva=0x{0x10000000+page*4096:x} pfn={pfn}\n".encode()
                 for page, pfn in enumerate(pfns))
    lines.append(b"Q6C_READY_END\n")
    return b"".join(lines)


def session(mapping, target_pages=(0, 64), gap_pfns=()):
    start = {"id": 7, "state": "armed", "expected-backend": "wp",
             "gpa-start": mapping["gpa_start"], "page-count": mapping["page_count"],
             "armed-ns": 100}
    bits = bytearray((mapping["page_count"] + 7) // 8)
    for pfn in [*(mapping["pfns"][page] for page in target_pages), *gap_pfns]:
        bit = pfn - mapping["gpa_start"] // 4096
        bits[bit // 8] |= 1 << (bit % 8)
    stop = {**start, "state": "closed", "stopped-ns": 250,
            "dirty-bitmap": bits.hex(), "dirty-count": len(target_pages) + len(gap_pfns)}
    return start, stop


class ContractTests(unittest.TestCase):
    def test_pilot_outer_capability_and_clock_probe(self):
        args = ("off", "pilot", Path("/tmp/output"), Path("/tmp/qemu"),
                Path("/tmp/Image"), Path("/tmp/fw"), "/tmp/ssh", "/tmp/qmp")
        default = outer_command(*args)
        enabled = outer_command(*args, "on")
        self.assertIn("shdlt=off", default[default.index("-cpu") + 1])
        self.assertIn("shdlt=on", enabled[enabled.index("-cpu") + 1])
        good = (b'Q6P_CLOCK {"clock":"CLOCK_MONOTONIC_RAW","resolution_ns":1,'
                b'"empty_window_ns":[' + b','.join([b'3'] * 4096) + b']}\n')
        self.assertEqual(len(parse_clock_probe(good)["empty_window_ns"]), 4096)
        for bad in (good + good, good.replace(b'"resolution_ns":1', b'"resolution_ns":0'),
                    good.replace(b'[3,3', b'[3,-1', 1)):
            with self.assertRaises(ValueError):
                parse_clock_probe(bad)

    def test_outer_stages_every_frozen_case_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = root / "uniform_random-ws2"
            case.mkdir()
            names = ("input.json", "oracle.json", "page_ids.bin", "burst.json")
            for name in names:
                (case / name).write_bytes(name.encode())
            files = {name: sha256(case / name) for name in names}
            (root / "manifest.json").write_text(json.dumps({"cases": [
                {"name": case.name, "files": files}]}))
            self.assertEqual(frozen_case_files(case), tuple(sorted(names)))
            (case / "burst.json").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "frozen case file changed"):
                frozen_case_files(case)

    def test_outer_disk_selection_is_confined_to_l1_home(self):
        path = Path(__file__).parent / "run_q6d_outer.py"
        common = [sys.executable, str(path), "--backend", "wp", "--run-id", "disk-test",
                  "--case-dir", "case", "--payload", "payload", "--outer-qemu", "qemu",
                  "--kernel", "kernel", "--firmware", "firmware", "--output", "output"]
        for disk in ("/tmp/arch-test.qcow2", "/home/inochi/unsafe;name.qcow2"):
            with self.subTest(disk=disk):
                result = subprocess.run([*common, "--disk", disk], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("disk must be a file in /home/inochi", result.stderr)

    def test_ready_and_clock(self):
        mapping = parse_ready(ready_text(), 8)
        self.assertEqual(mapping["page_count"], 128)
        self.assertEqual(mapping["clock_resolution_ns"], 1)
        self.assertEqual(parse_ready(ready_text().replace(b"\n", b"\r\r\n"), 8), mapping)
        runner = L2Runner(SimpleNamespace(), Path("."), {})
        runner.seen = b"Q6C_READY_END\r\r\n"
        self.assertEqual(runner.serial_until(rb"Q6C_READY_END\r*\n"),
                         b"Q6C_READY_END\r\r\n")
        for bad in (ready_text().replace(b"resolution_ns=1", b"resolution_ns=0"),
                    ready_text().replace(b"operations=8", b"operations=7"),
                    ready_text().replace(b"pfn=100\n", b"pfn=101\n", 1),
                    ready_text() + b"Q6C_READY_END\n"):
            with self.assertRaises(ValueError):
                parse_ready(bad, 8)

    def test_payload_error_includes_complete_reason(self):
        runner = L2Runner(SimpleNamespace(), Path("."), {})
        runner.seen = b"Q6C_ERROR reason=no target span errno=0\r\r\n"
        with self.assertRaisesRegex(RuntimeError, "reason=no target span errno=0"):
            runner.serial_until(rb"Q6C_READY_END\r*\n")

    def test_sparse_mapping_and_background_gap(self):
        pfns = list(range(100, 164)) + list(range(400, 464))
        mapping = parse_ready(ready_text(pfns), 8)
        start, stop = session(mapping, gap_pfns=(200,))
        result = validate_session(start, stop, mapping, "wp", {0, 64})
        self.assertEqual(result["target_pages"], [0, 64])
        self.assertEqual(result["background_gap_pfns"], [200])
        self.assertEqual(result["capture_active_elapsed_ns"], 150)

    def test_session_mismatches(self):
        mapping = parse_ready(ready_text(), 8)
        start, stop = session(mapping)
        for changes in ({"id": 8}, {"state": "failed"}, {"expected-backend": "shdlt"},
                        {"page-count": 127}, {"stopped-ns": 99},
                        {"dirty-count": 1}, {"dirty-bitmap": "00"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_session(start, {**stop, **changes}, mapping, "wp", {0, 64})
        with self.assertRaises(ValueError):
            validate_session(start, stop, mapping, "wp", {0, 63})

    def test_bitmap_tail_and_range(self):
        mapping = parse_ready(ready_text(), 8)
        mapping["page_count"] = 129
        start, stop = session(mapping)
        bits = bytearray.fromhex(stop["dirty-bitmap"])
        bits[-1] = 0x80
        stop["dirty-bitmap"] = bits.hex()
        with self.assertRaises(ValueError):
            validate_session(start, stop, mapping, "wp", {0, 64})

    def test_done_and_verify(self):
        good = (b"Q6D_DONE completed=8 clock=CLOCK_MONOTONIC_RAW "
                b"start_ns=10 end_ns=30 elapsed_ns=20\n")
        self.assertEqual(parse_done(good, 8)["workload_elapsed_ns"], 20)
        self.assertEqual(parse_done(good.replace(b"\n", b"\r\r\n"), 8),
                         parse_done(good, 8))
        for bad in (good.replace(b"completed=8", b"completed=7"),
                    good.replace(b"end_ns=30", b"end_ns=9"),
                    good.replace(b"elapsed_ns=20", b"elapsed_ns=19"),
                    good + good):
            with self.assertRaises(ValueError):
                parse_done(bad, 8)
        values = list(range(128))
        text = b"".join(f"Q6C_DATA page={i} value=0x{v:016x}\n".encode()
                        for i, v in enumerate(values)) + b"Q6C_VERIFY_END status=PASS\n"
        self.assertEqual(parse_verify(text, values), values)
        self.assertEqual(parse_verify(text.replace(b"\n", b"\r\r\n"), values), values)
        with self.assertRaises(ValueError):
            parse_verify(text.replace(b"value=0x0000000000000001", b"value=0x0000000000000002"),
                         values)

    def test_tracking_and_off_state_order(self):
        for tracking, events in ((True, ("armed", "go", "done", "stopped", "verified", "reset")),
                                 (False, ("go", "done", "verified", "quit"))):
            state = SampleState(tracking)
            for event in events:
                state.step(event)
        for tracking, event in ((True, "go"), (False, "armed")):
            with self.assertRaises(ValueError):
                SampleState(tracking).step(event)
        state = SampleState(True)
        for event in ("armed", "go", "done"):
            state.step(event)
        with self.assertRaises(ValueError):
            state.step("verified")

    def test_counter_scope_and_reset(self):
        raw = [{"provider": "kvm", "qom-path": "/machine/cpu0",
                "stats": [{"name": "dirty_wp_fast", "value": 5},
                          {"name": "other_gauge", "value": 20}]}]
        self.assertEqual(dirty_counters(raw, "vcpu"),
                         {"vcpu//machine/cpu0/dirty_wp_fast": 5})
        self.assertEqual(counter_deltas({"x": 5}, {"x": 9}), {"x": 4})
        for after in ({"x": 4}, {"y": 9}, {"x": None}):
            with self.assertRaises(ValueError):
                counter_deltas({"x": 5}, after)

    def test_trace_collection_status(self):
        self.assertEqual(trace_status(False, False, None), "NOT_COLLECTED")
        self.assertEqual(trace_status(True, True, 0), "COLLECTED")
        for captured, lost in ((False, 0), (True, None), (True, 1)):
            with self.assertRaises(ValueError):
                trace_status(True, captured, lost)

    @unittest.skipUnless(ROOT.is_dir(), "Q6B_INPUT_ROOT not set")
    def test_all_frozen_cases_and_samples(self):
        manifest = json.loads((ROOT / "manifest.json").read_text())
        self.assertEqual(len(manifest["cases"]), 17)
        for entry in manifest["cases"]:
            with self.subTest(case=entry["name"]):
                selection, pages, expected = load_case(ROOT / entry["name"],
                                                       list(("warmup", *(f"measured_{i}" for i in range(5)))))
                self.assertEqual(len(pages), selection["operations"])
                self.assertEqual(len(expected), entry["distinct_dirty_pages"])

    @unittest.skipUnless(ROOT.is_dir(), "Q6B_INPUT_ROOT not set")
    def test_frozen_case_hash_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copy2(ROOT / "manifest.json", root / "manifest.json")
            shutil.copytree(ROOT / "unique-1", root / "unique-1")
            (root / "unique-1/page_ids.bin").write_bytes(b"\x01\x00")
            with self.assertRaisesRegex(ValueError, "frozen case file changed"):
                load_case(root / "unique-1", ["warmup"])

    @unittest.skipUnless(ROOT.is_dir(), "Q6B_INPUT_ROOT not set")
    def test_existing_output_rejected_before_vm_start(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(__file__)
            command = [sys.executable, str(path.parent / "run_q6d_l2.py"),
                       "--backend", "off", "--run-id", "q6d-test",
                       "--case-dir", str(ROOT / "unique-1"),
                       "--payload", str(path), "--qemu", str(path),
                       "--uboot", str(path), "--disk", str(path),
                       "--output", directory, "--samples", "warmup"]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("FileExistsError", result.stderr)

    def test_runner_sample_qmp_order(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            args = SimpleNamespace(backend="wp", samples=["warmup"])
            results = {"samples": []}
            runner = L2Runner(args, output, results)
            mapping = parse_ready(ready_text(), 8)
            start, stop = session(mapping, (0,))
            calls = []
            runner.qmp = lambda command, arguments=None: (calls.append(command) or
                       {"x-dirty-log-start": start, "x-dirty-log-stop": stop,
                        "x-query-dirty-log-session": stop}[command])
            runner.stats = lambda: {"raw": {}, "dirty": {"dirty_wp_fast": 1}}
            runner.send = lambda message: calls.append(message.split()[0])
            values = [0] * 128
            values[0] = 0x107
            verified = b"".join(f"Q6C_DATA page={i} value=0x{v:016x}\n".encode()
                                for i, v in enumerate(values)) + b"Q6C_VERIFY_END status=PASS\n"
            runner.serial_until = lambda pattern, timeout=600: (
                b"Q6D_DONE completed=8 clock=CLOCK_MONOTONIC_RAW "
                b"start_ns=10 end_ns=30 elapsed_ns=20\n" if b"Q6D_DONE" in pattern else verified)
            selection = {"value_prefix_by_run": {"warmup": 0x100},
                         "value_bias": 0, "operations": 8}
            runner.run_sample("warmup", selection, [0] * 8, {0}, mapping)
            self.assertEqual(calls, ["x-dirty-log-start", "GO", "x-dirty-log-stop",
                                     "x-query-dirty-log-session", "VERIFY"])
            self.assertEqual(results["samples"][0]["status"], "PASS")

    def test_stage_input_uses_read_only_9p_not_serial_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "inputs" / "page_ids.bin"
            source.parent.mkdir()
            source.write_bytes(b"\x01\x00")
            runner = L2Runner(SimpleNamespace(payload=root / "payload"), root, {})
            calls = []
            runner.send = calls.append
            runner.serial_until = lambda pattern, timeout=600: calls.append(pattern)
            runner.stage_input(source, "/run/q6d-pageids.bin")
            self.assertIn("cp /run/q6input/inputs/page_ids.bin /run/q6d-pageids.bin",
                          calls[0])
            self.assertNotIn("base64", calls[0])
            self.assertIn(b"/run/q6d-pageids.bin", calls[1])

    def test_off_sample_has_no_dirty_session(self):
        with tempfile.TemporaryDirectory() as directory:
            results = {"samples": []}
            runner = L2Runner(SimpleNamespace(backend="off", samples=["warmup"]),
                              Path(directory), results)
            calls = []
            def off_query(command, _arguments=None):
                calls.append(command)
                if command != "x-query-dirty-log-session":
                    self.fail("OFF sent a tracking QMP request")
                raise RuntimeError("QMP x-query-dirty-log-session: no dirty-log session")
            runner.qmp = off_query
            runner.send = lambda message: calls.append(message.split()[0])
            values = [0] * 128
            values[0] = 8
            verified = b"".join(f"Q6C_DATA page={i} value=0x{v:016x}\n".encode()
                                for i, v in enumerate(values)) + b"Q6C_VERIFY_END status=PASS\n"
            runner.serial_until = lambda pattern, timeout=600: (
                b"Q6D_DONE completed=8 clock=CLOCK_MONOTONIC_RAW "
                b"start_ns=10 end_ns=30 elapsed_ns=20\n" if b"Q6D_DONE" in pattern else verified)
            runner.run_sample("warmup", {"value_prefix_by_run": {"warmup": 0},
                                         "value_bias": 1, "operations": 8},
                              [0] * 8, {0}, parse_ready(ready_text(), 8))
            self.assertEqual(calls, ["x-query-dirty-log-session", "GO", "VERIFY"])
            self.assertIsNone(results["samples"][0]["session"])
            self.assertEqual(results["samples"][0]["collection_status"]["session"],
                             "NOT_APPLICABLE")


if __name__ == "__main__":
    unittest.main()
