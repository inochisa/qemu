"""Offline checks for M2-B two-L2 paired runs."""

import tempfile
import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from run_m2b_spec_pair import (cleanup_identity_capture, finish_identity_capture,
                               pair_metrics, repetition_pair, rsf_runtime)
from m2b_identity import parse_identities
from m2b_observer import (COUNTERS, COMMANDS, check_observer, observer_available,
                          observer_deltas, observer_snapshot, snapshot_contexts)


def identity(run="a", vm=1, vcpu=0, address=0x80000000, generation=1):
    return {"run-id": run, "vm-id": vm, "vcpu-id": vcpu,
            "buffer-address": address, "buffer-generation": generation}


def snapshot(identities, start=1, physical=0, committed=0):
    items = []
    for item in identities:
        counts = dict.fromkeys(COUNTERS, 0)
        counts.update({"physical-log-writes": physical,
                       "committed-log-entries": committed})
        items.append({"identity": item, "counters": counts})
    return {"consistency": "APPROXIMATE", "read-start-ns": start,
            "read-end-ns": start + 1, "contexts": items,
            "unregistered": dict.fromkeys(COUNTERS, 0)}


def event(tid=101, hart=2, vm=1, vcpu=0, address=0x80000000, generation=1):
    ctrl = ((address >> 12) << 10) | 1
    return (f"CPU-{tid} [{hart:03d}] .... 1.000: kvm_dirty_backend: "
            f"vm={vm} vcpu={vcpu} buffer_gen={generation} load=1 "
            f"ctrl={ctrl:x} idx=0 capacity=512\n")


class SpecPairTest(unittest.TestCase):
    def test_capture_failure_blocks_identity_parsing_and_registration(self):
        capture = Mock(side_effect=RuntimeError("lost events"))
        register = Mock()
        with patch("run_m2b_spec_pair.parse_identities") as parse, \
                self.assertRaisesRegex(RuntimeError, "lost events"):
            identities = finish_identity_capture(capture, Path("unused"), {})
            register(identities)
        capture.assert_called_once_with("end")
        parse.assert_not_called()
        register.assert_not_called()

    def test_capture_completion_and_hash_required_before_identity_use(self):
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)
            text = event()
            (control / "identity.trace").write_text(text)
            valid = {"status": "PASS", "method": "trace_pipe",
                     "reader": {"status": "PASS", "drained": True},
                     "trace_sha256": hashlib.sha256(text.encode()).hexdigest()}
            runs = {"a": [{"vcpu": 0, "l1_thread_id": 101}]}
            (control / "identity-capture.json").write_text(json.dumps(valid))
            capture = Mock()
            self.assertEqual(finish_identity_capture(capture, control, runs),
                             {"a": [identity()]})
            invalid = [dict(valid, status="FAIL"), dict(valid, method="trace"),
                       dict(valid, reader={"status": "PASS", "drained": False}),
                       dict(valid, reader={"status": "FAIL", "drained": True}),
                       dict(valid, trace_sha256="wrong")]
            for item in invalid:
                (control / "identity-capture.json").write_text(json.dumps(item))
                with self.assertRaisesRegex(RuntimeError, "incomplete or inconsistent"):
                    finish_identity_capture(capture, control, runs)

    def test_cleanup_uses_separate_log_and_preserves_primary_error(self):
        result = {"status": "FAIL", "error": "original capture failure"}
        capture = Mock(side_effect=RuntimeError("cleanup failure"))
        cleanup_identity_capture(capture, result)
        capture.assert_called_once_with("end", cleanup=True)
        self.assertEqual(result["error"], "original capture failure")
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("cleanup failure", result["identity_cleanup_error"])

    def test_only_fixed_replication_pairs_are_allowed(self):
        self.assertEqual(repetition_pair((0, 1)), (0, 1))
        self.assertEqual(repetition_pair((2, 3)), (2, 3))
        for pair in ((0, 2), (1, 2), (3, 4)):
            with self.assertRaises(ValueError):
                repetition_pair(pair)

    def test_pair_roi_overlap(self):
        records = ({"go_l1_ns": 0, "post_l1_ns": 100},
                   {"go_l1_ns": 10, "post_l1_ns": 110})
        self.assertEqual(pair_metrics(records)["overlap_fraction_shorter_roi"], 0.9)
        with self.assertRaises(ValueError):
            pair_metrics(({"go_l1_ns": 10, "post_l1_ns": 10}, records[1]))

    def test_dynamic_benchmark_rsf_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "official-results").mkdir()
            (root / "official-results/run.rsf").write_text(
                "spec.cpu2017.results.502_gcc_r.base.000.copytime000: 123.5\n")
            self.assertEqual(rsf_runtime(root, "502.gcc_r"), 123.5)

    def test_one_batch_command_reads_all_vcpus(self):
        identities = [identity(), identity(vcpu=1, address=0x80001000)]

        class FakeQmp:
            calls = []

            def command(self, name, arguments=None):
                self.calls.append(name)
                if name != "x-query-shdlt-observer":
                    raise AssertionError(name)
                return snapshot(identities)

        qmp = FakeQmp()
        self.assertEqual(len(observer_snapshot(qmp)["contexts"]), 2)
        self.assertEqual(qmp.calls, ["x-query-shdlt-observer"])

    def test_old_binary_is_rejected_without_fallback(self):
        class FakeQmp:
            def command(self, name):
                if name != "query-commands":
                    raise AssertionError("unexpected fallback")
                return [{"name": command} for command in
                        COMMANDS - {"x-query-shdlt-observer"}]

        with self.assertRaisesRegex(RuntimeError, "no legacy fallback"):
            observer_available(FakeQmp())

    def test_independent_endpoints_and_vm_local_vcpu_numbers(self):
        a, b = identity(), identity("b", 2, address=0x80001000)
        before = snapshot([a, b])
        end_a = snapshot([a, b], start=10, physical=10, committed=11)
        end_a["unregistered"]["physical-log-writes"] = 10000
        end_b = snapshot([b], start=20, physical=50, committed=50)
        a_counts = observer_deltas(before, end_a, [a])
        b_counts = observer_deltas(before, end_b, [b])
        self.assertEqual(check_observer(a_counts, "shdlt")["physical"], 10)
        self.assertEqual(check_observer(b_counts, "shdlt")["physical"], 50)
        # Approximate snapshots need not satisfy physical >= committed.
        self.assertEqual(check_observer(a_counts, "shdlt")["committed"], 11)

    def test_idle_vcpu_is_allowed_but_empty_shdlt_activity_is_not(self):
        a, b = identity(), identity(vcpu=1, address=0x80001000)
        before = snapshot([a, b])
        after = snapshot([a, b], start=10)
        after["contexts"][0]["counters"].update(
            {"physical-log-writes": 3, "committed-log-entries": 2})
        self.assertEqual(check_observer(observer_deltas(before, after, [a, b]),
                                        "shdlt")["physical"], 3)
        with self.assertRaises(RuntimeError):
            check_observer(observer_deltas(before, snapshot([a], start=10), [a]),
                           "shdlt")

    def test_non_logger_backend_has_no_fabricated_physical_zero(self):
        self.assertIsNone(check_observer([], "wp")["physical"])
        self.assertEqual(check_observer([], "off")["status"], "NOT_APPLICABLE")
        with self.assertRaises(ValueError):
            check_observer(snapshot([identity()])["contexts"], "wp")

    def test_missing_duplicate_reused_buffer_and_counter_retreat_rejected(self):
        a = identity()
        before = snapshot([a], physical=5)
        for after in (snapshot([], start=10),
                      snapshot([a, a], start=10),
                      snapshot([identity(generation=2)], start=10),
                      snapshot([a], start=10, physical=4)):
            with self.subTest(after=after), self.assertRaises(ValueError):
                observer_deltas(before, after, [a])
        with self.assertRaises(ValueError):
            snapshot_contexts(snapshot([a, identity("b", 2)]))
        invalid = copy.deepcopy(before)
        invalid["contexts"][0]["counters"]["physical-log-writes"] = None
        with self.assertRaises(ValueError):
            snapshot_contexts(invalid)

    def test_identity_capture_follows_tid_and_buffer_across_harts(self):
        runs = {"a": [{"vcpu": 0, "l1_thread_id": 101},
                       {"vcpu": 1, "l1_thread_id": 102}],
                "b": [{"vcpu": 0, "l1_thread_id": 103}]}
        text = (event() + event(hart=7) +
                event(tid=102, vcpu=1, address=0x80001000) +
                event(tid=103, vm=2, address=0x80002000))
        result = parse_identities(text, runs)
        self.assertEqual(result["a"][0], identity())
        self.assertEqual(result["a"][1]["vcpu-id"], 1)
        self.assertEqual(result["b"][0]["vm-id"], 2)

    def test_identity_capture_missing_changed_and_wrong_owner_rejected(self):
        runs = {"a": [{"vcpu": 0, "l1_thread_id": 101}]}
        for text in ("", event(vcpu=1), event() + event(generation=2),
                     "CPU-101 [002] .... kvm_dirty_backend: broken\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_identities(text, runs)


if __name__ == "__main__":
    unittest.main()
