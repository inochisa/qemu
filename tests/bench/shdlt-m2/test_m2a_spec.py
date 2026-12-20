"""Direct checks for the SPEC shell hook and L1 dirty-session gate."""

import os
import io
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import run_m2a_spec_l2 as spec_controller
from run_q6d_outer import remote
from run_m2a_spec_l2 import (SPEC_BENCHMARKS, expected_backend_counters, pin_vcpus,
                             vcpu_counter_total, check_vcpu_threads,
                             require_periodic_armed, signal, validate_epoch_stream, wait_file)


GUEST = Path(__file__).with_name("run_m2a_spec_guest.sh")


class SpecHarnessTest(unittest.TestCase):
    @staticmethod
    def epoch_fixture():
        base, interval = 1_000_000_000_000, 1_000_000_000
        started = {"armed-ns": base, "ram-pages": 540672}
        events = []
        for epoch in range(1, 4):
            requested = base + epoch * interval
            summary = {"epoch": epoch, "trigger": "periodic-time",
                       "requested-ns": requested, "started-ns": requested + 1000,
                       "ended-ns": requested + 2000, "skipped-deadlines": 0,
                       "collect-ns": 100, "rearm-ns": 200, "pause-ns": 300}
            events.append({"id": 7, "summary": summary})
        summary = {"epoch": 4, "trigger": "stop",
                   "requested-ns": base + 3 * interval + 100_000_000,
                   "started-ns": base + 3 * interval + 100_001_000,
                   "ended-ns": base + 3 * interval + 100_002_000,
                   "skipped-deadlines": 0, "collect-ns": 100,
                   "rearm-ns": 200, "pause-ns": 300}
        events.append({"id": 7, "summary": summary})
        stopped = {"id": 7, "state": "closed", "epoch-count": 4,
                   "refresh-policy": "periodic-time", "refresh-interval-ms": 1000,
                   "ram-pages": 540672, "missed-deadlines": 0,
                   "last-epoch": summary}
        return events, stopped, started, base + interval + 100_000_000, base + 3 * interval + 100_000_000

    def test_shell_syntax(self):
        subprocess.run(["sh", "-n", str(GUEST)], check=True)

    def test_spec_benchmark_allowlist_and_l2_identity(self):
        self.assertEqual(SPEC_BENCHMARKS, (
            "502.gcc_r", "505.mcf_r", "519.lbm_r", "520.omnetpp_r",
            "531.deepsjeng_r"))
        script = GUEST.read_text()
        for benchmark in SPEC_BENCHMARKS:
            self.assertIn(benchmark, script)
        self.assertNotIn("CPU/531.deepsjeng_r/run", script)

    def test_gcc_uses_the_installed_spec_executable_name(self):
        script = GUEST.read_text()
        self.assertIn('502.gcc_r) suite=cpugcc_r ;;', script)
        self.assertIn('binary="/spec/benchspec/CPU/$benchmark/exe/${suite}_base.TEST-64"',
                      script)

    def test_guest_rejects_unplanned_benchmark(self):
        result = subprocess.run(["sh", str(GUEST), "prepare", "run-a",
                                 "999.unknown_r"], capture_output=True)
        self.assertEqual(result.returncode, 2)

    def test_hook_requires_matching_release(self):
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)
            env = dict(os.environ, M2A_CONTROL=directory)
            process = subprocess.Popen(["sh", str(GUEST), "hook", "run-a", "pre"],
                                       env=env)
            try:
                deadline = time.monotonic() + 3
                while not (control / "pre.ready.json").exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue((control / "pre.ready.json").exists())
                self.assertIsNone(process.poll())
                signal(control, "go.json", "wrong", "pre")
                self.assertNotEqual(process.wait(timeout=3), 0)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=3)

    def test_hook_waits_for_matching_go_and_release(self):
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)
            env = dict(os.environ, M2A_CONTROL=directory)
            for stage, marker, release in (("pre", "pre.ready.json", "go.json"),
                                            ("post", "post.done.json", "release.json")):
                process = subprocess.Popen(["sh", str(GUEST), "hook", "run-a", stage],
                                           env=env)
                try:
                    deadline = time.monotonic() + 3
                    while not (control / marker).exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue((control / marker).exists())
                    self.assertIsNone(process.poll())
                    signal(control, release, "run-a", stage)
                    self.assertEqual(process.wait(timeout=3), 0)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=3)

    def test_signal_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)
            signal(control, "go.json", "run-a", "pre")
            with self.assertRaises(FileExistsError):
                signal(control, "go.json", "run-b", "pre")

    def test_dual_vcpu_affinity_uses_qmp_thread_ids(self):
        cpus = [{"cpu-index": 1, "thread-id": 22},
                {"cpu-index": 0, "thread-id": 11}]
        with patch.object(spec_controller.os, "sched_setaffinity") as set_affinity, \
             patch.object(spec_controller.os, "sched_getaffinity",
                          side_effect=lambda tid: {2 if tid == 11 else 3}):
            self.assertEqual([item["l1_hart"] for item in pin_vcpus(cpus, (2, 3))],
                             [2, 3])
        self.assertEqual(set_affinity.call_count, 2)
        with self.assertRaisesRegex(RuntimeError, "topology"):
            pin_vcpus([cpus[0], cpus[0]], (2, 3))

    def test_observer_abort_releases_inner_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)
            (control / "observer-abort.json").write_text('{"run_id":"a"}')
            with self.assertRaisesRegex(RuntimeError, "observer aborted"):
                wait_file(SimpleNamespace(), control / "observer-go.json", 1)

    def test_vcpu_thread_identity_not_hart_identity(self):
        registered = [{"vcpu": 0, "l1_thread_id": 101, "l1_hart": 2},
                      {"vcpu": 1, "l1_thread_id": 102, "l1_hart": 3}]
        check_vcpu_threads([{"cpu-index": 1, "thread-id": 102},
                            {"cpu-index": 0, "thread-id": 101}], registered)
        with self.assertRaisesRegex(RuntimeError, "lifetime/topology"):
            check_vcpu_threads([{"cpu-index": 0, "thread-id": 201},
                                {"cpu-index": 1, "thread-id": 102}], registered)

    def test_cleanup_releases_completed_benchmark_instead_of_aborting(self):
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)
            (control / "post.done.json").write_text('{"run_id":"a"}')
            runner = spec_controller.SpecRunner.__new__(spec_controller.SpecRunner)
            runner.args = SimpleNamespace(control=control, run_id="a")
            runner.active_session = None
            runner.sock = runner.stream = runner.qmp_log = None
            runner.console = runner.stderr = runner.master = None
            runner.shell_ready = False
            runner.spec_launched = True
            runner.process = SimpleNamespace(wait=lambda **_: 0)
            runner.results = {}

            def completed(*_args, **_kwargs):
                self.assertTrue((control / "release.json").exists())
                self.assertFalse((control / "abort.json").exists())
                (control / "run.complete.json").write_text('{"exit_code":0}')

            with patch.object(spec_controller, "wait_file", completed):
                runner.finish_spec()
            self.assertEqual(runner.results["shutdown_exit_code"], 0)

    def test_application_timeout_is_advisory(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            read_fd, write_fd = os.pipe()
            runner = SimpleNamespace(
                process=SimpleNamespace(poll=lambda: None), master=read_fd,
                out=output, results={})
            marker = output / "post.done.json"
            timer = threading.Timer(0.05, marker.write_text, args=('{"run_id":"run-a"}',))
            try:
                timer.start()
                self.assertEqual(wait_file(runner, marker, 0, advisory=True),
                                 {"run_id": "run-a"})
                self.assertEqual(len(runner.results["wait_advisories"]), 1)
                self.assertEqual(runner.results["wait_advisories"][0]["file"],
                                 "post.done.json")
                self.assertEqual(json.loads((output / "results.json").read_text())
                                 ["wait_advisories"], runner.results["wait_advisories"])
            finally:
                timer.join()
                os.close(read_fd)
                os.close(write_fd)

    def test_outer_remote_accepts_unbounded_controller_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            transcript = remote(["/bin/sh", "-c", "sleep 0.1; printf ready"],
                                "inner-controller", Path(directory), "unused", None)
            self.assertEqual(transcript, "ready")

    def test_archive_preserves_failed_run_without_score(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            control = root / "control"
            spec = root / "spec"
            control.mkdir()
            (spec / "result").mkdir(parents=True)
            (spec / "benchspec/CPU/531.deepsjeng_r/run").mkdir(parents=True)
            (spec / "result/CPU2017.001.log").write_text("run failed\n")
            (spec / "benchspec/CPU/531.deepsjeng_r/run/ref.out").write_text(
                "benchmark output\n")
            (control / "results-before.list").write_text("")
            (control / "run.complete.json").write_text('{"exit_code":1}\n')
            (control / "runcpu.stdout").write_text("benchmark returned\n")
            env = dict(os.environ, M2A_CONTROL=str(control), M2A_SPEC_ROOT=str(spec))
            subprocess.run(["sh", str(GUEST), "archive", "run-a",
                            "531.deepsjeng_r"], env=env,
                           check=True)
            archived = json.loads((control / "archive.json").read_text())
            self.assertEqual(archived["status"], "FAIL")
            self.assertIsNone(archived["score_file"])
            self.assertFalse(archived["official_success"])
            self.assertTrue((control / "official-spec.tar").is_file())

    def test_archive_wait_uses_campaign_long_timeout(self):
        runner = SimpleNamespace(
            archive_attempted=False,
            args=SimpleNamespace(run_id="run-a", benchmark="502.gcc_r",
                                 application_timeout=21_600,
                                 control=Path("/unused")),
            results={"runcpu_status": "PASS"}, send=Mock(),
            serial_until=Mock(side_effect=(b"M2A_ARCHIVED\\n", b"# ")))
        with patch.object(spec_controller, "wait_file",
                          return_value={"status": "PASS"}):
            spec_controller.SpecRunner.archive_spec(runner)
        self.assertEqual(runner.serial_until.call_args_list[0].args[1], 21_600)

    def test_archive_preserves_validated_score(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            control = root / "control"
            spec = root / "spec"
            control.mkdir()
            (spec / "result").mkdir(parents=True)
            (spec / "benchspec/CPU/502.gcc_r/run").mkdir(parents=True)
            stem = "CPU2017.001.intrate.refrate"
            for suffix, content in ((".txt", "502.gcc_r score\n"),
                                    (".rsf", "raw result\n"),
                                    (".csv", "csv result\n")):
                (spec / "result" / (stem + suffix)).write_text(content)
            (control / "results-before.list").write_text("")
            (control / "run.complete.json").write_text('{"exit_code":0}\n')
            (control / "runcpu.stdout").write_text("Success: 1x502.gcc_r\n")
            env = dict(os.environ, M2A_CONTROL=str(control), M2A_SPEC_ROOT=str(spec))
            subprocess.run(["sh", str(GUEST), "archive", "run-a",
                            "502.gcc_r"], env=env,
                           check=True)
            archived = json.loads((control / "archive.json").read_text())
            self.assertEqual(archived["status"], "PASS")
            self.assertEqual(archived["score_file"], stem + ".txt")
            self.assertTrue(archived["official_success"])
            self.assertEqual(len(list((control / "official-results").iterdir())), 3)

    def test_stop_failure_releases_spec_and_archives_before_failing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            control = root / "control"
            control.mkdir()
            runner = spec_controller.SpecRunner.__new__(spec_controller.SpecRunner)
            runner.args = SimpleNamespace(
                run_id="testcapture", benchmark="531.deepsjeng_r",
                qemu="qemu", uboot="uboot", disk="disk",
                backend="wp", refresh_interval_ms=10000,
                application_timeout=1, control=control)
            runner.out = root / "output"
            runner.out.mkdir()
            runner.results = {}
            actions = []

            def qmp(command, arguments=None):
                actions.append(command)
                if command == "qmp_capabilities":
                    return {}
                if command == "query-kvm":
                    return {"enabled": True, "present": True}
                if command == "query-stats-schemas":
                    return []
                if command == "x-dirty-log-start":
                    return {"state": "armed", "id": 7,
                            "refresh-policy": "periodic-time",
                            "refresh-interval-ms": 10000, "ram-pages": 540672}
                if command == "x-dirty-log-stop":
                    raise RuntimeError("stop failed")
                if command == "x-dirty-log-abort":
                    return {"state": "aborted"}
                raise AssertionError(command)

            def serial_until(pattern, _timeout):
                if b"PREPARED" in pattern:
                    return b"M2A_PREPARED\n"
                if b"ARCHIVED" in pattern:
                    return b"M2A_ARCHIVED\n"
                return b""

            def read_marker(_runner, path, _timeout, **_kwargs):
                if path.name == "prepared.json":
                    return {"run_id": "testcapture",
                            "benchmark": "531.deepsjeng_r"}
                if path.name in ("pre.ready.json", "post.done.json"):
                    return {"run_id": "testcapture"}
                if path.name == "run.complete.json":
                    return {"exit_code": 0}
                if path.name == "archive.json":
                    return {"status": "PASS"}
                raise AssertionError(path)

            runner.qmp = qmp
            runner.stats = Mock(return_value={"dirty": {}})
            runner.serial_until = serial_until
            runner.send = Mock(side_effect=lambda command: actions.append(command))
            fake_socket = Mock()
            fake_socket.makefile.return_value = io.BytesIO(b'{"QMP":{}}\n')
            try:
                with patch.object(spec_controller.subprocess, "Popen",
                                  return_value=SimpleNamespace(poll=lambda: None)), \
                     patch.object(spec_controller.socket, "socket",
                                  return_value=fake_socket), \
                     patch.object(spec_controller, "wait_file", read_marker), \
                     patch.object(spec_controller, "signal",
                                  side_effect=lambda *_args: actions.append("release")
                                  if _args[1] == "release.json" else None):
                    with self.assertRaisesRegex(RuntimeError, "stop failed"):
                        runner.run_spec()
                self.assertLess(actions.index("x-dirty-log-abort"),
                                actions.index("release"))
                self.assertLess(actions.index("release"),
                                next(i for i, action in enumerate(actions)
                                     if "guest.sh archive" in action))
                self.assertEqual(runner.results["archive_status"], "PASS")
                self.assertEqual(runner.results["application_validation"], "PASS")
                self.assertEqual(runner.results["capture_status"], "FAIL")
                self.assertEqual(runner.results["capture_error"],
                                 "RuntimeError('stop failed')")
            finally:
                for handle in (getattr(runner, "stream", None),
                               getattr(runner, "qmp_log", None),
                               getattr(runner, "console", None),
                               getattr(runner, "stderr", None)):
                    if handle:
                        handle.close()
                if getattr(runner, "master", None) is not None:
                    os.close(runner.master)

    def test_early_runcpu_exit_is_archived_during_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)
            (control / "run.complete.json").write_text('{"exit_code":1}\n')
            runner = spec_controller.SpecRunner.__new__(spec_controller.SpecRunner)
            runner.args = SimpleNamespace(control=control, run_id="run-a")
            runner.results = {}
            runner.spec_launched = True
            runner.shell_ready = True
            runner.active_session = 7
            runner.sock = Mock()
            runner.qmp = Mock(return_value={"state": "aborted"})
            runner.archive_spec = Mock(side_effect=lambda: setattr(
                runner, "archive_attempted", True))
            polls = iter((None, 0))
            runner.process = SimpleNamespace(
                poll=lambda: next(polls), wait=lambda timeout: 0)
            runner.stream = runner.qmp_log = runner.console = runner.stderr = None
            runner.master = None
            runner.finish_spec()
            runner.qmp.assert_called_once_with("x-dirty-log-abort", {"id": 7})
            runner.archive_spec.assert_called_once_with()
            self.assertEqual(runner.results["runcpu_status"], "FAIL")
            self.assertEqual(runner.results["shutdown_exit_code"], 0)

    def test_backend_confirmation_requires_observed_work(self):
        self.assertFalse(expected_backend_counters("wp", {}))
        self.assertFalse(expected_backend_counters("shdlt", {}))
        self.assertTrue(expected_backend_counters("wp", {"vcpu/x/dirty_wp_initial": 1}))
        self.assertTrue(expected_backend_counters("shdlt", {
            "vcpu/x/dirty_harvest_entries": 1}))
        counters = {"vcpu/0/dirty_harvest_entries": 7,
                    "vcpu/1/dirty_harvest_entries": 0}
        self.assertTrue(expected_backend_counters("shdlt", counters))
        self.assertEqual(vcpu_counter_total(counters, "dirty_harvest_entries"), 7)
        self.assertFalse(expected_backend_counters("shdlt", {
            "vcpu/0/dirty_harvest_entries": 0,
            "vcpu/1/dirty_harvest_entries": 0}))

    def test_go_requires_full_ram_periodic_armed_result(self):
        armed = {"state": "armed", "id": 1, "refresh-policy": "periodic-time",
                 "refresh-interval-ms": 1000, "ram-pages": 524288}
        self.assertEqual(require_periodic_armed(armed, 1000), 1)
        for change in ({"state": "arming"}, {"refresh-policy": "single-epoch"},
                       {"refresh-interval-ms": 0}, {"ram-pages": 4096},
                       {"id": None}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                require_periodic_armed(armed | change, 1000)

    def test_epoch_stream_requires_periodic_coverage_and_matching_stop(self):
        events, stopped, started, go_ns, done_ns = self.epoch_fixture()
        result = validate_epoch_stream(events, stopped, started, 7, 1000,
                                       go_ns, done_ns)
        self.assertEqual(result["periodic_epochs"], 3)
        self.assertEqual(result["coverage"], "PASS")

    def test_epoch_stream_rejects_missing_periodic_epochs(self):
        events, stopped, started, go_ns, done_ns = self.epoch_fixture()
        events = events[-1:]
        stopped = stopped | {"epoch-count": 1, "last-epoch": events[-1]["summary"]}
        with self.assertRaises(RuntimeError):
            validate_epoch_stream(events, stopped, started, 7, 1000, go_ns, done_ns)

    def test_epoch_stream_rejects_deadline_gaps_and_missed_deadlines(self):
        events, stopped, started, go_ns, done_ns = self.epoch_fixture()
        events[1]["summary"]["requested-ns"] += 1
        with self.assertRaises(RuntimeError):
            validate_epoch_stream(events, stopped, started, 7, 1000, go_ns, done_ns)
        events, stopped, started, go_ns, done_ns = self.epoch_fixture()
        events[1]["summary"]["skipped-deadlines"] = 1
        with self.assertRaises(RuntimeError):
            validate_epoch_stream(events, stopped, started, 7, 1000, go_ns, done_ns)

    def test_epoch_stream_rejects_bad_stop_identity_count_or_trigger(self):
        events, stopped, started, go_ns, done_ns = self.epoch_fixture()
        for invalid in (stopped | {"id": 8}, stopped | {"epoch-count": 3},
                        stopped | {"missed-deadlines": 1}):
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                validate_epoch_stream(events, invalid, started, 7, 1000,
                                      go_ns, done_ns)
        events[-1]["summary"]["trigger"] = "periodic-time"
        with self.assertRaises(RuntimeError):
            validate_epoch_stream(events, stopped, started, 7, 1000,
                                  go_ns, done_ns)

    def test_epoch_stream_must_cover_both_window_edges(self):
        events, stopped, started, go_ns, done_ns = self.epoch_fixture()
        with self.assertRaises(RuntimeError):
            validate_epoch_stream(events, stopped, started, 7, 1000,
                                  events[2]["summary"]["requested-ns"] + 1,
                                  done_ns)
        with self.assertRaises(RuntimeError):
            validate_epoch_stream(events, stopped, started, 7, 1000,
                                  go_ns, events[2]["summary"]["requested-ns"] + 2_000_000_000)


if __name__ == "__main__":
    unittest.main()
