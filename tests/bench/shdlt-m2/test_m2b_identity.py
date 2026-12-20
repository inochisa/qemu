"""Offline pipe/process checks; never opens tracefs or starts a VM."""

import io
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import signal
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import m2b_identity as capture


class IdentityCaptureTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.root = self.base / "tracefs" / "m2b-id-test"
        self.state = self.base / "state"
        self.output = self.base / "archive"
        self.state.mkdir()
        self.output.mkdir()
        self.event = self.root / "events/kvm/kvm_dirty_backend/enable"
        self.event.parent.mkdir(parents=True)
        self.event.write_text("1")
        (self.root / "tracing_on").write_text("1")
        self.stats = self.root / "per_cpu/cpu0/stats"
        self.stats.parent.mkdir(parents=True)
        self.set_stats()

    def set_stats(self, **values):
        stats = dict.fromkeys(("entries", "overrun", "commit overrun",
                               "dropped events"), 0)
        stats.update(values)
        self.stats.write_text("".join(f"{key}: {value}\n" for key, value in stats.items()))

    def completed(self, error=None):
        data = b"raw trace evidence\n"
        (self.state / "identity.trace").write_bytes(data)
        (self.state / "reader.log").write_bytes(b"")
        result = {"status": "FAIL" if error else "PASS", "drained": not error,
                  "bytes": len(data)}
        if error:
            result["error"] = error
        capture.write_json(self.state / "reader-result.json", result)

    def end(self):
        # A regular directory has files unlike a tracefs instance's virtual files.
        with patch.object(capture, "wait_reader", return_value=None), \
                patch.object(capture, "cleanup", side_effect=self.clean_fake):
            return capture.end(self.root, self.output, self.state)

    def clean_fake(self, root, state):
        if root.exists():
            shutil.rmtree(root)
        for path in state.iterdir() if state.exists() else ():
            path.unlink()
        if state.exists():
            state.rmdir()

    def test_large_fragmented_stream_is_preserved_byte_for_byte(self):
        # Greater than the failed run's 452,146 written events; includes split lines.
        payload = b"".join(f"event-{i:06d} vm=1 vcpu=0\n".encode()
                           for i in range(452147))
        read_fd, write_fd = os.pipe2(os.O_NONBLOCK)
        os.set_blocking(write_fd, True)
        self.addCleanup(os.close, read_fd)
        stopped = threading.Event()
        output = io.BytesIO()
        failures = []

        def producer():
            try:
                for offset in range(0, len(payload), 137):
                    chunk = payload[offset:offset + 137]
                    while chunk:
                        chunk = chunk[os.write(write_fd, chunk):]
            except Exception as error:
                failures.append(error)
            finally:
                os.close(write_fd)
                stopped.set()

        writer = threading.Thread(target=producer)
        writer.start()
        self.assertEqual(capture.copy_trace(read_fd, output, stopped.is_set), len(payload))
        writer.join(timeout=5)
        self.assertFalse(writer.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(output.getvalue(), payload)

    def test_stop_observed_after_empty_read_requires_another_read(self):
        stopped = threading.Event()
        calls = []

        def read(fd, size):
            calls.append(1)
            if len(calls) == 1:
                stopped.set()
                raise BlockingIOError()
            if len(calls) == 2:
                return b"tail\n"
            raise BlockingIOError()

        output = io.BytesIO()
        with patch.object(capture.os, "read", side_effect=read), \
                patch.object(capture.select, "select"):
            self.assertEqual(capture.copy_trace(-1, output, stopped.is_set), 5)
        self.assertEqual(output.getvalue(), b"tail\n")
        self.assertEqual(len(calls), 3)

    def test_idle_reader_waits_then_drains_eof(self):
        with patch.object(capture.os, "read", side_effect=[BlockingIOError(), b"x", b""]), \
                patch.object(capture.select, "select") as wait:
            stop = Mock(side_effect=[False, True, True])
            self.assertEqual(capture.copy_trace(-1, io.BytesIO(), stop), 1)
            wait.assert_called_once()

    def test_read_write_and_short_write_errors_are_not_ignored(self):
        with patch.object(capture.os, "read", side_effect=OSError("read failed")):
            with self.assertRaisesRegex(OSError, "read failed"):
                capture.copy_trace(-1, io.BytesIO(), lambda: False)
        for writer in (Mock(write=Mock(side_effect=OSError("disk full"))),
                       Mock(write=Mock(return_value=1))):
            with patch.object(capture.os, "read", return_value=b"data"), \
                    self.assertRaises(OSError):
                capture.copy_trace(-1, writer, lambda: False)

    def test_record_open_failure_disables_tracing_and_saves_error(self):
        self.assertEqual(capture.record_trace(self.root, self.state), 1)
        self.assertEqual((self.root / "tracing_on").read_text(), "0")
        self.assertEqual((self.state / "identity.trace").read_bytes(), b"")
        result = json.loads((self.state / "reader-result.json").read_text())
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(result["drained"])
        self.assertFalse((self.state / "ready.json").exists())

    def test_real_reader_process_stops_drains_and_exits(self):
        pipe = self.root / "trace_pipe"
        os.mkfifo(pipe)
        writer = os.open(pipe, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, writer)
        process = multiprocessing.get_context("fork").Process(
            target=capture.record_trace, args=(self.root, self.state))
        process.start()

        def reap():
            if process.is_alive():
                process.kill()
            process.join(timeout=5)
        self.addCleanup(reap)
        capture.write_json(self.state / "worker.json", capture.process_identity(process.pid))
        deadline = time.monotonic() + 5
        while not (self.state / "ready.json").exists():
            if time.monotonic() >= deadline or not process.is_alive():
                self.fail("offline reader failed to become ready")
            time.sleep(0.01)
        os.write(writer, b"first\n")
        (self.root / "tracing_on").write_text("0")
        os.write(writer, b"tail\n")
        (self.state / "stop").touch()
        with patch.object(capture, "CONTROL_TIMEOUT", 5):
            self.assertIsNone(capture.wait_reader(self.state))
        process.join(timeout=5)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual((self.state / "identity.trace").read_bytes(), b"first\ntail\n")
        self.assertTrue(json.loads((self.state / "reader-result.json").read_text())["drained"])

    def test_wait_reader_timeout_kills_only_held_pidfd(self):
        worker = {"pid": 123, "start_ticks": 456}
        capture.write_json(self.state / "worker.json", worker)
        with patch.object(capture.os, "pidfd_open", return_value=99), \
                patch.object(capture, "process_identity", return_value=worker), \
                patch.object(capture.select, "select", side_effect=[([], [], []), ([99], [], [])]), \
                patch.object(capture.signal, "pidfd_send_signal") as kill, \
                patch.object(capture.os, "close"):
            self.assertEqual(capture.wait_reader(self.state), "identity reader drain timeout")
            kill.assert_called_once_with(99, signal.SIGKILL)

    def test_recycled_pid_is_not_signalled(self):
        capture.write_json(self.state / "worker.json", {"pid": 123, "start_ticks": 456})
        with patch.object(capture.os, "pidfd_open", return_value=99), \
                patch.object(capture, "process_identity", return_value={"pid": 123, "start_ticks": 999}), \
                patch.object(capture.signal, "pidfd_send_signal") as kill, \
                patch.object(capture.os, "close"), \
                self.assertRaisesRegex(RuntimeError, "reused"):
            capture.wait_reader(self.state)
        kill.assert_not_called()

    def test_end_pass_is_idempotent_and_keeps_original_evidence(self):
        self.completed()
        self.assertEqual(self.end()["status"], "PASS")
        before = {p.name: p.read_bytes() for p in self.output.iterdir()}
        self.assertEqual(self.end()["status"], "PASS")
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.output.iterdir()})
        self.assertFalse(self.state.exists())
        self.assertFalse(self.root.exists())

    def test_each_loss_counter_and_undrained_buffer_reject_pass(self):
        self.completed()
        for name in ("overrun", "commit overrun", "dropped events", "entries"):
            with self.subTest(name=name):
                self.set_stats(**{name: 1})
                with patch.object(capture, "wait_reader", return_value=None), patch.object(capture, "cleanup"), \
                        self.assertRaisesRegex(RuntimeError, "lost events|not fully drained"):
                    capture.end(self.root, self.output, self.state)
                evidence = (self.output / "identity-capture.json").read_bytes()
                with patch.object(capture, "cleanup"), self.assertRaises(RuntimeError):
                    capture.end(self.root, self.output, self.state)
                self.assertEqual(evidence, (self.output / "identity-capture.json").read_bytes())
                for path in self.output.iterdir():
                    path.unlink()
                (self.state / "capture-result.json").unlink()

    def test_dead_reader_missing_result_is_fail(self):
        self.completed()
        (self.state / "reader-result.json").unlink()
        with self.assertRaisesRegex(RuntimeError, "reader result missing"):
            self.end()
        self.assertEqual(json.loads((self.output / "identity-capture.json").read_text())["status"], "FAIL")

    def test_reader_byte_count_must_match_spool(self):
        self.completed()
        (self.state / "identity.trace").write_bytes(b"truncated")
        with self.assertRaisesRegex(RuntimeError, "byte count differs"):
            self.end()

    def test_primary_reader_error_survives_cleanup_failure(self):
        self.completed("original read failure")
        with patch.object(capture, "wait_reader", return_value=None), \
                patch.object(capture, "cleanup", side_effect=OSError("cleanup failure")), \
                self.assertRaisesRegex(RuntimeError, "original read failure.*cleanup failure"):
            capture.end(self.root, self.output, self.state)
        evidence = (self.output / "identity-capture.json").read_bytes()
        with self.assertRaisesRegex(RuntimeError, "original read failure"):
            self.end()
        self.assertEqual(evidence, (self.output / "identity-capture.json").read_bytes())

    def test_archive_failure_preserves_spool_and_retry_can_finish(self):
        self.completed()
        with patch.object(capture, "wait_reader", return_value=None), \
                patch.object(capture.shutil, "copyfileobj", side_effect=OSError("archive full")), \
                self.assertRaisesRegex(OSError, "archive full"):
            capture.end(self.root, self.output, self.state)
        self.assertTrue((self.state / "identity.trace").exists())
        self.assertTrue(self.root.exists())
        self.assertFalse((self.output / "identity-capture.json").exists())
        self.assertEqual((self.root / "tracing_on").read_text(), "0")
        with self.assertRaisesRegex(RuntimeError, "archive full"):
            self.end()
        self.assertEqual(json.loads((self.output / "identity-capture.json").read_text())["status"], "FAIL")

    def test_conflicting_archive_or_existing_evidence_is_never_overwritten(self):
        self.completed()
        destination = self.output / "identity.trace"
        destination.write_bytes(b"other run")
        with self.assertRaisesRegex(FileExistsError, "different identity evidence"):
            self.end()
        self.assertEqual(destination.read_bytes(), b"other run")
        self.assertTrue(self.state.exists())

    def test_begin_reader_not_ready_or_exits_never_enables_tracing(self):
        shutil.rmtree(self.state)
        # tracefs creates virtual files with mkdir; emulate only that mkdir here.
        original_mkdir = Path.mkdir

        def mkdir(path, *args, **kwargs):
            if path != self.root:
                return original_mkdir(path, *args, **kwargs)

        process = Mock(pid=os.getpid())
        process.poll.return_value = 1
        with patch.object(Path, "mkdir", autospec=True, side_effect=mkdir), \
                patch.object(capture.subprocess, "Popen", return_value=process), \
                self.assertRaisesRegex(RuntimeError, "before ready"):
            capture.begin(self.root, self.state)
        self.assertEqual((self.root / "tracing_on").read_text(), "0")
        self.assertTrue((self.state / "begin-error.json").exists())
        process.wait.assert_called_once()

    def test_begin_readiness_timeout_stops_its_reader(self):
        shutil.rmtree(self.state)
        original_mkdir = Path.mkdir

        def mkdir(path, *args, **kwargs):
            if path != self.root:
                return original_mkdir(path, *args, **kwargs)

        process = Mock(pid=os.getpid())
        process.poll.return_value = None
        with patch.object(Path, "mkdir", autospec=True, side_effect=mkdir), \
                patch.object(capture.subprocess, "Popen", return_value=process), \
                patch.object(capture, "CONTROL_TIMEOUT", 0), \
                self.assertRaisesRegex(TimeoutError, "readiness"):
            capture.begin(self.root, self.state)
        self.assertEqual((self.root / "tracing_on").read_text(), "0")
        self.assertTrue((self.state / "stop").exists())

    def test_begin_waits_for_ready_before_enabling(self):
        shutil.rmtree(self.state)
        self.event.write_text("0")
        original_mkdir = Path.mkdir

        def mkdir(path, *args, **kwargs):
            if path != self.root:
                return original_mkdir(path, *args, **kwargs)

        def start(*args, **kwargs):
            self.assertEqual((self.root / "tracing_on").read_text(), "0")
            self.assertEqual(self.event.read_text(), "0")
            self.assertEqual((self.root / "buffer_size_kb").read_text(), "4096")
            capture.write_json(self.state / "ready.json", capture.process_identity(os.getpid()))
            process = Mock(pid=os.getpid())
            process.poll.return_value = None
            return process

        with patch.object(Path, "mkdir", autospec=True, side_effect=mkdir), \
                patch.object(capture.subprocess, "Popen", side_effect=start):
            capture.begin(self.root, self.state)
        self.assertEqual((self.root / "tracing_on").read_text(), "1")
        self.assertEqual(self.event.read_text(), "1")

    def test_unstoppable_reader_prevents_archive_and_cleanup(self):
        self.completed()
        with patch.object(capture, "wait_reader", side_effect=TimeoutError("still running")), \
                patch.object(capture, "archive_file") as archive, \
                patch.object(capture, "cleanup") as cleanup, \
                self.assertRaisesRegex(TimeoutError, "still running"):
            capture.end(self.root, self.output, self.state)
        archive.assert_not_called()
        cleanup.assert_not_called()
        self.assertEqual((self.root / "tracing_on").read_text(), "0")

    def test_missing_statistics_do_not_mean_zero(self):
        self.stats.write_text("overrun: 0\n")
        with self.assertRaisesRegex(RuntimeError, "counters missing"):
            capture.loss_stats(self.root)
        shutil.rmtree(self.root / "per_cpu")
        with self.assertRaisesRegex(RuntimeError, "statistics missing"):
            capture.loss_stats(self.root)

    def test_cli_refuses_existing_output_before_start(self):
        (self.output / "identity.trace").write_text("original")
        with patch.object(capture.sys, "argv", ["m2b_identity.py", "begin", "--run-id", "test",
                                               "--output", str(self.output)]), \
                patch.object(capture, "begin") as begin, \
                patch.object(capture.sys, "stderr", new_callable=io.StringIO), \
                self.assertRaises(SystemExit):
            capture.main()
        begin.assert_not_called()
        self.assertEqual((self.output / "identity.trace").read_text(), "original")

    def test_spool_cleanup_removes_only_owned_files(self):
        self.completed()
        (self.state / "unrelated").write_text("keep")
        with self.assertRaises(OSError):
            capture.cleanup(self.base / "absent-tracefs", self.state)
        self.assertEqual((self.state / "unrelated").read_text(), "keep")
        self.assertFalse((self.state / "identity.trace").exists())


if __name__ == "__main__":
    unittest.main()
