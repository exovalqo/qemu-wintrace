import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from qemu_wintrace.config import parse_config
from qemu_wintrace.session import (
    RunOptions,
    SessionError,
    effective_trace,
    format_command,
    make_run_dir,
    run_session,
)

FAKE_QEMU = Path(__file__).resolve().parent / "fake_qemu.py"


class SessionTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()
        self.plugin = self.tmp / "qemu_wintrace.dll"
        self.plugin.write_bytes(b"MZ fake plugin")
        self.disk = self.tmp / "windows.qcow2"
        self.disk.write_bytes(b"QFI\xfb fake disk")
        self.record = self.tmp / "record.json"
        self.traces = self.tmp / "traces"

    def make_config(self, *, binary=None, plugin=None, disk=None, qemu_extra=None, trace=None, vm_extra=None):
        data = {
            "qemu": {
                "binary": sys.executable if binary is None else binary,
                "plugin": str(self.plugin) if plugin is None else plugin,
                "extra_args": [str(FAKE_QEMU)] if qemu_extra is None else qemu_extra,
            },
            "vm": {
                "name": "win-trace",
                "disk": str(self.disk) if disk is None else disk,
                "snapshot": False,
                "extra_args": [] if vm_extra is None else vm_extra,
            },
            "trace": {
                "output_dir": str(self.traces),
                "syscalls": True,
                "calls": False,
                "stack_args": True,
                "run_seconds": 0.0,
            },
        }
        if trace:
            data["trace"].update(trace)
        return parse_config(data, self.tmp)

    def env(self, **extra):
        values = {
            "FAKE_QEMU_RECORD": str(self.record),
            "FAKE_QEMU_EVENTS": "2",
        }
        values.update(extra)
        return mock.patch.dict(os.environ, values)

    def read_record(self):
        return json.loads(self.record.read_text(encoding="utf-8"))

    def command_names(self):
        return [c["execute"] for c in self.read_record()["commands"]]

    def only_session_json(self):
        matches = sorted(self.traces.glob("win-trace-*/session.json"))
        self.assertEqual(len(matches), 1, matches)
        return json.loads(matches[0].read_text(encoding="utf-8")), matches[0].parent


class RunSessionTests(SessionTestBase):
    def test_normal_session_runs_guest_and_collects_trace(self):
        config = self.make_config()
        with self.env():
            result = run_session(
                config,
                RunOptions(seconds=0.2, qmp_connect_timeout=10.0, quit_timeout=5.0),
            )

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.run_dir, result.trace_path.parent)
        self.assertTrue(result.trace_path.is_file())
        self.assertTrue(result.session_path.is_file())
        self.assertGreaterEqual(result.duration_s, 0.15)
        self.assertEqual(result.stats.total, 6)
        self.assertEqual(result.stats.hello, 1)
        self.assertEqual(result.stats.syscalls, 2)
        self.assertEqual(result.stats.sysrets, 2)
        self.assertEqual(result.stats.calls, 0)
        self.assertEqual(result.stats.rets, 0)
        self.assertEqual(result.stats.summaries, 1)
        self.assertEqual(result.qmp_events, [])

        # The fake QEMU saw the arguments after its script name.
        record = self.read_record()
        self.assertEqual(record["argv"], result.argv[2:])
        self.assertEqual(
            self.command_names(), ["qmp_capabilities", "cont", "quit"]
        )
        self.assertIn("-S", result.argv)
        plugin_arg = result.argv[result.argv.index("-plugin") + 1]
        self.assertTrue(
            plugin_arg.endswith(",syscalls=on,calls=off,stack_args=on"), plugin_arg
        )

        session = json.loads(result.session_path.read_text(encoding="utf-8"))
        self.assertEqual(session["schema"], 1)
        self.assertEqual(session["tool"], "qemu-wintrace")
        self.assertEqual(session["returncode"], 0)
        self.assertEqual(session["argv"], result.argv)
        self.assertEqual(session["trace_file"], "trace.jsonl")
        self.assertEqual(session["trace_bytes"], result.trace_path.stat().st_size)
        self.assertEqual(session["trace_stats"]["syscalls"], 2)
        self.assertEqual(session["trace_stats"]["sysrets"], 2)
        self.assertEqual(
            session["options"],
            {
                "syscalls": True,
                "calls": False,
                "stack_args": True,
                "run_seconds": 0.2,
                "snapshot": None,
                "qmp_host": "127.0.0.1",
                "qmp_port": session["options"]["qmp_port"],
            },
        )
        self.assertIsInstance(session["options"]["qmp_port"], int)
        self.assertGreater(session["options"]["qmp_port"], 0)
        self.assertEqual(session["started_at"].endswith("Z"), True)
        self.assertEqual(session["ended_at"].endswith("Z"), True)
        self.assertTrue(session["started_at"])
        self.assertTrue(session["ended_at"])

        launch = json.loads((result.run_dir / "qemu-command.json").read_text(encoding="utf-8"))
        self.assertEqual(launch, {"argv": result.argv})
        stdout = (result.run_dir / "qemu-stdout.log").read_text(encoding="utf-8")
        self.assertIn("fake-qemu: started with", stdout)
        self.assertEqual((result.run_dir / "qemu-stderr.log").read_text(encoding="utf-8"), "")

    def test_snapshot_is_loaded_before_cont(self):
        config = self.make_config()
        with self.env():
            result = run_session(
                config, RunOptions(seconds=0.1, snapshot="clean")
            )
        self.assertEqual(result.returncode, 0)
        record = self.read_record()
        self.assertEqual(
            [c["execute"] for c in record["commands"]],
            ["qmp_capabilities", "loadvm", "cont", "quit"],
        )
        self.assertEqual(record["commands"][1]["arguments"], {"name": "clean"})
        session = json.loads(result.session_path.read_text(encoding="utf-8"))
        self.assertEqual(session["options"]["snapshot"], "clean")

    def test_snapshot_load_failure_reports_qmp_error_and_still_quits(self):
        config = self.make_config()
        with self.env(FAKE_QEMU_MODE="refuse-loadvm"):
            with self.assertRaises(SessionError) as ctx:
                run_session(config, RunOptions(seconds=0.1, snapshot="missing"))
        message = str(ctx.exception)
        self.assertIn("cannot load snapshot 'missing'", message)
        self.assertIn("Snapshot not found: missing", message)
        self.assertIn("logs: ", message)
        self.assertEqual(self.command_names(), ["qmp_capabilities", "loadvm", "quit"])
        session, run_dir = self.only_session_json()
        self.assertEqual(session["returncode"], 0)
        self.assertEqual(session["options"]["snapshot"], "missing")
        self.assertIn("logs: %s" % run_dir, message)

    def test_qemu_exiting_before_qmp_is_reported_with_stderr(self):
        config = self.make_config()
        with self.env(FAKE_QEMU_MODE="exit-early"):
            started = time.monotonic()
            with self.assertRaises(SessionError) as ctx:
                run_session(config, RunOptions(seconds=1.0, qmp_connect_timeout=5.0))
            elapsed = time.monotonic() - started
        message = str(ctx.exception)
        self.assertIn("exited with code 3", message)
        self.assertIn("fake-qemu: no bootable device", message)
        self.assertLess(elapsed, 3.0)
        session, run_dir = self.only_session_json()
        self.assertEqual(session["returncode"], 3)
        self.assertEqual(session["trace_bytes"], 0)
        self.assertEqual(session["trace_stats"]["total"], 0)
        self.assertIn("no bootable device", (run_dir / "qemu-stderr.log").read_text(encoding="utf-8"))

    def test_qmp_never_appearing_times_out_and_terminates_qemu(self):
        config = self.make_config()
        with self.env(FAKE_QEMU_MODE="no-qmp"):
            started = time.monotonic()
            with self.assertRaises(SessionError) as ctx:
                run_session(
                    config,
                    RunOptions(seconds=1.0, qmp_connect_timeout=0.4, quit_timeout=0.4),
                )
            elapsed = time.monotonic() - started
        message = str(ctx.exception)
        self.assertIn("did not become available", message)
        self.assertIn("fake-qemu: qmp server disabled", message)
        self.assertLess(elapsed, 6.0)
        session, _ = self.only_session_json()
        self.assertNotEqual(session["returncode"], 0)

    def test_qmp_wait_uses_config_wait_timeout_by_default(self):
        config = self.make_config(trace={"wait_timeout_s": 0.4})
        with self.env(FAKE_QEMU_MODE="no-qmp"):
            started = time.monotonic()
            with self.assertRaises(SessionError) as ctx:
                run_session(config, RunOptions(seconds=1.0, quit_timeout=0.4))
            elapsed = time.monotonic() - started
        self.assertIn("did not become available within 0.4s", str(ctx.exception))
        self.assertLess(elapsed, 5.0)

    def test_guest_exit_during_run_returns_nonzero_result(self):
        config = self.make_config()
        with self.env(FAKE_QEMU_MODE="exit-midrun"):
            started = time.monotonic()
            result = run_session(config, RunOptions(seconds=3.0, quit_timeout=5.0))
            elapsed = time.monotonic() - started
        self.assertEqual(result.returncode, 5)
        self.assertLess(elapsed, 2.5)
        self.assertEqual(result.stats.total, 3)  # hello + first syscall/sysret
        self.assertEqual(result.stats.syscalls, 1)
        self.assertEqual(result.stats.sysrets, 1)
        session = json.loads(result.session_path.read_text(encoding="utf-8"))
        self.assertEqual(session["returncode"], 5)
        self.assertEqual(
            self.command_names(), ["qmp_capabilities", "cont"]
        )  # no quit: QEMU was already gone

    def test_qemu_ignoring_quit_is_terminated(self):
        config = self.make_config()
        with self.env(FAKE_QEMU_MODE="hang-after-quit"):
            started = time.monotonic()
            result = run_session(
                config, RunOptions(seconds=0.1, quit_timeout=0.4)
            )
            elapsed = time.monotonic() - started
        self.assertNotEqual(result.returncode, 0)
        self.assertLess(elapsed, 5.0)
        self.assertEqual(result.stats.syscalls, 2)
        self.assertEqual(
            self.command_names(), ["qmp_capabilities", "cont", "quit"]
        )

    def test_runtime_trace_overrides_reach_plugin_and_fake(self):
        config = self.make_config()
        with self.env(FAKE_QEMU_EVENTS="1"):
            result = run_session(
                config,
                RunOptions(seconds=0.15, calls=True, stack_args=False, quit_timeout=5.0),
            )
        self.assertEqual(result.returncode, 0)
        plugin_arg = result.argv[result.argv.index("-plugin") + 1]
        self.assertTrue(
            plugin_arg.endswith(",syscalls=on,calls=on,stack_args=off"), plugin_arg
        )
        self.assertEqual(result.stats.total, 6)  # hello + syscall + sysret + call + ret + summary
        self.assertEqual(result.stats.calls, 1)
        self.assertEqual(result.stats.rets, 1)
        session = json.loads(result.session_path.read_text(encoding="utf-8"))
        self.assertTrue(session["options"]["calls"])
        self.assertFalse(session["options"]["stack_args"])
        self.assertEqual(session["options"]["run_seconds"], 0.15)

    def test_vm_extra_args_are_passed_through(self):
        config = self.make_config(vm_extra=["-usb", "-device", "usb-tablet"])
        with self.env():
            result = run_session(config, RunOptions(seconds=0.1))
        self.assertEqual(result.returncode, 0)
        argv = self.read_record()["argv"]
        index = argv.index("-usb")
        self.assertEqual(argv[index + 1 : index + 3], ["-device", "usb-tablet"])


class RunSessionPreconditionTests(SessionTestBase):
    def test_missing_qemu_binary(self):
        config = self.make_config(binary=str(self.tmp / "no-such-qemu.exe"))
        with self.assertRaises(SessionError) as ctx:
            run_session(config, RunOptions(seconds=0.1))
        self.assertIn("QEMU executable not found", str(ctx.exception))
        self.assertFalse(self.traces.exists())

    def test_missing_plugin(self):
        config = self.make_config(plugin=str(self.tmp / "missing-plugin.dll"))
        with self.assertRaises(SessionError) as ctx:
            run_session(config, RunOptions(seconds=0.1))
        self.assertIn("TCG plugin not found", str(ctx.exception))
        self.assertIn("build_plugin.ps1", str(ctx.exception))

    def test_missing_disk(self):
        config = self.make_config(disk=str(self.tmp / "missing-disk.qcow2"))
        with self.assertRaises(SessionError) as ctx:
            run_session(config, RunOptions(seconds=0.1))
        self.assertIn("guest disk image not found", str(ctx.exception))

    def test_negative_seconds(self):
        config = self.make_config()
        with self.assertRaises(SessionError) as ctx:
            run_session(config, RunOptions(seconds=-1))
        self.assertIn("--seconds must not be negative", str(ctx.exception))

    def test_disabling_both_recorders_is_rejected(self):
        config = self.make_config()
        with self.assertRaises(SessionError) as ctx:
            run_session(config, RunOptions(syscalls=False, calls=False))
        self.assertIn("nothing would be recorded", str(ctx.exception))

    def test_reserved_runtime_qemu_arg_is_rejected_before_launch(self):
        config = self.make_config()
        with self.assertRaises(ValueError):
            run_session(config, RunOptions(seconds=0.1, qemu_args=("-plugin", "x")))
        self.assertFalse(self.traces.exists())


class EffectiveTraceTests(SessionTestBase):
    def test_overrides(self):
        config = self.make_config()
        trace = effective_trace(
            config, RunOptions(seconds=12, syscalls=False, calls=True, stack_args=False)
        )
        self.assertFalse(trace.syscalls)
        self.assertTrue(trace.calls)
        self.assertFalse(trace.stack_args)
        self.assertEqual(trace.run_seconds, 12.0)
        self.assertEqual(config.trace.syscalls, True)  # original untouched
        self.assertEqual(config.trace.run_seconds, 0.0)
        self.assertEqual(effective_trace(config, RunOptions()), config.trace)

    def test_seconds_zero_keeps_wait_until_exit(self):
        config = self.make_config(trace={"run_seconds": 30.0})
        trace = effective_trace(config, RunOptions(seconds=0))
        self.assertEqual(trace.run_seconds, 0.0)


class HelperTests(SessionTestBase):
    def test_make_run_dir_is_unique(self):
        first = make_run_dir(self.traces, "win-trace")
        second = make_run_dir(self.traces, "win-trace")
        self.assertNotEqual(first, second)
        self.assertTrue(first.is_dir())
        self.assertTrue(second.is_dir())
        self.assertTrue(first.name.startswith("win-trace-"))

    def test_format_command_does_not_touch_filesystem(self):
        config = self.make_config()
        command = format_command(config, RunOptions(calls=True, qemu_args=("-usb",)))
        self.assertIsInstance(command, str)
        self.assertIn("-accel tcg", command)
        self.assertIn("calls=on", command)
        self.assertIn("-usb", command)
        self.assertIn("tcp:127.0.0.1:4444,server=on,wait=off", command)
        self.assertFalse(self.traces.exists())


if __name__ == "__main__":
    unittest.main()
