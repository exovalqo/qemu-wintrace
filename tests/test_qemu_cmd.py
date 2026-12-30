import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from qemu_wintrace import qemu as qemu_mod
from qemu_wintrace.config import ConfigError, TraceConfig, parse_config
from qemu_wintrace.qemu import (
    QemuError,
    build_qemu_argv,
    escape_qemu_option,
    plugin_option_string,
    probe_qemu,
    resolve_qemu_binary,
)


class PluginOptionTests(unittest.TestCase):
    def test_escape_commas(self):
        self.assertEqual(escape_qemu_option("a,b,c"), "a,,b,,c")
        self.assertEqual(escape_qemu_option(r"C:\plain\path.dll"), r"C:\plain\path.dll")

    def test_plugin_option_string(self):
        option = plugin_option_string(
            r"C:\vm,images\qemu_wintrace.dll", syscalls=True, calls=False, stack_args=True
        )
        self.assertEqual(
            option,
            r"C:\vm,,images\qemu_wintrace.dll,syscalls=on,calls=off,stack_args=on",
        )
        option = plugin_option_string("p.dll", syscalls=False, calls=True, stack_args=False)
        self.assertEqual(option, "p.dll,syscalls=off,calls=on,stack_args=off")


class BuildArgvTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.config = parse_config(
            {"vm": {"disk": "disks/win.qcow2", "hostfwd": ["tcp:127.0.0.1:2222-:22"]}},
            self.base,
        )
        self.log = self.base / "run" / "trace.jsonl"

    def argv(self, config=None, **kwargs):
        config = config or self.config
        return build_qemu_argv(
            config,
            log_path=self.log,
            qmp_port=4567,
            trace=kwargs.pop("trace", None),
            extra_args=kwargs.pop("extra_args", ()),
        )

    def pair(self, argv, option):
        index = argv.index(option)
        return argv[index + 1]

    def test_contains_required_options_in_order(self):
        argv = self.argv()
        self.assertEqual(argv[0], "qemu-system-x86_64.exe")
        self.assertEqual(self.pair(argv, "-name"), "win-trace")
        self.assertEqual(self.pair(argv, "-machine"), "q35")
        self.assertEqual(self.pair(argv, "-accel"), "tcg")
        self.assertEqual(self.pair(argv, "-cpu"), "max")
        self.assertEqual(self.pair(argv, "-smp"), "1")
        self.assertEqual(self.pair(argv, "-m"), "4096")
        drive = self.pair(argv, "-drive")
        self.assertTrue(drive.startswith("file="))
        self.assertTrue(drive.endswith(",format=qcow2,if=ide"))
        self.assertIn("win.qcow2", drive)
        self.assertEqual(self.pair(argv, "-rtc"), "base=localtime")
        self.assertEqual(self.pair(argv, "-display"), "none")
        self.assertEqual(self.pair(argv, "-vga"), "std")
        nic = self.pair(argv, "-nic")
        self.assertEqual(nic, "user,model=e1000,hostfwd=tcp:127.0.0.1:2222-:22")
        self.assertIn("-snapshot", argv)
        self.assertIn("-S", argv)
        self.assertLess(argv.index("-S"), argv.index("-qmp"))
        self.assertEqual(argv[argv.index("-qmp") + 1], "tcp:127.0.0.1:4567,server=on,wait=off")
        plugin = argv[argv.index("-plugin") + 1]
        plugin_path = str(self.base / "plugin" / "qemu_wintrace.dll")
        self.assertEqual(
            plugin, plugin_path + ",syscalls=on,calls=off,stack_args=on"
        )
        self.assertEqual(argv[argv.index("-d") + 1], "plugin")
        self.assertEqual(argv[argv.index("-D") + 1], str(self.log))
        self.assertEqual(argv[-1], str(self.log))

    def test_drive_path_commas_are_doubled(self):
        config = parse_config(
            {"vm": {"disk": "disks/win,test.qcow2"}}, self.base
        )
        argv = build_qemu_argv(
            config, log_path=self.log, qmp_port=4567
        )
        drive = argv[argv.index("-drive") + 1]
        self.assertIn("win,,test.qcow2", drive)
        self.assertTrue(drive.endswith(",format=qcow2,if=ide"))

    def test_network_disabled_and_snapshot_disabled(self):
        config = parse_config(
            {"vm": {"disk": "d.qcow2", "network": False, "snapshot": False}}, self.base
        )
        argv = build_qemu_argv(config, log_path=self.log, qmp_port=4567)
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        self.assertNotIn("-snapshot", argv)

    def test_extra_args_order(self):
        config = parse_config(
            {
                "qemu": {"extra_args": ["-qemu-extra"]},
                "vm": {"disk": "d.qcow2", "extra_args": ["-vm-extra", "value"]},
            },
            self.base,
        )
        argv = build_qemu_argv(
            config,
            log_path=self.log,
            qmp_port=4567,
            extra_args=("-cli-extra",),
        )
        # VM extras and runtime --qemu-arg values come last, after -D <log>.
        self.assertEqual(argv[-3:], ["-vm-extra", "value", "-cli-extra"])
        self.assertEqual(argv[1], "-qemu-extra")

    def test_runtime_extra_args_are_validated(self):
        with self.assertRaises(ConfigError):
            self.argv(extra_args=("-plugin", "evil"))
        with self.assertRaises(ConfigError):
            self.argv(extra_args=("-d", "plugin"))

    def test_trace_override_reaches_plugin(self):
        trace = replace(self.config.trace, calls=True, stack_args=False)
        argv = self.argv(trace=trace)
        plugin = argv[argv.index("-plugin") + 1]
        self.assertTrue(plugin.endswith(",syscalls=on,calls=on,stack_args=off"))

    def test_invalid_qmp_parameters(self):
        with self.assertRaises(ValueError):
            build_qemu_argv(self.config, log_path=self.log, qmp_port=0)
        with self.assertRaises(ValueError):
            build_qemu_argv(self.config, log_path=self.log, qmp_port=70000)
        with self.assertRaises(ValueError):
            build_qemu_argv(self.config, log_path=self.log, qmp_port=4444, qmp_host="a:b")
        with self.assertRaises(ValueError):
            build_qemu_argv(self.config, log_path=self.log, qmp_port=4444, qmp_host="a,b")
        with self.assertRaises(ValueError):
            build_qemu_argv(self.config, log_path=self.log, qmp_port=4444, qmp_host="")


class ResolveBinaryTests(unittest.TestCase):
    def test_existing_path_is_returned(self):
        self.assertEqual(resolve_qemu_binary(sys.executable), sys.executable)

    def test_missing_path_returns_none(self):
        self.assertIsNone(resolve_qemu_binary(str(Path(tempfile.gettempdir()) / "no-such-qemu.exe")))

    def test_bare_name_uses_path_lookup(self):
        with mock.patch.object(qemu_mod.shutil, "which", return_value=r"C:\qemu\qemu-system-x86_64.exe") as which:
            self.assertEqual(resolve_qemu_binary("qemu-system-x86_64.exe"), r"C:\qemu\qemu-system-x86_64.exe")
            which.assert_called_once_with("qemu-system-x86_64.exe")
        with mock.patch.object(qemu_mod.shutil, "which", return_value=None):
            self.assertIsNone(resolve_qemu_binary("qemu-system-x86_64.exe"))
        with mock.patch.object(qemu_mod.shutil, "which") as which:
            self.assertIsNone(resolve_qemu_binary("./missing-qemu"))
            which.assert_not_called()


class ProbeQemuTests(unittest.TestCase):
    def completed(self, text, returncode=0):
        return mock.Mock(returncode=returncode, stdout=text.encode("utf-8"))

    def test_probe_success(self):
        responses = [
            self.completed("QEMU emulator version 9.2.0 (v9.2.0-1)\nCopyright (c) 2003-2024 Fabrice Bellard\n"),
            self.completed("usage: -plugin ... file=<loader>,<args>\nPlugin options:\n  file=...\n"),
        ]
        with mock.patch.object(qemu_mod.subprocess, "run", side_effect=responses) as run:
            probe = probe_qemu(sys.executable)
        self.assertEqual(probe.version, "9.2.0")
        self.assertTrue(probe.plugin_supported)
        self.assertIn("Plugin options", probe.plugin_help)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0].args[0], [sys.executable, "--version"])
        self.assertEqual(run.call_args_list[1].args[0], [sys.executable, "-plugin", "help"])

    def test_probe_without_plugin_support(self):
        responses = [
            self.completed("QEMU emulator version 8.2.0\n"),
            self.completed("qemu: -plugin: invalid option\n", returncode=1),
        ]
        with mock.patch.object(qemu_mod.subprocess, "run", side_effect=responses):
            probe = probe_qemu(sys.executable)
        self.assertEqual(probe.version, "8.2.0")
        self.assertFalse(probe.plugin_supported)

    def test_probe_timeout_on_plugin_help_is_not_fatal(self):
        responses = [
            self.completed("QEMU emulator version 9.2.0\n"),
            qemu_mod.subprocess.TimeoutExpired(cmd="-plugin help", timeout=15),
        ]
        with mock.patch.object(qemu_mod.subprocess, "run", side_effect=responses):
            probe = probe_qemu(sys.executable)
        self.assertEqual(probe.version, "9.2.0")
        self.assertFalse(probe.plugin_supported)
        self.assertIn("timed out", probe.plugin_help)

    def test_probe_missing_binary(self):
        with self.assertRaises(QemuError):
            probe_qemu(str(Path(tempfile.gettempdir()) / "missing-qemu.exe"))

    def test_probe_os_error(self):
        with mock.patch.object(qemu_mod.subprocess, "run", side_effect=OSError("boom")):
            with self.assertRaises(QemuError) as ctx:
                probe_qemu(sys.executable)
        self.assertIn("boom", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
