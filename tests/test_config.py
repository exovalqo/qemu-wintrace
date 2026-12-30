import json
import tempfile
import unittest
from pathlib import Path

from qemu_wintrace.config import (
    ConfigError,
    default_config_dict,
    load_config,
    parse_config,
    validate_extra_args,
    write_example_config,
)


class ParseConfigTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.gettempdir()).resolve() / "wt-config-base"

    def minimal(self, **extra):
        data = {"vm": {"disk": "images/win.qcow2"}}
        data.update(extra)
        return parse_config(data, self.base)

    def test_minimal_defaults(self):
        config = self.minimal()
        self.assertEqual(config.qemu.binary, "qemu-system-x86_64.exe")
        self.assertEqual(config.qemu.plugin, self.base / "plugin" / "qemu_wintrace.dll")
        self.assertEqual(config.vm.disk, self.base / "images" / "win.qcow2")
        self.assertEqual(config.vm.name, "win-trace")
        self.assertEqual(config.vm.disk_format, "qcow2")
        self.assertEqual(config.vm.disk_interface, "ide")
        self.assertEqual(config.vm.memory_mb, 4096)
        self.assertEqual(config.vm.cpus, 1)
        self.assertEqual(config.vm.machine, "q35")
        self.assertEqual(config.vm.cpu, "max")
        self.assertEqual(config.vm.display, "none")
        self.assertEqual(config.vm.vga, "std")
        self.assertTrue(config.vm.network)
        self.assertEqual(config.vm.hostfwd, ())
        self.assertTrue(config.vm.snapshot)
        self.assertEqual(config.trace.output_dir, self.base / "traces")
        self.assertTrue(config.trace.syscalls)
        self.assertFalse(config.trace.calls)
        self.assertTrue(config.trace.stack_args)
        self.assertEqual(config.trace.wait_timeout_s, 15.0)
        self.assertEqual(config.trace.run_seconds, 0.0)
        self.assertIsNone(config.source)

    def test_path_like_binary_is_resolved_but_bare_name_is_not(self):
        config = parse_config(
            {"qemu": {"binary": "tools/qemu-system-x86_64.exe"}, "vm": {"disk": "d.qcow2"}},
            self.base,
        )
        self.assertEqual(config.qemu.binary, str(self.base / "tools" / "qemu-system-x86_64.exe"))
        config = parse_config(
            {"qemu": {"binary": "qemu-custom.exe"}, "vm": {"disk": "d.qcow2"}},
            self.base,
        )
        self.assertEqual(config.qemu.binary, "qemu-custom.exe")

    def test_absolute_paths_are_kept(self):
        disk = Path(tempfile.gettempdir()).resolve() / "abs" / "win.qcow2"
        config = parse_config({"vm": {"disk": str(disk)}}, self.base / "sub")
        self.assertEqual(config.vm.disk, disk.resolve(strict=False))

    def test_full_config_and_lists(self):
        data = default_config_dict()
        data["vm"]["hostfwd"] = ["tcp:127.0.0.1:2222-:22", "tcp:127.0.0.1:8080-:80"]
        data["vm"]["extra_args"] = ["-usb", "-device", "usb-tablet"]
        data["qemu"]["extra_args"] = ["-rtc", "clock=vm"]
        data["trace"]["calls"] = True
        data["trace"]["run_seconds"] = 12.5
        config = parse_config(data, self.base)
        self.assertEqual(config.vm.hostfwd, tuple(data["vm"]["hostfwd"]))
        self.assertEqual(config.vm.extra_args, ("-usb", "-device", "usb-tablet"))
        self.assertEqual(config.qemu.extra_args, ("-rtc", "clock=vm"))
        self.assertTrue(config.trace.calls)
        self.assertEqual(config.trace.run_seconds, 12.5)

    def test_parse_config_rejects_non_object_or_non_mapping_sections(self):
        with self.assertRaises(ConfigError):
            parse_config([], self.base)  # type: ignore[arg-type]
        with self.assertRaises(ConfigError):
            parse_config({"qemu": []}, self.base)  # type: ignore[dict-item]
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": 5}}, self.base)  # type: ignore[dict-item]
        with self.assertRaises(ConfigError):
            parse_config({"vm": {}}, self.base)
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d", "name": "bad name!"}}, self.base)

    def test_bool_fields_must_be_bool(self):
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d", "snapshot": "yes"}}, self.base)
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d"}, "trace": {"calls": 1}}, self.base)

    def test_numeric_ranges(self):
        for memory in (0, 255, 1048577):
            with self.assertRaises(ConfigError, msg="memory_mb=%r" % memory):
                parse_config({"vm": {"disk": "d", "memory_mb": memory}}, self.base)
        for cpus in (0, 65, True, 1.5):
            with self.assertRaises(ConfigError, msg="cpus=%r" % cpus):
                parse_config({"vm": {"disk": "d", "cpus": cpus}}, self.base)  # type: ignore[dict-item]
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d"}, "trace": {"run_seconds": -1}}, self.base)
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d"}, "trace": {"wait_timeout_s": 0}}, self.base)

    def test_enum_fields(self):
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d", "disk_format": "iso"}}, self.base)
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d", "disk_interface": "virtio"}}, self.base)
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d", "display": "gtk"}}, self.base)
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d", "vga": "cirrus"}}, self.base)
        with self.assertRaises(ConfigError):
            parse_config({"vm": {"disk": "d", "cpu": "host,+smep"}}, self.base)

    def test_hostfwd_validation(self):
        for bad in ("127.0.0.1:2222-:22", "tcp:host,port", "unix:/tmp/sock", "tcp:", "tcp:a b"):
            with self.assertRaises(ConfigError, msg=bad):
                parse_config({"vm": {"disk": "d", "hostfwd": [bad]}}, self.base)
        config = parse_config(
            {"vm": {"disk": "d", "hostfwd": ["udp:127.0.0.1:5353-:53"]}}, self.base
        )
        self.assertEqual(config.vm.hostfwd, ("udp:127.0.0.1:5353-:53",))

    def test_disabling_all_tracing_is_rejected(self):
        with self.assertRaises(ConfigError) as ctx:
            parse_config(
                {"vm": {"disk": "d"}, "trace": {"syscalls": False, "calls": False}},
                self.base,
            )
        self.assertIn("cannot both be false", str(ctx.exception))

    def test_calls_only_is_allowed(self):
        config = parse_config(
            {"vm": {"disk": "d"}, "trace": {"syscalls": False, "calls": True}}, self.base
        )
        self.assertFalse(config.trace.syscalls)
        self.assertTrue(config.trace.calls)

    def test_reserved_extra_args_are_rejected(self):
        for section in ("qemu", "vm"):
            for option in ("-plugin", "-D", "-d", "-qmp", "-accel", "-PLUGIN", "-d=plugin"):
                data = {"vm": {"disk": "d"}}
                data[section] = {"extra_args": [option, "x"]}
                with self.assertRaises(ConfigError, msg="%s %s" % (section, option)):
                    parse_config(data, self.base)
        # Options that merely start like a reserved one are fine.
        self.assertEqual(validate_extra_args(["-device", "usb-tablet"], "test"), ("-device", "usb-tablet"))
        self.assertEqual(validate_extra_args(["-soundhw", "none"], "test"), ("-soundhw", "none"))
        with self.assertRaises(ConfigError):
            validate_extra_args(["bad\narg"], "test")
        with self.assertRaises(ConfigError):
            validate_extra_args([""], "test")


class LoadConfigTests(unittest.TestCase):
    def test_load_config_round_trip_and_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "my-config.json"
            path.write_text(json.dumps(default_config_dict()), encoding="utf-8")
            config = load_config(path)
            self.assertEqual(config.source, path.resolve())
            self.assertEqual(config.vm.disk, path.parent.resolve() / "images" / "windows.qcow2")
            self.assertEqual(config.qemu.plugin, path.parent.resolve() / "plugin" / "qemu_wintrace.dll")

    def test_load_config_accepts_utf8_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"vm": {"disk": "d.qcow2"}}).encode("utf-8"))
            config = load_config(path)
            self.assertEqual(config.vm.name, "win-trace")

    def test_load_config_reports_invalid_json_with_position(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text('{\n  "vm": {\n    "disk": "d",\n  }\n}\n', encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(path)
            message = str(ctx.exception)
            self.assertIn(str(path), message)
            self.assertIn("line 4", message)

    def test_load_config_rejects_nan(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text('{"vm": {"disk": "d"}, "trace": {"run_seconds": NaN}}', encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(path)
            self.assertIn("non-finite", str(ctx.exception))

    def test_load_config_missing_file(self):
        with self.assertRaises(ConfigError) as ctx:
            load_config(Path(tempfile.gettempdir()) / "wt-does-not-exist" / "config.json")
        self.assertIn("cannot read", str(ctx.exception))


class ExampleConfigTests(unittest.TestCase):
    def test_default_config_parses(self):
        config = parse_config(default_config_dict(), Path(tempfile.gettempdir()))
        self.assertEqual(config.vm.name, "win-trace")
        self.assertEqual(config.trace.output_dir.name, "traces")

    def test_write_example_config_refuses_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "config.json"
            written = write_example_config(path)
            self.assertEqual(written, path.resolve())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), default_config_dict())
            with self.assertRaises(ConfigError) as ctx:
                write_example_config(path)
            self.assertIn("--force", str(ctx.exception))
            path.write_text("{}", encoding="utf-8")
            write_example_config(path, force=True)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), default_config_dict())


if __name__ == "__main__":
    unittest.main()
