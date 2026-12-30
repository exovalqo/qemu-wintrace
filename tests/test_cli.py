import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from qemu_wintrace import cli
from qemu_wintrace.config import default_config_dict
from qemu_wintrace.modules import Module, write_modules_jsonl
from tests.pe_builder import (
    build_pe,
    ordinary_code,
    syscall_stub,
    syscall_dll_exports,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FAKE_QEMU = Path(__file__).resolve().parent / "fake_qemu.py"


def run_cli(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = cli.main(list(argv))
    return code, stdout.getvalue(), stderr.getvalue()


class CliTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()

    def write_json(self, name, payload):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def fake_config(self, **overrides):
        plugin = self.tmp / "qemu_wintrace.dll"
        plugin.write_bytes(b"MZ fake plugin")
        disk = self.tmp / "windows.qcow2"
        disk.write_bytes(b"disk")
        data = {
            "qemu": {
                "binary": sys.executable,
                "plugin": str(plugin),
                "extra_args": [str(FAKE_QEMU)],
            },
            "vm": {
                "name": "win-trace",
                "disk": str(disk),
                "snapshot": False,
            },
            "trace": {
                "output_dir": str(self.tmp / "traces"),
                "syscalls": True,
                "calls": False,
                "stack_args": True,
            },
        }
        for section, values in overrides.items():
            data[section].update(values)
        return self.write_json("config.json", data)


class BasicCliTests(CliTestBase):
    def test_version_and_help_via_subprocess(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_ROOT / "src")
        version = subprocess.run(
            [sys.executable, "-m", "qemu_wintrace", "--version"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertIn("qemu-wintrace 0.1.0", version.stdout)
        help_result = subprocess.run(
            [sys.executable, "-m", "qemu_wintrace", "--help"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        for command in ("init", "doctor", "run", "inspect", "symbolize", "syscalls"):
            self.assertIn(command, help_result.stdout)

    def test_init_creates_and_refuses_to_overwrite(self):
        config_path = self.tmp / "sub" / "config.json"
        code, out, err = run_cli(["init", "--config", str(config_path)])
        self.assertEqual(code, 0)
        self.assertIn("wrote", out)
        self.assertEqual(json.loads(config_path.read_text(encoding="utf-8")), default_config_dict())
        code, out, err = run_cli(["init", "--config", str(config_path)])
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        self.assertIn("--force", err)
        code, out, err = run_cli(["init", "--config", str(config_path), "--force"])
        self.assertEqual(code, 0)

    def test_doctor_missing_everything_is_json_report(self):
        config = self.fake_config(
            qemu={"binary": str(self.tmp / "missing-qemu.exe"), "plugin": str(self.tmp / "missing.dll")},
            vm={"disk": str(self.tmp / "missing.qcow2")},
        )
        code, out, err = run_cli(["doctor", "--config", str(config), "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        checks = {c["name"]: c for c in payload["checks"]}
        self.assertEqual(checks["qemu"]["status"], "fail")
        self.assertEqual(checks["plugin-dll"]["status"], "fail")
        self.assertEqual(checks["disk"]["status"], "fail")
        self.assertIn(checks["disk-space"]["status"], ("ok", "warn"))
        self.assertEqual(checks["accelerator"]["status"], "ok")
        self.assertNotIn("tcg-plugins", checks)

    def test_doctor_human_output(self):
        config = self.fake_config(
            qemu={"binary": str(self.tmp / "missing-qemu.exe")},
        )
        code, out, err = run_cli(["doctor", "--config", str(config)])
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] qemu", out)
        self.assertIn("result: not ready", out)

    def test_doctor_missing_config_file(self):
        code, out, err = run_cli(["doctor", "--config", str(self.tmp / "nope.json")])
        self.assertEqual(code, 2)
        self.assertIn("error: cannot read", err)

    def test_doctor_ready_when_everything_present(self):
        config = self.fake_config()
        probe = mock.Mock(
            binary=sys.executable, version="9.2.0", plugin_supported=True, plugin_help="Plugin options file="
        )
        with mock.patch("qemu_wintrace.doctor.resolve_qemu_binary", return_value=sys.executable), mock.patch(
            "qemu_wintrace.doctor.probe_qemu", return_value=probe
        ):
            code, out, err = run_cli(["doctor", "--config", str(config), "--json"])
        self.assertEqual(code, 0, out + err)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        checks = {c["name"]: c for c in payload["checks"]}
        self.assertEqual(checks["tcg-plugins"]["status"], "ok")
        self.assertEqual(checks["plugin-dll"]["status"], "ok")
        self.assertEqual(checks["disk"]["status"], "ok")

    def test_doctor_without_plugin_support_fails(self):
        config = self.fake_config()
        probe = mock.Mock(
            binary=sys.executable, version="8.2.0", plugin_supported=False, plugin_help=""
        )
        with mock.patch("qemu_wintrace.doctor.resolve_qemu_binary", return_value=sys.executable), mock.patch(
            "qemu_wintrace.doctor.probe_qemu", return_value=probe
        ):
            code, out, err = run_cli(["doctor", "--config", str(config), "--json"])
        self.assertEqual(code, 1)
        checks = {c["name"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(checks["tcg-plugins"]["status"], "fail")
        self.assertIn("-plugin help", checks["tcg-plugins"]["detail"])


class RunCommandTests(CliTestBase):
    def test_print_command_defaults(self):
        config = self.write_json("config.json", {"vm": {"disk": "disks/win.qcow2"}})
        code, out, err = run_cli(["run", "--config", str(config), "--print-command"])
        self.assertEqual(code, 0, err)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 1)
        command = lines[0]
        self.assertIn("-accel tcg", command)
        self.assertIn(" -S ", command)
        self.assertIn("-plugin", command)
        self.assertIn("syscalls=on,calls=off,stack_args=on", command)
        self.assertIn("-d plugin", command)
        self.assertFalse((self.tmp / "traces").exists())

    def test_print_command_flags(self):
        config = self.write_json("config.json", {"vm": {"disk": "disks/win.qcow2"}})
        code, out, err = run_cli(
            [
                "run",
                "--config",
                str(config),
                "--print-command",
                "--no-syscalls",
                "--calls",
                "--no-stack-args",
                "--seconds",
                "3.5",
                "--qemu-arg",
                "-usb",
            ]
        )
        self.assertEqual(code, 0, err)
        command = out.strip()
        self.assertIn("syscalls=off,calls=on,stack_args=off", command)
        self.assertIn("-usb", command)

    def test_print_command_with_everything_disabled_fails(self):
        config = self.write_json("config.json", {"vm": {"disk": "disks/win.qcow2"}})
        code, out, err = run_cli(
            ["run", "--config", str(config), "--print-command", "--no-syscalls"]
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("nothing would be recorded", err)

    def test_print_command_rejects_reserved_runtime_arg(self):
        config = self.write_json("config.json", {"vm": {"disk": "disks/win.qcow2"}})
        code, out, err = run_cli(
            ["run", "--config", str(config), "--print-command", "--qemu-arg", "-plugin"]
        )
        self.assertEqual(code, 2)
        self.assertIn("must not override tracer-owned option -plugin", err)

    def test_run_end_to_end(self):
        config = self.fake_config()
        record = self.tmp / "record.json"
        env = {"FAKE_QEMU_RECORD": str(record), "FAKE_QEMU_EVENTS": "2"}
        with mock.patch.dict(os.environ, env):
            code, out, err = run_cli(
                ["run", "--config", str(config), "--seconds", "0.15", "--quiet"]
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertIn("events:  6 (syscall 2, sysret 2, call 0, ret 0)", out)
        self.assertIn("session:", out)
        trace_line = next(line for line in out.splitlines() if line.startswith("trace:"))
        trace_path = Path(trace_line.split(":", 1)[1].strip())
        self.assertTrue(trace_path.is_file())
        self.assertTrue(trace_path.with_name("session.json").is_file())
        commands = [c["execute"] for c in json.loads(record.read_text(encoding="utf-8"))["commands"]]
        self.assertEqual(commands, ["qmp_capabilities", "cont", "quit"])

        # Non-quiet mode prints progress on stderr.
        with mock.patch.dict(os.environ, env):
            code, out, err = run_cli(
                ["run", "--config", str(config), "--seconds", "0.1"]
            )
        self.assertEqual(code, 0, err)
        self.assertIn("output directory:", err)
        self.assertIn("guest running (QMP port ", err)

    def test_run_end_to_end_calls_only(self):
        config = self.fake_config()
        record = self.tmp / "record.json"
        env = {"FAKE_QEMU_RECORD": str(record), "FAKE_QEMU_EVENTS": "5"}
        with mock.patch.dict(os.environ, env):
            code, out, err = run_cli(
                [
                    "run",
                    "--config",
                    str(config),
                    "--seconds",
                    "0.1",
                    "--no-syscalls",
                    "--calls",
                    "--quiet",
                ]
            )
        self.assertEqual(code, 0, err)
        self.assertIn("events:  4 (syscall 0, sysret 0, call 1, ret 1)", out)
        self.assertIn("note: Call/return tracing", err)
        argv = json.loads(record.read_text(encoding="utf-8"))["argv"]
        plugin_arg = argv[argv.index("-plugin") + 1]
        self.assertTrue(plugin_arg.endswith(",syscalls=off,calls=on,stack_args=on"), plugin_arg)

    def test_run_nonzero_qemu_exit(self):
        config = self.fake_config()
        env = {"FAKE_QEMU_MODE": "exit-midrun", "FAKE_QEMU_EVENTS": "2"}
        with mock.patch.dict(os.environ, env):
            code, out, err = run_cli(
                ["run", "--config", str(config), "--seconds", "2.0", "--quiet"]
            )
        self.assertEqual(code, 1)
        self.assertIn("events:  3 (syscall 1, sysret 1, call 0, ret 0)", out)
        self.assertIn("error: QEMU exited with code 5", err)

    def test_run_launch_failure(self):
        config = self.fake_config()
        env = {"FAKE_QEMU_MODE": "exit-early"}
        with mock.patch.dict(os.environ, env):
            code, out, err = run_cli(
                ["run", "--config", str(config), "--seconds", "1.0", "--quiet"]
            )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("error: ", err)
        self.assertIn("exited with code 3", err)
        self.assertIn("no bootable device", err)

    def test_run_missing_guest_disk(self):
        config = self.fake_config(vm={"disk": str(self.tmp / "missing.qcow2")})
        code, out, err = run_cli(["run", "--config", str(config), "--seconds", "1.0"])
        self.assertEqual(code, 2)
        self.assertIn("guest disk image not found", err)


class InspectCommandTests(CliTestBase):
    def write_trace(self, events, raw_lines=None):
        path = self.tmp / "trace.jsonl"
        if raw_lines is not None:
            path.write_text(raw_lines, encoding="utf-8")
        else:
            text = "\n".join(
                json.dumps(e) if not isinstance(e, str) else e for e in events
            )
            path.write_text(text + "\n", encoding="utf-8")
        return path

    def sample_events(self):
        return [
            {"v": 1, "ev": "hello", "plugin": "qemu-wintrace", "plugin_version": "0.1.0", "api": 4, "target": "x86_64", "vcpus": 2, "syscalls": True, "calls": True, "stack_args": True, "seq": 1},
            {"v": 1, "ev": "syscall", "t": 10, "vcpu": 0, "pc": "0x1000", "num": 0x55, "args": ["0x1", "0x2", "0x3", "0x4"], "seq": 2},
            {"v": 1, "ev": "sysret", "t": 11, "vcpu": 0, "pc": "0x1006", "num": 0x55, "ret": 0, "seq": 3},
            {"v": 1, "ev": "call", "t": 12, "vcpu": 1, "pc": "0x2000", "kind": "direct", "target": "0x3000", "seq": 4},
            {"v": 1, "ev": "ret", "t": 13, "vcpu": 1, "pc": "0x3005", "target": "0x2005", "seq": 5},
            {"v": 1, "ev": "summary", "host_time_us": 20, "syscalls": 1, "sysrets": 1, "calls": 1, "rets": 1, "pending_syscalls": 0, "seq": 6},
        ]

    def test_inspect_text(self):
        path = self.write_trace(self.sample_events())
        code, out, err = run_cli(["inspect", str(path)])
        self.assertEqual(code, 0, err)
        self.assertIn("hello:   qemu-wintrace 0.1.0, target x86_64, vcpus 2, syscalls=true calls=true stack_args=true, api 4", out)
        self.assertIn("events:  6 (syscall 1, sysret 1, call 1, ret 1, hello 1, summary 1)", out)
        self.assertIn("syscall/sysret difference: 0", out)
        self.assertIn("seq:     1..6", out)
        self.assertIn("per-vcpu: 0=2, 1=2", out)
        self.assertIn('"pending_syscalls": 0', out)

    def test_inspect_json(self):
        path = self.write_trace(self.sample_events())
        code, out, err = run_cli(["inspect", str(path), "--json"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["trace"], str(path))
        self.assertEqual(payload["hello"]["plugin"], "qemu-wintrace")
        self.assertEqual(payload["summary_event"]["syscalls"], 1)
        self.assertEqual(
            payload["stats"],
            {
                "total": 6,
                "hello": 1,
                "syscalls": 1,
                "sysrets": 1,
                "calls": 1,
                "rets": 1,
                "summaries": 1,
                "unpaired_syscalls": 0,
                "first_seq": 1,
                "last_seq": 6,
                "per_vcpu": {"0": 2, "1": 2},
            },
        )

    def test_inspect_missing_summary_and_blank_lines(self):
        path = self.write_trace(
            [json.dumps(e) for e in self.sample_events()[:2]] + ["", "   "]
        )
        code, out, err = run_cli(["inspect", str(path)])
        self.assertEqual(code, 0, err)
        self.assertIn("events:  2 (syscall 1, sysret 0, call 0, ret 0, hello 1, summary 0)", out)
        self.assertIn("syscall/sysret difference: 1", out)
        self.assertIn("seq:     1..2", out)
        self.assertNotIn("plugin summary counters", out)

    def test_inspect_invalid_trace_reports_line(self):
        path = self.write_trace([], raw_lines=json.dumps(self.sample_events()[0]) + "\nnot json\n")
        code, out, err = run_cli(["inspect", str(path)])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("error:", err)
        self.assertIn(":2:", err)
        self.assertIn("invalid JSON", err)

    def test_inspect_missing_file(self):
        code, out, err = run_cli(["inspect", str(self.tmp / "nope.jsonl")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read trace", err)


class SyscallsCommandTests(CliTestBase):
    def test_syscalls_text_and_json(self):
        dll = self.tmp / "ntdll.dll"
        dll.write_bytes(build_pe(syscall_dll_exports(), dll_name="ntdll.dll"))
        code, out, err = run_cli(["syscalls", str(dll)])
        self.assertEqual(code, 0, err)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn("0x000f     15  NtClose", lines)
        self.assertIn("0x0018     24  NtSimple", lines)
        self.assertIn("0x0055     85  NtCreateFile", lines)
        self.assertNotIn("ZwClose", out)

        code, out, err = run_cli(["syscalls", str(dll), "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {"15": "NtClose", "24": "NtSimple", "85": "NtCreateFile"})

    def test_syscalls_without_stubs(self):
        dll = self.tmp / "plain.dll"
        dll.write_bytes(build_pe({"Plain": ordinary_code()}))
        code, out, err = run_cli(["syscalls", str(dll)])
        self.assertEqual(code, 1)
        self.assertIn("no syscall stubs found", out)

    def test_syscalls_broken_file(self):
        dll = self.tmp / "broken.dll"
        dll.write_bytes(b"not a pe")
        code, out, err = run_cli(["syscalls", str(dll)])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


class SymbolizeCommandTests(CliTestBase):
    def setUp(self):
        super().setUp()
        self.ntdll_base = 0x7FFB00000000
        self.app_base = 0x140000000
        ntdll = self.tmp / "images" / "ntdll.dll"
        ntdll.parent.mkdir(parents=True, exist_ok=True)
        ntdll.write_bytes(
            build_pe(
                {"Alpha": ordinary_code(), "NtThing": syscall_stub(0x55), "Beta": ordinary_code()},
                alias_exports={"ZwThing": "NtThing"},
                dll_name="ntdll.dll",
            )
        )
        app = self.tmp / "images" / "app.exe"
        app.write_bytes(
            build_pe(
                {"Entry": ordinary_code(), "Helper": ordinary_code(), "Third": ordinary_code()},
                dll_name="app.exe",
            )
        )
        self.modules_path = self.tmp / "modules.jsonl"
        write_modules_jsonl(
            self.modules_path,
            [
                Module(name="ntdll.dll", path=str(ntdll), base=self.ntdll_base, size=0x10000, kind="user", pid=100),
                Module(name="app.exe", path=str(app), base=self.app_base, size=0x10000, kind="user", pid=100),
                Module(name="ntoskrnl.exe", path="", base=0xFFFFF80000000000, size=0x100000, kind="kernel"),
            ],
        )
        self.trace_path = self.tmp / "trace.jsonl"
        events = [
            {"v": 1, "ev": "hello", "plugin": "qemu-wintrace", "plugin_version": "0.1.0", "api": 4, "target": "x86_64", "vcpus": 1, "syscalls": True, "calls": True, "stack_args": True, "seq": 1},
            {"v": 1, "ev": "syscall", "t": 1, "vcpu": 0, "pc": "0x%x" % (self.ntdll_base + 0x1014), "num": 0x55, "args": ["0x1"], "seq": 2},
            {"v": 1, "ev": "call", "t": 2, "vcpu": 0, "pc": "0x%x" % (self.app_base + 0x1015), "kind": "direct", "target": "0x%x" % (self.ntdll_base + 0x1000), "seq": 3},
            {"v": 1, "ev": "summary", "syscalls": 1, "sysrets": 0, "calls": 1, "rets": 0, "pending_syscalls": 1, "seq": 4},
        ]
        self.trace_path.write_text(
            "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8"
        )
        self.ntdll = ntdll

    def test_symbolize_to_file(self):
        out_path = self.tmp / "out" / "annotated.jsonl"
        code, out, err = run_cli(
            [
                "symbolize",
                str(self.trace_path),
                "--modules",
                str(self.modules_path),
                "--syscall-dll",
                str(self.ntdll),
                "-o",
                str(out_path),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        self.assertIn("annotated 4 events ->", err)
        lines = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0]["ev"], "hello")
        self.assertNotIn("pc_symbol", lines[0])
        self.assertEqual(lines[1]["pc_symbol"], "ntdll.dll!NtThing+0x4")
        self.assertEqual(lines[1]["syscall_name"], "NtThing")
        self.assertEqual(lines[2]["pc_symbol"], "app.exe!Helper+0x5")
        self.assertEqual(lines[2]["target_symbol"], "ntdll.dll!Alpha")
        self.assertEqual(lines[3]["ev"], "summary")

    def test_symbolize_to_stdout_without_syscall_dll(self):
        code, out, err = run_cli(
            ["symbolize", str(self.trace_path), "--modules", str(self.modules_path)]
        )
        self.assertEqual(code, 0, err)
        lines = [json.loads(line) for line in out.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        self.assertNotIn("syscall_name", lines[1])
        self.assertEqual(lines[1]["pc_symbol"], "ntdll.dll!NtThing+0x4")

    def test_symbolize_invalid_inputs(self):
        code, out, err = run_cli(
            [
                "symbolize",
                str(self.trace_path),
                "--modules",
                str(self.tmp / "missing-modules.jsonl"),
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("error:", err)
        bad_trace = self.tmp / "bad-trace.jsonl"
        bad_trace.write_text("garbage\n", encoding="utf-8")
        code, out, err = run_cli(
            ["symbolize", str(bad_trace), "--modules", str(self.modules_path)]
        )
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)


if __name__ == "__main__":
    unittest.main()
