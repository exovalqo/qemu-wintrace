import contextlib
import importlib.util
import io
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = PROJECT_ROOT / "plugin"
HEADER = PLUGIN_DIR / "third_party" / "qemu-plugin.h"


def load_generator():
    spec = importlib.util.spec_from_file_location("wt_gen_plugin_api", PLUGIN_DIR / "gen_plugin_api.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GenPluginApiTests(unittest.TestCase):
    def setUp(self):
        self.gen = load_generator()
        self.header_text = HEADER.read_text(encoding="utf-8")

    def test_vendored_header_is_qemu_plugin_api_v4(self):
        # QEMU_PLUGIN_VERSION is an enum value in the header; spot check the
        # v4-only entry points we rely on.
        for needle in (
            "QEMU_PLUGIN_VERSION",
            "qemu_plugin_read_memory_vaddr",
            "qemu_plugin_get_registers",
            "QEMU_PLUGIN_CB_R_REGS",
        ):
            self.assertIn(needle, self.header_text)

    def test_extract_symbols_matches_qemu_rules(self):
        content = self.header_text.replace("#define QEMU_PLUGIN_API", "")
        expected = set(re.findall(r"QEMU_PLUGIN_API.*?(\w+)\s*\(", content, re.DOTALL))
        expected.discard("__declspec")  # from QEMU_PLUGIN_API __declspec(dllimport)
        expected.discard("qemu_plugin_install")  # exported by the plugin itself
        symbols = self.gen.extract_symbols(self.header_text)
        self.assertEqual(set(symbols), expected)
        self.assertEqual(symbols, sorted(symbols))
        self.assertEqual(len(symbols), len(set(symbols)))
        self.assertGreater(len(symbols), 40)
        for name in (
            "qemu_plugin_bool_parse",
            "qemu_plugin_get_registers",
            "qemu_plugin_outs",
            "qemu_plugin_read_memory_vaddr",
            "qemu_plugin_read_register",
            "qemu_plugin_register_atexit_cb",
            "qemu_plugin_register_flush_cb",
            "qemu_plugin_register_vcpu_insn_exec_cb",
            "qemu_plugin_register_vcpu_tb_trans_cb",
        ):
            self.assertIn(name, symbols)
        # Function-like macros must not become import symbols.
        for macro in ("qemu_plugin_scoreboard_u64", "qemu_plugin_scoreboard_u64_in_struct"):
            self.assertNotIn(macro, symbols)
        self.assertNotIn("qemu_plugin_install", symbols)

    def test_render_def(self):
        self.assertEqual(
            self.gen.render_def(["qemu_plugin_a", "qemu_plugin_b"]),
            "EXPORTS\n    qemu_plugin_a\n    qemu_plugin_b\n",
        )

    def test_main_writes_def_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            def_path = Path(tmp) / "out" / "qemu_plugin_api.def"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = self.gen.main(["--header", str(HEADER), "--def", str(def_path)])
            self.assertEqual(rc, 0)
            text = def_path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertEqual(lines[0], "EXPORTS")
            self.assertEqual(len(lines) - 1, len(self.gen.extract_symbols(self.header_text)))
            self.assertIn("    qemu_plugin_read_memory_vaddr", lines)
            self.assertIn("wrote %s" % def_path, stdout.getvalue())

    def test_main_lists_symbols(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = self.gen.main(["--header", str(HEADER), "--list"])
        self.assertEqual(rc, 0)
        self.assertIn("qemu_plugin_bool_parse", stdout.getvalue().splitlines())

    def test_main_out_lib_requires_def(self):
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = self.gen.main(
                    ["--header", str(HEADER), "--out-lib", str(Path(tmp) / "libqemu_plugin_api.a")]
                )
            self.assertEqual(rc, 2)
            self.assertIn("--out-lib requires --def", stderr.getvalue())

    def test_main_out_lib_without_dlltool(self):
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with mock.patch.object(self.gen.shutil, "which", return_value=None), contextlib.redirect_stderr(stderr):
                rc = self.gen.main(
                    [
                        "--header",
                        str(HEADER),
                        "--def",
                        str(Path(tmp) / "api.def"),
                        "--out-lib",
                        str(Path(tmp) / "libqemu_plugin_api.a"),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("dlltool not found", stderr.getvalue())

    def test_main_out_lib_invokes_dlltool_with_qemu_exe(self):
        with tempfile.TemporaryDirectory() as tmp:
            def_path = Path(tmp) / "api.def"
            lib_path = Path(tmp) / "libqemu_plugin_api.a"
            with mock.patch.object(self.gen.subprocess, "run") as run:
                rc = self.gen.main(
                    [
                        "--header",
                        str(HEADER),
                        "--def",
                        str(def_path),
                        "--out-lib",
                        str(lib_path),
                        "--dlltool",
                        "dlltool.exe",
                    ]
                )
            self.assertEqual(rc, 0)
            cmd = run.call_args.args[0]
            self.assertEqual(
                cmd,
                [
                    "dlltool.exe",
                    "--input-def",
                    str(def_path),
                    "--output-delaylib",
                    str(lib_path),
                    "--dllname",
                    "qemu.exe",
                ],
            )
            self.assertEqual(run.call_args.kwargs, {"check": True})

    def test_main_missing_header_and_empty_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = self.gen.main(["--header", str(Path(tmp) / "missing.h")])
            self.assertEqual(rc, 1)
            self.assertIn("cannot read", stderr.getvalue())
            empty = Path(tmp) / "empty.h"
            empty.write_text("/* nothing here */\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                rc = self.gen.main(["--header", str(empty)])
            self.assertEqual(rc, 1)


class PluginSourceTests(unittest.TestCase):
    def setUp(self):
        self.source = (PLUGIN_DIR / "qemu_wintrace.c").read_text(encoding="utf-8")

    def test_required_install_symbols_and_callbacks(self):
        for needle in (
            "QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;",
            "QEMU_PLUGIN_EXPORT int qemu_plugin_install(",
            "qemu_plugin_register_vcpu_init_cb(",
            "qemu_plugin_register_vcpu_tb_trans_cb(",
            "qemu_plugin_register_vcpu_insn_exec_cb(",
            "QEMU_PLUGIN_CB_R_REGS",
            "qemu_plugin_register_flush_cb(",
            "qemu_plugin_register_atexit_cb(",
            "qemu_plugin_read_register(",
            "qemu_plugin_read_memory_vaddr(",
            "qemu_plugin_get_registers(",
            "qemu_plugin_bool_parse(",
            "qemu_plugin_outs(",
            "g_mutex_lock(&log_lock)",
            "g_get_monotonic_time()",
        ):
            self.assertIn(needle, self.source, needle)

    def test_event_names_and_options_are_present(self):
        for event in ("hello", "syscall", "sysret", "call", "ret", "summary"):
            self.assertIn('\\"ev\\":\\"%s\\"' % event, self.source)
        for option in ('"syscalls"', '"calls"', '"stack_args"', '\\"stack_args\\":%s'):
            self.assertIn(option, self.source)
        for field in ("\\\"num\\\":", "\\\"args\\\":", "\\\"ret\\\":", "\\\"target\\\":", "\\\"seq\\\":"):
            self.assertIn(field, self.source, field)

    def test_syscall_and_call_patterns(self):
        # syscall = 0F 05, sysret = 0F 07, call direct = E8, call r/m = FF /2,
        # near ret = C3 / C2.
        for needle in ("bytes[1] == 0x05", "bytes[1] == 0x07", "opcode == 0xE8", "opcode == 0xC3 || opcode == 0xC2", "opcode == 0xFF", "reg != 2"):
            self.assertIn(needle, self.source, needle)

    def test_braces_are_balanced(self):
        # Format strings only contain balanced "{...}" pairs, so a raw count
        # is a useful smoke check against accidentally truncated code.
        self.assertEqual(self.source.count("{"), self.source.count("}"))
        self.assertEqual(self.source.count("("), self.source.count(")"))
        self.assertTrue(self.source.rstrip().endswith("}"))

    def test_upstream_windows_linker_hook_kept(self):
        linker = (PLUGIN_DIR / "win32_linker.c").read_text(encoding="utf-8")
        self.assertIn("__pfnDliFailureHook2", linker)
        self.assertIn("dll_failure_hook", linker)
        self.assertIn('#include <string.h>', linker)
        self.assertIn("qemu.exe", linker)

    def test_build_script_mentions_delay_load_library(self):
        script = (PLUGIN_DIR / "build_plugin.ps1").read_text(encoding="utf-8")
        for needle in (
            "libqemu_plugin_api.a",
            "win32_linker.c",
            "qemu_plugin_api.def",
            "gen_plugin_api.py",
            "qemu_wintrace.c",
            "glib-2.0",
            "--out-lib",
            "-lqemu_plugin_api",
        ):
            self.assertIn(needle, script, needle)
        generator = (PLUGIN_DIR / "gen_plugin_api.py").read_text(encoding="utf-8")
        for needle in ("--output-delaylib", '"--def"', "--dllname"):
            self.assertIn(needle, generator, needle)

    def test_guest_script_mentions_expected_apis(self):
        script = (PROJECT_ROOT / "guest" / "collect-modules.ps1").read_text(encoding="utf-8")
        for needle in (
            "EnumDeviceDrivers",
            "GetDeviceDriverBaseName",
            "GetDeviceDriverFileName",
            "Get-PeImageSize",
            "modules.jsonl",
            "ntdll.dll",
            "win32u.dll",
            "$process.Modules",
            "Is64BitProcess",
        ):
            self.assertIn(needle, script, needle)


class PowerShellSyntaxTests(unittest.TestCase):
    def _powershell(self):
        return shutil.which("powershell") or shutil.which("pwsh")

    def parse_with_powershell(self, path):
        shell = self._powershell()
        if shell is None:
            self.skipTest("PowerShell not available")
        quoted = str(path).replace("'", "''")
        command = (
            "$tokens = $null; $errors = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Output $_.Message }; exit 1 }; exit 0"
            % quoted
        )
        result = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", command],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
        )
        output = result.stdout.decode("utf-8", errors="replace")
        self.assertEqual(result.returncode, 0, output)

    def test_build_plugin_script_parses(self):
        self.parse_with_powershell(PLUGIN_DIR / "build_plugin.ps1")

    def test_guest_collect_script_parses(self):
        self.parse_with_powershell(PROJECT_ROOT / "guest" / "collect-modules.ps1")


if __name__ == "__main__":
    unittest.main()
