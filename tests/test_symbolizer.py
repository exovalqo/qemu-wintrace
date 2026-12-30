import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from qemu_wintrace.modules import Module, ModuleTable
from qemu_wintrace.symbolizer import (
    DbgHelpResolver,
    PeExportResolver,
    Symbolizer,
    format_symbol,
    load_syscall_tables,
)
from tests.pe_builder import build_pe, ordinary_code, syscall_stub

NTDLL_BASE = 0x7FFB00000000
APP_BASE = 0x140000000
KERNEL_BASE = 0xFFFFF80000000000


# Fixture layout (see FixtureMixin):
#   ntdll.dll: Alpha @ 0x1000, NtThing/ZwThing @ 0x1010, Beta @ 0x1040
#   app.exe:   Entry @ 0x1000, Helper @ 0x1010, Third @ 0x1020
def sample_events():
    return [
        {"v": 1, "ev": "hello", "plugin": "qemu-wintrace", "api": 4, "target": "x86_64", "vcpus": 1, "syscalls": True, "calls": True, "stack_args": True, "seq": 1},
        {"v": 1, "ev": "syscall", "vcpu": 0, "pc": "0x%x" % (NTDLL_BASE + 0x1014), "num": 0x55, "args": ["0x0"], "seq": 2},
        {"v": 1, "ev": "sysret", "vcpu": 0, "pc": "0x%x" % (NTDLL_BASE + 0x1018), "num": 0x55, "ret": 0, "seq": 3},
        {"v": 1, "ev": "call", "vcpu": 0, "pc": "0x%x" % (APP_BASE + 0x1015), "kind": "direct", "target": "0x%x" % (NTDLL_BASE + 0x1000), "seq": 4},
        {"v": 1, "ev": "call", "vcpu": 0, "pc": "0x%x" % (APP_BASE + 0x1020), "kind": "mem", "target": None, "seq": 5},
        {"v": 1, "ev": "ret", "vcpu": 0, "pc": "0x%x" % (NTDLL_BASE + 0x1024), "target": "0x%x" % (APP_BASE + 0x1015), "seq": 6},
        {"v": 1, "ev": "ret", "vcpu": 0, "pc": "0x%x" % (APP_BASE + 0x1024), "target": "0xdeadbeef", "seq": 7},
        {"v": 1, "ev": "summary", "syscalls": 1, "sysrets": 1, "calls": 2, "rets": 2, "seq": 8},
    ]


class FixtureMixin:
    def make_fixtures(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_path = Path(tmp.name)
        self.ntdll_path = self.tmp_path / "ntdll.dll"
        self.ntdll_path.write_bytes(
            build_pe(
                {
                    "Alpha": ordinary_code(),
                    "NtThing": syscall_stub(0x55),
                    "Beta": ordinary_code(),
                },
                alias_exports={"ZwThing": "NtThing"},
                dll_name="ntdll.dll",
                image_base=0x180000000,
            )
        )
        self.app_path = self.tmp_path / "app.exe"
        self.app_path.write_bytes(
            build_pe(
                {
                    "Entry": ordinary_code(),
                    "Helper": ordinary_code(),
                    "Third": ordinary_code(),
                },
                dll_name="app.exe",
                image_base=0x140000000,
            )
        )
        self.table = ModuleTable(
            [
                Module(name="ntdll.dll", path="", base=NTDLL_BASE, size=0x10000, kind="user", pid=100, image=str(self.ntdll_path)),
                Module(name="app.exe", path=str(self.app_path), base=APP_BASE, size=0x10000, kind="user", pid=100),
                Module(name="ntoskrnl.exe", path="", base=KERNEL_BASE, size=0x100000, kind="kernel"),
            ]
        )


class PeExportResolverTests(FixtureMixin, unittest.TestCase):
    def setUp(self):
        self.make_fixtures()
        self.resolver = PeExportResolver()

    def test_resolves_exports_and_offsets(self):
        module = Module(name="ntdll.dll", path=str(self.ntdll_path), base=NTDLL_BASE, size=0x10000, kind="user", pid=100)
        # Layout: Alpha at 0x1000, NtThing/ZwThing share 0x1010, Beta at 0x1040.
        self.assertEqual(self.resolver.resolve(module, 0x1000), "Alpha")
        self.assertEqual(self.resolver.resolve(module, 0x1005), "Alpha+0x5")
        self.assertEqual(self.resolver.resolve(module, 0x1010), "NtThing")
        self.assertEqual(self.resolver.resolve(module, 0x1020), "NtThing+0x10")
        self.assertEqual(self.resolver.resolve(module, 0x1040), "Beta")

    def test_returns_none_before_first_export_or_without_file(self):
        module = Module(name="ntdll.dll", path=str(self.ntdll_path), base=NTDLL_BASE, size=0x10000, kind="user", pid=100)
        self.assertIsNone(self.resolver.resolve(module, 0x800))
        missing = Module(name="missing.dll", path=str(self.tmp_path / "nope.dll"), base=NTDLL_BASE, size=0x10000, kind="user", pid=100)
        self.assertIsNone(self.resolver.resolve(missing, 0x1000))
        broken_path = self.tmp_path / "broken.dll"
        broken_path.write_bytes(b"MZ not really a pe")
        broken = Module(name="broken.dll", path=str(broken_path), base=NTDLL_BASE, size=0x10000, kind="user", pid=100)
        self.assertIsNone(self.resolver.resolve(broken, 0x1000))
        empty = Module(name="empty.dll", path="", base=NTDLL_BASE, size=0x10000, kind="user", pid=100)
        self.assertIsNone(self.resolver.resolve(empty, 0x1000))

    def test_cache_reads_file_once(self):
        module = Module(name="ntdll.dll", path=str(self.ntdll_path), base=NTDLL_BASE, size=0x10000, kind="user", pid=100)
        self.assertEqual(self.resolver.resolve(module, 0x1000), "Alpha")
        self.ntdll_path.unlink()
        self.assertEqual(self.resolver.resolve(module, 0x1000), "Alpha")


class SymbolizerTests(FixtureMixin, unittest.TestCase):
    def setUp(self):
        self.make_fixtures()

    def test_symbol_for(self):
        symbolizer = Symbolizer(self.table, syscalls={0x55: "NtCreateFile"})
        self.assertEqual(symbolizer.symbol_for(NTDLL_BASE + 0x1000, pid=100), "ntdll.dll!Alpha")
        self.assertEqual(symbolizer.symbol_for(NTDLL_BASE + 0x1014, pid=100), "ntdll.dll!NtThing+0x4")
        self.assertEqual(symbolizer.symbol_for(NTDLL_BASE + 0x1040, pid=100), "ntdll.dll!Beta")
        self.assertEqual(symbolizer.symbol_for(APP_BASE + 0x1000, pid=100), "app.exe!Entry")
        self.assertEqual(symbolizer.symbol_for(APP_BASE + 0x1008, pid=100), "app.exe!Entry+0x8")
        self.assertEqual(symbolizer.symbol_for(APP_BASE + 0x10, pid=100), "app.exe+0x10")
        self.assertEqual(symbolizer.symbol_for(0x1234, pid=100), None)

    def test_annotate_all_event_kinds(self):
        symbolizer = Symbolizer(self.table, syscalls={0x55: "NtCreateFile"})
        events = sample_events()
        originals = [json.loads(json.dumps(e)) for e in events]
        annotated = [symbolizer.annotate(e, pid=100) for e in events]
        self.assertEqual(events, originals)  # input events are not mutated

        self.assertEqual(annotated[0], events[0])  # hello untouched
        self.assertEqual(annotated[1]["pc_symbol"], "ntdll.dll!NtThing+0x4")
        self.assertEqual(annotated[1]["syscall_name"], "NtCreateFile")
        self.assertNotIn("target_symbol", annotated[1])
        self.assertEqual(annotated[2]["pc_symbol"], "ntdll.dll!NtThing+0x8")
        self.assertEqual(annotated[2]["syscall_name"], "NtCreateFile")
        self.assertEqual(annotated[3]["pc_symbol"], "app.exe!Helper+0x5")
        self.assertEqual(annotated[3]["target_symbol"], "ntdll.dll!Alpha")
        self.assertEqual(annotated[4]["pc_symbol"], "app.exe!Third")
        self.assertNotIn("target_symbol", annotated[4])  # target null
        self.assertEqual(annotated[5]["pc_symbol"], "ntdll.dll!NtThing+0x14")
        self.assertEqual(annotated[5]["target_symbol"], "app.exe!Helper+0x5")
        self.assertEqual(annotated[6]["pc_symbol"], "app.exe!Third+0x4")
        self.assertNotIn("target_symbol", annotated[6])  # unmapped target
        self.assertEqual(annotated[7], events[7])  # summary untouched

    def test_annotate_without_symbols_leaves_event_untouched(self):
        symbolizer = Symbolizer(ModuleTable([]), syscalls={})
        event = {"v": 1, "ev": "syscall", "vcpu": 0, "pc": "0x1000", "num": 7, "args": ["0x1"], "seq": 1}
        self.assertEqual(symbolizer.annotate(event), event)
        self.assertEqual(
            symbolizer.annotate({"v": 1, "ev": "call", "vcpu": 0, "pc": "0x1", "kind": "direct", "target": None, "seq": 2}),
            {"v": 1, "ev": "call", "vcpu": 0, "pc": "0x1", "kind": "direct", "target": None, "seq": 2},
        )

    def test_sysret_with_unmatched_number_has_no_syscall_name(self):
        symbolizer = Symbolizer(self.table, syscalls={0x55: "NtCreateFile"})
        out = symbolizer.annotate(
            {"v": 1, "ev": "sysret", "vcpu": 0, "pc": "0x%x" % (NTDLL_BASE + 0x1000), "num": -1, "ret": 0, "seq": 1},
            pid=100,
        )
        self.assertNotIn("syscall_name", out)
        self.assertEqual(out["pc_symbol"], "ntdll.dll!Alpha")

    def test_custom_resolvers_and_failure_isolation(self):
        calls = []

        def broken(module, offset):
            calls.append("broken")
            raise RuntimeError("resolver exploded")

        def second(module, offset):
            calls.append("second")
            return "second!sym+0x%x" % offset

        symbolizer = Symbolizer(self.table, resolvers=[broken, second])
        self.assertEqual(symbolizer.symbol_for(NTDLL_BASE + 0x1000, pid=100), "ntdll.dll!second!sym+0x1000")
        self.assertEqual(calls, ["broken", "second"])

        deep = Symbolizer(self.table, resolvers=[])
        self.assertEqual(deep.symbol_for(NTDLL_BASE + 0x1000, pid=100), "ntdll.dll+0x1000")

    def test_pid_specific_module_selection(self):
        table = ModuleTable(
            [
                Module(name="one.dll", path="", base=0x100000, size=0x1000, kind="user", pid=1),
                Module(name="two.dll", path="", base=0x100000, size=0x1000, kind="user", pid=2),
                Module(name="driver.sys", path="", base=0x200000, size=0x1000, kind="kernel"),
            ]
        )
        symbolizer = Symbolizer(table, resolvers=[])
        event = {"v": 1, "ev": "call", "vcpu": 0, "pc": "0x100010", "kind": "direct", "target": "0x200020", "seq": 1}
        out_one = symbolizer.annotate(event, pid=1)
        self.assertEqual(out_one["pc_symbol"], "one.dll+0x10")
        self.assertEqual(out_one["target_symbol"], "driver.sys+0x20")
        out_two = symbolizer.annotate(event, pid=2)
        self.assertEqual(out_two["pc_symbol"], "two.dll+0x10")

    def test_symbolize_iterator(self):
        symbolizer = Symbolizer(self.table, resolvers=[])
        out = list(symbolizer.symbolize(sample_events(), pid=100))
        self.assertEqual(len(out), len(sample_events()))
        self.assertEqual(out[1]["pc_symbol"], "ntdll.dll+0x1014")

    def test_format_symbol(self):
        module = Module(name="x.dll", path="", base=0, size=1, kind="user", pid=1)
        self.assertEqual(format_symbol(module, 0x20, None), "x.dll+0x20")
        self.assertEqual(format_symbol(module, 0x20, "Func+0x4"), "x.dll!Func+0x4")


class SyscallTableMergeTests(FixtureMixin, unittest.TestCase):
    def test_load_syscall_tables_first_file_wins(self):
        self.make_fixtures()
        other = self.tmp_path / "win32u.dll"
        other.write_bytes(
            build_pe(
                {
                    "NtUserGetThreadState": syscall_stub(0x1000),
                    "NtThing": syscall_stub(0x55),  # collides with ntdll's id 0x55
                }
            )
        )
        merged = load_syscall_tables([self.ntdll_path, other])
        self.assertEqual(merged[0x55], "NtThing")
        self.assertEqual(merged[0x1000], "NtUserGetThreadState")
        merged_reverse = load_syscall_tables([other, self.ntdll_path])
        self.assertEqual(merged_reverse[0x55], "NtThing")
        self.assertEqual(len(load_syscall_tables([])), 0)


@unittest.skipUnless(
    sys.platform == "win32" and struct.calcsize("P") == 8,
    "dbghelp integration test needs 64-bit Windows",
)
class DbgHelpIntegrationTests(unittest.TestCase):
    def test_resolves_host_ntdll_exports(self):
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        ntdll = Path(system_root) / "System32" / "ntdll.dll"
        if not ntdll.is_file():
            self.skipTest("ntdll.dll not found")
        resolver = DbgHelpResolver("")
        self.addCleanup(resolver.close)
        self.assertTrue(resolver.available, resolver.error)
        module = Module(name="ntdll.dll", path=str(ntdll), base=0x7FFB00000000, size=0x200000, kind="user", pid=1)
        from qemu_wintrace.pe import parse_pe_file

        _, info = parse_pe_file(ntdll)
        name = resolver.resolve(module, info.exports["NtClose"])
        self.assertIsNotNone(name)
        self.assertIn("Close", name)
        self.assertIsNotNone(resolver.resolve(module, info.exports["NtClose"] + 0x4))


if __name__ == "__main__":
    unittest.main()
