import json
import tempfile
import unittest
from pathlib import Path

from qemu_wintrace.modules import (
    Module,
    ModuleFormatError,
    ModuleTable,
    load_modules_jsonl,
    parse_module,
    write_modules_jsonl,
)


def make_module(**overrides):
    base = {
        "pid": 1234,
        "name": "ntdll.dll",
        "path": r"C:\Windows\System32\ntdll.dll",
        "base": "0x7ffb12340000",
        "size": 0x200000,
        "kind": "user",
    }
    base.update(overrides)
    return base


class ParseModuleTests(unittest.TestCase):
    def test_valid_user_module(self):
        module = parse_module(make_module())
        self.assertEqual(module.name, "ntdll.dll")
        self.assertEqual(module.base, 0x7FFB12340000)
        self.assertEqual(module.size, 0x200000)
        self.assertEqual(module.pid, 1234)
        self.assertEqual(module.kind, "user")
        self.assertEqual(module.end, 0x7FFB12340000 + 0x200000)
        self.assertIsNone(module.image)

    def test_accepts_integer_and_decimal_string_base(self):
        self.assertEqual(parse_module(make_module(base=4096)).base, 4096)
        self.assertEqual(parse_module(make_module(base="4096")).base, 4096)
        self.assertEqual(parse_module(make_module(base="0x1000")).base, 4096)

    def test_kernel_module_forces_null_pid(self):
        module = parse_module(make_module(pid=4, kind="kernel", name="ntoskrnl.exe"))
        self.assertIsNone(module.pid)
        self.assertEqual(module.kind, "kernel")
        module = parse_module(make_module(pid=None, kind="kernel"))
        self.assertIsNone(module.pid)

    def test_user_module_may_have_null_pid_but_negative_is_rejected(self):
        self.assertIsNone(parse_module(make_module(pid=None)).pid)
        with self.assertRaises(ModuleFormatError):
            parse_module(make_module(pid=-1))
        with self.assertRaises(ModuleFormatError):
            parse_module(make_module(pid=True))

    def test_default_kind_and_optional_image(self):
        raw = make_module()
        del raw["kind"]
        self.assertEqual(parse_module(raw).kind, "user")
        module = parse_module(make_module(image=r"C:\images\ntdll.dll"))
        self.assertEqual(module.image, r"C:\images\ntdll.dll")
        self.assertEqual(parse_module(make_module(path=None)).path, "")

    def test_invalid_modules(self):
        bad_cases = [
            "not a dict",
            make_module(name=""),
            make_module(name="   "),
            make_module(name=5),
            make_module(kind="driver"),
            make_module(base="zzz"),
            make_module(base=-1),
            make_module(base=None),
            make_module(size=0),
            make_module(size=-4),
            make_module(size="0x1000"),
            make_module(size=True),
            make_module(path=7),
            make_module(image=7),
        ]
        for index, raw in enumerate(bad_cases):
            with self.assertRaises(ModuleFormatError, msg="case %d: %r" % (index, raw)):
                parse_module(raw)


class ModulesJsonlTests(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "modules.jsonl"
            modules = [
                Module(name="ntdll.dll", path=r"C:\Windows\System32\ntdll.dll", base=0x7FFB12340000, size=0x200000, kind="user", pid=100),
                Module(name="ntoskrnl.exe", path=r"C:\Windows\System32\ntoskrnl.exe", base=0xFFFFF80000000000, size=0x1000000, kind="kernel", pid=None, image=r"C:\images\ntoskrnl.exe"),
            ]
            write_modules_jsonl(path, modules)
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            first = json.loads(lines[0])
            self.assertEqual(first["base"], "0x7ffb12340000")
            self.assertNotIn("image", first)
            second = json.loads(lines[1])
            self.assertEqual(second["base"], "0xfffff80000000000")
            self.assertIsNone(second["pid"])
            self.assertEqual(second["kind"], "kernel")
            self.assertEqual(second["image"], r"C:\images\ntoskrnl.exe")
            loaded = load_modules_jsonl(path)
            self.assertEqual(loaded, modules)

    def test_loader_accepts_bom_and_blank_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "modules.jsonl"
            text = "\n" + json.dumps(make_module()) + "\n\n" + json.dumps(make_module(pid=1, kind="kernel")) + "\n"
            path.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
            modules = load_modules_jsonl(path)
            self.assertEqual(len(modules), 2)

    def test_loader_reports_line_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "modules.jsonl"
            path.write_text(json.dumps(make_module()) + "\n{broken\n", encoding="utf-8")
            with self.assertRaises(ModuleFormatError) as ctx:
                load_modules_jsonl(path)
            self.assertIn(":2:", str(ctx.exception))
            path.write_text(json.dumps(make_module()) + "\n" + json.dumps({"pid": 1}) + "\n", encoding="utf-8")
            with self.assertRaises(ModuleFormatError) as ctx:
                load_modules_jsonl(path)
            self.assertIn(":2:", str(ctx.exception))
            self.assertIn("name", str(ctx.exception))

    def test_loader_missing_file(self):
        with self.assertRaises(ModuleFormatError):
            load_modules_jsonl(Path(tempfile.gettempdir()) / "wt-missing-modules.jsonl")


class ModuleTableTests(unittest.TestCase):
    def setUp(self):
        self.table = ModuleTable(
            [
                Module(name="app.exe", path="", base=0x140000000, size=0x10000, kind="user", pid=1),
                Module(name="ntdll.dll", path="", base=0x7FFB00000000, size=0x200000, kind="user", pid=1),
                Module(name="shared.dll", path="", base=0x7FFB00000000, size=0x200000, kind="user", pid=2),
                Module(name="ntoskrnl.exe", path="", base=0xFFFFF80000000000, size=0x1000000, kind="kernel"),
                Module(name="empty.dll", path="", base=0x10000000, size=0x1000, kind="user", pid=2),
            ]
        )

    def test_resolve_prefers_pid_then_kernel(self):
        module, offset = self.table.resolve(0x7FFB00001234, pid=2)
        self.assertEqual(module.name, "shared.dll")
        self.assertEqual(offset, 0x1234)

        module, offset = self.table.resolve(0x7FFB00001234, pid=1)
        self.assertEqual(module.name, "ntdll.dll")
        self.assertEqual(offset, 0x1234)

        module, offset = self.table.resolve(0xFFFFF80000100000, pid=1)
        self.assertEqual(module.name, "ntoskrnl.exe")
        self.assertEqual(offset, 0x100000)

    def test_resolve_falls_back_to_first_candidate(self):
        module, offset = self.table.resolve(0x7FFB00000010, pid=999)
        self.assertEqual(module.name, "ntdll.dll")
        self.assertEqual(offset, 0x10)

        module, offset = self.table.resolve(0x7FFB00000010, pid=None)
        self.assertEqual(module.name, "ntdll.dll")

    def test_resolve_outside_and_boundaries(self):
        self.assertIsNone(self.table.resolve(0x140000000 + 0x10000, pid=1))
        self.assertIsNone(self.table.resolve(0, pid=None))
        self.assertEqual(self.table.resolve(0x140000000, pid=1)[0].name, "app.exe")
        self.assertEqual(self.table.resolve(0x140000000 + 0xFFFF, pid=1)[1], 0xFFFF)

    def test_candidates_and_module_listing(self):
        self.assertEqual(self.table.candidates(0), [])
        names = [m.name for m in self.table.candidates(0x7FFB00000010)]
        self.assertEqual(names, ["ntdll.dll", "shared.dll"])
        self.assertEqual(len(self.table), 5)
        bases = [m.base for m in self.table.modules]
        self.assertEqual(bases, sorted(bases))

    def test_from_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "modules.jsonl"
            write_modules_jsonl(
                path,
                [Module(name="a.exe", path="", base=0x1000, size=0x500, kind="user", pid=1)],
            )
            table = ModuleTable.from_jsonl(path)
            self.assertEqual(table.resolve(0x1100, pid=1)[0].name, "a.exe")


if __name__ == "__main__":
    unittest.main()
