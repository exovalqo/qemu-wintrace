import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from qemu_wintrace.pe import (
    PeFormatError,
    extract_syscall_table,
    parse_pe,
    parse_pe_file,
    syscall_table_from_file,
)
from tests.pe_builder import (
    build_pe,
    ordinary_code,
    simple_syscall_stub,
    syscall_dll_exports,
    syscall_stub,
)


class ParsePeTests(unittest.TestCase):
    def test_pe32_plus_exports(self):
        image = build_pe(
            {
                "NtClose": syscall_stub(0x0F),
                "NtCreateFile": syscall_stub(0x55),
                "RtlAllocateHeap": ordinary_code(),
            },
            image_base=0x180000000,
            dll_name="ntdll.dll",
        )
        info = parse_pe(image)
        self.assertTrue(info.is_pe32_plus)
        self.assertEqual(info.image_base, 0x180000000)
        self.assertEqual(len(info.exports), 3)
        # Stubs are 0x22 bytes and code is aligned to 0x10 byte slots:
        # NtClose @ 0x1000, NtCreateFile @ 0x1030, RtlAllocateHeap @ 0x1060.
        self.assertEqual(info.exports["NtClose"], 0x1000)
        self.assertEqual(info.exports["NtCreateFile"], 0x1030)
        self.assertEqual(info.exports["RtlAllocateHeap"], 0x1060)
        self.assertLess(info.exports["NtClose"], info.exports["NtCreateFile"])
        self.assertEqual(info.sections[0].name, ".text")
        # The export directory starts right after the aligned code area.
        self.assertEqual(info.export_dir_rva, 0x1000 + 0x70)
        self.assertGreater(info.export_dir_size, 0)

    def test_pe32_image(self):
        image = build_pe(
            {"ExportA": ordinary_code()}, image_base=0x10000000, pe32_plus=False
        )
        info = parse_pe(image)
        self.assertFalse(info.is_pe32_plus)
        self.assertEqual(info.image_base, 0x10000000)
        self.assertEqual(list(info.exports), ["ExportA"])

    def test_alias_and_forwarded_exports(self):
        image = build_pe(
            {"NtThing": syscall_stub(0x5A)},
            alias_exports={"ZwThing": "NtThing"},
            forwarders={"Forwarded": "OTHER.Func"},
        )
        info = parse_pe(image)
        self.assertEqual(set(info.exports), {"NtThing", "ZwThing"})
        self.assertNotIn("Forwarded", info.exports)
        self.assertEqual(info.exports["NtThing"], info.exports["ZwThing"])

    def test_image_without_export_directory(self):
        image = build_pe({})
        info = parse_pe(image)
        self.assertEqual(info.exports, {})
        self.assertEqual(extract_syscall_table(image), {})

    def test_malformed_images_raise_pe_format_error(self):
        image = build_pe({"A": ordinary_code()})
        cases = [
            b"",
            b"MZ",
            b"not a pe file" * 10,
            b"MZ" + b"\x00" * 0x40,
            image[:0x50],
            image[:0x90],
        ]
        bad_magic = bytearray(image)
        opt = struct.unpack_from("<I", bad_magic, 0x3C)[0] + 24
        struct.pack_into("<H", bad_magic, opt, 0x999)
        cases.append(bytes(bad_magic))
        for index, data in enumerate(cases):
            with self.assertRaises(PeFormatError, msg="case %d" % index):
                parse_pe(data)

    def test_truncated_export_tables_raise(self):
        # Alpha @ 0x1000, Beta @ 0x1010, export directory @ 0x1020 (file
        # offset 0x220).  Cutting the file 0x30 bytes into the export area
        # leaves the directory intact but truncates the name table.
        image = build_pe({"Alpha": ordinary_code(), "Beta": ordinary_code()})
        truncated = image[: 0x220 + 0x30]
        with self.assertRaises(PeFormatError):
            parse_pe(truncated)

    def test_parse_pe_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.dll"
            image = build_pe({"A": ordinary_code()})
            path.write_bytes(image)
            data, info = parse_pe_file(path)
            self.assertEqual(data, image)
            self.assertIn("A", info.exports)


class SyscallTableTests(unittest.TestCase):
    def test_extracts_ids_and_prefers_nt_names(self):
        image = build_pe(syscall_dll_exports())
        table = extract_syscall_table(image)
        self.assertEqual(
            table,
            {0x0F: "NtClose", 0x55: "NtCreateFile", 0x18: "NtSimple"},
        )

    def test_win32u_style_high_ids(self):
        image = build_pe(
            {
                "NtUserGetThreadState": syscall_stub(0x1000),
                "NtUserPeekMessage": syscall_stub(0x1001),
                "NtUserGetKeyState": simple_syscall_stub(0x1003),
            }
        )
        table = extract_syscall_table(image)
        self.assertEqual(
            table,
            {0x1000: "NtUserGetThreadState", 0x1001: "NtUserPeekMessage", 0x1003: "NtUserGetKeyState"},
        )

    def test_non_stub_exports_are_ignored(self):
        image = build_pe(
            {
                "RtlAllocateHeap": ordinary_code(),
                "MovEax0F05": b"\xb8\x00\x00\x00\x00\x0f\x05\xc3",  # syscall 0 -> kept
                "EmbeddedSyscall": b"\x48\x83\xec\x28\x0f\x05\x48\x83\xc4\x28\xc3\xb8\x99\x00\x00\x00\x0f\x05",
                "Forwarded": ordinary_code(),
            },
            forwarders={"Forwarded": "OTHER.Func"},
        )
        table = extract_syscall_table(image)
        self.assertEqual(table.get(0), "MovEax0F05")
        # Ordinary functions and forwarded exports never become syscalls.
        self.assertNotIn("RtlAllocateHeap", table.values())
        self.assertNotIn("Forwarded", table.values())

    def test_syscall_table_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ntdll.dll"
            path.write_bytes(build_pe(syscall_dll_exports(), dll_name="ntdll.dll"))
            table = syscall_table_from_file(path)
            self.assertEqual(table[0x55], "NtCreateFile")


@unittest.skipUnless(sys.platform == "win32", "host ntdll.dll integration test")
class HostNtdllIntegrationTests(unittest.TestCase):
    def setUp(self):
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        self.ntdll = Path(system_root) / "System32" / "ntdll.dll"
        if not self.ntdll.is_file():
            self.skipTest("ntdll.dll not found")

    def test_host_ntdll_exports_and_syscalls(self):
        data, info = parse_pe_file(self.ntdll)
        self.assertTrue(info.is_pe32_plus)
        self.assertGreater(len(info.exports), 1000)
        for name in ("NtClose", "NtCreateFile", "NtAllocateVirtualMemory", "LdrLoadDll"):
            self.assertIn(name, info.exports)
        table = extract_syscall_table(data)
        by_name = {name: number for number, name in table.items()}
        self.assertGreater(len(table), 300)
        self.assertIn("NtClose", by_name)
        self.assertIn("NtCreateFile", by_name)
        self.assertNotIn("NtClose", [n for n in table.values() if n.startswith("Zw")])
        for number in table:
            self.assertLess(number, 0x10000)
        for alias, canonical in (("ZwClose", "NtClose"), ("ZwCreateFile", "NtCreateFile")):
            if alias in info.exports and canonical in info.exports:
                self.assertEqual(info.exports[alias], info.exports[canonical])


if __name__ == "__main__":
    unittest.main()
