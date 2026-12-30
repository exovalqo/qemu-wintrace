"""Build tiny synthetic PE images for unit tests (no Windows SDK needed)."""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B
SECTION_RVA = 0x1000
FILE_ALIGNMENT = 0x200


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def syscall_stub(service: int) -> bytes:
    """Modern ntdll-style stub.

    ``mov r10, rcx; mov eax, imm32; test byte ptr [0x7ffe0308], 1; jne +3;
    syscall; ret; int 0x2e; ret`` followed by a little padding.
    """

    return (
        b"\x4c\x8b\xd1"
        b"\xb8" + struct.pack("<I", service) +
        b"\xf6\x04\x25\x08\x03\xfe\x7f\x01"
        b"\x75\x03"
        b"\x0f\x05"
        b"\xc3"
        b"\xcd\x2e"
        b"\xc3"
        b"\x1f\x84\x00\x00\x00\x00\x00\x00\x00\x00"
    )


def simple_syscall_stub(service: int) -> bytes:
    return b"\xb8" + struct.pack("<I", service) + b"\x0f\x05\xc3"


def ordinary_code() -> bytes:
    return b"\x48\x89\x5c\x24\x08\x57\x48\x83\xec\x20\xb8\x01\x00\x00\x00\xc3"


def build_pe(
    exports: Dict[str, bytes],
    *,
    alias_exports: Optional[Dict[str, str]] = None,
    forwarders: Optional[Dict[str, str]] = None,
    image_base: int = 0x140000000,
    dll_name: str = "fixture.dll",
    pe32_plus: bool = True,
) -> bytes:
    """Return a minimal PE image with the requested export table.

    *exports* maps export names to the raw machine code placed at the export
    RVA.  *alias_exports* maps extra names to names in *exports* that share
    the same function RVA.  *forwarders* maps export names to forwarder
    strings such as ``"OTHER.Func"``; their function RVAs point inside the
    export directory, exactly like real forwarded exports.
    """

    alias_exports = dict(alias_exports or {})
    forwarders = dict(forwarders or {})

    # --- machine code and function RVAs ------------------------------------
    code = bytearray()
    func_rvas: Dict[str, int] = {}
    for name, machine_code in exports.items():
        while len(code) % 0x10:
            code.append(0xCC)
        func_rvas[name] = SECTION_RVA + len(code)
        code.extend(machine_code)

    # --- export directory layout (relative to its own RVA) ------------------
    names: List[str] = list(exports.keys()) + list(alias_exports.keys()) + list(forwarders.keys())
    count = len(names)
    exp_offset_in_section = _align(len(code), 0x10)
    exp_rva = SECTION_RVA + exp_offset_in_section

    dir_off = 0
    funcs_off = dir_off + 40
    names_off = funcs_off + 4 * count
    ords_off = names_off + 4 * count
    strings_off = ords_off + 2 * count

    strings = bytearray()
    string_rvas: Dict[str, int] = {}

    def add_string(text: str) -> int:
        key = "s:" + text
        if key in string_rvas:
            return string_rvas[key]
        rva = exp_rva + strings_off + len(strings)
        strings.extend(text.encode("ascii") + b"\x00")
        string_rvas[key] = rva
        return rva

    dll_name_rva = add_string(dll_name)
    name_rvas = {name: add_string(name) for name in names}
    forwarder_rvas = {name: add_string(target) for name, target in forwarders.items()}

    function_rvas: List[int] = []
    for name in names:
        if name in forwarders:
            function_rvas.append(forwarder_rvas[name])
        elif name in alias_exports:
            function_rvas.append(func_rvas[alias_exports[name]])
        else:
            function_rvas.append(func_rvas[name])

    export_area = bytearray()
    export_area.extend(
        struct.pack(
            "<IIHHIIIIIII",
            0,  # Characteristics
            0, 0, 0,  # TimeDateStamp, MajorVersion, MinorVersion
            dll_name_rva,
            1,  # Base
            count,  # NumberOfFunctions
            count,  # NumberOfNames
            exp_rva + funcs_off,
            exp_rva + names_off,
            exp_rva + ords_off,
        )
    )
    for rva in function_rvas:
        export_area.extend(struct.pack("<I", rva))
    for name in names:
        export_area.extend(struct.pack("<I", name_rvas[name]))
    for index in range(count):
        export_area.extend(struct.pack("<H", index))
    assert len(export_area) == strings_off
    export_area.extend(strings)
    export_size = len(export_area)

    section_data = bytearray(code)
    while len(section_data) < exp_offset_in_section:
        section_data.append(0)
    section_data.extend(export_area)
    raw_size = _align(len(section_data), FILE_ALIGNMENT)
    section_data.extend(b"\x00" * (raw_size - len(section_data)))
    virtual_size = len(section_data)

    # --- headers ------------------------------------------------------------
    size_of_headers = 0x200
    opt_size = 240 if pe32_plus else 224
    dos = bytearray(size_of_headers)
    dos[0:2] = b"MZ"
    pe_offset = 0x80
    struct.pack_into("<I", dos, 0x3C, pe_offset)
    cursor = pe_offset
    dos[cursor : cursor + 4] = b"PE\x00\x00"
    cursor += 4
    struct.pack_into(
        "<HHIIIHH",
        dos,
        cursor,
        0x8664 if pe32_plus else 0x14C,
        1,  # NumberOfSections
        0,
        0,
        0,
        opt_size,
        0x2022,
    )
    cursor += 20
    opt = cursor
    struct.pack_into("<H", dos, opt, PE32_PLUS_MAGIC if pe32_plus else PE32_MAGIC)
    if pe32_plus:
        struct.pack_into("<Q", dos, opt + 24, image_base)
        num_dirs_off = opt + 108
        dirs_off = opt + 112
    else:
        struct.pack_into("<I", dos, opt + 28, image_base)
        num_dirs_off = opt + 92
        dirs_off = opt + 96
    struct.pack_into("<I", dos, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", dos, opt + 36, FILE_ALIGNMENT)
    struct.pack_into("<I", dos, opt + 56, _align(SECTION_RVA + virtual_size, 0x1000))
    struct.pack_into("<I", dos, opt + 60, size_of_headers)
    struct.pack_into("<H", dos, opt + 68, 3)  # Subsystem: console
    struct.pack_into("<I", dos, num_dirs_off, 16)
    struct.pack_into("<II", dos, dirs_off, exp_rva, export_size)
    cursor = opt + opt_size
    struct.pack_into(
        "<8sIIIIIIHHI",
        dos,
        cursor,
        b".text\x00\x00\x00",
        virtual_size,
        SECTION_RVA,
        raw_size,
        size_of_headers,  # PointerToRawData
        0,
        0,
        0,
        0,
        0x60000020,
    )
    assert cursor + 40 <= size_of_headers
    return bytes(dos) + bytes(section_data)


def syscall_dll_exports() -> Dict[str, bytes]:
    """A small DLL mixing syscall stubs and ordinary exports."""

    return {
        "NtClose": syscall_stub(0x0F),
        "ZwClose": syscall_stub(0x0F),
        "NtCreateFile": syscall_stub(0x55),
        "NtSimple": simple_syscall_stub(0x18),
        "RtlAllocateHeap": ordinary_code(),
    }
