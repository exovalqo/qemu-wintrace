"""Minimal PE/PE32+ parser: exports and Windows syscall-stub discovery.

Only the parts needed for offline symbol and syscall-name resolution are
implemented, in pure Python, with bounds checks on every table access.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B
_EXPORT_DIR_INDEX = 0
_MAX_EXPORT_ENTRIES = 2_000_000
_MAX_STUB_SCAN = 32


class PeFormatError(ValueError):
    """Raised when a file is not a supported PE image or is malformed."""


@dataclass(frozen=True)
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int


@dataclass(frozen=True)
class PeInfo:
    image_base: int
    is_pe32_plus: bool
    sections: Tuple[Section, ...]
    exports: Dict[str, int]  # export name -> RVA of the exported code/data
    export_dir_rva: int
    export_dir_size: int


def _u16(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 2 > len(data):
        raise PeFormatError("truncated PE while reading %s" % what)
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 4 > len(data):
        raise PeFormatError("truncated PE while reading %s" % what)
    return struct.unpack_from("<I", data, off)[0]


def _u64(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 8 > len(data):
        raise PeFormatError("truncated PE while reading %s" % what)
    return struct.unpack_from("<Q", data, off)[0]


def _rva_to_offset(
    rva: int, sections: Tuple[Section, ...], size_of_headers: int, what: str
) -> int:
    if rva < 0:
        raise PeFormatError("%s has a negative RVA" % what)
    if rva < size_of_headers:
        return rva
    for section in sections:
        span = max(section.virtual_size, section.raw_size)
        if section.virtual_address <= rva < section.virtual_address + span:
            delta = rva - section.virtual_address
            if delta >= section.raw_size:
                raise PeFormatError(
                    "%s RVA 0x%x is not backed by file data" % (what, rva)
                )
            return section.raw_pointer + delta
    raise PeFormatError("%s RVA 0x%x is outside all sections" % (what, rva))


def _read_cstr(data: bytes, off: int, limit: int = 4096) -> str:
    if off < 0 or off >= len(data):
        raise PeFormatError("string RVA is out of range")
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        raise PeFormatError("unterminated string in export table")
    raw = data[off:end]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PeFormatError("non-ASCII export name") from exc


def parse_pe(data: bytes) -> PeInfo:
    """Parse headers, sections and the export directory of a PE image."""

    data = bytes(data)
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PeFormatError("missing MZ header")
    pe_off = _u32(data, 0x3C, "e_lfanew")
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise PeFormatError("missing PE signature")
    coff = pe_off + 4
    number_of_sections = _u16(data, coff + 2, "NumberOfSections")
    size_of_optional_header = _u16(data, coff + 16, "SizeOfOptionalHeader")
    opt = coff + 20
    if size_of_optional_header < 96 or opt + size_of_optional_header > len(data):
        raise PeFormatError("optional header is missing or truncated")
    magic = _u16(data, opt, "optional header magic")
    if magic == PE32_MAGIC:
        is_pe32_plus = False
        image_base = _u32(data, opt + 28, "ImageBase")
        num_dirs_off = opt + 92
        dirs_off = opt + 96
    elif magic == PE32_PLUS_MAGIC:
        is_pe32_plus = True
        image_base = _u64(data, opt + 24, "ImageBase")
        num_dirs_off = opt + 108
        dirs_off = opt + 112
    else:
        raise PeFormatError("unsupported optional header magic 0x%x" % magic)
    size_of_headers = _u32(data, opt + 60, "SizeOfHeaders")
    num_dirs = _u32(data, num_dirs_off, "NumberOfRvaAndSizes")

    section_table = opt + size_of_optional_header
    if number_of_sections > 0x2000:
        raise PeFormatError("unreasonable section count %d" % number_of_sections)
    if section_table + number_of_sections * 40 > len(data):
        raise PeFormatError("section table is truncated")
    sections: List[Section] = []
    for index in range(number_of_sections):
        base = section_table + index * 40
        raw_name = data[base : base + 8].split(b"\x00", 1)[0]
        sections.append(
            Section(
                name=raw_name.decode("ascii", errors="replace"),
                virtual_size=_u32(data, base + 8, "VirtualSize"),
                virtual_address=_u32(data, base + 12, "VirtualAddress"),
                raw_size=_u32(data, base + 16, "SizeOfRawData"),
                raw_pointer=_u32(data, base + 20, "PointerToRawData"),
            )
        )
    sections_tuple = tuple(sections)

    exports: Dict[str, int] = {}
    export_dir_rva = 0
    export_dir_size = 0
    if num_dirs > _EXPORT_DIR_INDEX and dirs_off + 8 <= opt + size_of_optional_header:
        export_dir_rva = _u32(data, dirs_off, "export directory RVA")
        export_dir_size = _u32(data, dirs_off + 4, "export directory size")

    if export_dir_rva and export_dir_size:
        exp_off = _rva_to_offset(
            export_dir_rva, sections_tuple, size_of_headers, "export directory"
        )
        if exp_off + 40 > len(data):
            raise PeFormatError("export directory is truncated")
        number_of_functions = _u32(data, exp_off + 20, "NumberOfFunctions")
        number_of_names = _u32(data, exp_off + 24, "NumberOfNames")
        addr_of_functions = _u32(data, exp_off + 28, "AddressOfFunctions")
        addr_of_names = _u32(data, exp_off + 32, "AddressOfNames")
        addr_of_ordinals = _u32(data, exp_off + 36, "AddressOfNameOrdinals")
        if (
            number_of_functions > _MAX_EXPORT_ENTRIES
            or number_of_names > _MAX_EXPORT_ENTRIES
        ):
            raise PeFormatError("unreasonable export table size")

        func_off = _rva_to_offset(
            addr_of_functions, sections_tuple, size_of_headers, "AddressOfFunctions"
        )
        names_off = _rva_to_offset(
            addr_of_names, sections_tuple, size_of_headers, "AddressOfNames"
        )
        ords_off = _rva_to_offset(
            addr_of_ordinals, sections_tuple, size_of_headers, "AddressOfNameOrdinals"
        )
        if func_off + number_of_functions * 4 > len(data):
            raise PeFormatError("export function table is truncated")
        if names_off + number_of_names * 4 > len(data):
            raise PeFormatError("export name table is truncated")
        if ords_off + number_of_names * 2 > len(data):
            raise PeFormatError("export ordinal table is truncated")

        export_end = export_dir_rva + export_dir_size
        for index in range(number_of_names):
            name_rva = _u32(data, names_off + index * 4, "export name RVA")
            name_off = _rva_to_offset(
                name_rva, sections_tuple, size_of_headers, "export name"
            )
            name = _read_cstr(data, name_off)
            ordinal = _u16(data, ords_off + index * 2, "export ordinal")
            if ordinal >= number_of_functions:
                raise PeFormatError("export ordinal %d is out of range" % ordinal)
            func_rva = _u32(data, func_off + ordinal * 4, "export function RVA")
            if export_dir_rva <= func_rva < export_end:
                # Forwarded export (string "DLL.Function"); not an address in
                # this image, so it is not useful for address resolution.
                continue
            if name:
                exports[name] = func_rva

    return PeInfo(
        image_base=image_base,
        is_pe32_plus=is_pe32_plus,
        sections=sections_tuple,
        exports=exports,
        export_dir_rva=export_dir_rva,
        export_dir_size=export_dir_size,
    )


def parse_pe_file(path: Path) -> Tuple[bytes, PeInfo]:
    data = Path(path).read_bytes()
    return data, parse_pe(data)


def _rva_to_offset_from_info(
    info: PeInfo, rva: int, size_of_headers: int, what: str
) -> int:
    return _rva_to_offset(rva, info.sections, size_of_headers, what)


def _size_of_headers(data: bytes, info: PeInfo) -> int:
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    opt = pe_off + 24
    return struct.unpack_from("<I", data, opt + 60)[0]


def _find_stub_id(code: bytes) -> Optional[int]:
    """Locate ``mov eax, imm32`` ... ``syscall`` in an x86/x64 syscall stub.

    Modern ntdll stubs look like::

        4c 8b d1              mov r10, rcx
        b8 <id32>             mov eax, service_number
        f6 04 25 08 03 fe 7f 01   test byte ptr [0x7ffe0308], 1
        75 03                 jne shared_syscall
        0f 05                 syscall
        c3                    ret
        cd 2e                 int 0x2e
        c3                    ret

    Older/simpler stubs omit the test/jne pair, and win32u.dll uses a
    similar idiom.  Search for a ``0f 05`` within the stub window and use
    the nearest preceding ``b8 imm32``.
    """

    limit = min(len(code), _MAX_STUB_SCAN)
    for index in range(5, limit - 1):
        if code[index] != 0x0F or code[index + 1] != 0x05:
            continue
        for back in range(index - 1, -1, -1):
            if code[back] == 0xB8 and back + 5 <= index:
                service = struct.unpack_from("<I", code, back + 1)[0]
                # The low byte of the immediate can itself be 0xb8, and
                # unrelated exports may contain "0f 05" in constants.  Real
                # service numbers are small (ntdll < 0x2000, win32u ~0x1xxx).
                if service <= 0xFFFF:
                    return service
    return None


def extract_syscall_table(data: bytes) -> Dict[int, str]:
    """Map service numbers to export names using syscall stubs.

    Works on ``ntdll.dll`` (Nt*/Zw* stubs) and user-mode syscall providers
    such as ``win32u.dll``.  The scan is heuristic: an export is treated as
    a syscall stub when its first bytes contain ``mov eax, imm32`` directly
    followed by ``syscall``.  Alias exports (for example ZwX and NtX sharing
    one stub) collapse to one canonical ``Nt*`` name.
    """

    data = bytes(data)
    info = parse_pe(data)
    size_of_headers = _size_of_headers(data, info)

    id_to_names: Dict[int, Set[str]] = {}
    for name, rva in info.exports.items():
        try:
            off = _rva_to_offset_from_info(info, rva, size_of_headers, "export stub")
        except PeFormatError:
            continue
        code = data[off : off + _MAX_STUB_SCAN]
        service = _find_stub_id(code)
        if service is None:
            continue
        id_to_names.setdefault(service, set()).add(name)

    result: Dict[int, str] = {}
    for service, names in id_to_names.items():
        # Prefer the native Nt* spelling over the Zw* alias.
        ordered = sorted(
            names,
            key=lambda n: (0 if n.startswith("Nt") else 1, len(n), n),
        )
        result[service] = ordered[0]
    return result


def syscall_table_from_file(path: Path) -> Dict[int, str]:
    return extract_syscall_table(Path(path).read_bytes())
