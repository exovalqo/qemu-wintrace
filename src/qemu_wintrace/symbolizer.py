"""Offline annotation of trace events with module, export and PDB symbols.

Resolution strategy, best effort and in order:

1. ``module`` + offset from the guest module snapshot (``modules.jsonl``).
2. PE export names parsed in pure Python from the module image.
3. Optional full PDB symbols through the Windows ``dbghelp.dll`` (when
   ``--dbghelp`` is requested and the image/PDB is available on this host).

Nothing here needs a live guest or QEMU.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .modules import Module, ModuleTable
from .pe import PeFormatError, parse_pe_file, syscall_table_from_file
from .trace import Event, parse_addr

# A resolver receives the owning module and the offset inside it, and returns
# either a bare symbol such as "NtCreateFile+0x1c" or None.
Resolver = Callable[[Module, int], Optional[str]]


def format_symbol(module: Module, offset: int, symbol: Optional[str] = None) -> str:
    if symbol:
        return "%s!%s" % (module.name, symbol)
    return "%s+0x%x" % (module.name, offset)


class PeExportResolver:
    """Resolve addresses to the nearest preceding PE export."""

    def __init__(self) -> None:
        self._cache: Dict[str, Optional[Tuple[List[Tuple[int, str]], Dict[str, int]]]] = {}

    def _exports_for(self, path: str) -> Optional[Tuple[List[Tuple[int, str]], Dict[str, int]]]:
        if path in self._cache:
            return self._cache[path]
        loaded: Optional[Tuple[List[Tuple[int, str]], Dict[str, int]]] = None
        image = Path(path)
        if image.is_file():
            try:
                _, info = parse_pe_file(image)
            except (OSError, PeFormatError):
                info = None
            if info is not None:
                # Several names can share one RVA (NtClose and ZwClose, for
                # example). Keep one canonical name per address, preferring
                # the Nt* spelling.
                by_rva: Dict[int, str] = {}
                for name, rva in info.exports.items():
                    current = by_rva.get(rva)
                    if current is None:
                        by_rva[rva] = name
                        continue
                    rank_new = (0 if name.startswith("Nt") else 1, len(name), name)
                    rank_old = (0 if current.startswith("Nt") else 1, len(current), current)
                    if rank_new < rank_old:
                        by_rva[rva] = name
                pairs = sorted(by_rva.items())
                loaded = (pairs, info.exports)
        self._cache[path] = loaded
        return loaded

    def __call__(self, module: Module, offset: int) -> Optional[str]:
        return self.resolve(module, offset)

    def resolve(self, module: Module, offset: int) -> Optional[str]:
        path = module.image or module.path
        if not path:
            return None
        exported = self._exports_for(path)
        if not exported:
            return None
        pairs, _ = exported
        # Binary search for the last export RVA <= offset.
        lo, hi = 0, len(pairs) - 1
        best: Optional[Tuple[int, str]] = None
        while lo <= hi:
            mid = (lo + hi) // 2
            rva, name = pairs[mid]
            if rva <= offset:
                best = (rva, name)
                lo = mid + 1
            else:
                hi = mid - 1
        if best is None:
            return None
        rva, name = best
        delta = offset - rva
        if delta == 0:
            return name
        return "%s+0x%x" % (name, delta)


# ---------------------------------------------------------------------------
# DbgHelp (PDB) resolver
# ---------------------------------------------------------------------------

_DBGHELP_AVAILABLE = False
if sys.platform == "win32":  # pragma: no cover - exercised only on Windows
    try:
        from ctypes import wintypes

        class _SYMBOL_INFOW(ctypes.Structure):
            _fields_ = [
                ("SizeOfStruct", wintypes.DWORD),
                ("TypeIndex", wintypes.DWORD),
                ("Reserved", ctypes.c_uint64 * 2),
                ("Index", wintypes.DWORD),
                ("Size", wintypes.DWORD),
                ("ModBase", ctypes.c_uint64),
                ("Flags", wintypes.DWORD),
                ("Value", ctypes.c_uint64),
                ("Address", ctypes.c_uint64),
                ("Register", wintypes.DWORD),
                ("Scope", wintypes.DWORD),
                ("Tag", wintypes.DWORD),
                ("NameLen", wintypes.DWORD),
                ("MaxNameLen", wintypes.DWORD),
                ("Name", ctypes.c_wchar * 1),
            ]

        _dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
        _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _kernel32.GetCurrentProcess.restype = wintypes.HANDLE

        _dbghelp.SymSetOptions.argtypes = [wintypes.DWORD]
        _dbghelp.SymSetOptions.restype = wintypes.DWORD
        _dbghelp.SymInitializeW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.BOOL]
        _dbghelp.SymInitializeW.restype = wintypes.BOOL
        _dbghelp.SymLoadModuleExW.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.c_uint64,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        _dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
        _dbghelp.SymFromAddrW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(_SYMBOL_INFOW),
        ]
        _dbghelp.SymFromAddrW.restype = wintypes.BOOL
        _dbghelp.SymCleanup.argtypes = [wintypes.HANDLE]
        _dbghelp.SymCleanup.restype = wintypes.BOOL
        _DBGHELP_AVAILABLE = True
    except (OSError, AttributeError):  # pragma: no cover
        _DBGHELP_AVAILABLE = False


class DbgHelpResolver:
    """Resolve PDB symbols with the system ``dbghelp.dll``.

    This is deliberately opt-in: it needs 64-bit Python for 64-bit modules,
    access to the image files (``module.image`` or ``module.path``) and a
    symbol path that contains the matching PDBs.  Any failure degrades to
    ``None`` and lets the export resolver handle the address.
    """

    SYMOPT_UNDNAME = 0x00000002
    SYMOPT_DEFERRED_LOADS = 0x00000004
    SYMOPT_FAIL_CRITICAL_ERRORS = 0x00000200
    _MAX_NAME = 1024

    def __init__(self, symbol_path: str = "") -> None:
        self._lock = threading.Lock()
        self.available = False
        self.error: Optional[str] = None
        self._process = None
        self._loaded: Dict[Tuple[str, int], int] = {}
        if not _DBGHELP_AVAILABLE:
            self.error = "dbghelp.dll is only available on Windows"
            return
        try:
            _dbghelp.SymSetOptions(  # pragma: no cover - Windows only
                self.SYMOPT_UNDNAME
                | self.SYMOPT_DEFERRED_LOADS
                | self.SYMOPT_FAIL_CRITICAL_ERRORS
            )
            self._process = _kernel32.GetCurrentProcess()
            if not _dbghelp.SymInitializeW(
                self._process, symbol_path or None, False
            ):
                self.error = "SymInitializeW failed (winerror %d)" % ctypes.get_last_error()
                self._process = None
                return
            self.available = True
        except OSError as exc:  # pragma: no cover
            self.error = "cannot initialize dbghelp: %s" % exc
            self._process = None

    def close(self) -> None:
        with self._lock:
            if self._process is not None:
                try:
                    _dbghelp.SymCleanup(self._process)  # pragma: no cover
                except OSError:
                    pass
                self._process = None
                self.available = False

    def _image_path(self, module: Module) -> Optional[str]:
        for candidate in (module.image, module.path):
            if candidate and Path(candidate).is_file():
                return candidate
        return None

    def resolve(self, module: Module, offset: int) -> Optional[str]:
        if not self.available or self._process is None:
            return None
        image = self._image_path(module)
        if image is None:
            return None
        key = (os.path.normcase(image), module.base)
        address = module.base + offset
        with self._lock:
            if key not in self._loaded:
                base = int(
                    _dbghelp.SymLoadModuleExW(  # pragma: no cover - Windows only
                        self._process,
                        None,
                        image,
                        None,
                        module.base,
                        module.size,
                        None,
                        0,
                    )
                )
                self._loaded[key] = base
            if self._loaded[key] == 0:
                return None
            size = ctypes.sizeof(_SYMBOL_INFOW) + self._MAX_NAME * ctypes.sizeof(ctypes.c_wchar)
            buffer = ctypes.create_string_buffer(size)
            sym = ctypes.cast(buffer, ctypes.POINTER(_SYMBOL_INFOW))
            sym.contents.SizeOfStruct = ctypes.sizeof(_SYMBOL_INFOW)
            sym.contents.MaxNameLen = self._MAX_NAME
            displacement = ctypes.c_uint64(0)
            ok = _dbghelp.SymFromAddrW(
                self._process, address, ctypes.byref(displacement), sym
            )
            if not ok:
                return None
            # The Name field is declared as WCHAR[1] in the struct; read the
            # full NUL-terminated string from the oversized buffer instead of
            # through sym.contents.Name (which would yield one character).
            name = ctypes.wstring_at(
                ctypes.addressof(buffer) + _SYMBOL_INFOW.Name.offset,
                self._MAX_NAME,
            )
            name = name.split("\x00", 1)[0]
            if not name:
                return None
            return "%s+0x%x" % (name, displacement.value) if displacement.value else name


class Symbolizer:
    """Annotate trace events with module/export/PDB information."""

    def __init__(
        self,
        table: ModuleTable,
        *,
        syscalls: Optional[Dict[int, str]] = None,
        resolvers: Optional[Sequence[Resolver]] = None,
    ) -> None:
        self.table = table
        self.syscalls: Dict[int, str] = dict(syscalls or {})
        self.resolvers: List[Resolver] = list(resolvers) if resolvers is not None else [PeExportResolver()]

    def symbol_for(self, addr: int, pid: Optional[int] = None) -> Optional[str]:
        found = self.table.resolve(addr, pid)
        if found is None:
            return None
        module, offset = found
        symbol: Optional[str] = None
        for resolver in self.resolvers:
            try:
                symbol = resolver(module, offset)
            except Exception:  # A broken resolver must never abort symbolization.
                symbol = None
            if symbol:
                break
        return format_symbol(module, offset, symbol)

    def annotate(self, event: Event, pid: Optional[int] = None) -> Event:
        out: Event = dict(event)
        ev = event.get("ev")
        if ev in ("syscall", "sysret", "call", "ret") and event.get("pc") is not None:
            try:
                pc = parse_addr(event["pc"])
            except ValueError:
                pc = None
            if pc is not None:
                symbol = self.symbol_for(pc, pid)
                if symbol:
                    out["pc_symbol"] = symbol
        if ev in ("call", "ret"):
            target = event.get("target")
            if target is not None:
                try:
                    target_addr = parse_addr(target)
                except ValueError:
                    target_addr = None
                if target_addr is not None:
                    symbol = self.symbol_for(target_addr, pid)
                    if symbol:
                        out["target_symbol"] = symbol
        if ev in ("syscall", "sysret"):
            number = event.get("num")
            if isinstance(number, int) and not isinstance(number, bool):
                name = self.syscalls.get(number)
                if name:
                    out["syscall_name"] = name
        return out

    def symbolize(self, events: Iterable[Event], pid: Optional[int] = None) -> Iterable[Event]:
        for event in events:
            yield self.annotate(event, pid=pid)


def load_syscall_tables(paths: Sequence[Path]) -> Dict[int, str]:
    """Merge service-number tables extracted from syscall-provider DLLs.

    Earlier files win on collisions, so pass ``ntdll.dll`` first.
    """

    merged: Dict[int, str] = {}
    for path in paths:
        table = syscall_table_from_file(Path(path))
        for number, name in table.items():
            merged.setdefault(number, name)
    return merged
