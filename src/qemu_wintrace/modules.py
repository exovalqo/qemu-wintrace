"""Guest module snapshots and address-to-module resolution.

A module snapshot is a JSON Lines file produced inside the guest (see
``guest/collect-modules.ps1``).  Each line describes one loaded user-mode
module (with its owning PID) or one kernel driver (``pid`` is null).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .trace import hexaddr, parse_addr


class ModuleFormatError(ValueError):
    """Raised when a module snapshot line is malformed."""


@dataclass(frozen=True)
class Module:
    name: str
    path: str
    base: int
    size: int
    kind: str  # "user" or "kernel"
    pid: Optional[int] = None
    image: Optional[str] = None

    @property
    def end(self) -> int:
        return self.base + self.size


def parse_module(obj: Any, where: str = "module") -> Module:
    if not isinstance(obj, dict):
        raise ModuleFormatError("%s: expected a JSON object" % where)
    name = obj.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ModuleFormatError("%s: 'name' must be a non-empty string" % where)
    kind = obj.get("kind", "user")
    if kind not in ("user", "kernel"):
        raise ModuleFormatError("%s: 'kind' must be 'user' or 'kernel'" % where)
    try:
        base = parse_addr(obj.get("base"))
    except ValueError as exc:
        raise ModuleFormatError("%s: invalid 'base': %s" % (where, exc)) from exc
    size = obj.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise ModuleFormatError("%s: 'size' must be a positive integer" % where)
    pid = obj.get("pid")
    if kind == "kernel":
        pid = None
    elif pid is not None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
            raise ModuleFormatError("%s: 'pid' must be a non-negative integer or null" % where)
    path = obj.get("path")
    if path is None:
        path = ""
    if not isinstance(path, str):
        raise ModuleFormatError("%s: 'path' must be a string" % where)
    image = obj.get("image")
    if image is not None and not isinstance(image, str):
        raise ModuleFormatError("%s: 'image' must be a string or null" % where)
    return Module(
        name=name.strip(),
        path=path,
        base=base,
        size=size,
        kind=kind,
        pid=pid,
        image=image or None,
    )


def load_modules_jsonl(path: Path) -> List[Module]:
    modules: List[Module] = []
    module_path = Path(path)
    try:
        handle = module_path.open("r", encoding="utf-8-sig")
    except OSError as exc:
        raise ModuleFormatError("cannot read %s: %s" % (module_path, exc)) from exc
    with handle:
        for line_no, raw in enumerate(handle, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ModuleFormatError(
                    "%s:%d: invalid JSON: %s" % (module_path, line_no, exc.msg)
                ) from exc
            modules.append(parse_module(obj, "%s:%d" % (module_path, line_no)))
    return modules


def write_modules_jsonl(path: Path, modules: Iterable[Module]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        for module in modules:
            obj: Dict[str, Any] = {
                "pid": module.pid,
                "name": module.name,
                "path": module.path,
                "base": hexaddr(module.base),
                "size": module.size,
                "kind": module.kind,
            }
            if module.image:
                obj["image"] = module.image
            handle.write(json.dumps(obj, separators=(",", ":")) + "\n")


class ModuleTable:
    """Address-space index over a list of :class:`Module` entries."""

    def __init__(self, modules: Iterable[Module]) -> None:
        self._modules: List[Module] = sorted(
            modules, key=lambda m: (m.base, 0 if m.kind == "kernel" else 1, m.pid or 0, m.name)
        )

    def __len__(self) -> int:
        return len(self._modules)

    @property
    def modules(self) -> List[Module]:
        return list(self._modules)

    @classmethod
    def from_jsonl(cls, path: Path) -> "ModuleTable":
        return cls(load_modules_jsonl(path))

    def candidates(self, addr: int) -> List[Module]:
        """Return every module whose range contains *addr* (lowest base first)."""

        # Snapshots contain hundreds of modules at most; a linear scan is
        # simpler and more robust against overlapping ranges than bisecting.
        return [
            module
            for module in self._modules
            if module.base <= addr < module.end
        ]

    def resolve(
        self, addr: int, pid: Optional[int] = None
    ) -> Optional[Tuple[Module, int]]:
        """Resolve *addr* to ``(module, offset)``.

        When *pid* is given, modules owned by that process are preferred,
        followed by kernel drivers (global) and finally any other module.
        """

        found = self.candidates(addr)
        if not found:
            return None
        chosen: Optional[Module] = None
        if pid is not None:
            for module in found:
                if module.kind == "user" and module.pid == pid:
                    chosen = module
                    break
        if chosen is None:
            for module in found:
                if module.kind == "kernel":
                    chosen = module
                    break
        if chosen is None:
            chosen = found[0]
        return chosen, addr - chosen.base
