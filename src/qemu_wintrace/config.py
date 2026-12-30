"""Configuration loading and validation for qemu-wintrace.

The on-disk format is JSON so the command line works with the Python 3.9
standard library and has no third-party dependencies.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

DEFAULT_CONFIG_NAME = "config.json"
DEFAULT_QEMU_BINARY = "qemu-system-x86_64.exe"
DEFAULT_PLUGIN_PATH = "plugin/qemu_wintrace.dll"

DISK_FORMATS = ("qcow2", "raw", "qcow", "vmdk", "vhdx", "vdi")
DISK_INTERFACES = ("ide",)
DISPLAY_MODES = ("none", "sdl")
VGA_MODES = ("std", "virtio", "qxl", "none")
HOSTFWD_RE = re.compile(r"^(tcp|udp):[^,\s]+$")
VM_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

# Options that the tracer owns. Allowing them in extra_args could silently
# disable the trace log or switch away from TCG.
RESERVED_QEMU_OPTIONS = frozenset({"-accel", "-plugin", "-d", "-D", "-qmp"})


class ConfigError(ValueError):
    """Raised when a configuration file is missing or invalid."""


@dataclass(frozen=True)
class QemuConfig:
    binary: str
    plugin: Path
    extra_args: Tuple[str, ...] = ()


@dataclass(frozen=True)
class VmConfig:
    name: str
    disk: Path
    disk_format: str = "qcow2"
    disk_interface: str = "ide"
    memory_mb: int = 4096
    cpus: int = 1
    machine: str = "q35"
    cpu: str = "max"
    display: str = "none"
    vga: str = "std"
    network: bool = True
    hostfwd: Tuple[str, ...] = ()
    snapshot: bool = True
    extra_args: Tuple[str, ...] = ()


@dataclass(frozen=True)
class TraceConfig:
    output_dir: Path
    syscalls: bool = True
    calls: bool = False
    stack_args: bool = True
    wait_timeout_s: float = 15.0
    run_seconds: float = 0.0


@dataclass(frozen=True)
class Config:
    qemu: QemuConfig
    vm: VmConfig
    trace: TraceConfig
    source: Optional[Path] = None


def _reject_constant(value: str) -> None:
    raise ConfigError("non-finite JSON number is not allowed: %s" % value)


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigError("%s must be a JSON object" % where)
    return value


def _section(data: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    if key not in data:
        return {}
    return _mapping(data[key], key)


def _str(
    section: Mapping[str, Any],
    key: str,
    where: str,
    default: Optional[str] = None,
) -> str:
    if key not in section:
        if default is None:
            raise ConfigError("%s.%s is required" % (where, key))
        value = default
    else:
        value = section[key]
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("%s.%s must be a non-empty string" % (where, key))
    if "\x00" in value or "\n" in value or "\r" in value:
        raise ConfigError("%s.%s must not contain control characters" % (where, key))
    return value


def _bool(section: Mapping[str, Any], key: str, where: str, default: bool) -> bool:
    value = section.get(key, default)
    if not isinstance(value, bool):
        raise ConfigError("%s.%s must be true or false" % (where, key))
    return value


def _int(
    section: Mapping[str, Any],
    key: str,
    where: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    value = section.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError("%s.%s must be an integer" % (where, key))
    if value < minimum or value > maximum:
        raise ConfigError(
            "%s.%s must be between %d and %d" % (where, key, minimum, maximum)
        )
    return value


def _float(
    section: Mapping[str, Any],
    key: str,
    where: str,
    default: float,
    *,
    minimum: float,
    exclusive: bool = False,
) -> float:
    value = section.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError("%s.%s must be a number" % (where, key))
    number = float(value)
    if number != number or number in (float("inf"), float("-inf")):
        raise ConfigError("%s.%s must be finite" % (where, key))
    if exclusive and number <= minimum:
        raise ConfigError("%s.%s must be greater than %s" % (where, key, minimum))
    if not exclusive and number < minimum:
        raise ConfigError("%s.%s must be at least %s" % (where, key, minimum))
    return number


def _str_list(section: Mapping[str, Any], key: str, where: str) -> Tuple[str, ...]:
    value = section.get(key, [])
    if not isinstance(value, list):
        raise ConfigError("%s.%s must be a list of strings" % (where, key))
    result: List[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            raise ConfigError("%s.%s[%d] must be a non-empty string" % (where, key, index))
        if "\x00" in item or "\n" in item or "\r" in item:
            raise ConfigError(
                "%s.%s[%d] must not contain control characters" % (where, key, index)
            )
        result.append(item)
    return tuple(result)


def _pathish(raw: str) -> bool:
    return (
        "/" in raw
        or "\\" in raw
        or raw.startswith(".")
        or bool(re.match(r"^[A-Za-z]:", raw))
    )


def _resolve_path(base_dir: Path, raw: str) -> Path:
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    return candidate.resolve(strict=False)


def validate_extra_args(args: Iterable[str], where: str) -> Tuple[str, ...]:
    result = tuple(args)
    for token in result:
        if not token:
            raise ConfigError("%s must not contain empty arguments" % where)
        if "\x00" in token or "\n" in token or "\r" in token:
            raise ConfigError("%s must not contain control characters" % where)
        option = token.split("=", 1)[0].lower()
        if option in RESERVED_QEMU_OPTIONS:
            raise ConfigError(
                "%s must not override tracer-owned option %s" % (where, option)
            )
    return result


def parse_config(data: Mapping[str, Any], base_dir: Path) -> Config:
    """Validate a decoded JSON object and resolve paths against *base_dir*."""

    base_dir = Path(base_dir).resolve(strict=False)
    root = _mapping(data, "config")
    qemu_raw = _section(root, "qemu")
    vm_raw = _section(root, "vm")
    trace_raw = _section(root, "trace")

    binary = _str(qemu_raw, "binary", "qemu", DEFAULT_QEMU_BINARY)
    if _pathish(binary):
        binary = str(_resolve_path(base_dir, binary))
    plugin = _resolve_path(
        base_dir, _str(qemu_raw, "plugin", "qemu", DEFAULT_PLUGIN_PATH)
    )
    qemu_extra = validate_extra_args(
        _str_list(qemu_raw, "extra_args", "qemu"), "qemu.extra_args"
    )

    name = _str(vm_raw, "name", "vm", "win-trace")
    if not VM_NAME_RE.match(name):
        raise ConfigError(
            "vm.name may contain only letters, digits, '.', '_' and '-'"
        )
    disk = _resolve_path(base_dir, _str(vm_raw, "disk", "vm"))
    disk_format = _str(vm_raw, "disk_format", "vm", "qcow2").lower()
    if disk_format not in DISK_FORMATS:
        raise ConfigError(
            "vm.disk_format must be one of: %s" % ", ".join(DISK_FORMATS)
        )
    disk_interface = _str(vm_raw, "disk_interface", "vm", "ide").lower()
    if disk_interface not in DISK_INTERFACES:
        raise ConfigError(
            "vm.disk_interface must be one of: %s" % ", ".join(DISK_INTERFACES)
        )
    memory_mb = _int(vm_raw, "memory_mb", "vm", 4096, 256, 1048576)
    cpus = _int(vm_raw, "cpus", "vm", 1, 1, 64)
    machine = _str(vm_raw, "machine", "vm", "q35")
    if not VM_NAME_RE.match(machine):
        raise ConfigError("vm.machine contains unsupported characters")
    cpu = _str(vm_raw, "cpu", "vm", "max")
    if "," in cpu:
        raise ConfigError("vm.cpu feature lists are not supported yet; use a model name")
    display = _str(vm_raw, "display", "vm", "none").lower()
    if display not in DISPLAY_MODES:
        raise ConfigError("vm.display must be one of: %s" % ", ".join(DISPLAY_MODES))
    vga = _str(vm_raw, "vga", "vm", "std").lower()
    if vga not in VGA_MODES:
        raise ConfigError("vm.vga must be one of: %s" % ", ".join(VGA_MODES))
    network = _bool(vm_raw, "network", "vm", True)
    hostfwd = _str_list(vm_raw, "hostfwd", "vm")
    for index, rule in enumerate(hostfwd):
        if not HOSTFWD_RE.match(rule):
            raise ConfigError(
                "vm.hostfwd[%d] must look like tcp:127.0.0.1:2222-:22" % index
            )
    snapshot = _bool(vm_raw, "snapshot", "vm", True)
    vm_extra = validate_extra_args(
        _str_list(vm_raw, "extra_args", "vm"), "vm.extra_args"
    )

    output_dir = _resolve_path(
        base_dir, _str(trace_raw, "output_dir", "trace", "traces")
    )
    syscalls = _bool(trace_raw, "syscalls", "trace", True)
    calls = _bool(trace_raw, "calls", "trace", False)
    if not syscalls and not calls:
        raise ConfigError(
            "trace.syscalls and trace.calls cannot both be false: nothing would be recorded"
        )
    stack_args = _bool(trace_raw, "stack_args", "trace", True)
    wait_timeout_s = _float(
        trace_raw, "wait_timeout_s", "trace", 15.0, minimum=0.0, exclusive=True
    )
    run_seconds = _float(
        trace_raw, "run_seconds", "trace", 0.0, minimum=0.0, exclusive=False
    )

    return Config(
        qemu=QemuConfig(binary=binary, plugin=plugin, extra_args=qemu_extra),
        vm=VmConfig(
            name=name,
            disk=disk,
            disk_format=disk_format,
            disk_interface=disk_interface,
            memory_mb=memory_mb,
            cpus=cpus,
            machine=machine,
            cpu=cpu,
            display=display,
            vga=vga,
            network=network,
            hostfwd=hostfwd,
            snapshot=snapshot,
            extra_args=vm_extra,
        ),
        trace=TraceConfig(
            output_dir=output_dir,
            syscalls=syscalls,
            calls=calls,
            stack_args=stack_args,
            wait_timeout_s=wait_timeout_s,
            run_seconds=run_seconds,
        ),
    )


def load_config(path: Path) -> Config:
    """Load and validate a JSON configuration file."""

    config_path = Path(path).expanduser().resolve(strict=False)
    try:
        raw_text = config_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ConfigError("cannot read %s: %s" % (config_path, exc)) from exc
    try:
        data = json.loads(raw_text, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ConfigError(
            "invalid JSON in %s at line %d column %d: %s"
            % (config_path, exc.lineno, exc.colno, exc.msg)
        ) from exc
    config = parse_config(data, config_path.parent)
    return Config(
        qemu=config.qemu,
        vm=config.vm,
        trace=config.trace,
        source=config_path,
    )


def default_config_dict() -> Dict[str, Any]:
    """Return the documented starter configuration."""

    return {
        "qemu": {
            "binary": DEFAULT_QEMU_BINARY,
            "plugin": DEFAULT_PLUGIN_PATH,
            "extra_args": [],
        },
        "vm": {
            "name": "win-trace",
            "disk": "images/windows.qcow2",
            "disk_format": "qcow2",
            "disk_interface": "ide",
            "memory_mb": 4096,
            "cpus": 1,
            "machine": "q35",
            "cpu": "max",
            "display": "none",
            "vga": "std",
            "network": True,
            "hostfwd": [],
            "snapshot": True,
            "extra_args": [],
        },
        "trace": {
            "output_dir": "traces",
            "syscalls": True,
            "calls": False,
            "stack_args": True,
            "wait_timeout_s": 15.0,
            "run_seconds": 0.0,
        },
    }


def write_example_config(path: Path, *, force: bool = False) -> Path:
    """Write the starter configuration; refuse to overwrite unless *force*."""

    target = Path(path).expanduser().resolve(strict=False)
    if target.exists() and not force:
        raise ConfigError("%s already exists (use --force to overwrite)" % target)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(default_config_dict(), indent=2) + "\n", encoding="utf-8"
    )
    return target
