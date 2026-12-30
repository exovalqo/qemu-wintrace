"""QEMU command-line construction and capability probing."""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from .config import Config, TraceConfig, validate_extra_args

_VERSION_RE = re.compile(r"QEMU emulator version\s+([^\s]+)")


class QemuError(RuntimeError):
    """Raised when QEMU is missing or cannot be probed."""


@dataclass(frozen=True)
class QemuProbe:
    binary: str
    version: Optional[str]
    plugin_supported: bool
    plugin_help: str


def _looks_like_path(value: str) -> bool:
    return (
        "/" in value
        or "\\" in value
        or value.startswith(".")
        or bool(re.match(r"^[A-Za-z]:", value))
    )


def resolve_qemu_binary(binary: str) -> Optional[str]:
    """Return an existing executable path for *binary*, or ``None``.

    A bare name such as ``qemu-system-x86_64.exe`` is searched on ``PATH``;
    anything containing a path separator is treated as a filesystem path.
    """

    if _looks_like_path(binary):
        path = Path(binary).expanduser()
        return str(path) if path.is_file() else None
    return shutil.which(binary)


def escape_qemu_option(value: str) -> str:
    """Escape a value embedded in a comma-separated QEMU option string."""

    return value.replace(",", ",,")


def plugin_option_string(
    plugin: str,
    *,
    syscalls: bool,
    calls: bool,
    stack_args: bool,
) -> str:
    """Build the argument to ``-plugin`` for the qemu-wintrace plugin."""

    return "%s,syscalls=%s,calls=%s,stack_args=%s" % (
        escape_qemu_option(str(plugin)),
        "on" if syscalls else "off",
        "on" if calls else "off",
        "on" if stack_args else "off",
    )


def build_qemu_argv(
    config: Config,
    *,
    log_path: Path,
    qmp_port: int,
    qmp_host: str = "127.0.0.1",
    trace: Optional[TraceConfig] = None,
    extra_args: Sequence[str] = (),
) -> List[str]:
    """Return the QEMU argument vector for a tracing session.

    The guest is always started paused (``-S``) so the session controller can
    connect QMP, optionally restore a snapshot, and only then let the vCPU
    run.  Forced TCG is required: TCG plugins do not work with WHPX/KVM.
    """

    trace_cfg = trace or config.trace
    vm = config.vm
    if not qmp_host or "," in qmp_host or ":" in qmp_host:
        raise ValueError("invalid QMP host: %r" % (qmp_host,))
    if qmp_port < 1 or qmp_port > 65535:
        raise ValueError("invalid QMP port: %r" % (qmp_port,))

    runtime_extra: Tuple[str, ...] = validate_extra_args(
        extra_args, "--qemu-arg"
    )

    argv: List[str] = [config.qemu.binary]
    argv.extend(config.qemu.extra_args)

    argv.extend(["-name", vm.name])
    argv.extend(["-machine", vm.machine])
    argv.extend(["-accel", "tcg"])
    argv.extend(["-cpu", vm.cpu])
    argv.extend(["-smp", str(vm.cpus)])
    argv.extend(["-m", str(vm.memory_mb)])

    drive = "file=%s,format=%s,if=%s" % (
        escape_qemu_option(str(vm.disk)),
        vm.disk_format,
        vm.disk_interface,
    )
    argv.extend(["-drive", drive])
    argv.extend(["-rtc", "base=localtime"])

    argv.extend(["-display", vm.display])
    argv.extend(["-vga", vm.vga])

    if vm.network:
        nic_parts = ["user", "model=e1000"]
        nic_parts.extend("hostfwd=%s" % rule for rule in vm.hostfwd)
        argv.extend(["-nic", ",".join(nic_parts)])
    else:
        argv.extend(["-nic", "none"])

    if vm.snapshot:
        argv.append("-snapshot")

    # Paused start, QMP endpoint bound to loopback only.
    argv.append("-S")
    argv.extend(
        [
            "-qmp",
            "tcp:%s:%d,server=on,wait=off" % (qmp_host, qmp_port),
        ]
    )

    # Plugin output is delivered through QEMU's "plugin" log mask.
    argv.extend(
        [
            "-plugin",
            plugin_option_string(
                str(config.qemu.plugin),
                syscalls=trace_cfg.syscalls,
                calls=trace_cfg.calls,
                stack_args=trace_cfg.stack_args,
            ),
        ]
    )
    argv.extend(["-d", "plugin", "-D", str(log_path)])

    argv.extend(vm.extra_args)
    argv.extend(runtime_extra)
    return argv


def probe_qemu(binary: str, timeout: float = 15.0) -> QemuProbe:
    """Query the QEMU version and whether TCG plugins are recognised."""

    resolved = resolve_qemu_binary(binary)
    if resolved is None:
        raise QemuError("QEMU executable not found: %s" % binary)

    version: Optional[str] = None
    try:
        result = subprocess.run(
            [resolved, "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise QemuError("cannot run %s: %s" % (resolved, exc)) from exc
    text = result.stdout.decode("utf-8", errors="replace")
    match = _VERSION_RE.search(text)
    if match:
        version = match.group(1)

    plugin_help = ""
    plugin_supported = False
    try:
        result = subprocess.run(
            [resolved, "-plugin", "help"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
        plugin_help = result.stdout.decode("utf-8", errors="replace")
        plugin_supported = (
            result.returncode == 0
            and "Plugin options" in plugin_help
            and "file=" in plugin_help
        )
    except (OSError, subprocess.SubprocessError) as exc:
        plugin_help = "failed to run -plugin help: %s" % exc

    return QemuProbe(
        binary=resolved,
        version=version,
        plugin_supported=plugin_supported,
        plugin_help=plugin_help.strip(),
    )
