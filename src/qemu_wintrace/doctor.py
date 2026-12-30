"""Environment checks for ``qemu-wintrace doctor``."""

from __future__ import annotations

import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List

from .config import Config
from .qemu import QemuError, probe_qemu, resolve_qemu_binary


@dataclass
class Check:
    name: str
    status: str  # "ok", "warn" or "fail"
    detail: str


def _human_bytes(value: int) -> str:
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            return "%.1f %s" % (size, unit)
        size /= 1024.0
    return "%d B" % value


def run_checks(config: Config) -> List[Check]:
    checks: List[Check] = []

    # 1. QEMU binary and TCG plugin support.
    resolved = resolve_qemu_binary(config.qemu.binary)
    if resolved is None:
        checks.append(
            Check(
                "qemu",
                "fail",
                "QEMU not found: %s (install QEMU 9.x for Windows or set qemu.binary)"
                % config.qemu.binary,
            )
        )
    else:
        try:
            probe = probe_qemu(config.qemu.binary)
        except QemuError as exc:
            checks.append(Check("qemu", "fail", str(exc)))
        else:
            version = probe.version or "unknown version"
            checks.append(Check("qemu", "ok", "%s (%s)" % (probe.binary, version)))
            if probe.plugin_supported:
                checks.append(
                    Check(
                        "tcg-plugins",
                        "ok",
                        "QEMU accepts -plugin (full-system TCG plugins available)",
                    )
                )
            else:
                checks.append(
                    Check(
                        "tcg-plugins",
                        "fail",
                        "this QEMU build does not accept -plugin; use a TCG-enabled "
                        "QEMU 9.x build (run 'qemu-system-x86_64.exe -plugin help' to verify)",
                    )
                )

    # 2. Plugin DLL.
    plugin = Path(config.qemu.plugin)
    if plugin.is_file():
        checks.append(
            Check("plugin-dll", "ok", "%s (%s)" % (plugin, _human_bytes(plugin.stat().st_size)))
        )
    else:
        checks.append(
            Check(
                "plugin-dll",
                "fail",
                "missing %s; build it with plugin/build_plugin.ps1 (see plugin/README.md)"
                % plugin,
            )
        )

    # 3. Guest disk.
    disk = Path(config.vm.disk)
    if disk.is_file():
        checks.append(
            Check(
                "disk",
                "ok",
                "%s (%s, format %s)" % (disk, _human_bytes(disk.stat().st_size), config.vm.disk_format),
            )
        )
    else:
        checks.append(
            Check(
                "disk",
                "fail",
                "missing guest disk image %s (install a licensed Windows 10/11 guest first)" % disk,
            )
        )

    # 4. Free space where traces will be written.
    output_dir = Path(config.trace.output_dir)
    probe_dir = output_dir
    while not probe_dir.exists() and probe_dir.parent != probe_dir:
        probe_dir = probe_dir.parent
    try:
        usage = shutil.disk_usage(str(probe_dir))
    except OSError as exc:
        checks.append(Check("disk-space", "warn", "cannot query free space: %s" % exc))
    else:
        free_gb = usage.free / (1024.0 ** 3)
        status = "ok" if free_gb >= 5.0 else "warn"
        detail = "%.1f GiB free for %s" % (free_gb, output_dir)
        if status == "warn":
            detail += " (call tracing can grow quickly; 5+ GiB recommended)"
        checks.append(Check("disk-space", status, detail))

    # 5. Acceleration reminder.
    checks.append(
        Check(
            "accelerator",
            "ok",
            "sessions force -accel tcg; WHPX cannot load TCG plugins (disable Windows Hypervisor Platform for this VM)",
        )
    )
    return checks


def checks_to_dict(checks: List[Check]) -> Dict[str, Any]:
    return {
        "ok": all(c.status != "fail" for c in checks),
        "checks": [asdict(c) for c in checks],
    }
