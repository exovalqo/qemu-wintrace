"""Small standard-library helpers shared by the package."""

from __future__ import annotations

import socket
from datetime import datetime, timezone
from pathlib import Path


def utc_stamp() -> str:
    """Return a compact UTC timestamp suitable for directory names."""

    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def ensure_parent(path: Path) -> None:
    """Create the parent directory of *path* if it does not exist."""

    path.parent.mkdir(parents=True, exist_ok=True)


def find_free_tcp_port(host: str = "127.0.0.1") -> int:
    """Ask the OS for a currently unused local TCP port.

    There is an inherent race between closing this socket and QEMU binding
    the port. It is acceptable for a local, single-user developer tool; the
    session start path reports a clear error if QEMU loses the race.
    """

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])
