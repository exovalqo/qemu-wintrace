"""Minimal synchronous QEMU Machine Protocol (QMP) client.

Only the small part of QMP needed by the session controller is implemented:
the JSON greeting, ``qmp_capabilities``, generic command execution, and a
queue of asynchronous events that arrive while waiting for responses.
"""

from __future__ import annotations

import json
import socket
import time
from typing import Any, Dict, List, Optional, Tuple


class QmpError(RuntimeError):
    """Base class for QMP failures."""


class QmpConnectError(QmpError):
    """Raised when the QMP socket cannot be established."""


class QmpCommandError(QmpError):
    """Raised when QEMU answers a command with an ``error`` message."""

    def __init__(self, command: str, error: Dict[str, Any]) -> None:
        self.command = command
        self.error = error
        desc = error.get("desc") if isinstance(error, dict) else None
        cls = error.get("class") if isinstance(error, dict) else None
        detail = desc or "QMP command failed"
        if cls:
            detail = "%s: %s" % (cls, detail)
        super().__init__("%s (%s)" % (detail, command))


class QmpClient:
    """A blocking, single-connection QMP client."""

    def __init__(self, host: str, port: int, timeout: float = 10.0) -> None:
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)
        self._sock: Optional[socket.socket] = None
        self._rfile: Any = None
        self._events: List[Dict[str, Any]] = []
        self.greeting: Optional[Dict[str, Any]] = None

    # -- lifecycle ---------------------------------------------------------
    def connect(self) -> Dict[str, Any]:
        if self._sock is not None:
            raise QmpError("already connected")
        try:
            sock = socket.create_connection((self.host, self.port), self.timeout)
        except OSError as exc:
            raise QmpConnectError(
                "cannot connect to QMP at %s:%d: %s" % (self.host, self.port, exc)
            ) from exc
        sock.settimeout(self.timeout)
        self._sock = sock
        self._rfile = sock.makefile("rb")
        try:
            message = self._read_message()
        except QmpError as exc:
            self.close()
            if isinstance(exc, QmpConnectError):
                raise
            raise QmpConnectError(
                "invalid QMP greeting from %s:%d: %s" % (self.host, self.port, exc)
            ) from exc
        if "QMP" not in message:
            self.close()
            raise QmpConnectError(
                "unexpected QMP greeting from %s:%d" % (self.host, self.port)
            )
        self.greeting = message
        return message

    def close(self) -> None:
        rfile, self._rfile = self._rfile, None
        sock, self._sock = self._sock, None
        if rfile is not None:
            try:
                rfile.close()
            except OSError:
                pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def __enter__(self) -> "QmpClient":
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # -- protocol ----------------------------------------------------------
    def _read_message(self) -> Dict[str, Any]:
        if self._rfile is None:
            raise QmpError("not connected")
        try:
            line = self._rfile.readline()
        except socket.timeout as exc:
            raise QmpError(
                "timed out waiting for QMP data from %s:%d"
                % (self.host, self.port)
            ) from exc
        except OSError as exc:
            raise QmpError("QMP connection error: %s" % exc) from exc
        if not line:
            raise QmpError("QMP connection closed by QEMU")
        try:
            message = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise QmpError("invalid JSON from QMP: %s" % exc) from exc
        if not isinstance(message, dict):
            raise QmpError("unexpected QMP message type")
        return message

    def _send(self, payload: Dict[str, Any]) -> None:
        if self._sock is None:
            raise QmpError("not connected")
        data = (json.dumps(payload, separators=(",", ":")) + "\r\n").encode(
            "utf-8"
        )
        try:
            self._sock.sendall(data)
        except OSError as exc:
            raise QmpError("cannot send QMP command: %s" % exc) from exc

    def execute(
        self,
        command: str,
        arguments: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        """Run *command* and return its ``return`` value."""

        if self._sock is None:
            raise QmpError("not connected")
        payload: Dict[str, Any] = {"execute": command}
        if arguments:
            payload["arguments"] = arguments
        old_timeout = self._sock.gettimeout()
        if timeout is not None:
            self._sock.settimeout(float(timeout))
        try:
            self._send(payload)
            while True:
                message = self._read_message()
                if "event" in message:
                    self._events.append(message)
                    continue
                if "return" in message:
                    return message["return"]
                if "error" in message:
                    error = message.get("error")
                    if not isinstance(error, dict):
                        error = {"desc": str(error)}
                    raise QmpCommandError(command, error)
                # Ignore anything else (for example an asynchronous greeting).
        finally:
            if timeout is not None and self._sock is not None:
                try:
                    self._sock.settimeout(old_timeout)
                except OSError:
                    pass

    def capabilities(self) -> Any:
        return self.execute("qmp_capabilities")

    @property
    def events(self) -> List[Dict[str, Any]]:
        return list(self._events)

    def drain_events(self) -> List[Dict[str, Any]]:
        events = list(self._events)
        self._events.clear()
        return events


def connect_qmp(
    host: str,
    port: int,
    *,
    timeout: float = 10.0,
    retry_for: float = 10.0,
    poll_interval: float = 0.05,
    process: Any = None,
) -> QmpClient:
    """Connect to a QMP server that may still be starting.

    If *process* (a ``subprocess.Popen``) exits while we are retrying, the
    wait stops immediately and a :class:`QmpConnectError` is raised so the
    caller can report the exit status and logs.
    """

    deadline = time.monotonic() + float(retry_for)
    last_error: Optional[Exception] = None
    while True:
        if process is not None:
            code = process.poll()
            if code is not None:
                raise QmpConnectError(
                    "QEMU exited with code %s before QMP became available" % code
                )
        client = QmpClient(host, port, timeout=timeout)
        try:
            client.connect()
            return client
        except (QmpConnectError, OSError) as exc:
            client.close()
            last_error = exc
        if time.monotonic() >= deadline:
            raise QmpConnectError(
                "QMP at %s:%d did not become available within %.1fs: %s"
                % (host, port, retry_for, last_error)
            )
        time.sleep(poll_interval)
