"""Trace event schema, JSONL parsing and summaries.

The on-disk format is JSON Lines: one JSON object per line, written by the
TCG plugin through ``qemu_plugin_outs``.  Every line carries a schema
version ``v`` (currently 1), an event name ``ev`` and a monotonically
increasing ``seq`` number.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

SCHEMA_VERSION = 1

EVENT_TYPES = ("hello", "syscall", "sysret", "call", "ret", "summary")
CALL_KINDS = ("direct", "reg", "mem", "unknown")

Event = Dict[str, Any]


class TraceFormatError(ValueError):
    """Raised when a trace line is not valid JSONL for schema version 1."""

    def __init__(
        self, message: str, *, path: Optional[Path] = None, line_no: Optional[int] = None
    ) -> None:
        self.path = path
        self.line_no = line_no
        prefix = ""
        if path is not None:
            prefix = str(path)
            if line_no is not None:
                prefix += ":%d" % line_no
            prefix += ": "
        elif line_no is not None:
            prefix = "line %d: " % line_no
        super().__init__(prefix + message)


def hexaddr(value: Optional[int]) -> Optional[str]:
    """Format an address as a lowercase ``0x...`` string."""

    if value is None:
        return None
    return "0x%x" % int(value)


def parse_addr(value: Any) -> int:
    """Parse a non-negative address given as an int or ``0x`` hex string."""

    if isinstance(value, bool):
        raise ValueError("address must not be a boolean")
    if isinstance(value, int):
        if value < 0:
            raise ValueError("address must not be negative")
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("empty address")
        try:
            number = int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError as exc:
            raise ValueError("invalid address %r" % value) from exc
        if number < 0:
            raise ValueError("address must not be negative")
        return number
    raise ValueError("address must be an int or string, got %s" % type(value).__name__)


def _require(obj: Event, key: str, types: Any, where: str) -> Any:
    if key not in obj:
        raise ValueError("%s: missing field %r" % (where, key))
    value = obj[key]
    if isinstance(value, bool) and types is int:
        raise ValueError("%s: field %r must be an integer" % (where, key))
    if not isinstance(value, types):
        raise ValueError("%s: field %r has the wrong type" % (where, key))
    return value


def _require_addr(obj: Event, key: str, where: str, *, allow_null: bool = False) -> Optional[int]:
    if key not in obj:
        raise ValueError("%s: missing field %r" % (where, key))
    value = obj[key]
    if value is None:
        if allow_null:
            return None
        raise ValueError("%s: field %r must be an address" % (where, key))
    try:
        return parse_addr(value)
    except ValueError as exc:
        raise ValueError("%s: field %r: %s" % (where, key, exc)) from exc


def validate_event(obj: Any) -> Event:
    """Validate one decoded event and return it unchanged.

    Raises :class:`ValueError` with a descriptive message on failure.
    """

    if not isinstance(obj, dict):
        raise ValueError("event must be a JSON object")
    version = obj.get("v")
    if version != SCHEMA_VERSION or isinstance(version, bool):
        raise ValueError("unsupported schema version %r" % (version,))
    ev = obj.get("ev")
    if not isinstance(ev, str) or ev not in EVENT_TYPES:
        raise ValueError("unknown event type %r" % (ev,))
    seq = _require(obj, "seq", int, ev)
    if seq < 1:
        raise ValueError("%s: seq must be positive" % ev)
    where = ev

    if ev == "hello":
        _require(obj, "plugin", str, where)
        _require(obj, "api", int, where)
        _require(obj, "target", str, where)
        _require(obj, "vcpus", int, where)
        for key in ("syscalls", "calls", "stack_args"):
            _require(obj, key, bool, where)
    elif ev == "syscall":
        _require(obj, "vcpu", int, where)
        _require_addr(obj, "pc", where)
        _require(obj, "num", int, where)
        args = _require(obj, "args", list, where)
        if not args:
            raise ValueError("syscall: args must not be empty")
        for index, item in enumerate(args):
            try:
                parse_addr(item)
            except ValueError as exc:
                raise ValueError(
                    "syscall: args[%d]: %s" % (index, exc)
                ) from exc
    elif ev == "sysret":
        _require(obj, "vcpu", int, where)
        _require_addr(obj, "pc", where)
        _require(obj, "num", int, where)
        _require(obj, "ret", int, where)
    elif ev == "call":
        _require(obj, "vcpu", int, where)
        _require_addr(obj, "pc", where)
        kind = _require(obj, "kind", str, where)
        if kind not in CALL_KINDS:
            raise ValueError("call: unknown kind %r" % (kind,))
        _require_addr(obj, "target", where, allow_null=True)
    elif ev == "ret":
        _require(obj, "vcpu", int, where)
        _require_addr(obj, "pc", where)
        _require_addr(obj, "target", where, allow_null=True)
    elif ev == "summary":
        for key in ("syscalls", "sysrets", "calls", "rets"):
            if key in obj:
                _require(obj, key, int, where)
    return obj


def iter_events(
    path: Path, *, strict: bool = True
) -> Iterator[Event]:
    """Yield validated events from a JSONL trace file.

    Empty lines are ignored.  With ``strict`` a malformed line raises
    :class:`TraceFormatError` naming the file and line number.
    """

    trace_path = Path(path)
    try:
        handle = trace_path.open("rb")
    except OSError as exc:
        raise TraceFormatError("cannot read trace: %s" % exc, path=trace_path) from exc
    with handle:
        for line_no, raw in enumerate(handle, start=1):
            if line_no == 1 and raw.startswith(b"\xef\xbb\xbf"):
                raw = raw[3:]
            try:
                line = raw.decode("utf-8").strip()
            except UnicodeDecodeError as exc:
                if not strict:
                    continue
                raise TraceFormatError(
                    "invalid UTF-8: %s" % exc, path=trace_path, line_no=line_no
                ) from exc
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                if not strict:
                    continue
                raise TraceFormatError(
                    "invalid JSON: %s" % exc.msg, path=trace_path, line_no=line_no
                ) from exc
            try:
                yield validate_event(obj)
            except ValueError as exc:
                if not strict:
                    continue
                raise TraceFormatError(
                    str(exc), path=trace_path, line_no=line_no
                ) from exc


def read_events(path: Path, *, strict: bool = True) -> List[Event]:
    return list(iter_events(path, strict=strict))


@dataclass
class TraceStats:
    total: int = 0
    hello: int = 0
    syscalls: int = 0
    sysrets: int = 0
    calls: int = 0
    rets: int = 0
    summaries: int = 0
    first_seq: Optional[int] = None
    last_seq: Optional[int] = None
    per_vcpu: Dict[int, int] = field(default_factory=dict)

    @property
    def unpaired_syscalls(self) -> int:
        return self.syscalls - self.sysrets


def summarize(events: List[Event]) -> TraceStats:
    stats = TraceStats()
    for event in events:
        stats.total += 1
        seq = event.get("seq")
        if isinstance(seq, int):
            if stats.first_seq is None or seq < stats.first_seq:
                stats.first_seq = seq
            if stats.last_seq is None or seq > stats.last_seq:
                stats.last_seq = seq
        ev = event["ev"]
        if ev == "hello":
            stats.hello += 1
        elif ev == "syscall":
            stats.syscalls += 1
        elif ev == "sysret":
            stats.sysrets += 1
        elif ev == "call":
            stats.calls += 1
        elif ev == "ret":
            stats.rets += 1
        elif ev == "summary":
            stats.summaries += 1
        if ev in ("syscall", "sysret", "call", "ret"):
            vcpu = event.get("vcpu")
            if isinstance(vcpu, int):
                stats.per_vcpu[vcpu] = stats.per_vcpu.get(vcpu, 0) + 1
    return stats
