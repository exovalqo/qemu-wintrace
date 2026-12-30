"""Run a tracing session: launch QEMU, drive it over QMP, collect the trace."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__
from .config import Config, TraceConfig, validate_extra_args
from .qemu import build_qemu_argv, resolve_qemu_binary
from .qmp import QmpClient, QmpCommandError, QmpError, connect_qmp
from .trace import TraceStats, iter_events, summarize
from .util import find_free_tcp_port, utc_stamp

SESSION_SCHEMA_VERSION = 1


class SessionError(RuntimeError):
    """Raised when a tracing session cannot be started or completed."""


@dataclass
class RunOptions:
    """Per-run overrides on top of the configuration file."""

    output_dir: Optional[Path] = None
    seconds: Optional[float] = None
    syscalls: Optional[bool] = None
    calls: Optional[bool] = None
    stack_args: Optional[bool] = None
    snapshot: Optional[str] = None
    qmp_host: str = "127.0.0.1"
    qemu_args: Tuple[str, ...] = ()
    # None means "use trace.wait_timeout_s from the config".
    qmp_connect_timeout: Optional[float] = None
    quit_timeout: float = 15.0


@dataclass
class SessionResult:
    run_dir: Path
    trace_path: Path
    session_path: Path
    argv: List[str]
    returncode: int
    duration_s: float
    stats: TraceStats
    qmp_events: List[Dict[str, Any]] = field(default_factory=list)


def effective_trace(config: Config, options: RunOptions) -> TraceConfig:
    trace = config.trace
    updates: Dict[str, Any] = {}
    if options.syscalls is not None:
        updates["syscalls"] = options.syscalls
    if options.calls is not None:
        updates["calls"] = options.calls
    if options.stack_args is not None:
        updates["stack_args"] = options.stack_args
    if options.seconds is not None:
        if options.seconds < 0:
            raise SessionError("--seconds must not be negative")
        updates["run_seconds"] = float(options.seconds)
    if updates:
        trace = replace(trace, **updates)
    if not trace.syscalls and not trace.calls:
        raise SessionError(
            "both syscall and call tracing are disabled; nothing would be recorded"
        )
    return trace


def make_run_dir(base: Path, name: str) -> Path:
    base = Path(base).expanduser().resolve(strict=False)
    base.mkdir(parents=True, exist_ok=True)
    root = base / ("%s-%s" % (name, utc_stamp()))
    candidate = root
    suffix = 2
    while candidate.exists():
        candidate = Path("%s-%d" % (root, suffix))
        suffix += 1
    candidate.mkdir(parents=True)
    return candidate


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tail(path: Path, max_chars: int = 1200) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    text = text.strip()
    if len(text) > max_chars:
        return "..." + text[-max_chars:]
    return text


def _scan_trace(path: Path) -> TraceStats:
    if not path.is_file():
        return TraceStats()
    return summarize(list(iter_events(path, strict=False)))


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def run_session(
    config: Config,
    options: Optional[RunOptions] = None,
    *,
    on_message: Optional[Callable[[str], None]] = None,
) -> SessionResult:
    """Launch QEMU, let the guest run, stop it cleanly and collect results.

    The guest is started with ``-S`` and only resumed over QMP after the
    connection is established (and after ``loadvm`` when a snapshot was
    requested), so no trace events are lost during startup.
    """

    opts = options or RunOptions()

    def notify(message: str) -> None:
        if on_message is not None:
            on_message(message)

    trace_cfg = effective_trace(config, opts)
    # Validate tracer-owned runtime options before any output directory or
    # log file is created.
    validate_extra_args(opts.qemu_args, "--qemu-arg")
    if opts.qmp_connect_timeout is not None and opts.qmp_connect_timeout <= 0:
        raise SessionError("qmp_connect_timeout must be greater than 0")
    if opts.quit_timeout <= 0:
        raise SessionError("quit_timeout must be greater than 0")

    binary = resolve_qemu_binary(config.qemu.binary)
    if binary is None:
        raise SessionError(
            "QEMU executable not found: %s (install QEMU or set qemu.binary in the config)"
            % config.qemu.binary
        )
    plugin = Path(config.qemu.plugin)
    if not plugin.is_file():
        raise SessionError(
            "TCG plugin not found: %s (build it with plugin/build_plugin.ps1, "
            "or set qemu.plugin in the config)" % plugin
        )
    disk = Path(config.vm.disk)
    if not disk.is_file():
        raise SessionError("guest disk image not found: %s" % disk)

    base_out = Path(opts.output_dir) if opts.output_dir else trace_cfg.output_dir
    run_dir = make_run_dir(base_out, config.vm.name)
    trace_path = run_dir / "trace.jsonl"
    session_path = run_dir / "session.json"
    stdout_path = run_dir / "qemu-stdout.log"
    stderr_path = run_dir / "qemu-stderr.log"
    launch_path = run_dir / "qemu-command.json"

    port = find_free_tcp_port(opts.qmp_host)
    argv = build_qemu_argv(
        config,
        log_path=trace_path,
        qmp_port=port,
        qmp_host=opts.qmp_host,
        trace=trace_cfg,
        extra_args=opts.qemu_args,
    )
    launch_argv = [binary] + argv[1:]
    _write_json(launch_path, {"argv": launch_argv})
    notify("output directory: %s" % run_dir)

    started_at = _utc_now()
    start_monotonic = time.monotonic()
    returncode = -1
    client: Optional[QmpClient] = None
    qmp_events: List[Dict[str, Any]] = []
    error: Optional[BaseException] = None

    with stdout_path.open("wb") as out_f, stderr_path.open("wb") as err_f:
        try:
            proc = subprocess.Popen(
                launch_argv,
                stdin=subprocess.DEVNULL,
                stdout=out_f,
                stderr=err_f,
            )
        except OSError as exc:
            raise SessionError("cannot start QEMU (%s): %s" % (binary, exc)) from exc

        connect_timeout = (
            opts.qmp_connect_timeout
            if opts.qmp_connect_timeout is not None
            else trace_cfg.wait_timeout_s
        )
        try:
            client = connect_qmp(
                opts.qmp_host,
                port,
                timeout=10.0,
                retry_for=connect_timeout,
                process=proc,
            )
            client.capabilities()
            if opts.snapshot:
                try:
                    client.execute("loadvm", {"name": opts.snapshot})
                except QmpCommandError as exc:
                    raise SessionError(
                        "cannot load snapshot %r: %s" % (opts.snapshot, exc)
                    ) from exc
            client.execute("cont")
            notify("guest running (QMP port %d)" % port)

            seconds = float(trace_cfg.run_seconds)
            if seconds > 0:
                deadline = time.monotonic() + seconds
                while proc.poll() is None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(0.05, remaining))
            else:
                notify("waiting for the guest to exit (Ctrl+C to stop)")
                while proc.poll() is None:
                    time.sleep(0.05)
        except KeyboardInterrupt as exc:
            error = exc
        except SessionError as exc:
            error = exc
        except QmpError as exc:
            error = SessionError("QMP error: %s" % exc)
            error.__cause__ = exc
        except BaseException as exc:  # noqa: BLE001 - cleanup must always run
            error = exc
        finally:
            if client is not None:
                qmp_events = client.events
                if proc.poll() is None:
                    try:
                        client.execute("quit", timeout=5.0)
                    except QmpError:
                        pass
            if proc.poll() is None:
                try:
                    proc.wait(timeout=opts.quit_timeout)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5.0)
            returncode = int(proc.returncode if proc.returncode is not None else -1)
            if client is not None:
                qmp_events = client.events
                client.close()

    duration_s = time.monotonic() - start_monotonic
    ended_at = _utc_now()
    trace_bytes = trace_path.stat().st_size if trace_path.is_file() else 0
    stats = _scan_trace(trace_path)

    payload: Dict[str, Any] = {
        "schema": SESSION_SCHEMA_VERSION,
        "tool": "qemu-wintrace",
        "tool_version": __version__,
        "started_at": started_at,
        "ended_at": ended_at,
        "duration_s": round(duration_s, 3),
        "argv": launch_argv,
        "returncode": returncode,
        "trace_file": "trace.jsonl",
        "trace_bytes": trace_bytes,
        "trace_stats": asdict(stats),
        "qmp_events": qmp_events,
        "options": {
            "syscalls": trace_cfg.syscalls,
            "calls": trace_cfg.calls,
            "stack_args": trace_cfg.stack_args,
            "run_seconds": trace_cfg.run_seconds,
            "snapshot": opts.snapshot,
            "qmp_host": opts.qmp_host,
            "qmp_port": port,
        },
    }
    _write_json(session_path, payload)

    if error is not None:
        if isinstance(error, KeyboardInterrupt):
            raise error
        detail = _tail(stderr_path)
        if isinstance(error, SessionError):
            message = str(error)
        else:
            message = "%s: %s" % (type(error).__name__, error)
        if returncode not in (0, -1) and "exited with code" not in message:
            message += " (QEMU exit code %d)" % returncode
        if detail:
            message += "\nQEMU stderr:\n%s" % detail
        raise SessionError(message + "\nlogs: %s" % run_dir) from error

    return SessionResult(
        run_dir=run_dir,
        trace_path=trace_path,
        session_path=session_path,
        argv=launch_argv,
        returncode=returncode,
        duration_s=duration_s,
        stats=stats,
        qmp_events=qmp_events,
    )


def format_command(config: Config, options: Optional[RunOptions] = None) -> str:
    """Return the planned QEMU command line without touching the filesystem."""

    opts = options or RunOptions()
    trace_cfg = effective_trace(config, opts)
    out_base = Path(opts.output_dir) if opts.output_dir else trace_cfg.output_dir
    log_path = out_base / ("%s-%s" % (config.vm.name, utc_stamp())) / "trace.jsonl"
    argv = build_qemu_argv(
        config,
        log_path=log_path,
        qmp_port=4444,
        qmp_host=opts.qmp_host,
        trace=trace_cfg,
        extra_args=opts.qemu_args,
    )
    return subprocess.list2cmdline(argv)
