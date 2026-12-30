"""Command line interface for qemu-wintrace."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import __version__
from .config import (
    DEFAULT_CONFIG_NAME,
    ConfigError,
    load_config,
    write_example_config,
)
from .doctor import checks_to_dict, run_checks
from .modules import ModuleFormatError, ModuleTable
from .pe import PeFormatError, syscall_table_from_file
from .qemu import QemuError
from .qmp import QmpError
from .session import RunOptions, SessionError, format_command, run_session
from .symbolizer import (
    DbgHelpResolver,
    PeExportResolver,
    Symbolizer,
    load_syscall_tables,
)
from .trace import TraceFormatError, iter_events, read_events, summarize

SLOW_WARNING = (
    "Call/return tracing records every call and return executed by the guest "
    "and can produce very large logs; prefer a short --seconds budget."
)


def _config(args: argparse.Namespace):
    return load_config(Path(args.config))


def cmd_init(args: argparse.Namespace) -> int:
    path = write_example_config(Path(args.config), force=bool(args.force))
    print("wrote %s" % path)
    print("next: edit qemu.binary / vm.disk, then run 'qemu-wintrace doctor'")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    config = _config(args)
    checks = run_checks(config)
    if args.json:
        print(json.dumps(checks_to_dict(checks), indent=2))
    else:
        print("config: %s" % (config.source or "(in-memory)"))
        for check in checks:
            print("[%-4s] %-13s %s" % (check.status.upper(), check.name, check.detail))
        failures = sum(1 for c in checks if c.status == "fail")
        warnings = sum(1 for c in checks if c.status == "warn")
        print(
            "result: %s (%d failed, %d warnings)"
            % ("ready" if failures == 0 else "not ready", failures, warnings)
        )
    return 0 if all(c.status != "fail" for c in checks) else 1


def cmd_run(args: argparse.Namespace) -> int:
    config = _config(args)
    options = RunOptions(
        output_dir=Path(args.out) if args.out else None,
        seconds=args.seconds,
        syscalls=args.syscalls,
        calls=args.calls,
        stack_args=args.stack_args,
        snapshot=args.snapshot,
        qemu_args=tuple(args.qemu_arg or ()),
    )

    if args.print_command:
        print(format_command(config, options))
        return 0

    effective_calls = config.trace.calls if options.calls is None else options.calls
    if effective_calls:
        print("note: %s" % SLOW_WARNING, file=sys.stderr)

    def message(text: str) -> None:
        if not args.quiet:
            print(text, file=sys.stderr)

    result = run_session(config, options, on_message=message)
    stats = result.stats
    print("trace:   %s" % result.trace_path)
    print(
        "events:  %d (syscall %d, sysret %d, call %d, ret %d)"
        % (stats.total, stats.syscalls, stats.sysrets, stats.calls, stats.rets)
    )
    print(
        "session: %s (exit code %d, %.1fs)"
        % (result.session_path, result.returncode, result.duration_s)
    )
    if result.returncode != 0:
        print(
            "error: QEMU exited with code %d; see logs in %s"
            % (result.returncode, result.run_dir),
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    events = read_events(Path(args.trace))
    stats = summarize(events)
    hello = next((e for e in events if e["ev"] == "hello"), None)
    summary_event = next((e for e in reversed(events) if e["ev"] == "summary"), None)
    if args.json:
        payload: Dict[str, Any] = {
            "trace": str(args.trace),
            "hello": hello,
            "summary_event": summary_event,
            "stats": {
                "total": stats.total,
                "hello": stats.hello,
                "syscalls": stats.syscalls,
                "sysrets": stats.sysrets,
                "calls": stats.calls,
                "rets": stats.rets,
                "summaries": stats.summaries,
                "unpaired_syscalls": stats.unpaired_syscalls,
                "first_seq": stats.first_seq,
                "last_seq": stats.last_seq,
                "per_vcpu": {str(k): v for k, v in sorted(stats.per_vcpu.items())},
            },
        }
        print(json.dumps(payload, indent=2))
        return 0

    print("trace:   %s" % args.trace)
    if hello is not None:
        print(
            "hello:   %s %s, target %s, vcpus %s, syscalls=%s calls=%s stack_args=%s, api %s"
            % (
                hello.get("plugin"),
                hello.get("plugin_version", "?"),
                hello.get("target"),
                hello.get("vcpus"),
                str(hello.get("syscalls")).lower(),
                str(hello.get("calls")).lower(),
                str(hello.get("stack_args")).lower(),
                hello.get("api"),
            )
        )
    else:
        print("hello:   (no hello event found)")
    print(
        "events:  %d (syscall %d, sysret %d, call %d, ret %d, hello %d, summary %d)"
        % (
            stats.total,
            stats.syscalls,
            stats.sysrets,
            stats.calls,
            stats.rets,
            stats.hello,
            stats.summaries,
        )
    )
    print("syscall/sysret difference: %d" % stats.unpaired_syscalls)
    if stats.first_seq is not None:
        print("seq:     %d..%d" % (stats.first_seq, stats.last_seq))
    if stats.per_vcpu:
        print(
            "per-vcpu: %s"
            % ", ".join("%d=%d" % (k, v) for k, v in sorted(stats.per_vcpu.items()))
        )
    if summary_event is not None:
        counters = {
            key: summary_event[key]
            for key in ("syscalls", "sysrets", "calls", "rets", "pending_syscalls")
            if key in summary_event
        }
        print("plugin summary counters: %s" % json.dumps(counters))
    return 0


def cmd_symbolize(args: argparse.Namespace) -> int:
    trace_path = Path(args.trace)
    table = ModuleTable.from_jsonl(Path(args.modules))
    syscall_tables: Dict[int, str] = {}
    if args.syscall_dll:
        syscall_tables = load_syscall_tables([Path(p) for p in args.syscall_dll])

    dbghelp: Optional[DbgHelpResolver] = None
    resolvers: List[Any] = [PeExportResolver()]
    try:
        if args.dbghelp:
            dbghelp = DbgHelpResolver(args.symbol_path or "")
            if dbghelp.available:
                # Exports answer first (and prefer Nt* names); DbgHelp adds
                # internal PDB symbols for addresses that are not exports.
                resolvers.append(dbghelp.resolve)
            else:
                print(
                    "warning: DbgHelp unavailable (%s); using PE exports only"
                    % dbghelp.error,
                    file=sys.stderr,
                )
        symbolizer = Symbolizer(table, syscalls=syscall_tables, resolvers=resolvers)

        out_path = Path(args.output) if args.output else None
        out_handle = None
        if out_path is not None:
            if out_path.parent:
                out_path.parent.mkdir(parents=True, exist_ok=True)
            out_handle = out_path.open("w", encoding="utf-8", newline="\n")
        count = 0
        try:
            for event in iter_events(trace_path):
                annotated = symbolizer.annotate(event)
                line = json.dumps(annotated, separators=(",", ":"))
                if out_handle is not None:
                    out_handle.write(line + "\n")
                else:
                    print(line)
                count += 1
        finally:
            if out_handle is not None:
                out_handle.close()
        if out_path is not None:
            print("annotated %d events -> %s" % (count, out_path), file=sys.stderr)
        return 0
    finally:
        if dbghelp is not None:
            dbghelp.close()


def cmd_syscalls(args: argparse.Namespace) -> int:
    table = syscall_table_from_file(Path(args.dll))
    if args.json:
        print(
            json.dumps(
                {str(k): table[k] for k in sorted(table)},
                indent=2,
            )
        )
        return 0
    if not table:
        print("no syscall stubs found in %s" % args.dll)
        return 1
    for number in sorted(table):
        print("0x%04x  %5d  %s" % (number, number, table[number]))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qemu-wintrace",
        description=(
            "QEMU TCG based Windows execution tracer: records system-call "
            "boundaries and call/return instructions from a full-system guest."
        ),
    )
    parser.add_argument(
        "--version", action="version", version="qemu-wintrace %s" % __version__
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    p_init = sub.add_parser("init", help="write a starter config.json")
    p_init.add_argument("--config", default=DEFAULT_CONFIG_NAME, help="config path (default: %(default)s)")
    p_init.add_argument("--force", action="store_true", help="overwrite an existing config")
    p_init.set_defaults(func=cmd_init)

    p_doctor = sub.add_parser("doctor", help="check QEMU, plugin, disk and free space")
    p_doctor.add_argument("--config", default=DEFAULT_CONFIG_NAME)
    p_doctor.add_argument("--json", action="store_true", help="machine readable output")
    p_doctor.set_defaults(func=cmd_doctor)

    p_run = sub.add_parser("run", help="start a tracing session and wait for completion")
    p_run.add_argument("--config", default=DEFAULT_CONFIG_NAME)
    p_run.add_argument("--out", help="base output directory (default: trace.output_dir)")
    p_run.add_argument(
        "--seconds",
        type=float,
        default=None,
        help="stop QEMU after N seconds (0 = wait until the guest exits; default: config)",
    )
    p_run.add_argument("--snapshot", metavar="NAME", help="load this QEMU VM snapshot before resuming")
    p_run.add_argument("--qemu-arg", action="append", default=[], metavar="ARG", help="extra QEMU argument (repeatable)")
    p_run.add_argument("--print-command", action="store_true", help="print the QEMU command line and exit")
    p_run.add_argument("--quiet", action="store_true", help="suppress progress messages")

    group = p_run.add_mutually_exclusive_group()
    group.add_argument("--syscalls", dest="syscalls", action="store_true", default=None, help="record syscall/sysret")
    group.add_argument("--no-syscalls", dest="syscalls", action="store_false", help="disable syscall tracing")

    group = p_run.add_mutually_exclusive_group()
    group.add_argument("--calls", dest="calls", action="store_true", default=None, help="record call/return instructions")
    group.add_argument("--no-calls", dest="calls", action="store_false", help="disable call/return tracing")

    group = p_run.add_mutually_exclusive_group()
    group.add_argument("--stack-args", dest="stack_args", action="store_true", default=None, help="read stack syscall arguments")
    group.add_argument("--no-stack-args", dest="stack_args", action="store_false", help="disable stack syscall arguments")
    p_run.set_defaults(func=cmd_run)

    p_inspect = sub.add_parser("inspect", help="validate a trace and print summary counters")
    p_inspect.add_argument("trace", help="trace.jsonl to inspect")
    p_inspect.add_argument("--json", action="store_true")
    p_inspect.set_defaults(func=cmd_inspect)

    p_sym = sub.add_parser("symbolize", help="annotate a trace with module/export/PDB symbols")
    p_sym.add_argument("trace", help="input trace.jsonl")
    p_sym.add_argument("--modules", required=True, help="modules.jsonl collected inside the guest")
    p_sym.add_argument(
        "--syscall-dll",
        action="append",
        default=[],
        metavar="DLL",
        help="guest DLL with syscall stubs (repeatable; give ntdll.dll first)",
    )
    p_sym.add_argument(
        "--dbghelp",
        action="store_true",
        help="use dbghelp.dll for PDB symbols when images/PDBs are available on this host",
    )
    p_sym.add_argument(
        "--symbol-path",
        default="",
        help="dbghelp symbol search path (directories and/or srv* entries)",
    )
    p_sym.add_argument("-o", "--output", help="write annotated JSONL here instead of stdout")
    p_sym.set_defaults(func=cmd_symbolize)

    p_sys = sub.add_parser("syscalls", help="extract a syscall-number table from ntdll.dll/win32u.dll")
    p_sys.add_argument("dll", help="path to ntdll.dll or another syscall-provider DLL")
    p_sys.add_argument("--json", action="store_true")
    p_sys.set_defaults(func=cmd_syscalls)
    return parser


def _error_types():
    return (
        ConfigError,
        SessionError,
        TraceFormatError,
        ModuleFormatError,
        PeFormatError,
        QemuError,
        QmpError,
        OSError,
    )


def _absorb_qemu_args(argv: Sequence[str]) -> List[str]:
    """Rewrite ``--qemu-arg VALUE`` as ``--qemu-arg=VALUE``.

    QEMU options almost always start with ``-`` (``-usb``, ``-device``), and
    argparse would otherwise mistake the value for another CLI option.
    """

    result: List[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--qemu-arg" and index + 1 < len(argv):
            result.append("%s=%s" % (token, argv[index + 1]))
            index += 2
            continue
        result.append(token)
        index += 1
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(_absorb_qemu_args(raw_argv))
    try:
        return int(args.func(args))
    except _error_types() as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
