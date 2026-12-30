import json
import tempfile
import unittest
from pathlib import Path

from qemu_wintrace.trace import (
    CALL_KINDS,
    EVENT_TYPES,
    SCHEMA_VERSION,
    TraceFormatError,
    hexaddr,
    iter_events,
    parse_addr,
    read_events,
    summarize,
    validate_event,
)


def hello_event(seq=1):
    return {
        "v": 1,
        "ev": "hello",
        "plugin": "qemu-wintrace",
        "plugin_version": "0.1.0",
        "api": 4,
        "target": "x86_64",
        "vcpus": 1,
        "syscalls": True,
        "calls": False,
        "stack_args": True,
        "host_time_us": 100,
        "seq": seq,
    }


def syscall_event(seq=2, num=0x55, vcpu=0):
    return {
        "v": 1,
        "ev": "syscall",
        "t": 1000,
        "vcpu": vcpu,
        "pc": "0x7ffb12345678",
        "num": num,
        "args": ["0x1", "0x2", "0x3", "0x4", "0x5"],
        "seq": seq,
    }


def sysret_event(seq=3, num=0x55, vcpu=0):
    return {
        "v": 1,
        "ev": "sysret",
        "t": 1001,
        "vcpu": vcpu,
        "pc": "0x7ffb1234567c",
        "num": num,
        "ret": 0,
        "seq": seq,
    }


def call_event(seq=4, target="0x7ffb12340100", kind="direct"):
    return {
        "v": 1,
        "ev": "call",
        "t": 1002,
        "vcpu": 0,
        "pc": "0x7ffb12340010",
        "kind": kind,
        "target": target,
        "seq": seq,
    }


def ret_event(seq=5, target="0x7ffb12340015"):
    return {
        "v": 1,
        "ev": "ret",
        "t": 1003,
        "vcpu": 0,
        "pc": "0x7ffb12340105",
        "target": target,
        "seq": seq,
    }


def summary_event(seq=6):
    return {
        "v": 1,
        "ev": "summary",
        "host_time_us": 2000,
        "syscalls": 1,
        "sysrets": 1,
        "calls": 1,
        "rets": 1,
        "pending_syscalls": 0,
        "seq": seq,
    }


class ParseAddrTests(unittest.TestCase):
    def test_valid_addresses(self):
        self.assertEqual(parse_addr(0), 0)
        self.assertEqual(parse_addr(0x7FFB12345678), 0x7FFB12345678)
        self.assertEqual(parse_addr("0x7ffb12345678"), 0x7FFB12345678)
        self.assertEqual(parse_addr("0X10"), 0x10)
        self.assertEqual(parse_addr("10"), 10)
        self.assertEqual(parse_addr(" 0xff "), 0xFF)

    def test_invalid_addresses(self):
        for value in (-1, True, False, None, 1.5, "", "0x", "zz", "0x-1", [], {}):
            with self.assertRaises(ValueError, msg=repr(value)):
                parse_addr(value)

    def test_hexaddr(self):
        self.assertIsNone(hexaddr(None))
        self.assertEqual(hexaddr(0), "0x0")
        self.assertEqual(hexaddr(0x7FFB12345678), "0x7ffb12345678")
        self.assertEqual(hexaddr(0xABC), "0xabc")


class ValidateEventTests(unittest.TestCase):
    def test_all_event_types_are_valid(self):
        for event in (
            hello_event(),
            syscall_event(),
            sysret_event(),
            call_event(),
            call_event(target=None, kind="mem"),
            ret_event(),
            ret_event(target=None),
            summary_event(),
            {"v": 1, "ev": "summary", "seq": 1},
        ):
            self.assertIs(validate_event(event), event)

    def test_schema_constants(self):
        self.assertEqual(SCHEMA_VERSION, 1)
        self.assertEqual(
            set(EVENT_TYPES), {"hello", "syscall", "sysret", "call", "ret", "summary"}
        )
        self.assertEqual(set(CALL_KINDS), {"direct", "reg", "mem", "unknown"})

    def test_common_fields(self):
        with self.assertRaises(ValueError):
            validate_event([])
        for bad_v in (2, 0, "1", True, None):
            event = hello_event()
            event["v"] = bad_v
            with self.assertRaises(ValueError):
                validate_event(event)
        event = hello_event()
        del event["v"]
        with self.assertRaises(ValueError):
            validate_event(event)
        for bad_ev in ("bogus", "", None, 3):
            with self.assertRaises(ValueError):
                validate_event({"v": 1, "ev": bad_ev, "seq": 1})
        for bad_seq in (0, -1, True, "1", 1.0, None):
            event = summary_event()
            event["seq"] = bad_seq
            with self.assertRaises(ValueError):
                validate_event(event)
        event = summary_event()
        del event["seq"]
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_hello_validation(self):
        for key in ("plugin", "api", "target", "vcpus", "syscalls", "calls", "stack_args"):
            event = hello_event()
            del event[key]
            with self.assertRaises(ValueError, msg=key):
                validate_event(event)
        for key, value in (
            ("plugin", 1),
            ("api", "4"),
            ("vcpus", True),
            ("syscalls", 1),
            ("calls", "false"),
            ("stack_args", 0),
        ):
            event = hello_event()
            event[key] = value
            with self.assertRaises(ValueError, msg=key):
                validate_event(event)

    def test_syscall_validation(self):
        for key in ("vcpu", "pc", "num", "args"):
            event = syscall_event()
            del event[key]
            with self.assertRaises(ValueError, msg=key):
                validate_event(event)
        event = syscall_event()
        event["args"] = []
        with self.assertRaises(ValueError):
            validate_event(event)
        event = syscall_event()
        event["args"] = ["0x1", "nope"]
        with self.assertRaises(ValueError):
            validate_event(event)
        event = syscall_event()
        event["num"] = "0x55"
        with self.assertRaises(ValueError):
            validate_event(event)
        event = syscall_event()
        event["vcpu"] = True
        with self.assertRaises(ValueError):
            validate_event(event)
        event = syscall_event()
        event["pc"] = -4
        with self.assertRaises(ValueError):
            validate_event(event)
        # Negative syscall numbers can occur for unmatched sysret entries.
        event = sysret_event(num=-1)
        validate_event(event)
        event = syscall_event(num=0xFFFFFFFFFFFFFFFF)
        validate_event(event)
        # A syscall instruction executed in ring 0 is reported as number -1
        # by the plugin only for sysret; syscall numbers are 0..2^63-1.
        event = syscall_event()
        event["num"] = -1
        validate_event(event)

    def test_sysret_validation(self):
        for key in ("vcpu", "pc", "num", "ret"):
            event = sysret_event()
            del event[key]
            with self.assertRaises(ValueError, msg=key):
                validate_event(event)
        event = sysret_event()
        event["ret"] = "0"
        with self.assertRaises(ValueError):
            validate_event(event)
        event = sysret_event()
        event["pc"] = "not-an-address"
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_call_and_ret_validation(self):
        for key in ("vcpu", "pc", "kind", "target"):
            event = call_event()
            del event[key]
            with self.assertRaises(ValueError, msg=key):
                validate_event(event)
        event = call_event()
        event["kind"] = "jump"
        with self.assertRaises(ValueError):
            validate_event(event)
        event = call_event()
        event["target"] = ""
        with self.assertRaises(ValueError):
            validate_event(event)
        for key in ("vcpu", "pc", "target"):
            event = ret_event()
            del event[key]
            with self.assertRaises(ValueError, msg=key):
                validate_event(event)

    def test_summary_validation(self):
        event = summary_event()
        event["syscalls"] = True
        with self.assertRaises(ValueError):
            validate_event(event)
        event = summary_event()
        event["rets"] = "1"
        with self.assertRaises(ValueError):
            validate_event(event)
        # Summary counters are optional.
        validate_event({"v": 1, "ev": "summary", "seq": 1})


class IterEventsTests(unittest.TestCase):
    def write_trace(self, lines, raw=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "trace.jsonl"
        if raw:
            path.write_bytes(lines)
        else:
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_reads_valid_trace_with_blank_lines_and_bom(self):
        lines = [
            json.dumps(hello_event(1)),
            "",
            json.dumps(syscall_event(2)),
            "   ",
            json.dumps(sysret_event(3)),
            json.dumps(call_event(4)),
            json.dumps(ret_event(5)),
            json.dumps(summary_event(6)),
        ]
        path = self.write_trace(("\ufeff" + "\n".join(lines) + "\n").encode("utf-8"), raw=True)
        events = read_events(path)
        self.assertEqual([e["seq"] for e in events], [1, 2, 3, 4, 5, 6])
        self.assertEqual([e["ev"] for e in events], [h["ev"] for h in (hello_event(), syscall_event(), sysret_event(), call_event(), ret_event(), summary_event())])

    def test_strict_mode_reports_bad_json_with_line_number(self):
        path = self.write_trace([json.dumps(hello_event(1)), "{not json", json.dumps(summary_event(3))])
        with self.assertRaises(TraceFormatError) as ctx:
            read_events(path, strict=True)
        self.assertIn(":2:", str(ctx.exception))
        self.assertIn("invalid JSON", str(ctx.exception))
        self.assertEqual(ctx.exception.line_no, 2)
        self.assertIsNotNone(ctx.exception.path)

    def test_strict_mode_reports_schema_error(self):
        path = self.write_trace([json.dumps(hello_event(1)), json.dumps({"v": 1, "ev": "nope", "seq": 2})])
        with self.assertRaises(TraceFormatError) as ctx:
            read_events(path)
        self.assertIn("unknown event type", str(ctx.exception))
        self.assertEqual(ctx.exception.line_no, 2)

    def test_non_strict_mode_skips_bad_lines(self):
        path = self.write_trace(
            [
                json.dumps(hello_event(1)),
                "{not json",
                json.dumps({"v": 2, "ev": "syscall", "seq": 2}),
                json.dumps(summary_event(3)),
                "[]",
            ]
        )
        events = read_events(path, strict=False)
        self.assertEqual([e["ev"] for e in events], ["hello", "summary"])

    def test_missing_file_raises_format_error(self):
        missing = Path(tempfile.gettempdir()) / "wt-missing-trace.jsonl"
        with self.assertRaises(TraceFormatError) as ctx:
            read_events(missing)
        self.assertIn("cannot read trace", str(ctx.exception))

    def test_empty_file_yields_no_events(self):
        path = self.write_trace([""])
        self.assertEqual(read_events(path), [])


class SummarizeTests(unittest.TestCase):
    def test_counts_and_sequence_range(self):
        events = [
            hello_event(1),
            syscall_event(2, vcpu=0),
            syscall_event(10, vcpu=1),
            sysret_event(11, vcpu=0),
            call_event(12),
            ret_event(13),
            summary_event(14),
        ]
        stats = summarize(events)
        self.assertEqual(stats.total, 7)
        self.assertEqual(stats.hello, 1)
        self.assertEqual(stats.syscalls, 2)
        self.assertEqual(stats.sysrets, 1)
        self.assertEqual(stats.calls, 1)
        self.assertEqual(stats.rets, 1)
        self.assertEqual(stats.summaries, 1)
        self.assertEqual(stats.first_seq, 1)
        self.assertEqual(stats.last_seq, 14)
        self.assertEqual(stats.per_vcpu, {0: 4, 1: 1})
        self.assertEqual(stats.unpaired_syscalls, 1)

    def test_empty(self):
        stats = summarize([])
        self.assertEqual(stats.total, 0)
        self.assertIsNone(stats.first_seq)
        self.assertIsNone(stats.last_seq)
        self.assertEqual(stats.per_vcpu, {})


if __name__ == "__main__":
    unittest.main()
