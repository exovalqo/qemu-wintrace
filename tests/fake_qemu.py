#!/usr/bin/env python3
"""Stand-in QEMU process used by the end-to-end tests.

It accepts the subset of QEMU arguments that qemu-wintrace passes, exposes a
QMP server on loopback, answers the handful of commands the session
controller sends and writes plugin-style JSON Lines to the ``-D`` path.

Behaviour is controlled with environment variables:

``FAKE_QEMU_MODE``
    ``normal`` (default), ``exit-early``, ``no-qmp``, ``refuse-loadvm``,
    ``exit-midrun`` or ``hang-after-quit``.
``FAKE_QEMU_EVENTS``
    number of syscall/sysret pairs to emit (default 2).
``FAKE_QEMU_RECORD``
    if set, ``{"argv": [...], "commands": [...]}`` is written to this path.
"""

import json
import os
import socket
import sys
import time


def find_option(argv, name):
    try:
        index = argv.index(name)
    except ValueError:
        return None
    if index + 1 >= len(argv):
        return None
    return argv[index + 1]


def parse_qmp(value):
    spec = value.split(",", 1)[0]
    if not spec.startswith("tcp:"):
        raise SystemExit("fake_qemu: unsupported -qmp %r" % value)
    host, port = spec[4:].rsplit(":", 1)
    return host, int(port)


def build_events(count, plugin_option):
    # Parse the comma-separated key=value options after the plugin path.
    # Substring checks would confuse "calls=on" with "syscalls=on".
    options = {}
    for part in plugin_option.split(","):
        if "=" in part:
            key, value = part.split("=", 1)
            options[key] = value
    syscalls_on = options.get("syscalls", "on") == "on"
    calls_on = options.get("calls", "off") == "on"
    stack_args_on = options.get("stack_args", "on") == "on"
    events = []
    seq = 0

    def add(obj):
        nonlocal seq
        seq += 1
        record = {"v": 1}
        record.update(obj)
        record["seq"] = seq
        events.append(record)

    add(
        {
            "ev": "hello",
            "plugin": "qemu-wintrace",
            "plugin_version": "0.1.0",
            "api": 4,
            "target": "x86_64",
            "vcpus": 1,
            "syscalls": syscalls_on,
            "calls": calls_on,
            "stack_args": stack_args_on,
            "host_time_us": 1000,
        }
    )
    if syscalls_on:
        for index in range(count):
            add(
                {
                    "ev": "syscall",
                    "t": 1000 + index * 10,
                    "vcpu": 0,
                    "pc": "0x7ffb12345678",
                    "num": 0x55,
                    "args": ["0x1", "0x2", "0x3", "0x4"],
                }
            )
            add(
                {
                    "ev": "sysret",
                    "t": 1001 + index * 10,
                    "vcpu": 0,
                    "pc": "0x7ffb1234567c",
                    "num": 0x55,
                    "ret": 0,
                }
            )
    if calls_on:
        add(
            {
                "ev": "call",
                "t": 1100,
                "vcpu": 0,
                "pc": "0x7ffb12340010",
                "kind": "direct",
                "target": "0x7ffb12340100",
            }
        )
        add(
            {
                "ev": "ret",
                "t": 1101,
                "vcpu": 0,
                "pc": "0x7ffb12340105",
                "target": "0x7ffb12340015",
            }
        )
    add(
        {
            "ev": "summary",
            "host_time_us": 2000,
            "syscalls": sum(1 for e in events if e["ev"] == "syscall"),
            "sysrets": sum(1 for e in events if e["ev"] == "sysret"),
            "calls": sum(1 for e in events if e["ev"] == "call"),
            "rets": sum(1 for e in events if e["ev"] == "ret"),
            "pending_syscalls": 0,
        }
    )
    return events


def write_events(path, events):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event, separators=(",", ":")) + "\n")


def write_record(path, argv, commands):
    if not path:
        return
    temp = path + ".tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        json.dump({"argv": argv, "commands": commands}, handle)
    os.replace(temp, path)


def main():
    argv = sys.argv[1:]
    record_path = os.environ.get("FAKE_QEMU_RECORD")
    mode = os.environ.get("FAKE_QEMU_MODE", "normal")
    try:
        count = int(os.environ.get("FAKE_QEMU_EVENTS", "2"))
    except ValueError:
        count = 2
    commands = []
    print("fake-qemu: started with %d arguments" % len(argv), flush=True)

    if mode == "exit-early":
        print("fake-qemu: no bootable device", file=sys.stderr, flush=True)
        write_record(record_path, argv, commands)
        return 3

    if mode == "no-qmp":
        print("fake-qemu: qmp server disabled", file=sys.stderr, flush=True)
        time.sleep(30)
        return 0

    qmp = find_option(argv, "-qmp")
    log_path = find_option(argv, "-D")
    plugin_option = find_option(argv, "-plugin") or ""
    if not qmp or not log_path:
        print("fake-qemu: missing -qmp or -D", file=sys.stderr, flush=True)
        return 2
    host, port = parse_qmp(qmp)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(1)
    conn = None
    try:
        conn, _ = listener.accept()
        rfile = conn.makefile("rb")

        def send(obj):
            conn.sendall((json.dumps(obj) + "\r\n").encode("utf-8"))

        send(
            {
                "QMP": {
                    "version": {
                        "qemu": {"major": 9, "minor": 2, "micro": 0},
                        "package": "fake",
                    },
                    "capabilities": [],
                }
            }
        )
        while True:
            line = rfile.readline()
            if not line:
                break
            try:
                request = json.loads(line.decode("utf-8"))
            except ValueError:
                break
            command = request.get("execute")
            arguments = request.get("arguments") or {}
            commands.append({"execute": command, "arguments": arguments})
            if command == "qmp_capabilities":
                send({"return": {}})
            elif command == "loadvm":
                if mode == "refuse-loadvm":
                    send(
                        {
                            "error": {
                                "class": "GenericError",
                                "desc": "Snapshot not found: %s"
                                % arguments.get("name"),
                            }
                        }
                    )
                else:
                    send({"return": {}})
            elif command == "cont":
                send({"return": {}})
                if mode == "exit-midrun":
                    write_events(log_path, build_events(count, plugin_option)[:3])
                    print("fake-qemu: guest triple fault", file=sys.stderr, flush=True)
                    write_record(record_path, argv, commands)
                    return 5
                write_events(log_path, build_events(count, plugin_option))
            elif command == "quit":
                send({"return": {}})
                write_record(record_path, argv, commands)
                if mode == "hang-after-quit":
                    time.sleep(30)
                return 0
            elif command == "query-status":
                send({"return": {"running": True, "status": "running"}})
            else:
                send(
                    {
                        "error": {
                            "class": "CommandNotFound",
                            "desc": "unknown command %r" % command,
                        }
                    }
                )
    finally:
        try:
            if conn is not None:
                conn.close()
        finally:
            listener.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
