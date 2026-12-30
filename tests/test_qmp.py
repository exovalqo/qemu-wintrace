import json
import socket
import threading
import time
import unittest
from unittest import mock

from qemu_wintrace import qmp as qmp_mod
from qemu_wintrace.qmp import (
    QmpClient,
    QmpCommandError,
    QmpConnectError,
    QmpError,
    connect_qmp,
)
from qemu_wintrace.util import find_free_tcp_port


class ScriptedQmpServer(threading.Thread):
    """One-shot QMP server driven by a list of (request_matcher, responses)."""

    def __init__(self, greeting=None, replies=None, *, close_after=None):
        super().__init__(daemon=True)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(10)
        self.port = self.listener.getsockname()[1]
        self.greeting = greeting if greeting is not None else {"QMP": {"version": {}, "capabilities": []}}
        self.replies = replies or {}
        self.close_after = close_after
        self.received = []
        self.error = None
        self._ready = threading.Event()

    def run(self):
        conn = None
        try:
            self._ready.set()
            conn, _ = self.listener.accept()
            conn.settimeout(10)
            rfile = conn.makefile("rb")
            if self.greeting is not False:
                if isinstance(self.greeting, bytes):
                    conn.sendall(self.greeting)
                else:
                    conn.sendall((json.dumps(self.greeting) + "\r\n").encode("utf-8"))
            count = 0
            while True:
                line = rfile.readline()
                if not line:
                    break
                try:
                    request = json.loads(line.decode("utf-8"))
                except ValueError:
                    break
                count += 1
                command = request.get("execute")
                self.received.append(request)
                if self.close_after is not None and count >= self.close_after:
                    break
                action = self.replies.get(command)
                if callable(action):
                    action = action(request)
                if action is None:
                    action = [{"return": {}}]
                if isinstance(action, dict):
                    action = [action]
                for item in action:
                    if item == "SLEEP":
                        time.sleep(0.5)
                        continue
                    conn.sendall((json.dumps(item) + "\r\n").encode("utf-8"))
        except Exception as exc:  # pragma: no cover - thread failure diagnostics
            self.error = exc
        finally:
            try:
                if conn is not None:
                    conn.close()
            finally:
                self.listener.close()

    def start_server(self):
        self.start()
        self._ready.wait(2)
        return self


class QmpClientTests(unittest.TestCase):
    def connect(self, server):
        server.start_server()
        self.addCleanup(server.join, 2)
        client = QmpClient("127.0.0.1", server.port, timeout=2.0)
        self.addCleanup(client.close)
        client.connect()
        return client

    def test_capabilities_and_events(self):
        server = ScriptedQmpServer(
            replies={
                "qmp_capabilities": [
                    {"event": "RESUME", "data": {}},
                    {"return": {}},
                ],
                "query-status": [
                    {"event": "STOP", "data": {"reason": "host-qmp-quit"}},
                    {"return": {"running": False, "status": "paused"}},
                ],
                "quit": {"return": {}},
            }
        )
        client = self.connect(server)
        self.assertIn("QMP", client.greeting)
        self.assertEqual(client.capabilities(), {})
        self.assertEqual(
            client.execute("query-status"), {"running": False, "status": "paused"}
        )
        client.execute("quit")
        self.assertEqual(client.events, [
            {"event": "RESUME", "data": {}},
            {"event": "STOP", "data": {"reason": "host-qmp-quit"}},
        ])
        drained = client.drain_events()
        self.assertEqual(len(drained), 2)
        self.assertEqual(client.events, [])
        server.join(2)
        self.assertEqual(
            [r["execute"] for r in server.received],
            ["qmp_capabilities", "query-status", "quit"],
        )
        self.assertIsNone(server.error)

    def test_command_error(self):
        server = ScriptedQmpServer(
            replies={
                "loadvm": {
                    "error": {"class": "GenericError", "desc": "Snapshot not found"},
                }
            }
        )
        client = self.connect(server)
        with self.assertRaises(QmpCommandError) as ctx:
            client.execute("loadvm", {"name": "clean"})
        self.assertEqual(ctx.exception.command, "loadvm")
        self.assertIn("GenericError", str(ctx.exception))
        self.assertIn("Snapshot not found", str(ctx.exception))
        server.join(2)
        self.assertEqual(server.received[0]["arguments"], {"name": "clean"})

    def test_error_without_class_or_description(self):
        server = ScriptedQmpServer(replies={"weird": {"error": {}}})
        client = self.connect(server)
        with self.assertRaises(QmpCommandError) as ctx:
            client.execute("weird")
        self.assertEqual(str(ctx.exception), "QMP command failed (weird)")

    def test_connection_closed_raises_qmp_error(self):
        server = ScriptedQmpServer(close_after=1)
        client = self.connect(server)
        with self.assertRaises(QmpError) as ctx:
            client.execute("cont")
        self.assertIn("closed", str(ctx.exception))
        client.close()
        server.join(2)

    def test_timeout(self):
        server = ScriptedQmpServer(replies={"cont": ["SLEEP"]})
        client = self.connect(server)
        started = time.monotonic()
        with self.assertRaises(QmpError) as ctx:
            client.execute("cont", timeout=0.2)
        self.assertIn("timed out", str(ctx.exception))
        self.assertLess(time.monotonic() - started, 1.5)

    def test_connect_refused(self):
        port = find_free_tcp_port("127.0.0.1")
        client = QmpClient("127.0.0.1", port, timeout=0.5)
        with self.assertRaises(QmpConnectError):
            client.connect()
        client.close()

    def test_invalid_greeting(self):
        for greeting in (
            b"not json\r\n",
            b'{"something": "else"}\r\n',
            b"[]\r\n",
        ):
            server = ScriptedQmpServer(greeting=greeting)
            server.start_server()
            client = QmpClient("127.0.0.1", server.port, timeout=1.0)
            with self.assertRaises(QmpConnectError, msg=repr(greeting)):
                client.connect()
            client.close()
            server.join(2)

    def test_operations_require_connection(self):
        client = QmpClient("127.0.0.1", 1)
        with self.assertRaises(QmpError):
            client.execute("cont")
        client.close()
        with self.assertRaises(QmpError):
            client._send({})


class ConnectQmpTests(unittest.TestCase):
    def test_retries_until_server_appears(self):
        port = find_free_tcp_port("127.0.0.1")
        holder = {}

        def start_later():
            time.sleep(0.25)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))
            sock.listen(1)
            holder["listener"] = sock
            conn, _ = sock.accept()
            conn.sendall(b'{"QMP": {"version": {}, "capabilities": []}}\r\n')
            holder["conn"] = conn

        thread = threading.Thread(target=start_later, daemon=True)
        thread.start()
        client = connect_qmp("127.0.0.1", port, timeout=1.0, retry_for=3.0, poll_interval=0.05)
        try:
            self.assertIn("QMP", client.greeting)
        finally:
            client.close()
            thread.join(2)
            holder["conn"].close()
            holder["listener"].close()

    def test_times_out_when_nothing_listens(self):
        port = find_free_tcp_port("127.0.0.1")
        started = time.monotonic()
        with self.assertRaises(QmpConnectError) as ctx:
            connect_qmp("127.0.0.1", port, timeout=0.2, retry_for=0.3, poll_interval=0.05)
        self.assertIn("did not become available", str(ctx.exception))
        self.assertLess(time.monotonic() - started, 2.5)

    def test_stops_when_process_already_exited(self):
        port = find_free_tcp_port("127.0.0.1")
        process = mock.Mock()
        process.poll.return_value = 7
        started = time.monotonic()
        with self.assertRaises(QmpConnectError) as ctx:
            connect_qmp("127.0.0.1", port, timeout=0.2, retry_for=5.0, process=process)
        self.assertIn("exited with code 7", str(ctx.exception))
        self.assertLess(time.monotonic() - started, 1.0)

    def test_stops_when_process_exits_during_retries(self):
        port = find_free_tcp_port("127.0.0.1")
        process = mock.Mock()
        process.poll.side_effect = [None, None, None, 3]

        real_sleep = time.sleep

        def fast_sleep(_seconds):
            real_sleep(0.01)

        with mock.patch.object(qmp_mod.time, "sleep", side_effect=fast_sleep):
            with self.assertRaises(QmpConnectError) as ctx:
                connect_qmp("127.0.0.1", port, timeout=0.1, retry_for=5.0, process=process)
        self.assertIn("exited with code 3", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
