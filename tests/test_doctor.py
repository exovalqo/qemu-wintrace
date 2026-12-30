import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from qemu_wintrace import doctor
from qemu_wintrace.config import parse_config
from qemu_wintrace.doctor import checks_to_dict, run_checks
from qemu_wintrace.qemu import QemuError, QemuProbe


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()
        self.plugin = self.tmp / "qemu_wintrace.dll"
        self.disk = self.tmp / "windows.qcow2"
        self.traces = self.tmp / "traces"
        self.plugin.write_bytes(b"MZ" + b"\x00" * 100)
        self.disk.write_bytes(b"\x00" * 4096)

    def config(self, **qemu):
        qemu_section = {
            "binary": str(self.tmp / "missing-qemu.exe"),
            "plugin": str(self.plugin),
        }
        qemu_section.update(qemu)
        return parse_config(
            {
                "qemu": qemu_section,
                "vm": {"disk": str(self.disk)},
                "trace": {"output_dir": str(self.traces)},
            },
            self.tmp,
        )

    def probe(self, supported=True, version="9.2.0"):
        return QemuProbe(
            binary=str(self.tmp / "qemu.exe"),
            version=version,
            plugin_supported=supported,
            plugin_help="Plugin options:\n  file=<loader>" if supported else "",
        )

    def test_missing_qemu_plugin_and_disk(self):
        config = self.config(
            binary=str(self.tmp / "missing-qemu.exe"),
            plugin=str(self.tmp / "missing.dll"),
        )
        config = parse_config(
            {
                "qemu": {"binary": str(self.tmp / "missing-qemu.exe"), "plugin": str(self.tmp / "missing.dll")},
                "vm": {"disk": str(self.tmp / "missing.qcow2")},
                "trace": {"output_dir": str(self.traces)},
            },
            self.tmp,
        )
        checks = run_checks(config)
        by_name = {c.name: c for c in checks}
        self.assertEqual(by_name["qemu"].status, "fail")
        self.assertIn("install QEMU 9.x", by_name["qemu"].detail)
        self.assertNotIn("tcg-plugins", by_name)
        self.assertEqual(by_name["plugin-dll"].status, "fail")
        self.assertEqual(by_name["disk"].status, "fail")
        self.assertEqual(by_name["accelerator"].status, "ok")
        self.assertIn(by_name["disk-space"].status, ("ok", "warn"))
        payload = checks_to_dict(checks)
        self.assertFalse(payload["ok"])
        self.assertEqual(len(payload["checks"]), len(checks))

    def test_all_checks_pass_with_working_qemu(self):
        config = self.config()
        with mock.patch.object(doctor, "resolve_qemu_binary", return_value=str(self.tmp / "qemu.exe")), mock.patch.object(
            doctor, "probe_qemu", return_value=self.probe()
        ):
            checks = run_checks(config)
        by_name = {c.name: c for c in checks}
        self.assertTrue(all(c.status in ("ok", "warn") for c in checks), [(c.name, c.status, c.detail) for c in checks])
        self.assertEqual(by_name["qemu"].status, "ok")
        self.assertIn("9.2.0", by_name["qemu"].detail)
        self.assertEqual(by_name["tcg-plugins"].status, "ok")
        self.assertIn("-plugin", by_name["tcg-plugins"].detail)
        self.assertEqual(by_name["plugin-dll"].status, "ok")
        self.assertEqual(by_name["disk"].status, "ok")
        self.assertIn("4.0 KiB", by_name["disk"].detail)
        self.assertIn("format qcow2", by_name["disk"].detail)
        self.assertTrue(checks_to_dict(checks)["ok"])

    def test_qemu_without_plugin_support_fails(self):
        config = self.config()
        with mock.patch.object(doctor, "resolve_qemu_binary", return_value=str(self.tmp / "qemu.exe")), mock.patch.object(
            doctor, "probe_qemu", return_value=self.probe(supported=False, version=None)
        ):
            checks = run_checks(config)
        by_name = {c.name: c for c in checks}
        self.assertEqual(by_name["qemu"].status, "ok")
        self.assertIn("unknown version", by_name["qemu"].detail)
        self.assertEqual(by_name["tcg-plugins"].status, "fail")
        self.assertIn("-plugin help", by_name["tcg-plugins"].detail)

    def test_probe_failure_is_reported_as_fail(self):
        config = self.config()
        with mock.patch.object(doctor, "resolve_qemu_binary", return_value=str(self.tmp / "qemu.exe")), mock.patch.object(
            doctor, "probe_qemu", side_effect=QemuError("cannot run qemu: permission denied")
        ):
            checks = run_checks(config)
        by_name = {c.name: c for c in checks}
        self.assertEqual(by_name["qemu"].status, "fail")
        self.assertIn("permission denied", by_name["qemu"].detail)

    def test_low_disk_space_warns(self):
        config = self.config()
        low = SimpleNamespace(free=1 * 1024 ** 3)
        high = SimpleNamespace(free=100 * 1024 ** 3)
        with mock.patch.object(doctor, "resolve_qemu_binary", return_value=None), mock.patch.object(
            doctor.shutil, "disk_usage", return_value=low
        ):
            checks = {c.name: c for c in run_checks(config)}
        self.assertEqual(checks["disk-space"].status, "warn")
        self.assertIn("5+ GiB recommended", checks["disk-space"].detail)
        with mock.patch.object(doctor, "resolve_qemu_binary", return_value=None), mock.patch.object(
            doctor.shutil, "disk_usage", return_value=high
        ):
            checks = {c.name: c for c in run_checks(config)}
        self.assertEqual(checks["disk-space"].status, "ok")

    def test_disk_usage_failure_warns(self):
        config = self.config()
        with mock.patch.object(doctor, "resolve_qemu_binary", return_value=None), mock.patch.object(
            doctor.shutil, "disk_usage", side_effect=OSError("nope")
        ):
            checks = {c.name: c for c in run_checks(config)}
        self.assertEqual(checks["disk-space"].status, "warn")
        self.assertIn("cannot query free space", checks["disk-space"].detail)


if __name__ == "__main__":
    unittest.main()
