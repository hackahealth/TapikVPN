import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tapik_bridge.issue_reporter import COMPONENTS, EVENTS, MANUAL_REASONS, manual_preview
from tapik_bridge.local_report_store import (
    list_reports, record_event, submit_manual, STATE, LOCK,
)


@unittest.skipUnless(os.name == "posix", "POSIX private store only")
class ReportStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.d.chmod(0o700)

    def test_reload_dedupe_and_schema(self):
        self.assertFalse(record_event(self.d, "client", "disconnect"))
        self.assertTrue(record_event(self.d, "client", "runtime_crash"))
        self.assertTrue(record_event(self.d, "client", "runtime_crash"))
        value = list_reports(self.d)
        self.assertEqual(len(value["reports"]), 1)
        self.assertEqual(value["reports"][0]["count"], 2)
        self.assertEqual((self.d / STATE).stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.d / LOCK).stat().st_mode & 0o777, 0o600)

    def test_manual_confirmation(self):
        preview = manual_preview("client", "connection_problem")
        with self.assertRaises(ValueError):
            submit_manual(self.d, "client", "connection_problem", "bad")
        self.assertEqual(list_reports(self.d)["reports"], [])
        self.assertTrue(submit_manual(self.d, "client", "connection_problem",
                                      preview["fingerprint"]))
        self.assertEqual(list_reports(self.d)["reports"], [preview])

    def test_corruption_preserved(self):
        p = self.d / STATE
        for raw in (b"private data", b'{"schema":1,"schema":1,"rejected":0,"reports":[]}',
                    b'{"schema":1,"rejected":0,"reports":[{}]}'):
            p.write_bytes(raw)
            p.chmod(0o600)
            with self.assertRaises(ValueError):
                record_event(self.d, "bridge", "worker_failed")
            self.assertEqual(p.read_bytes(), raw)

    def test_bad_permissions(self):
        self.d.chmod(0o755)
        with self.assertRaises(ValueError):
            list_reports(self.d)
        self.d.chmod(0o700)
        record_event(self.d, "client", "runtime_crash")
        (self.d / STATE).chmod(0o644)
        with self.assertRaises(ValueError):
            list_reports(self.d)

    def test_symlink_refused(self):
        target = self.d / "target"
        target.write_text("private")
        target.chmod(0o600)
        (self.d / STATE).symlink_to(target)
        with self.assertRaises(OSError):
            list_reports(self.d)
        self.assertEqual(target.read_text(), "private")

    def test_cli_preview_submit_restart_list(self):
        def cli(*args):
            return subprocess.run([sys.executable, "-m", "tapik_bridge.local_report_store",
                                   *args], capture_output=True, text=True, check=True)
        preview = json.loads(cli("preview", "client", "update_problem").stdout)
        self.assertFalse((self.d / STATE).exists())
        args = ("submit", "client", "update_problem", "--directory", str(self.d),
                "--confirm", preview["fingerprint"])
        self.assertTrue(json.loads(cli(*args).stdout)["queued"])
        self.assertTrue(json.loads(cli(*args).stdout)["queued"])
        listed = json.loads(cli("list", "--directory", str(self.d)).stdout)
        self.assertEqual(listed["reports"][0]["count"], 2)
        self.assertEqual(listed["reports"][0]["fingerprint"], preview["fingerprint"])

    def test_capacity_preserves_existing_reports(self):
        for component in sorted(COMPONENTS):
            for event, severity in sorted(EVENTS.items()):
                if severity:
                    self.assertTrue(record_event(self.d, component, event))
        result = []
        for component in sorted(COMPONENTS):
            for reason in sorted(MANUAL_REASONS):
                p = manual_preview(component, reason)
                result.append(submit_manual(self.d, component, reason, p["fingerprint"]))
        value = list_reports(self.d)
        self.assertEqual(len(value["reports"]), 32)
        self.assertEqual(value["rejected"], 4)
        self.assertEqual(result.count(False), 4)

    def test_parallel_cli_deduplication(self):
        p = manual_preview("client", "update_problem")
        args = [sys.executable, "-m", "tapik_bridge.local_report_store",
                "submit", "client", "update_problem", "--directory", str(self.d),
                "--confirm", p["fingerprint"]]
        children = [subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    for _ in range(4)]
        for child in children:
            stdout, stderr = child.communicate(timeout=10)
            self.assertEqual(child.returncode, 0, stderr)
            self.assertTrue(json.loads(stdout)["queued"])
        self.assertEqual(list_reports(self.d)["reports"][0]["count"], 4)
