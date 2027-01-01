"""Local Site Check history: strictly redacted fixtures; no external networking."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tapik_bridge.diagnose import __main__ as cli, sitehistory as h
from tapik_bridge.diagnose import sitecheck as sc
from test_sitecheck import FakeNet, FakeSocket, FakeTLS, HOST, IP


def report(*, cancelled=False, http=False, error=None):
    net = FakeNet(FakeSocket(error=error))
    return sc.run_sitecheck(("http://" if http else "https://") + HOST,
                            resolver=lambda *_: [IP], net=net, tls_context=FakeTLS(),
                            cancelled=lambda: cancelled)


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "history.json"
        self.input = Path(self.tmp.name) / "import.json"

    def test_save_reload_preserves_only_valid_evidence(self):
        a = report()
        self.assertEqual(h.append_report(self.path, a), 1)
        self.assertEqual(h.append_report(self.path, report(http=True)), 2)
        result = h.read_history(self.path)
        self.assertEqual(len(result["entries"]), 2)
        self.assertEqual(result["entries"][0]["report"], a)
        self.assertEqual(result["entries"][0]["source"], "local")
        self.assertTrue(result["entries"][0]["recorded_at"].endswith("Z"))
        content = self.path.read_text()
        self.assertNotIn(HOST, content)
        self.assertNotIn(IP, content)
        self.assertNotIn("Secret-Header", content)
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_import_provenance_is_not_local(self):
        self.input.write_text(json.dumps(report()))
        self.assertEqual(h.import_report(self.path, self.input), 1)
        self.assertEqual(h.read_history(self.path)["entries"][0]["source"], "imported_unverified")

    def test_reject_unknown_fields_and_secret_strings(self):
        for mutation in (
            lambda r: r.update({"target": "https://user:pass@private.example?token=secret"}),
            lambda r: r["stages"]["dns"].update({"ip": "192.168.1.1"}),
            lambda r: r["stages"]["tcp"].update(evidence="<script>secret</script>"),
            lambda r: r.update(cause="filtering"),
            lambda r: r.update(address_count=True),
            lambda r: r["stages"]["dns"].update(ms="secret"),
            lambda r: r.update(redacted=False),
        ):
            with self.subTest(mutation=mutation):
                bad = report()
                mutation(bad)
                self.input.write_text(json.dumps(bad))
                with self.assertRaises(h.HistoryError) as e:
                    h.import_report(self.path, self.input)
                self.assertNotIn("secret", str(e.exception))
                self.assertFalse(self.path.exists())

    def test_reject_impossible_stage_facts(self):
        for changes in (
            {"attempted_address_count": 0}, {"http_status": 999}, {"result": "inconclusive"},
            {"address_count": 0}, {"address_family": 5}, {"port": 80},
        ):
            bad = report()
            bad.update(changes)
            with self.assertRaises(h.HistoryError):
                h.validate_report(bad)
        bad = report(cancelled=True)
        bad["stages"]["tcp"].update(status="passed", ms=1, evidence="connection_established")
        with self.assertRaises(h.HistoryError):
            h.validate_report(bad)
        bad = report()
        bad["stages"]["dns"]["ms"] = float("inf")
        with self.assertRaises(h.HistoryError):
            h.validate_report(bad)

    def test_corrupt_duplicate_nonfinite_and_oversized_import(self):
        for raw in (b"{bad", b'{"schema":1,"schema":1}', b'{"x":NaN}', b'null',
                    b"[" * 2000 + b"]" * 2000, b" " * (h.MAX_REPORT_BYTES + 1), b"\xff"):
            with self.subTest(raw=raw[:20]):
                self.input.write_bytes(raw)
                with self.assertRaises(h.HistoryError):
                    h.import_report(self.path, self.input)
                self.assertFalse(self.path.exists())

    def test_existing_corrupt_history_never_overwritten(self):
        for raw in (b'null', b'{"old":1}', b'{broken', b" " * (h.MAX_HISTORY_BYTES + 1)):
            self.path.write_bytes(raw)
            with self.assertRaises(h.HistoryError):
                h.append_report(self.path, report())
            self.assertEqual(self.path.read_bytes(), raw)
            self.assertFalse(self.path.with_name(self.path.name + ".lock").exists())

    def test_import_failure_preserves_valid_history(self):
        h.append_report(self.path, report())
        before = self.path.read_bytes()
        self.input.write_text("bad")
        with self.assertRaises(h.HistoryError):
            h.import_report(self.path, self.input)
        self.assertEqual(self.path.read_bytes(), before)

    def test_cancelled_stored_as_cancelled_not_failure(self):
        h.append_report(self.path, report())
        h.append_report(self.path, report(cancelled=True))
        result = h.compare_entries(self.path, 1, 2)
        self.assertEqual(result["second_result"], "cancelled")
        self.assertEqual(result["stages"]["dns"]["second_status"], "cancelled")
        self.assertEqual(result["stages"]["tcp"]["second_status"], "not_run")
        self.assertTrue(all(row["delta_ms"] is None for row in result["stages"].values()))

    def test_comparison_only_observed_compatible_stages(self):
        a, b = report(), report()
        a["stages"]["tcp"]["ms"] = 3.25
        b["stages"]["tcp"]["ms"] = 8.75
        h.append_report(self.path, a)
        h.append_report(self.path, b)
        result = h.compare_entries(self.path, 1, 2)
        self.assertEqual(result["stages"]["tcp"]["delta_ms"], 5.5)
        self.assertEqual(result["same_target_or_path"], "unknown")
        self.assertEqual(result["target_identity"], "not_recorded")
        self.assertEqual(result["cause"], "not_determined")
        h.append_report(self.path, report(http=True))
        self.assertTrue(all(row["delta_ms"] is None for row in h.compare_entries(self.path, 1, 3)["stages"].values()))
        h.append_report(self.path, report(error=TimeoutError()))
        failed = h.compare_entries(self.path, 1, 4)["stages"]["http"]
        self.assertEqual(failed["second_status"], "failed")
        self.assertIsNone(failed["delta_ms"])
        with self.assertRaises(h.HistoryError):
            h.compare_entries(self.path, 1, 999)

    def test_entry_limit_does_not_drop_records(self):
        h.append_report(self.path, report())
        before = self.path.read_bytes()
        with mock.patch.object(h, "MAX_ENTRIES", 1), self.assertRaises(h.HistoryError):
            h.append_report(self.path, report())
        self.assertEqual(self.path.read_bytes(), before)

    def test_lock_contention_and_failed_replace_preserve_file(self):
        h.append_report(self.path, report())
        before = self.path.read_bytes()
        lock = self.path.with_name(self.path.name + ".lock")
        lock.write_text("in-use")
        with self.assertRaises(h.HistoryError):
            h.append_report(self.path, report())
        self.assertEqual(lock.read_text(), "in-use")
        lock.unlink()
        with mock.patch.object(h.os, "replace", side_effect=OSError), self.assertRaises(h.HistoryError):
            h.append_report(self.path, report())
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(lock.exists())
        self.assertEqual(list(self.path.parent.glob(".site-history-*")), [])

    def test_symlink_and_non_json_rejected(self):
        self.input.write_text(json.dumps(report()))
        try:
            self.path.symlink_to(self.input)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        original = self.input.read_bytes()
        with self.assertRaises(h.HistoryError):
            h.read_history(self.path)
        with self.assertRaises(h.HistoryError):
            h.append_report(self.path, report())
        self.assertEqual(self.input.read_bytes(), original)
        with self.assertRaises(h.HistoryError):
            h.read_history(self.path.with_suffix(".txt"))

    def test_cli_save_reload_import_compare_and_no_probe(self):
        with mock.patch.object(cli, "run_sitecheck", return_value=report()) as probe:
            self.assertEqual(self._cli(["--site-check", HOST, "--site-history", str(self.path)])[0], 0)
            self.assertEqual(probe.call_count, 1)
            self.input.write_text(json.dumps(report()))
            rc, out, err = self._cli(["--site-history", str(self.path), "--site-import", str(self.input)])
            self.assertEqual((rc, json.loads(out)["source"]), (0, "imported_unverified"))
            rc, out, err = self._cli(["--site-history", str(self.path)])
            self.assertEqual((rc, len(json.loads(out)["entries"])), (0, 2))
            rc, out, err = self._cli(["--site-history", str(self.path), "--site-compare", "1", "2"])
            self.assertEqual((rc, json.loads(out)["second_source"]), (0, "imported_unverified"))
            self.assertEqual(probe.call_count, 1)

    def test_cli_cancel_retains_exit_130(self):
        with mock.patch.object(cli, "run_sitecheck", return_value=report(cancelled=True)):
            rc, out, err = self._cli(["--site-check", HOST, "--site-history", str(self.path)])
        self.assertEqual(rc, 130)
        self.assertEqual(json.loads(out)["result"], "cancelled")
        self.assertEqual(h.read_history(self.path)["entries"][0]["report"]["result"], "cancelled")

    def test_cli_invalid_import_no_network_or_secret_output(self):
        self.input.write_text('{"credential":"secret"}')
        with mock.patch.object(cli, "run_sitecheck") as probe:
            rc, out, err = self._cli(["--site-history", str(self.path), "--site-import", str(self.input)])
        self.assertEqual(rc, 2)
        self.assertNotIn("secret", out + err)
        probe.assert_not_called()
        self.assertFalse(self.path.exists())

    def _cli(self, args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli.main(args)
        return rc, stdout.getvalue(), stderr.getvalue()
