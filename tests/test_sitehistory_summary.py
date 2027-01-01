"""Offline summary only: fixture histories, no DNS/socket calls, no implicit writes."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tapik_bridge.diagnose import __main__ as cli, sitehistory as h, sitehistory_summary as ss
from tapik_bridge import gui_target_diagnostics as gui
from tapik_bridge.diagnose import sitecheck as sc
from test_sitehistory import report
from test_sitecheck import FakeNet, FakeTLS, HOST, IP


class SummaryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "history.json"
        self.input = Path(self.temp.name) / "import.json"

    def _add(self, latency=None, **kwargs):
        value = report(**kwargs)
        if latency is not None:
            value["stages"]["tcp"]["ms"] = latency
        h.append_report(self.path, value)
        return value

    def _cancel_after_dns(self):
        net = FakeNet()
        value = sc.run_sitecheck(HOST, resolver=lambda *_: [IP], net=net,
                                 tls_context=FakeTLS(), cancelled=lambda: bool(net.calls))
        self.assertEqual(value["result"], "cancelled")
        self.assertEqual(value["stages"]["dns"]["status"], "passed")
        value["stages"]["dns"]["ms"] = 99999
        h.append_report(self.path, value)

    def test_groups_and_latency_samples_are_separate(self):
        self._add(10)
        self._add(30)
        self._add(20, error=TimeoutError())
        self._cancel_after_dns()
        self._add(5, http=True)
        imported = report()
        imported["stages"]["tcp"]["ms"] = 1000
        self.input.write_text(json.dumps(imported))
        h.import_report(self.path, self.input)
        before = self.path.read_bytes()
        summary = ss.summarize(self.path)
        self.assertEqual(summary["entry_count"], 6)
        self.assertEqual(self.path.read_bytes(), before)
        groups = {(g["scheme"], g["source"]): g for g in summary["groups"]}
        self.assertEqual(len(groups), 3)
        local = groups["https", "local"]
        self.assertEqual(local["results"]["http_response"], 2)
        self.assertEqual(local["results"]["inconclusive"], 1)
        self.assertEqual(local["results"]["cancelled"], 1)
        timing = local["stages"]["tcp"]["successful_stage_duration"]
        self.assertEqual(timing, {"count": 3, "min_ms": 10, "median_ms": 20, "max_ms": 30,
                                 "first_id": 1, "last_id": 3, "last_minus_first_observation_ms": 10})
        self.assertEqual(local["stages"]["http"]["successful_stage_duration"]["count"], 2)
        self.assertEqual(local["stages"]["dns"]["outcomes"]["passed"], 4)
        self.assertEqual(local["stages"]["dns"]["successful_stage_duration"]["count"], 3)
        self.assertLess(local["stages"]["dns"]["successful_stage_duration"]["max_ms"], 99999)
        self.assertEqual(local["stages"]["tcp"]["outcomes"]["cancelled"], 1)
        self.assertEqual(local["stages"]["http"]["outcomes"]["not_run"], 1)
        self.assertEqual(local["stages"]["http"]["evidence_counts"]["timeout"], 1)
        self.assertEqual(groups["https", "imported_unverified"]["stages"]["tcp"]["successful_stage_duration"]["median_ms"], 1000)
        self.assertEqual(groups["http", "local"]["stages"]["tls"]["outcomes"]["not_applicable"], 1)

    def test_ordered_observations_keep_states_but_cancelled_not_latency(self):
        self._add(15)
        self._cancel_after_dns()
        self._add(25, error=TimeoutError())
        summary = ss.summarize(self.path)
        self.assertEqual(summary["sample_order"], "history_entry_id")
        self.assertEqual(summary["recorded_at_meaning"], "local_record_or_import_time")
        self.assertEqual([x["id"] for x in summary["observations"]], [1,2,3])
        cancelled = summary["observations"][1]
        self.assertEqual(cancelled["result"], "cancelled")
        self.assertEqual(cancelled["stages"]["dns"]["observed_duration_ms"], 99999)
        self.assertIsNone(cancelled["stages"]["dns"]["latency_sample_ms"])
        self.assertEqual(cancelled["stages"]["tls"]["status"], "not_run")
        failed = summary["observations"][2]
        self.assertEqual(failed["stages"]["http"]["status"], "failed")
        self.assertIsNone(failed["stages"]["http"]["latency_sample_ms"])
        self.assertEqual(failed["stages"]["tcp"]["latency_sample_ms"], 25)

    def test_summary_no_target_or_cause_claim(self):
        self._add()
        result = ss.summarize(self.path)
        raw = json.dumps(result)
        for forbidden in (HOST, IP, str(self.path), "password", "address_family", "attempted_address_count"):
            self.assertNotIn(forbidden, raw)
        self.assertEqual(result["target_identity"], "not_recorded")
        self.assertEqual(result["same_target_or_path"], "unknown")
        self.assertEqual(result["cause"], "not_determined")
        self.assertEqual(result["packet_loss"], "not_measured")
        self.assertEqual(result["throughput"], "not_measured")
        self.assertNotIn("availability", raw)

    def test_empty_history_no_creation_and_no_zero_samples(self):
        result = ss.summarize(self.path)
        self.assertEqual(result["entry_count"], 0)
        self.assertEqual(result["groups"], [])
        self.assertEqual(result["observations"], [])
        self.assertFalse(self.path.exists())
        self._cancel_after_dns()
        summary = ss.summarize(self.path)
        durations = summary["groups"][0]["stages"]["dns"]["successful_stage_duration"]
        self.assertEqual(durations["count"], 0)
        self.assertIsNone(durations["median_ms"])
        self.assertIsNone(durations["last_minus_first_observation_ms"])

    def test_one_sample_no_artificial_change(self):
        self._add(0)
        timing = ss.summarize(self.path)["groups"][0]["stages"]["tcp"]["successful_stage_duration"]
        self.assertEqual(timing["median_ms"], 0)
        self.assertIsNone(timing["last_minus_first_observation_ms"])

    def test_invalid_history_rejected_without_rewrite(self):
        self._add()
        broken = json.loads(self.path.read_bytes())
        broken["entries"][0]["report"]["host"] = "user:pass@private.example"
        self.path.write_text(json.dumps(broken))
        original = self.path.read_bytes()
        with self.assertRaises(h.HistoryError):
            ss.summarize(self.path)
        self.assertEqual(self.path.read_bytes(), original)

    def test_maximum_history_has_bounded_summary(self):
        item = report()
        for _ in range(h.MAX_ENTRIES):
            h.append_report(self.path, item)
        result = ss.summarize(self.path)
        self.assertEqual(result["entry_count"], h.MAX_ENTRIES)
        self.assertLessEqual(len(json.dumps(result, indent=2).encode()), ss.MAX_SUMMARY_BYTES)
        self.assertEqual(result["groups"][0]["stages"]["tcp"]["successful_stage_duration"]["count"], h.MAX_ENTRIES)

    def test_explicit_summary_output_cli_no_probe_or_write(self):
        self._add()
        before = self.path.read_bytes()
        with mock.patch.object(cli, "run_sitecheck") as site, mock.patch.object(cli, "run_configtest") as config, \
                mock.patch.object(cli, "run") as legacy, contextlib.redirect_stdout(io.StringIO()) as out:
            rc = cli.main(["--site-history", str(self.path), "--site-summary"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["kind"], "site_check_history_summary")
        site.assert_not_called()
        config.assert_not_called()
        legacy.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)

    def test_summary_conflicting_cli_operations_refused(self):
        for args in (["--site-summary"], ["--site-summary", "--site-history", str(self.path), "--site-check", HOST],
                     ["--site-summary", "--site-history", str(self.path), "--site-compare", "1", "2"],
                     ["--site-summary", "--site-history", str(self.path), "--site-import", str(self.input)],
                     ["--site-summary", "--config-host", HOST, "--config-port", "443", "--config-probe"]):
            with mock.patch.object(cli, "run_sitecheck") as site, mock.patch.object(cli, "run_configtest") as config, \
                    self.assertRaises(SystemExit):
                cli.main(args)
            site.assert_not_called()
            config.assert_not_called()

    def test_gui_rows_display_provenance_counts_and_cancelled_distinct(self):
        self._add(3)
        self._cancel_after_dns()
        self.input.write_text(json.dumps(report()))
        h.import_report(self.path, self.input)
        summary = ss.summarize(self.path)
        rows = gui.summary_rows(summary)
        self.assertIn("Imported (unverified)", str(rows))
        self.assertIn("Cancelled 1", str(rows))
        self.assertIn("Successful duration samples 1", str(rows))
        trend = gui.trend_rows(summary)
        self.assertEqual(len(trend), 3)
        self.assertIn("Cancelled (not a failure)", str(trend[1]))
        self.assertEqual(trend[1][-1], "— / — / — / —")
        self.assertIn("Imported (unverified)", str(trend[2]))
        self.assertNotIn(HOST, str(rows) + str(trend))
        self.assertNotIn(IP, str(rows) + str(trend))
