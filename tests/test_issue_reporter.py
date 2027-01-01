import unittest

from tapik_bridge.issue_reporter import (
    DedupeQueue, Report, classify, manual_preview, parse_preview,
)


class IssueReporterTests(unittest.TestCase):
    def test_expected_events_do_not_report(self):
        queue = DedupeQueue()
        for event in ("disconnect", "shutdown", "cancelled",
                      "connection_timeout", "authentication_rejected"):
            self.assertIsNone(classify("client", event))
            self.assertFalse(queue.record("client", event))
        self.assertEqual(queue.previews(), [])

    def test_genuine_failures(self):
        self.assertEqual(classify("client", "runtime_crash").severity, "critical")
        self.assertEqual(classify("updater", "integrity_failure").severity, "high")
        self.assertEqual(classify("worker", "worker_failed").severity, "high")

    def test_no_secret_or_raw_stack_input(self):
        for bad in ("http://127.0.0.1", "user:pass", "traceback line 3", "device-id", None):
            with self.assertRaises(ValueError):
                classify("client", bad)
            with self.assertRaises(ValueError):
                manual_preview("client", bad)
            with self.assertRaises(ValueError):
                classify(bad, "runtime_crash")

    def test_fingerprint_deterministic_component_sensitive(self):
        a = classify("client", "startup_crash")
        self.assertEqual(a.fingerprint, classify("client", "startup_crash").fingerprint)
        self.assertNotEqual(a.fingerprint, classify("bridge", "startup_crash").fingerprint)
        self.assertEqual(len(a.fingerprint), 64)

    def test_bounded_queue_dedupe_and_preserve(self):
        q = DedupeQueue(1)
        self.assertTrue(q.record("client", "startup_crash"))
        self.assertTrue(q.record("client", "startup_crash"))
        self.assertFalse(q.record("bridge", "runtime_crash"))
        self.assertEqual(q.rejected_count, 1)
        self.assertEqual(len(q.previews()), 1)
        self.assertEqual(q.previews()[0]["count"], 2)
        self.assertEqual(q.previews()[0]["event"], "startup_crash")
        q.previews()[0]["count"] = 999
        self.assertEqual(q.previews()[0]["count"], 2)

    def test_manual_not_enqueued(self):
        q = DedupeQueue()
        report = manual_preview("bridge", "connection_problem")
        self.assertEqual(report["severity"], "manual")
        self.assertTrue(report["manual"])
        self.assertEqual(parse_preview(report).preview(), report)
        self.assertEqual(q.previews(), [])

    def test_schema_strict(self):
        preview = classify("worker", "worker_failed").preview()
        self.assertEqual(parse_preview(preview).preview(), preview)
        for key, value in (("raw_stack", "credential"), ("schema", True),
                           ("count", True), ("count", 65536), ("manual", 0),
                           ("fingerprint", "bad"), ("severity", "critical"),
                           ("component", "https://example.org"), ("event", "disconnect")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                parse_preview(dict(preview, **{key: value}))

    def test_invalid_bounds(self):
        for capacity in (True, 0, 129):
            with self.assertRaises(ValueError):
                DedupeQueue(capacity)
        with self.assertRaises(ValueError):
            Report("client", "runtime_crash", "critical", 0)
