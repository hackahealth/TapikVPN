import json
import os
import tempfile
import unittest
from pathlib import Path

from tapik_bridge.issue_reporter import classify, manual_preview
from tapik_bridge.local_report_store import record_event, submit_manual
from tapik_bridge.issue_report_delivery import (
    AdminDelivery, DeliveryResult, REPOSITORY, LEDGER,
)


@unittest.skipUnless(os.name == "posix", "POSIX private ledger only")
class DeliveryTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.directory = Path(t.name)
        self.directory.chmod(0o700)
        self.session = object()
        self.fingerprint = classify("bridge", "runtime_crash").fingerprint
        record_event(self.directory, "bridge", "runtime_crash")
        self.calls = []

    def adapter(self, *, result=DeliveryResult("sent", 17), opt=True, manual=None,
                authorize=None, transport=None):
        def sender(repo, report):
            self.calls.append((repo, report))
            return result

        return AdminDelivery(
            self.directory,
            authorize=authorize or (lambda session: session is self.session),
            opt_in=lambda session: opt,
            transport=transport or sender,
            manual_consent=manual,
        )

    def approval(self, adapter, fingerprint=None):
        return adapter.preview(self.session, fingerprint or self.fingerprint)["approval"]

    def test_auth_and_opt_in_required(self):
        for adapter, session in ((self.adapter(), object()), (self.adapter(opt=False), self.session)):
            with self.assertRaises(PermissionError):
                adapter.preview(session, self.fingerprint)
            with self.assertRaises(PermissionError):
                adapter.deliver(session, self.fingerprint, "0" * 64)
        self.assertEqual(self.calls, [])
        self.assertFalse((self.directory / LEDGER).exists())

    def test_exact_snapshot_only(self):
        a = self.adapter()
        approved = self.approval(a)
        record_event(self.directory, "bridge", "runtime_crash")
        with self.assertRaises(ValueError):
            a.deliver(self.session, self.fingerprint, approved)
        self.assertEqual(self.calls, [])

    def test_fixed_repo_redacted_data_and_restart_dedupe(self):
        a = self.adapter()
        approved = self.approval(a)
        row = a.deliver(self.session, self.fingerprint, approved)
        self.assertEqual(row["state"], "sent")
        self.assertEqual(row["issue"], 17)
        self.assertEqual(self.calls, [(REPOSITORY, classify("bridge", "runtime_crash").preview())])
        b = self.adapter()
        self.assertEqual(b.receipt(self.session, self.fingerprint), row)
        self.assertEqual(b.deliver(self.session, self.fingerprint, approved), row)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual((self.directory / LEDGER).stat().st_mode & 0o777, 0o600)

    def test_definite_not_sent_bounded_retries(self):
        a = self.adapter(result=DeliveryResult("not_sent"))
        approved = self.approval(a)
        for expected in ("retryable", "retryable", "exhausted", "exhausted"):
            self.assertEqual(a.deliver(self.session, self.fingerprint, approved)["state"], expected)
        self.assertEqual(len(self.calls), 3)

    def test_ambiguity_does_not_repost_or_persist_secret(self):
        def broken(repo, report):
            self.calls.append((repo, report))
            raise RuntimeError("secret token https://private.example/address")
        a = self.adapter(transport=broken)
        approved = self.approval(a)
        self.assertEqual(a.deliver(self.session, self.fingerprint, approved)["state"], "uncertain")
        self.assertEqual(self.adapter().deliver(self.session, self.fingerprint, approved)["state"],
                         "uncertain")
        self.assertEqual(len(self.calls), 1)
        raw = (self.directory / LEDGER).read_text()
        self.assertNotIn("secret", raw)
        self.assertNotIn("https://", raw)

    def test_manual_requires_external_consent(self):
        p = manual_preview("client", "update_problem")
        submit_manual(self.directory, p["component"], p["event"], p["fingerprint"])
        a = self.adapter()
        approval = self.approval(a, p["fingerprint"])
        with self.assertRaises(PermissionError):
            a.deliver(self.session, p["fingerprint"], approval)
        approved = self.adapter(manual=lambda session, digest:
                                session is self.session and digest == approval)
        self.assertEqual(approved.deliver(self.session, p["fingerprint"], approval)["state"], "sent")
        self.assertEqual(self.calls, [(REPOSITORY, p)])

    def test_corrupt_ledger_blocks_send_and_preserves_data(self):
        ledger = self.directory / LEDGER
        ledger.write_text('{"schema":1,"entries":{},"raw":"secret"}')
        ledger.chmod(0o600)
        a = self.adapter()
        with self.assertRaises(ValueError):
            a.deliver(self.session, self.fingerprint, self.approval(a))
        self.assertEqual(self.calls, [])
        self.assertIn("secret", ledger.read_text())

    def test_transport_malformed_receipt_is_uncertain(self):
        a = self.adapter(transport=lambda repo, report: {"status": "sent", "issue": "token"})
        row = a.deliver(self.session, self.fingerprint, self.approval(a))
        self.assertEqual(row["state"], "uncertain")
        self.assertEqual(row["issue"], 0)

    def test_durable_reservation_before_transport(self):
        def sender(repo, payload):
            # Restart-like separate adapter sees the ambiguous reservation before send.
            row = self.adapter().receipt(self.session, self.fingerprint)
            self.assertEqual(row["state"], "uncertain")
            self.assertEqual(row["attempts"], 1)
            self.calls.append((repo, payload))
            return DeliveryResult("sent", 99)
        a = self.adapter(transport=sender)
        self.assertEqual(a.deliver(self.session, self.fingerprint, self.approval(a))["issue"], 99)
        self.assertEqual(len(self.calls), 1)
