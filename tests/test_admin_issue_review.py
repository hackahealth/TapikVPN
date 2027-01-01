import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tapik_bridge.admin_issue_review import (
    review_file, list_queue, review_queue, review_receipt, export_review,
)
from tapik_bridge.issue_reporter import manual_preview, classify
from tapik_bridge.issue_report_delivery import AdminDelivery, DeliveryResult
from tapik_bridge.local_report_store import record_event, submit_manual


class AdminReviewFileTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.source = self.root / "report.json"
        self.output = self.root / "preview.json"
        self.report = manual_preview("client", "connection_problem")
        self.source.write_text(json.dumps(self.report))

    def test_file_review_and_explicit_review_export(self):
        review = review_file(self.source)
        self.assertEqual(review["source"], "local_file_unverified_origin")
        self.assertTrue(review["requires_originator_external_consent"])
        self.assertFalse(review["external_publication_authorized"])
        with self.assertRaises(ValueError):
            export_review(review, self.output, confirmed_digest="0"*64)
        self.assertFalse(self.output.exists())
        result = export_review(review, self.output, confirmed_digest=review["approval"])
        self.assertEqual(result["status"], "review_exported_locally_not_submitted")
        exported = json.loads(self.output.read_text())
        self.assertEqual(exported["payload"], review["payload"])
        self.assertEqual(exported["approval"], review["approval"])
        self.assertEqual(exported["proposed_issue"], review["proposed_issue"])
        self.assertEqual(json.loads(review["proposed_issue"]["body"].split("\n\n", 1)[1]), self.report)
        self.assertFalse(exported["external_publication_authorized"])
        with self.assertRaises(FileExistsError):
            export_review(review, self.output, confirmed_digest=review["approval"])
        # A review itself cannot masquerade as a fresh client report.
        with self.assertRaises(ValueError):
            review_file(self.output)

    def test_refuse_forged_and_non_manual_import(self):
        for data in (dict(self.report, credential="secret"), dict(self.report, count=2),
                     classify("client", "runtime_crash").preview(),
                     manual_preview("bridge", "other")):
            self.source.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                review_file(self.source)
        self.source.write_text('{"schema":1,"schema":1}')
        with self.assertRaises(ValueError):
            review_file(self.source)
        self.source.write_text("x"*4097)
        with self.assertRaises(ValueError):
            review_file(self.source)

    def test_tampered_review_cannot_export(self):
        r = review_file(self.source)
        r["payload"]["repository"] = "other/repo"
        with self.assertRaises(ValueError):
            export_review(r, self.output, confirmed_digest=r["approval"])

    def test_cli_file_review_and_export(self):
        base = [sys.executable, "-m", "tapik_bridge.admin_issue_review"]
        def cli(*args):
            r = subprocess.run(base+list(args), capture_output=True, text=True, timeout=10, check=True)
            return json.loads(r.stdout)
        r = cli("file", "--file", str(self.source))
        out = cli("export","--file",str(self.source),"--output",str(self.output),
                  "--confirm-preview",r["approval"])
        self.assertEqual(out["status"],"review_exported_locally_not_submitted")


    def test_gui_review_and_explicit_export_callbacks(self):
        from tapik_bridge.gui_issue_admin import IssueReviewTab
        from tkinter import filedialog, messagebox
        class Widget:
            def __init__(self): self.options={}; self.content=""
            def configure(self, **kw): self.options.update(kw)
            def delete(self, *args): self.content=""
            def insert(self, where, text): self.content=text
            def set(self, value): pass
        tab=object.__new__(IssueReviewTab)
        tab.output=Widget(); tab.status=Widget(); tab.export_btn=Widget(); tab.selector=Widget()
        with patch.object(filedialog,"askopenfilename",return_value=str(self.source)), patch.object(
                filedialog,"asksaveasfilename",return_value=str(self.output)), patch.object(
                messagebox,"askyesno",side_effect=[False,True]):
            tab.open_file()
            self.assertEqual(json.loads(tab.output.content)["source"],"local_file_unverified_origin")
            self.assertEqual(tab.output.options["state"],"disabled")
            tab.export()
            self.assertFalse(self.output.exists())
            tab.export()
            self.assertTrue(self.output.exists())
            self.assertIn("NOT submitted",tab.status.options["text"])

    def test_real_tk_review_if_display_available(self):
        import tkinter as tk
        from tapik_bridge.gui_issue_admin import IssueReviewTab
        try:
            root=tk.Tk()
        except tk.TclError:
            self.skipTest("Tk display unavailable")
        try:
            root.withdraw()
            tab=IssueReviewTab(root)
            tab._present(review_file(self.source))
            value=json.loads(tab.output.get("1.0","end"))
            self.assertEqual(value["status"],"review_only_not_submitted")
            self.assertEqual(tab.output.cget("state"),"disabled")
        finally:
            root.destroy()


@unittest.skipUnless(os.name == "posix", "POSIX owner-local queue")
class AdminReviewQueueTests(unittest.TestCase):
    def test_exact_delivery_preview_and_receipt_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp,0o700)
            report=classify("bridge","runtime_crash")
            self.assertTrue(record_event(tmp,report.component,report.event))
            manual=manual_preview("client","other")
            submit_manual(tmp,"client","other",manual["fingerprint"])
            session=object()
            calls=[]
            def mocked_transport(repo, payload):
                calls.append((repo,payload))
                return DeliveryResult("sent", 42)
            adapter=AdminDelivery(tmp,authorize=lambda x:x is session,opt_in=lambda x:x is session,
                                  transport=mocked_transport)
            before=(Path(tmp)/"reports.json").read_bytes()
            review=review_queue(tmp,report.fingerprint)
            expected=adapter.preview(session,report.fingerprint)
            self.assertEqual(review["payload"],expected["payload"])
            self.assertEqual(review["approval"],expected["approval"])
            self.assertEqual(calls,[])
            self.assertIsNone(review_receipt(tmp,report.fingerprint)["receipt"])
            # Synthetic fake adapter path writes receipt; review merely reads it.
            adapter.deliver(session,report.fingerprint,expected["approval"])
            ledger=(Path(tmp)/"delivery.json").read_bytes()
            value=list_queue(tmp)
            row=next(e for e in value["reports"] if e["report"]["fingerprint"]==report.fingerprint)
            self.assertEqual(row["receipt"]["issue"],42)
            after=review_queue(tmp,report.fingerprint)
            self.assertEqual(after["receipt"]["state"],"sent")
            self.assertFalse(after["external_publication_authorized"])
            self.assertEqual((Path(tmp)/"reports.json").read_bytes(),before)
            self.assertEqual((Path(tmp)/"delivery.json").read_bytes(),ledger)
            self.assertEqual(len(calls),1)
            self.assertTrue(review_queue(tmp,manual["fingerprint"])["requires_originator_external_consent"])
