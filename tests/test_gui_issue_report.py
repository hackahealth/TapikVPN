import json
import os
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from tapik_bridge.gui_issue_report import ManualReportDialogModel, CATEGORY_LABELS
from tapik_bridge.local_report_store import list_reports
from tapik_bridge.issue_reporter import parse_preview


class ReportDialogTests(unittest.TestCase):
    def test_finite_manual_categories(self):
        model = ManualReportDialogModel(platform="nt")
        for reason in CATEGORY_LABELS.values():
            model.select(reason)
            report = model.preview()
            self.assertTrue(parse_preview(report).manual)
            self.assertEqual(report["severity"], "manual")
            self.assertEqual(report["component"], "client")
        for bad in ("secret=123", "https://example.org", "runtime_crash"):
            with self.assertRaises(ValueError):
                model.select(bad)

    def test_confirmation_and_repreview_required(self):
        model = ManualReportDialogModel(platform="nt")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "report.json"
            model.select("connection_problem")
            with self.assertRaises(PermissionError):
                model.export(p, confirmed=True)
            model.preview()
            with self.assertRaises(PermissionError):
                model.export(p, confirmed=False)
            model.select("update_problem")
            with self.assertRaises(PermissionError):
                model.export(p, confirmed=True)
            self.assertFalse(p.exists())

    def test_windows_export_only_no_overwrite(self):
        model = ManualReportDialogModel(platform="nt")
        self.assertFalse(model.private_queue_supported)
        model.select("update_problem")
        preview = model.preview()
        preview["event"] = "secret"  # returned copy cannot mutate approved snapshot
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "report.json"
            with self.assertRaises(ValueError):
                model.export("//remote/share/report.json", confirmed=True)
            self.assertEqual(model.export(p, confirmed=True), "exported")
            data = json.loads(p.read_text())
            self.assertEqual(data["event"], "update_problem")
            parse_preview(data)
            with self.assertRaises(FileExistsError):
                model.export(p, confirmed=True)
            with self.assertRaises(RuntimeError):
                model.queue(tmp, confirmed=True)
            self.assertEqual(json.loads(p.read_text()), data)
            self.assertNotIn("secret", p.read_text())

    @unittest.skipUnless(os.name == "posix", "POSIX private queue")
    def test_real_local_queue(self):
        model = ManualReportDialogModel()
        model.select("other")
        preview = model.preview()
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            with self.assertRaises(PermissionError):
                model.queue(tmp, confirmed=False)
            self.assertEqual(model.queue(tmp, confirmed=True), "queued")
            self.assertEqual(list_reports(tmp)["reports"], [preview])

    def test_mock_dialog_actual_preview_export_actions(self):
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox
        from tapik_bridge.gui_issue_report import open_manual_report
        widgets = []
        class Widget:
            def __init__(self, parent, **kw):
                self.parent = parent
                self.options = kw
                self.content = ""
                self.selection = None
                widgets.append(self)
            def pack(self, **kw):
                pass
            def configure(self, **kw):
                self.options.update(kw)
            def title(self, *args): pass
            def geometry(self, *args): pass
            def minsize(self, *args): pass
            def transient(self, *args): pass
            def destroy(self): pass
            def bind(self, *args): pass
            def current(self, index):
                self.selection = self.options["values"][index]
            def get(self):
                return self.selection
            def delete(self, *args):
                self.content = ""
            def insert(self, where, content):
                self.content = content
        class Parent:
            pass
        def find(text):
            return next(w for w in widgets if w.options.get("text") == text)
        model = ManualReportDialogModel(platform="nt")
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
                ttk, Frame=Widget, Label=Widget, Combobox=Widget, Button=Widget), patch.multiple(
                tk, Toplevel=Widget, Text=Widget), patch(
                "tapik_bridge.gui_issue_report.ManualReportDialogModel", return_value=model), patch.object(
                filedialog, "asksaveasfilename", return_value=str(Path(tmp)/"out.json")), patch.object(
                messagebox, "askyesno", side_effect=[False, True]):
            open_manual_report(Parent())
            export_button = find("Export local JSON")
            self.assertEqual(export_button.options["state"], "disabled")
            find("Preview").options["command"]()
            self.assertEqual(export_button.options["state"], "normal")
            self.assertFalse(any(w.options.get("text") == "Queue locally" for w in widgets))
            export_button.options["command"]()
            self.assertFalse((Path(tmp)/"out.json").exists())
            export_button.options["command"]()
            self.assertEqual(json.loads((Path(tmp)/"out.json").read_text())["severity"], "manual")
            find("Exported locally. NOT submitted or queued.")

    def test_real_tk_preview_if_display_available(self):
        import tkinter as tk
        from tkinter import ttk
        from tapik_bridge.gui_issue_report import open_manual_report
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Tk display unavailable")
        try:
            root.withdraw()
            window = open_manual_report(root)
            def descendants(w):
                return [child for c in w.winfo_children() for child in [c, *descendants(c)]]
            button = next(w for w in descendants(window)
                          if isinstance(w, ttk.Button) and w.cget("text") == "Preview")
            button.invoke()
            text = next(w for w in descendants(window) if isinstance(w, tk.Text))
            self.assertEqual(json.loads(text.get("1.0", "end"))["severity"], "manual")
            self.assertTrue(text.cget("state") == "disabled")
        finally:
            root.destroy()
