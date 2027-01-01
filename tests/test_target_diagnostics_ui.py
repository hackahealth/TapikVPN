"""Read-only diagnostics view/controller tests. GUI smoke uses mocked reports; no live probes."""
import ast
import json
from pathlib import Path
import tempfile
import threading
import time
import tkinter as tk
from types import SimpleNamespace
import unittest
from unittest import mock

from tapik_bridge import gui_target_diagnostics as gui
from tapik_bridge.diagnose import sitecheck
from test_sitecheck import FakeNet, FakeTLS, HOST, IP


def result(request, cancelled):
    if request.kind == "site":
        return sitecheck.run_sitecheck(request.value, resolver=lambda *_: [IP],
                                       tls_context=FakeTLS(), net=FakeNet(), cancelled=cancelled)
    return gui.preview(request)


class ControllerTest(unittest.TestCase):
    def _poll(self, job):
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            item = job.poll()
            if item is not None:
                return item
            time.sleep(.005)
        self.fail("worker did not return")

    def test_site_preview_has_no_network(self):
        with mock.patch.object(gui.sitecheck, "run_sitecheck") as run:
            request = gui.site_request("https://" + HOST)
            report = gui.preview(request)
        run.assert_not_called()
        self.assertEqual(report["result"], "preview_only")
        self.assertTrue(all(row[1] == "Not measured" for row in gui.stage_rows(report)))
        self.assertNotIn(HOST, json.dumps(report))
        self.assertNotIn(HOST, repr(request))

    def test_profile_preview_no_credential_or_endpoint_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "profiles.json"
            file.write_text(json.dumps([{"protocol": "Tapik Bridge", "server": HOST, "port": 443,
                                         "username": "hidden-user", "password": "hidden-pass",
                                         "name": "hidden-name"}]))
            request = gui.profile_request(file, 1)
            report = gui.preview(request)
        self.assertEqual(report["result"], "preview_only")
        display = str(gui.stage_rows(report)) + gui.report_summary(report)
        for secret in (HOST, "hidden-user", "hidden-pass", "hidden-name", IP):
            self.assertNotIn(secret, display)
            self.assertNotIn(secret, json.dumps(report))

    def test_strict_inputs(self):
        for value in ("https://secret@x.example", "x.example/path", "127.0.0.1"):
            with self.assertRaises(ValueError):
                gui.site_request(value)
        for value in ("127.0.0.1", "https://user:secret@x.example"):
            with self.assertRaises(ValueError):
                gui.endpoint_request(value, 443)

    def test_worker_needs_consent_and_serializes(self):
        entered, release = threading.Event(), threading.Event()
        def run(request, cancelled):
            entered.set()
            release.wait(2)
            return result(request, cancelled)
        job = gui.Job(run)
        req = gui.site_request(HOST)
        self.assertFalse(job.start(req))
        self.assertFalse(entered.is_set())
        self.assertTrue(job.start(req, consent=True))
        self.assertTrue(entered.wait(1))
        self.assertFalse(job.start(req, consent=True))
        release.set()
        report, error = self._poll(job)
        self.assertIsNone(error)
        self.assertEqual(report["http_status"], 200)
        self.assertFalse(job.active)

    def test_cancel_worker_status_not_failure(self):
        entered = threading.Event()
        def run(request, cancelled):
            entered.set()
            deadline = time.monotonic() + 1
            while not cancelled() and time.monotonic() < deadline:
                time.sleep(.005)
            return result(request, cancelled)
        job = gui.Job(run)
        self.assertTrue(job.start(gui.site_request(HOST), consent=True))
        self.assertTrue(entered.wait(1))
        job.cancel()
        report, error = self._poll(job)
        self.assertIsNone(error)
        self.assertEqual(report["result"], "cancelled")
        self.assertIn("not a failure", gui.report_summary(report))
        self.assertTrue(any(row[1] == "Cancelled" for row in gui.stage_rows(report)))

    def test_worker_failure_does_not_leak_exception(self):
        job = gui.Job(lambda *_: (_ for _ in ()).throw(RuntimeError("secret-host.example token=SECRET")))
        job.start(gui.site_request(HOST), consent=True)
        report, error = self._poll(job)
        self.assertIsNone(report)
        self.assertNotIn("SECRET", error)
        self.assertNotIn("secret-host", error)
        self.assertFalse(job.active)

    def test_site_rows_only_known_labels(self):
        report = result(gui.site_request(HOST), lambda: False)
        report["stages"]["dns"]["evidence"] = "<script>SECRET</script>"
        self.assertNotIn("SECRET", str(gui.stage_rows(report)))
        self.assertIn("Unknown evidence", str(gui.stage_rows(report)))
        self.assertIn("HTTP status: 200", gui.report_summary(report))

    def test_view_refuses_stale_profile_and_revalidates_after_consent(self):
        req = gui.site_request(HOST)
        other = gui.site_request("different.example")
        for sequence in ([other], [req, other]):
            view = SimpleNamespace(job=mock.Mock(active=False), request=req, owned=False,
                                   _get_request=mock.Mock(side_effect=sequence), changed=mock.Mock(),
                                   status=mock.Mock(), acquire=mock.Mock(return_value=True), release=mock.Mock())
            with mock.patch.object(gui.messagebox, "askyesno", return_value=True):
                gui.TargetDiagnostics.start(view)
            view.job.start.assert_not_called()
            view.changed.assert_called_once()
            if len(sequence) == 1:
                view.acquire.assert_not_called()
                view.release.assert_not_called()
            else:
                view.acquire.assert_called_once()
                view.release.assert_called_once()
                self.assertFalse(view.owned)

    def test_view_declined_consent_never_acquires_or_probes(self):
        req = gui.site_request(HOST)
        view = SimpleNamespace(job=mock.Mock(active=False), request=req,
                               _get_request=mock.Mock(return_value=req),
                               acquire=mock.Mock(return_value=True))
        with mock.patch.object(gui.messagebox, "askyesno", return_value=False):
            gui.TargetDiagnostics.start(view)
        view.acquire.assert_not_called()
        view.job.start.assert_not_called()

    def test_view_closing_releases_completed_worker_before_destroy(self):
        view = SimpleNamespace(job=mock.Mock(), owned=True, closing=True,
                               release=mock.Mock(), destroy=mock.Mock())
        view.job.poll.return_value = (None, "cancelled")
        gui.TargetDiagnostics.poll(view)
        view.release.assert_called_once()
        view.destroy.assert_called_once()
        self.assertFalse(view.owned)

    def test_windows_settings_wiring_and_connection_guard(self):
        source = (Path(__file__).resolve().parents[1] / "vpn_client.py").read_text(encoding="utf-8")
        module = ast.parse(source)
        cls = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "VPNClientApp")
        methods = {node.name: node for node in cls.body if isinstance(node, ast.FunctionDef)}
        self.assertIn("open_target_diagnostics", methods)
        self.assertIn("command=self.open_target_diagnostics", source)
        self.assertIn("target_diagnostics_running", ast.unparse(methods["toggle_connection"]))
        self.assertIn("diagnostics.close()", ast.unparse(methods["quit_app"]))


class GuiSmoke(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError:
            self.skipTest("Tk graphical display unavailable")
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.locked = False
        self.calls = 0
        def acquire():
            if self.locked:
                return False
            self.locked = True
            return True
        def release():
            self.locked = False
        def run(request, cancelled):
            self.calls += 1
            return result(request, cancelled)
        self.dialog = gui.TargetDiagnostics(self.root, selected_profile=lambda: (None, None),
                                            acquire=acquire, release=release, runner=run)

    def _wait(self):
        deadline = time.monotonic() + 2
        while self.dialog.job.active and time.monotonic() < deadline:
            self.root.update()
            time.sleep(.01)
        self.root.update()
        self.assertFalse(self.dialog.job.active)

    def test_real_widget_preview_consent_probe_history(self):
        d = self.dialog
        d.target.set(HOST)
        d.preview_btn.invoke()
        self.root.update()
        self.assertEqual(str(d.probe_btn.cget("state")), "normal")
        self.assertEqual(self.calls, 0)
        with mock.patch.object(gui.messagebox, "askyesno", return_value=False):
            d.probe_btn.invoke()
        self.assertEqual(self.calls, 0)
        with mock.patch.object(gui.messagebox, "askyesno", return_value=True):
            d.probe_btn.invoke()
        self._wait()
        self.assertEqual(self.calls, 1)
        self.assertFalse(self.locked)
        self.assertIn("HTTP status: 200", d.status.cget("text"))
        d.history_path = str(Path(self.tmp.name) / "test.json")
        d._history_buttons()
        d.save_btn.invoke()
        d.list_btn.invoke()
        self.assertIn("1 local entries", d.status.cget("text"))
        d.target.set("different.example")
        self.assertEqual(str(d.probe_btn.cget("state")), "disabled")
        self.assertEqual(str(d.save_btn.cget("state")), "disabled")
        d.close()
