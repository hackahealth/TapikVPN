"""Graphical Linux Tk smoke (requires real X display, e.g. xvfb-run)."""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tapik_bridge.linux_gui import main
from tapik_bridge.linux_client import PROFILE_TEMPLATE


class LinuxGuiDisplaySmoke(unittest.TestCase):
    def test_real_tk_profile_status_and_confirmed_service(self):
        if not os.environ.get("DISPLAY"):
            if os.environ.get("TAPIK_REQUIRE_GUI_SMOKE") == "1":
                self.fail("Graphical smoke requires DISPLAY (run xvfb-run -a)")
            self.skipTest("Graphical smoke requires DISPLAY")
        import tkinter
        from tkinter import ttk
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile.json"
            path.write_text(json.dumps({**PROFILE_TEMPLATE, "server": "bridge.example.org",
                                        "username": "fixture", "password": "TEST_SECRET"}))
            path.chmod(0o600)
            commands = Mock()
            commands.service_status.return_value = "active"
            commands.status.return_value = {"connected": True, "locked": True, "smart_dns_mode": "off"}
            commands.service_action.return_value = "fixture accepted"
            commands.disconnect.return_value = "fixture disconnected"

            def hook(root, gui):
                root.update()
                self.assertTrue(root.winfo_exists())
                self.assertEqual(gui.values["server"].get(), "bridge.example.org")
                self.assertEqual(gui.values["smart_dns_mode"].get(), "inherit")
                # A real widget must actually hide the password, not only store it in a variable.
                def walk(widget):
                    yield widget
                    for child in widget.winfo_children():
                        yield from walk(child)
                entries = [w for w in walk(root) if type(w) is ttk.Entry]
                self.assertTrue(any(w.cget("show") == "*" and w.get() == "TEST_SECRET" for w in entries))

                def button(label):
                    return next(w for w in gui.actions if w.cget("text") == label)

                def wait_idle():
                    limit = time.monotonic() + 3
                    while gui.busy and time.monotonic() < limit:
                        root.update()
                        time.sleep(.01)
                    self.assertFalse(gui.busy)
                    root.update()

                dns = next(w for w in walk(root) if isinstance(w, ttk.Combobox)
                           and w.cget("textvariable") == str(gui.values["smart_dns_mode"]))
                dns.set("off")
                button("Save").invoke()
                self.assertEqual(json.loads(path.read_text())["smart_dns_mode"], "off")
                button("Refresh status").invoke()
                wait_idle()
                self.assertIn("Service: active", gui.status_label.get())
                self.assertIn("lock installed: yes", gui.status_label.get())
                self.assertIn("Smart DNS: off", gui.status_label.get())
                with patch("tkinter.messagebox.askyesno", return_value=False):
                    button("Start service").invoke()
                    button("Recover lock / disconnect").invoke()
                commands.service_action.assert_not_called()
                commands.disconnect.assert_not_called()
                with patch("tkinter.messagebox.askyesno", return_value=True):
                    button("Start service").invoke()
                wait_idle()
                commands.service_action.assert_called_once_with("start", confirmed=True)
                self.assertNotIn("TEST_SECRET", gui.activity.get())
            self.assertEqual(main(_test_hook=hook, _commands=commands, _initial_profile=path), 0)
