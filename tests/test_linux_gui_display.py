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
from tapik_bridge.client_route_catalog import account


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
            commands.account.return_value = account({"route_catalog": {
                "version":1, "bridge_default_allowed":False, "smart_dns_choice":False,
                "routes":[{"id":"office", "kind":"socks5", "provider":"openvpn-sidecar",
                           "transport":"tcp-ip-only", "available":True},
                          {"id":"lost", "kind":"tor","transport":"tcp-ip-only","available":False}]},
                "remaining_bytes":1073741824,"days_remaining":5})
            commands.service_action.return_value = "fixture accepted"
            commands.start_proxy.return_value = "fixture local SOCKS"
            commands.disconnect.return_value = "fixture disconnected"

            def hook(root, gui):
                root.update()
                self.assertTrue(root.winfo_exists())
                self.assertEqual(gui.values["server"].get(), "bridge.example.org")
                self.assertEqual(gui.grants, ())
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

                button("Refresh account routes").invoke()
                wait_idle()
                self.assertIn("1.00 GiB", gui.summary.get())
                self.assertIn("5 روز", gui.summary.get())
                self.assertIn("lost", gui.summary.get())
                self.assertEqual(len(gui.grants), 1)
                self.assertEqual(gui.grants[0].route, "office")
                gui.route_menu.current(0)
                button("Save").invoke()
                written = json.loads(path.read_text())
                self.assertEqual((written["smart_dns_mode"],written["egress_route"]), ("inherit","office"))
                with patch("tkinter.messagebox.askyesno", return_value=True):
                    button("Start saved app proxy").invoke()
                    wait_idle()
                commands.start_proxy.assert_called_once()
                button("Refresh account routes").invoke()
                wait_idle()
                gui.values["username"].set("other")
                self.assertEqual(gui.grants, ())
                before = path.read_bytes()
                with patch("tkinter.messagebox.askyesno", return_value=False) as confirm:
                    button("Save").invoke()
                confirm.assert_called_once()
                self.assertEqual(path.read_bytes(), before)
                with patch("tkinter.messagebox.askyesno", return_value=True) as confirm:
                    button("Save").invoke()
                confirm.assert_called_once()
                changed = json.loads(path.read_text())
                self.assertEqual(changed["username"], "other")
                self.assertEqual(changed["smart_dns_mode"], "inherit")
                self.assertIsNone(changed["egress_route"])
                self.assertIsNone(changed["service_routing"])
                self.assertFalse(changed["service_udp"])
                self.assertEqual(gui.grants, ())
                # No account-specific selection remains, so saving the identity alone does not prompt.
                gui.values["username"].set("fixture")
                with patch("tkinter.messagebox.askyesno") as confirm:
                    button("Save").invoke()
                confirm.assert_not_called()
                # The per-service dialog may not be populated from a legacy account.
                # New fixture supplies an authenticated server-defined catalog.
                from tapik_bridge.client_service_routing import discovery
                from tapik_bridge.linux_client import LinuxAccount
                card = commands.account.return_value
                catalog = discovery({"service_routing":{"version":1,"enabled":True,
                     "groups":[{"id":"ai","label":"AI","routes":["smartdns","block"]},
                               {"id":"telegram","label":"Telegram","routes":["office","block"]}],
                     "default_routes":["block","direct"]}})
                commands.account.return_value = LinuxAccount(card.balance,card.state,card.choices,catalog)
                button("Refresh account routes").invoke()
                wait_idle()
                button("Per-service routes…").invoke()
                root.update()
                window = next(w for w in root.winfo_children() if isinstance(w,tkinter.Toplevel))
                menus = [w for w in walk(window) if isinstance(w,ttk.Combobox)]
                self.assertEqual(len(menus),3)
                for menu, choice in zip(menus,("block","smartdns","office")):
                    self.assertIn(choice,menu.cget("values"))
                    menu.set(choice)
                next(w for w in walk(window) if isinstance(w,ttk.Button) and w.cget("text")=="Save policy").invoke()
                stored = json.loads(path.read_text())
                self.assertEqual(stored["service_routing"],{"version":1,"default":"block",
                    "groups":{"ai":"smartdns","telegram":"office"}})
                self.assertIsNone(stored["egress_route"])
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
