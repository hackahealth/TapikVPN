"""Optional real Tk widget smoke; no Bridge process or provider connection."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from tkinter import ttk
from tapik_bridge import admin
from tapik_bridge.gui_quick_setup import QuickStart, account_dialog


def walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from walk(child)


class QuickStartDisplay(unittest.TestCase):
    def setUp(self):
        try:
            self.root=tk.Tk()
        except tk.TclError:
            self.skipTest("No display for real Tk smoke")
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root=self.root
        root.config_path=str(Path(d.name)/"bridge.json")
        admin.save(root.config_path,{"port":443,"tls":True,"users":[]})
        root.cfg=lambda:admin.load(root.config_path)
        root.refresh_users=lambda **kwargs:None
        root.edit_smart_dns=lambda:None
        root.notebook=ttk.Notebook(root)
        root.live={}
        root.quick_start=QuickStart(root.notebook,root)
        root.notebook.add(root.quick_start,text=" Quick Start ")

    def test_first_user_flow_actual_widgets(self):
        panel=self.root
        account_dialog(panel)
        win=next(w for w in panel.winfo_children() if isinstance(w,tk.Toplevel))
        entries=[w for w in walk(win) if isinstance(w,ttk.Entry)]
        entries[0].insert(0,"quick-user")
        buttons={w.cget("text"):w for w in walk(win) if isinstance(w,ttk.Button)}
        with patch("tapik_bridge.gui_quick_setup.messagebox.askyesno",return_value=True),patch(
                "tapik_bridge.gui_quick_setup.messagebox.showinfo"):
            buttons["Review"].invoke()
            self.assertEqual(panel.cfg()["users"],[])
            buttons["Save…"].invoke()
            self.assertEqual(panel.cfg()["users"][0]["name"],"quick-user")
            self.assertIn("1 accounts",panel.quick_start.rows[3].get())
            buttons["Undo"].invoke()
            self.assertEqual(panel.cfg()["users"],[])
        win.destroy()
