"""Panel tab "Doctor": network diagnostics from this server (tapik_bridge.diagnose)."""

import json
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .diagnose import GROUPS, run
from .diagnose.__main__ import parse_bridge
from .diagnose.text import TITLES, format_report

COLORS = {"ok": "#1b7f3b", "warn": "#a86500", "fail": "#b3261e", "skip": "#666"}
LABELS = {"ok": "OK", "warn": "Warning", "fail": "Problem", "skip": "Skipped"}


class DoctorTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=10)
        self.app = app
        self.report = None
        self.running = False
        self._build()

    def _build(self):
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Bridge to test (optional, HOST:PORT)").pack(side="left")
        self.bridge_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.bridge_var, width=26).pack(side="left", padx=(6, 12))
        self.quick_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text="Quick (DNS, DoH, ports, DPI)", variable=self.quick_var).pack(side="left")
        self.lang_var = tk.StringVar(value="fa")
        ttk.Checkbutton(top, text="Persian hints", variable=self.lang_var, onvalue="fa", offvalue="en",
                        command=self._show_hint).pack(side="left", padx=(12, 0))
        self.run_btn = ttk.Button(top, text="Run diagnostics", command=self.start)
        self.run_btn.pack(side="right")
        self.save_btn = ttk.Button(top, text="Save report...", command=self.save, state="disabled")
        self.save_btn.pack(side="right", padx=(0, 6))

        self.state = ttk.Label(self, text="Checks what blocks connections from this server: poisoned DNS, "
                                          "blocked DoH/ports/QUIC, SNI resets (DPI), CDN stalls and path MTU. "
                                          "Only the targets in diagnose/targets.json are contacted.",
                               foreground="#666", wraplength=900, justify="left")
        self.state.pack(fill="x", pady=(8, 6))

        body = ttk.Frame(self)
        body.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(body, columns=("status", "group", "summary"), show="headings", height=16)
        for col, title, width in (("status", "Result", 80), ("group", "Check", 90), ("summary", "Details", 760)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w", stretch=col == "summary")
        for status, color in COLORS.items():
            self.tree.tag_configure(status, foreground=color)
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._show_hint())

        self.hint = ttk.Label(self, text="", wraplength=900, justify="left")
        self.hint.pack(fill="x", pady=(6, 0))

    # -------------------------------------------------- actions
    def start(self):
        if self.running:
            return
        try:
            bridge = parse_bridge(self.bridge_var.get().strip())
        except ValueError:
            messagebox.showerror("Doctor", "Bridge must look like HOST or HOST:PORT.")
            return
        self.running = True
        self.run_btn.configure(state="disabled")
        self.save_btn.configure(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.hint.configure(text="")
        self.state.configure(text="Running... (up to about 30 seconds)", foreground="#666")
        quick = self.quick_var.get()

        def progress(group):
            self.app.call_soon(lambda: self.state.configure(text=f"Running... {TITLES.get(group, group)} done"))

        def work():
            try:
                report = run(bridge=bridge, quick=quick, progress=progress)
                self.app.call_soon(self._done, report, None)
            except Exception as error:          # shown to the admin, never kills the panel
                self.app.call_soon(self._done, None, error)
        threading.Thread(target=work, daemon=True).start()

    def _done(self, report, error):
        self.running = False
        self.run_btn.configure(state="normal")
        if error is not None:
            self.state.configure(text=f"Diagnostics failed: {error}", foreground=COLORS["fail"])
            return
        self.report = report
        self.save_btn.configure(state="normal")
        for i, check in enumerate(report["checks"]):
            self.tree.insert("", "end", iid=str(i), tags=(check["status"],),
                             values=(LABELS[check["status"]], TITLES.get(check["group"], check["group"]),
                                     check["summary"]))
        n = report["counts"]
        worst = "fail" if n["fail"] else ("warn" if n["warn"] else "ok")
        self.state.configure(text=f"{n['ok']} OK, {n['warn']} warnings, {n['fail']} problems, {n['skip']} skipped "
                                  f"in {report['seconds']} s. Select a row for advice.", foreground=COLORS[worst])
        first = next((str(i) for i, c in enumerate(report["checks"]) if c["status"] == "fail"), None)
        if first:
            self.tree.selection_set(first)
            self.tree.see(first)

    def _show_hint(self):
        if not self.report:
            return
        sel = self.tree.selection()
        if not sel:
            self.hint.configure(text="")
            return
        check = self.report["checks"][int(sel[0])]
        text = check["hint_fa"] if self.lang_var.get() == "fa" else check["hint_en"]
        self.hint.configure(text=text or "", foreground=COLORS.get(check["status"], "#000"))

    def save(self):
        if not self.report:
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="tapik-doctor.txt",
                                            filetypes=[("Text", "*.txt"), ("JSON", "*.json")])
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            if path.lower().endswith(".json"):
                json.dump(self.report, f, indent=2, ensure_ascii=False)
            else:
                f.write(format_report(self.report, self.lang_var.get()) + "\n")
