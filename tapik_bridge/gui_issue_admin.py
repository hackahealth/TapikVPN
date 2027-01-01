"""Local Bridge Reports tab. Review/export only; cannot authorize publication."""
import json
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .admin_issue_review import list_queue, review_file, review_queue, export_review


class IssueReviewTab(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent, padding=12)
        self.review = None
        self.directory = None
        self.fingerprints = []
        ttk.Label(self, text="Issue reports · review only", font=("Segoe UI", 13, "bold")).pack(anchor="w")
        ttk.Label(self, text="Inspect exact proposed public issue content and existing receipts. "
                              "No authenticated publication approval, external consent or Send action is available.",
                  wraplength=850, justify="left").pack(anchor="w", pady=(4, 10))
        buttons = ttk.Frame(self)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Open client-exported JSON", command=self.open_file).pack(side="left")
        if os.name == "posix":
            ttk.Button(buttons, text="Open private report queue",
                       command=self.open_queue).pack(side="left", padx=6)
        else:
            ttk.Label(buttons, text="Windows private queue not available; exported client files only.").pack(side="left", padx=8)
        self.selector = ttk.Combobox(self, state="disabled")
        self.selector.pack(fill="x", pady=8)
        self.selector.bind("<<ComboboxSelected>>", self.choose_report)
        self.output = tk.Text(self, state="disabled", wrap="word", height=14)
        self.output.pack(fill="both", expand=True)
        bottom = ttk.Frame(self)
        bottom.pack(fill="x", pady=(8, 0))
        self.export_btn = ttk.Button(bottom, text="Export review locally", state="disabled",
                                     command=self.export)
        self.export_btn.pack(side="left")
        self.status = ttk.Label(bottom, text="No report selected. Not submitted.", wraplength=650)
        self.status.pack(side="left", padx=10)

    def _clear(self, status):
        self.review = None
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")
        self.export_btn.configure(state="disabled")
        self.status.configure(text=status)

    def _present(self, review):
        self.review = review
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", json.dumps(review, sort_keys=True, indent=2))
        self.output.configure(state="disabled")
        self.export_btn.configure(state="normal")
        self.status.configure(text="Review only. Any receipt is historical; nothing was submitted now.")

    def open_file(self):
        path = filedialog.askopenfilename(parent=self, title="Select explicitly exported client report",
                                          filetypes=[("JSON files", "*.json")])
        if not path:
            return
        self.directory = None
        self.fingerprints = []
        self.selector.configure(state="disabled", values=[])
        self.selector.set("")
        self._clear("Reading local file. No report submitted.")
        try:
            self._present(review_file(path))
        except (ValueError, OSError, RuntimeError, TypeError, RecursionError):
            self._clear("Invalid report file. Nothing was submitted.")

    def open_queue(self):
        directory = filedialog.askdirectory(parent=self, title="Select existing private report queue")
        if not directory:
            return
        self.directory = None
        self.fingerprints = []
        self.selector.configure(state="disabled", values=[])
        self.selector.set("")
        self._clear("Reading local queue. No report submitted.")
        try:
            entries = list_queue(directory)["reports"]
            self.directory = directory
            self.fingerprints = [e["report"]["fingerprint"] for e in entries]
            labels = [f'{i+1}. {e["report"]["component"]}/{e["report"]["event"]}'
                      for i,e in enumerate(entries)]
            if not labels:
                self._clear("No reports queued.")
                return
            self.selector.configure(state="readonly", values=labels)
            self.selector.current(0)
            self.choose_report()
        except (ValueError, OSError, RuntimeError, TypeError, RecursionError):
            self._clear("Private queue unavailable or invalid. Nothing submitted.")

    def choose_report(self, _event=None):
        index = self.selector.current()
        self._clear("Select a verified report. Nothing submitted.")
        if self.directory is None or not 0 <= index < len(self.fingerprints):
            return
        try:
            self._present(review_queue(self.directory, self.fingerprints[index]))
        except (ValueError, OSError, RuntimeError, TypeError, RecursionError):
            self._clear("Review or receipt refused. Nothing submitted.")

    def export(self):
        if self.review is None:
            return
        path = filedialog.asksaveasfilename(parent=self, title="Save review to new local JSON file",
                                           initialfile="tapikvpn-issue-review.json",
                                           defaultextension=".json", filetypes=[("JSON files", "*.json")])
        if not path:
            return
        if not messagebox.askyesno(
                "Confirm local review export",
                "Save the exact publication preview to a new local file?\n"
                "This is not external consent or an issue submission. Choose a private location.",
                parent=self):
            return
        try:
            export_review(self.review, path, confirmed_digest=self.review["approval"])
            self.status.configure(text="Review exported locally. NOT submitted or externally authorized.")
        except (ValueError, OSError, RuntimeError, TypeError, KeyError):
            self.status.configure(text="Export failed. Nothing submitted; incomplete file may remain.")
