"""Manual issue dialog for the Windows client.

No profile, credential, stack, free-form text, or network access. Windows
cannot yet use the POSIX private report queue: explicit JSON export is the
only available persistence there. Neither export nor queue implies sending.
"""
import json
import os

from .issue_reporter import MANUAL_REASONS, manual_preview, parse_preview
from .local_report_store import submit_manual

CATEGORY_LABELS = {
    "Connection problem": "connection_problem",
    "Unexpected behavior": "unexpected_behavior",
    "Update problem": "update_problem",
    "Other (no text attachment)": "other",
}


class ManualReportDialogModel:
    """Small, testable UI workflow independent of Tk."""
    def __init__(self, platform=None):
        self.platform = os.name if platform is None else platform
        self.reason = None
        self._preview = None

    @property
    def private_queue_supported(self):
        return self.platform == "posix"

    def select(self, reason):
        if type(reason) is not str or reason not in MANUAL_REASONS:
            raise ValueError("invalid manual category")
        self.reason = reason
        self._preview = None

    def preview(self):
        if self.reason is None:
            raise ValueError("choose a category")
        self._preview = manual_preview("client", self.reason)
        return dict(self._preview)

    def _approved(self, confirmed):
        if confirmed is not True or self._preview is None:
            raise PermissionError("preview and explicit local action consent required")
        payload = parse_preview(self._preview).preview()
        if payload != manual_preview("client", self.reason):
            raise ValueError("preview changed")
        return payload

    def export(self, path, *, confirmed=False):
        payload = self._approved(confirmed)
        # Explicit user-selected location, not asserted as ACL-protected on Windows.
        # Do not overwrite any existing file or symlink, and never log the path.
        path = os.fspath(path)
        if type(path) is not str or (self.platform == "nt" and path.startswith(("\\\\", "//"))):
            raise ValueError("choose a local file")
        data = json.dumps(payload, indent=2, sort_keys=True).encode("ascii") + b"\n"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        return "exported"

    def queue(self, directory, *, confirmed=False):
        payload = self._approved(confirmed)
        if not self.private_queue_supported:
            raise RuntimeError("private local queue unavailable on this platform")
        queued = submit_manual(directory, payload["component"], payload["event"],
                               payload["fingerprint"])
        return "queued" if queued else "queue_full"


def open_manual_report(parent):
    """Show a finite-category preview dialog. There is no external Send button."""
    old = getattr(parent, "_manual_issue_window", None)
    if old is not None and old.winfo_exists():
        old.deiconify()
        old.lift()
        return old
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    model = ManualReportDialogModel()
    win = tk.Toplevel(parent)
    parent._manual_issue_window = win
    win.title("Report an issue — local only")
    win.geometry("600x470")
    win.minsize(520, 425)
    win.transient(parent)
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Choose a category · انتخاب دسته", font=("Arial", 13, "bold")).pack(anchor="w")
    combo = ttk.Combobox(frame, values=list(CATEGORY_LABELS), state="readonly")
    combo.pack(fill="x", pady=(5, 8))
    ttk.Label(frame, text="Severity: Manual / unclassified. Cannot mark an automatic critical incident.").pack(anchor="w")
    ttk.Label(frame, text="Only category, component, severity, count and fingerprint are included.\n"
                        "No logs, IP addresses, usernames, links, tokens or other identifying data.",
              justify="left", wraplength=540).pack(anchor="w", pady=(5, 8))
    view = tk.Text(frame, wrap="word", height=11, state="disabled")
    view.pack(fill="both", expand=True, pady=(0, 8))
    status = ttk.Label(frame, text="Not sent. ابتدا پیش‌نمایش را بررسی کنید.", wraplength=540)
    status.pack(anchor="w")
    button_row = ttk.Frame(frame)
    button_row.pack(fill="x", pady=(10, 0))

    def show_payload(payload):
        view.configure(state="normal")
        view.delete("1.0", "end")
        if payload is not None:
            view.insert("1.0", json.dumps(payload, indent=2, sort_keys=True))
        view.configure(state="disabled")

    def selected(_event=None):
        model.select(CATEGORY_LABELS[combo.get()])
        show_payload(None)
        export_btn.configure(state="disabled")
        if queue_btn is not None:
            queue_btn.configure(state="disabled")
        status.configure(text="Not sent. Generate a fresh preview.")

    def make_preview():
        try:
            payload = model.preview()
        except ValueError:
            status.configure(text="Choose a category first. Nothing was sent.")
            return
        show_payload(payload)
        export_btn.configure(state="normal")
        if queue_btn is not None:
            queue_btn.configure(state="normal")
        status.configure(text="Preview only. Neither queued nor sent.")

    def export():
        path = filedialog.asksaveasfilename(parent=win, title="Save new local JSON report",
                                           initialfile="tapikvpn-issue-report.json",
                                           defaultextension=".json", filetypes=[("JSON files", "*.json")])
        if not path:
            return
        confirmed = messagebox.askyesno(
            "Confirm local export",
            "Save exactly the preview above to the selected NEW file?\n"
            "Choose a location only you can access. This does not send anything.\n"
            "You must separately decide whether to share it.", parent=win)
        if not confirmed:
            return
        try:
            model.export(path, confirmed=True)
        except (ValueError, OSError, RuntimeError):
            status.configure(text="Export failed or file already exists. Check the chosen location. "
                                  "Nothing was sent; an incomplete file may remain.")
            return
        status.configure(text="Exported locally. NOT submitted or queued.")

    def enqueue():
        directory = filedialog.askdirectory(parent=win, title="Choose existing private 0700 report directory")
        if not directory:
            return
        confirmed = messagebox.askyesno(
            "Confirm local queue",
            "Queue exactly the preview above in the private local directory?\n"
            "This is local consent only; nothing is sent or approved for external publication.", parent=win)
        if not confirmed:
            return
        try:
            result = model.queue(directory, confirmed=True)
        except (ValueError, OSError, RuntimeError):
            status.configure(text="Private queue refused or unavailable. No report was sent.")
            return
        status.configure(text=("Queued locally. NOT submitted." if result == "queued"
                               else "Queue full. Not queued or sent."))

    ttk.Button(button_row, text="Preview", command=make_preview).pack(side="left")
    export_btn = ttk.Button(button_row, text="Export local JSON", command=export, state="disabled")
    export_btn.pack(side="left", padx=8)
    queue_btn = None
    if model.private_queue_supported:
        queue_btn = ttk.Button(button_row, text="Queue locally", command=enqueue, state="disabled")
        queue_btn.pack(side="left")
    else:
        ttk.Label(frame, text="Windows private queue not available yet; local JSON export only.",
                  wraplength=540).pack(anchor="w", pady=(8, 0))
    ttk.Button(button_row, text="Close", command=win.destroy).pack(side="right")
    combo.bind("<<ComboboxSelected>>", selected)
    combo.current(0)
    selected()
    return win
