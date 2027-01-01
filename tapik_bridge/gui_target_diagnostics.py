"""Windows client's opt-in Site Check / Config Test dialog.

No GUI worker calls Tk, changes networking, reads raw credentials from the app,
or logs endpoint input. Source reports come from the existing bounded engines.
"""
from dataclasses import dataclass
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .diagnose import configtest, sitecheck, sitehistory, sitehistory_summary


@dataclass(frozen=True, repr=False)
class Request:
    kind: str
    value: object
    timeout: int = 15
    attempts: int = 2


def site_request(value):
    scheme, host, _ = sitecheck.parse_target(value)
    return Request("site", f"{scheme}://{host}")


def profile_request(path, index):
    return Request("config", configtest.profile_endpoint(path, index))


def endpoint_request(host, port, tls=False):
    return Request("config", configtest.direct_endpoint(host, port, tls))


def preview(request):
    if request.kind == "config":
        return configtest.run_configtest(request.value, consent=False, attempts=request.attempts,
                                         timeout=request.timeout)
    return {"kind": "site_check_preview", "result": "preview_only", "redacted": True,
            "cause": "not_determined",
            "stages": {name: {"status": "not_run", "evidence": None, "ms": None}
                       for name in sitecheck.STAGES}}


def execute(request, cancelled):
    if request.kind == "site":
        return sitecheck.run_sitecheck(request.value, timeout=request.timeout, cancelled=cancelled)
    if request.kind == "config":
        return configtest.run_configtest(request.value, consent=True, attempts=request.attempts,
                                         timeout=request.timeout, cancelled=cancelled)
    raise ValueError("unsupported diagnostic")


class Job:
    """One bounded worker; use polling on the owning Tk thread. No exceptions containing
    target values are forwarded to the view. Busy remains true until the result is drained.
    """
    def __init__(self, runner=execute):
        self.runner = runner
        self.results = queue.Queue(maxsize=1)
        self.event = None
        self.active = False

    def start(self, request, *, consent=False):
        if self.active or consent is not True:
            return False
        self.event = threading.Event()
        self.active = True
        event = self.event

        def work():
            try:
                result = self.runner(request, event.is_set)
                self.results.put((result, None))
            except BaseException:
                self.results.put((None, "Diagnostic did not finish. No cause can be inferred."))
        try:
            threading.Thread(target=work, name="Tapik-target-diagnostics", daemon=True).start()
        except Exception:
            self.active = False
            self.event = None
            return False
        return True

    def cancel(self):
        if self.active and self.event is not None:
            self.event.set()

    def poll(self):
        try:
            item = self.results.get_nowait()
        except queue.Empty:
            return None
        self.active = False
        self.event = None
        return item


LABELS = {"passed": "Passed", "failed": "Failed", "not_run": "Not measured",
          "not_applicable": "Not applicable", "cancelled": "Cancelled"}
EVIDENCE = {
    "public_address_returned": "Public DNS address returned", "literal_public_address": "Public IP literal",
    "connection_established": "TCP connected", "certificate_and_hostname_verified": "Certificate and hostname verified",
    "status_line_received": "HTTP status received", "timeout": "Time limit reached",
    "certificate_verification_failed": "Certificate verification failed",
    "tls_error": "TLS error", "resolver_error": "System resolver error",
    "connection_refused": "Connection refused", "connection_reset": "Connection reset",
    "non_public_address": "Non-public address refused", "invalid_or_excessive_result": "Invalid or excessive result",
    "incomplete_response": "Incomplete response", "network_or_local_error": "Network/local error",
    "local_probe_error": "Local probe error", "no_address": "No address", "interim_response_only": "Interim HTTP only",
    "cancelled": "Cancelled", None: "—",
}
RESULT = {"preview_only": "Preview only (no network activity)", "http_response": "HTTP response observed",
          "redirect_not_followed": "Redirect observed (not followed)", "http_error_response": "HTTP error response observed",
          "observations_complete": "Endpoint observations complete", "time_budget_exhausted": "Time budget exhausted",
          "inconclusive": "Inconclusive", "cancelled": "Cancelled (not a failure)"}


def stage_rows(report):
    """Display only known evidence labels, numeric durations and fixed stage names."""
    rows = []

    def add(name, stage):
        status = stage.get("status")
        evidence = stage.get("evidence")
        value = stage.get("ms")
        duration = f"{value:.2f}" if type(value) in (int, float) and 0 <= value <= 120000 else "—"
        rows.append((name, LABELS.get(status, "Not measured"), EVIDENCE.get(evidence, "Unknown evidence"), duration))

    if report.get("kind") in ("site_check", "site_check_preview"):
        for name in sitecheck.STAGES:
            add(name.upper(), report["stages"][name])
    elif report.get("kind") == "config_test":
        add("DNS", report["dns"])
        for i, attempt in enumerate(report["attempts"][:3], 1):
            for name in ("tcp", "tls"):
                add(f"{i} · {name.upper()}", attempt[name])
    return rows


def report_summary(report):
    text = RESULT.get(report.get("result"), "Inconclusive") + ". Cause not determined."
    if report.get("kind") == "site_check":
        status = report.get("http_status")
        if type(status) is int and 200 <= status <= 599:
            text += f" HTTP status: {status}."
        text += " A response is transport evidence, not a successful page load."
    if report.get("kind") == "config_test":
        ratio = report.get("tcp_attempt_failure_pct")
        latency = report.get("successful_tcp_latency_ms")
        if type(ratio) in (int, float) and 0 <= ratio <= 100:
            text += f" Completed TCP attempt failures: {ratio:.2f}% (not packet loss)."
        if isinstance(latency, dict) and type(latency.get("mean")) in (int, float) and 0 <= latency["mean"] <= 120000:
            text += f" Mean successful TCP latency: {latency['mean']:.2f} ms."
        text += " Authenticated VPN, packet loss and application quality: not measured."
    return text


def _source_label(value):
    return "Local" if value == "local" else "Imported (unverified)"


def _duration(value):
    return "—" if value is None else f"{value:.2f}"


def summary_rows(summary):
    """Readable offline grouped counts; no availability or target/path inference."""
    rows = []
    for group in summary["groups"]:
        results = group["results"]
        rows.append((f"{group['scheme'].upper()} · {'Local' if group['source'] == 'local' else 'Imported'}",
                     f"{group['entry_count']} entries", _source_label(group["source"]), "—"))
        rows.append(("Results", "Observed outcomes",
                     f"HTTP {results['http_response']} · Redirect {results['redirect_not_followed']} · "
                     f"Error {results['http_error_response']} · Inconclusive {results['inconclusive']} · "
                     f"Cancelled {results['cancelled']}", "—"))
        for stage_name, stage in group["stages"].items():
            counts = stage["outcomes"]
            timing = stage["successful_stage_duration"]
            rows.append((stage_name.upper(),
                         f"P {counts['passed']} / F {counts['failed']} / C {counts['cancelled']}",
                         f"Not measured {counts['not_run']} · N/A {counts['not_applicable']} · "
                         f"Successful duration samples {timing['count']}",
                         " / ".join(_duration(timing[k]) for k in ("min_ms", "median_ms", "max_ms"))))
    return rows


def trend_rows(summary):
    """One row per ordered entry; status plus observed successful non-cancelled duration."""
    rows = []
    for row in summary["observations"]:
        labels = []
        durations = []
        for name, stage in row["stages"].items():
            labels.append(f"{name.upper()} {LABELS[stage['status']]}")
            durations.append(_duration(stage["latency_sample_ms"]))
        rows.append((f"#{row['id']} · {row['scheme'].upper()}",
                     RESULT.get(row["result"], "Inconclusive"),
                     f"{_source_label(row['source'])} · " + " | ".join(labels),
                     " / ".join(durations)))
    return rows


class TargetDiagnostics(tk.Toplevel):
    """Owner selects one endpoint, previews it, and explicitly consents to a probe."""
    def __init__(self, parent, *, selected_profile, acquire, release, runner=execute):
        super().__init__(parent)
        self.title("TapikVPN · Site / Config diagnostics")
        self.geometry("820x640")
        self.minsize(700, 590)
        self.transient(parent)
        self.selected_profile = selected_profile
        self.acquire, self.release = acquire, release
        self.job = Job(runner)
        self.request = None
        self.report = None
        self.history_path = None
        self.closing = False
        self.owned = False
        self.protocol("WM_DELETE_WINDOW", self.close)
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Read-only checks on your current network path. No routing, VPN settings or credentials are changed.",
                  wraplength=760).pack(anchor="w")
        ttk.Label(body, text="نتیجه فقط شواهد ارتباطی است؛ علت قطع ارتباط قطعی نیست.").pack(anchor="w", pady=(2, 6))

        self.inputs = []
        self.mode = tk.StringVar(value="site")
        self.target = tk.StringVar()
        self.host = tk.StringVar()
        self.port = tk.StringVar(value="443")
        self.tls = tk.BooleanVar(value=True)
        form = ttk.LabelFrame(body, text="Select one target", padding=8)
        form.pack(fill="x", pady=4)
        for i, (label, value) in enumerate((("Site (public HTTP/S origin)", "site"),
                                             ("Selected saved VPN profile", "profile"),
                                             ("Explicit public endpoint", "endpoint"))):
            widget = ttk.Radiobutton(form, text=label, value=value, variable=self.mode)
            widget.grid(row=i, column=0, sticky="w", pady=3)
            self.inputs.append(widget)
        widget = ttk.Entry(form, textvariable=self.target, width=45)
        widget.grid(row=0, column=1, columnspan=3, sticky="ew", padx=6)
        self.inputs.append(widget)
        ttk.Label(form, text="Uses the currently selected profile number only.").grid(row=1, column=1, columnspan=3, sticky="w", padx=6)
        widget = ttk.Entry(form, textvariable=self.host, width=30)
        widget.grid(row=2, column=1, sticky="ew", padx=6)
        self.inputs.append(widget)
        widget = ttk.Entry(form, textvariable=self.port, width=7)
        widget.grid(row=2, column=2, padx=4)
        self.inputs.append(widget)
        widget = ttk.Checkbutton(form, text="Verify TLS", variable=self.tls)
        widget.grid(row=2, column=3, sticky="w")
        self.inputs.append(widget)
        form.columnconfigure(1, weight=1)

        actions = ttk.Frame(body)
        actions.pack(fill="x", pady=6)
        self.preview_btn = ttk.Button(actions, text="1. Preview (offline)", command=self.prepare)
        self.preview_btn.pack(side="left")
        self.probe_btn = ttk.Button(actions, text="2. Confirm and probe", command=self.start, state="disabled")
        self.probe_btn.pack(side="left", padx=8)
        self.cancel_btn = ttk.Button(actions, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_btn.pack(side="left")
        ttk.Label(actions, text="15 s budget · at most 2 TCP endpoint attempts").pack(side="right")
        self.status = ttk.Label(body, text="Preview a target before probing.", wraplength=760, justify="left")
        self.status.pack(fill="x", pady=4)
        table = ttk.Frame(body)
        table.pack(fill="both", expand=True, pady=4)
        self.tree = ttk.Treeview(table, columns=("stage", "status", "evidence", "ms"), show="headings", height=9)
        for col, title, width in (("stage", "Stage / entry", 120), ("status", "Result", 145),
                                  ("evidence", "Observed evidence", 350), ("ms", "Milliseconds", 100)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, stretch=col == "evidence", anchor="w")
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        history = ttk.LabelFrame(body, text="Local Site Check history (optional, never uploaded)", padding=6)
        history.pack(fill="x", pady=4)
        self.history_btn = ttk.Button(history, text="Choose history JSON...", command=self.choose_history)
        self.history_btn.grid(row=0, column=0, padx=3, pady=3)
        self.save_btn = ttk.Button(history, text="Save this Site Check", command=self.save_history, state="disabled")
        self.save_btn.grid(row=0, column=1, padx=3)
        self.list_btn = ttk.Button(history, text="List history", command=self.list_history, state="disabled")
        self.list_btn.grid(row=0, column=2, padx=3)
        self.import_btn = ttk.Button(history, text="Import report...", command=self.import_history, state="disabled")
        self.import_btn.grid(row=0, column=3, padx=3)
        self.history_label = ttk.Label(history, text="No file selected")
        self.history_label.grid(row=1, column=0, sticky="w", padx=3)
        self.first = tk.StringVar(value="1")
        self.second = tk.StringVar(value="2")
        compare = ttk.Frame(history)
        compare.grid(row=1, column=1, columnspan=3, sticky="w")
        ttk.Label(compare, text="Compare IDs").pack(side="left")
        ttk.Entry(compare, textvariable=self.first, width=5).pack(side="left", padx=4)
        ttk.Entry(compare, textvariable=self.second, width=5).pack(side="left", padx=4)
        self.compare_btn = ttk.Button(compare, text="Compare", command=self.compare_history, state="disabled")
        self.compare_btn.pack(side="left", padx=3)
        summary_actions = ttk.Frame(history)
        summary_actions.grid(row=2, column=0, columnspan=4, sticky="w", pady=(5, 0))
        self.summary_btn = ttk.Button(summary_actions, text="Offline summary", command=self.show_summary,
                                      state="disabled")
        self.summary_btn.pack(side="left", padx=3)
        self.trend_btn = ttk.Button(summary_actions, text="Observation trend", command=self.show_trend,
                                    state="disabled")
        self.trend_btn.pack(side="left", padx=3)

        for variable in (self.mode, self.target, self.host, self.port, self.tls):
            variable.trace_add("write", self.changed)

    def _rows(self, rows, *, duration_heading="Milliseconds", duration_width=100):
        self.tree.heading("ms", text=duration_heading)
        self.tree.column("ms", width=duration_width)
        self.tree.delete(*self.tree.get_children())
        for row in rows:
            self.tree.insert("", "end", values=row)

    def changed(self, *_):
        # A different input needs a new offline preview and consent.
        if not self.job.active:
            self.request = None
            self.report = None
            self.probe_btn.configure(state="disabled")
            self._history_buttons()
            self._rows([])
            self.status.configure(text="Input changed. Preview again before probing.")

    def _get_request(self):
        if self.mode.get() == "site":
            return site_request(self.target.get())
        if self.mode.get() == "profile":
            path, index = self.selected_profile()
            return profile_request(path, index)
        return endpoint_request(self.host.get(), self.port.get(), self.tls.get())

    def prepare(self):
        if self.job.active:
            return
        self.request = None
        self.report = None
        self.probe_btn.configure(state="disabled")
        self._history_buttons()
        try:
            self.request = self._get_request()
            report = preview(self.request)
        except Exception:
            self.status.configure(text="Invalid or unsupported target/profile. No network activity. "
                                       "Use a public origin or an existing supported profile.")
            self._rows([])
            return
        self._rows(stage_rows(report))
        self.status.configure(text=report_summary(report))
        self.probe_btn.configure(state="normal")

    def start(self):
        if self.job.active or self.request is None:
            return
        # Rebuild the request to ensure a changed saved profile or selection cannot
        # be probed silently after a previously approved preview.
        try:
            current = self._get_request()
        except Exception:
            self.changed()
            self.status.configure(text="Target/profile changed. Preview again.")
            return
        if current != self.request:
            self.changed()
            self.status.configure(text="Target/profile changed. Preview again.")
            return
        if not messagebox.askyesno("Authorize one diagnostic",
                "Confirm you are authorized to test this target. The probe uses the current network path, "
                "may reveal the target through ordinary DNS/network traffic, and will not authenticate or change settings.\n"
                "Proceed with this bounded check?", parent=self):
            return
        if not self.acquire():
            self.status.configure(text="Wait for the connection or other diagnostic to finish, then retry.")
            return
        self.owned = True
        try:
            unchanged = self._get_request() == current
        except Exception:
            unchanged = False
        if not unchanged:
            self.release()
            self.owned = False
            self.changed()
            return
        if not self.job.start(current, consent=True):
            self.release()
            self.owned = False
            self.status.configure(text="Unable to start the check.")
            return
        self.request = None
        self.report = None
        for widget in self.inputs:
            widget.configure(state="disabled")
        self.preview_btn.configure(state="disabled")
        self.probe_btn.configure(state="disabled")
        self.cancel_btn.configure(state="normal")
        self.status.configure(text="Running a bounded check. Cancel stops after the current bounded operation.")
        self._history_buttons()
        self.after(50, self.poll)

    def cancel(self):
        if self.job.active:
            self.job.cancel()
            self.cancel_btn.configure(state="disabled")
            self.status.configure(text="Cancellation requested. Waiting for the current bounded operation.")

    def poll(self):
        result = self.job.poll()
        if result is None:
            if self.job.active:
                self.after(50, self.poll)
            return
        if self.owned:
            self.release()
            self.owned = False
        if self.closing:
            self.destroy()
            return
        for widget in self.inputs:
            widget.configure(state="normal")
        self.preview_btn.configure(state="normal")
        self.cancel_btn.configure(state="disabled")
        report, error = result
        if error:
            self._rows([])
            self.status.configure(text=error)
        else:
            self.report = report
            self._rows(stage_rows(report))
            self.status.configure(text=report_summary(report))
        self._history_buttons()

    def close(self):
        if self.job.active:
            self.closing = True
            self.cancel()
            return
        self.destroy()

    def _history_buttons(self):
        enabled = not self.job.active and self.history_path is not None
        for button in (self.list_btn, self.import_btn, self.compare_btn, self.summary_btn, self.trend_btn):
            button.configure(state="normal" if enabled else "disabled")
        self.history_btn.configure(state="disabled" if self.job.active else "normal")
        self.save_btn.configure(state="normal" if enabled and self.report and
                                self.report.get("kind") == "site_check" else "disabled")

    def choose_history(self):
        path = filedialog.asksaveasfilename(parent=self, title="Select a local history file",
                                            defaultextension=".json", confirmoverwrite=False, filetypes=[("JSON", "*.json")])
        if path:
            self.history_path = path
            self.history_label.configure(text="Local JSON selected")
            self._history_buttons()

    def save_history(self):
        if self.job.active or not self.history_path or not self.report:
            return
        try:
            entry = sitehistory.append_report(self.history_path, self.report)
            self.status.configure(text=f"Saved redacted Site Check entry {entry} locally.")
        except sitehistory.HistoryError:
            self.status.configure(text="History not saved. Check the file, lock, schema or capacity.")

    def list_history(self):
        if self.job.active or not self.history_path:
            return
        try:
            history = sitehistory.read_history(self.history_path)
            rows = [(f"#{row['id']}", RESULT.get(row["report"]["result"], "Inconclusive"),
                     f"{row['recorded_at']} · {row['source']}", "—") for row in history["entries"]]
            self._rows(rows)
            self.status.configure(text=f"{len(rows)} local entries. Imported evidence is unverified; target identity is not stored.")
        except sitehistory.HistoryError:
            self.status.configure(text="History unavailable or invalid. Existing data has not changed.")

    def show_summary(self):
        if self.job.active or not self.history_path:
            return
        try:
            summary = sitehistory_summary.summarize(self.history_path)
            self._rows(summary_rows(summary), duration_heading="Min / median / max (ms)", duration_width=165)
            self.status.configure(text=f"{summary['entry_count']} recorded entries, grouped by provenance and scheme. "
                "P/F/C = passed/failed/cancelled; durations min/median/max (ms) for passed stages of non-cancelled reports only. "
                "Same target/path unknown; no availability or filtering conclusion.")
        except sitehistory.HistoryError:
            self.status.configure(text="Summary unavailable or invalid history. Existing data has not changed.")

    def show_trend(self):
        if self.job.active or not self.history_path:
            return
        try:
            summary = sitehistory_summary.summarize(self.history_path)
            self._rows(trend_rows(summary), duration_heading="DNS/TCP/TLS/HTTP ms", duration_width=180)
            self.status.configure(text="Observations ordered by entry ID, not guaranteed test time. Duration columns: DNS/TCP/TLS/HTTP (ms); "
                "— = no eligible sample. Local and imported evidence are marked separately. Same target/path unknown.")
        except sitehistory.HistoryError:
            self.status.configure(text="Trend unavailable or invalid history. Existing data has not changed.")

    def import_history(self):
        if self.job.active or not self.history_path:
            return
        path = filedialog.askopenfilename(parent=self, title="Select one redacted Site Check report",
                                         filetypes=[("JSON", "*.json")])
        if not path:
            return
        try:
            entry = sitehistory.import_report(self.history_path, path)
            self.status.configure(text=f"Imported unverified Site Check entry {entry}.")
        except sitehistory.HistoryError:
            self.status.configure(text="Report rejected. Existing history has not changed.")

    def compare_history(self):
        if self.job.active or not self.history_path:
            return
        try:
            result = sitehistory.compare_entries(self.history_path, int(self.first.get()), int(self.second.get()))
            rows = []
            for name, entry in result["stages"].items():
                delta = entry["delta_ms"]
                rows.append((name.upper(), f"{LABELS[entry['first_status']]} → {LABELS[entry['second_status']]}",
                             "Observed duration difference" if delta is not None else "Not comparable",
                             "—" if delta is None else f"{delta:+.2f}"))
            self._rows(rows)
            self.status.configure(text="Comparison only. Same target and network path are unknown; no cause inferred.")
        except (sitehistory.HistoryError, ValueError):
            self.status.configure(text="Comparison unavailable. Select two existing entry IDs.")
