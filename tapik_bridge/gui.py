"""Control panel for the Tapik Bridge server (Windows, also works on Linux desktops).

    python -m tapik_bridge.gui [--config bridge_server.json]

Start/stop the server, start it with Windows, manage users (ports, speed, traffic, expiry),
publish client updates and edit the main settings. The server itself is unchanged: the panel
edits bridge_server.json (the running server reloads users automatically) and runs
"python -m tapik_bridge.server" in the background.
"""

import argparse
import collections
import csv
import datetime
import json
import time
import os
import queue
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import traceback
import urllib.request
import zipfile

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__, admin
from .charts import DailyBars, SpeedGraph, fmt_bytes, fmt_rate
from .protocol import fingerprint
from .server import CONTROL_DIR, DEFAULT_CONFIG, GB, HISTORY_FILE, LIVE_FILE
from .inbounds import user_links
from .gui_routing import RoutingTab, upstream_choices, wireguard_conf_for
from .gui_vpnservers import VpnServersTab
from .gui_doctor import DoctorTab
from . import github_update, selfupdate
from .tray import TrayIcon, asset, set_app_id, set_window_icon

IS_WINDOWS = os.name == "nt"
NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
TASK_NAME = "TapikBridge"
REFRESH_MS = 2000


def console_python():
    """python.exe next to pythonw.exe, so the server never needs a GUI interpreter."""
    exe = sys.executable
    if IS_WINDOWS and os.path.basename(exe).lower() == "pythonw.exe":
        candidate = os.path.join(os.path.dirname(exe), "python.exe")
        if os.path.exists(candidate):
            return candidate
    return exe


def run_powershell(script, timeout=60):
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, errors="replace", timeout=timeout, creationflags=NO_WINDOW,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def ps_quote(text):
    return "'" + str(text).replace("'", "''") + "'"


def port_listening(port):
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=0.5):
            return True
    except OSError:
        return False


def fetch_public_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=8) as r:
                ip = r.read().decode().strip()
            if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", ip):
                return ip
        except Exception:
            continue
    return admin.guess_public_ip()


def fetch_public_ipv6():
    for url in ("https://api6.ipify.org", "https://v6.ident.me"):
        try:
            with urllib.request.urlopen(url, timeout=8) as r:
                ip = r.read().decode().strip()
            if ":" in ip and re.fullmatch(r"[0-9a-fA-F:]{3,45}", ip):
                return ip
        except Exception:
            continue
    return ""


def fmt_number(value):
    if value in (None, "", 0, 0.0):
        return "-"
    return f"{value:g}" if isinstance(value, float) else str(value)


class UserDialog(tk.Toplevel):
    def __init__(self, parent, title, entry=None, default_port=443, upstreams=None):
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.result = None
        entry = entry or {}
        self.editing = bool(entry)

        self.vars = {
            "name": tk.StringVar(value=entry.get("name", "")),
            "password": tk.StringVar(value=entry.get("password", secrets.token_urlsafe(12))),
            "ports": tk.StringVar(value=", ".join(str(p) for p in entry.get("ports", []))),
            "speed": tk.StringVar(value=str(entry.get("speed_mbps", 0) or 0)),
            "upload": tk.StringVar(value=str(entry.get("upload_mbps", ""))),
            "download": tk.StringVar(value=str(entry.get("download_mbps", ""))),
            "quota": tk.StringVar(value=str(entry.get("quota_gb", 0) or 0)),
            "expires": tk.StringVar(value=entry.get("expires", "") or ""),
            "maxconn": tk.StringVar(value=str(entry.get("max_connections", 0) or 0)),
            "devices": tk.StringVar(value=str(entry.get("max_devices", 0) or 0)),
            "note": tk.StringVar(value=entry.get("note", "")),
        }
        self.enabled = tk.BooleanVar(value=entry.get("enabled", True))
        self.monthly = tk.BooleanVar(value=entry.get("quota_period") == "month")
        self.dns_choice = tk.BooleanVar(value=entry.get("smart_dns_client_choice") is True)
        self.upstreams = upstreams or ["(bridge default)", "direct", "block"]
        self.upstream = tk.StringVar(value=entry.get("upstream") or self.upstreams[0])

        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        rows = [
            ("Username", "name", None),
            ("Password", "password", None),
            ("Ports", "ports", f"comma separated, e.g. 8443, 9443 (empty = main port {default_port})"),
            ("Speed (Mbps)", "speed", "each direction, 0 = unlimited"),
            ("Upload (Mbps)", "upload", "optional, overrides speed"),
            ("Download (Mbps)", "download", "optional, overrides speed"),
            ("Traffic quota (GB)", "quota", "upload + download, 0 = unlimited"),
            ("Expires", "expires", "YYYY-MM-DD, empty = never"),
            ("Devices at once", "devices", "phones/PCs connected at the same time, 0 = unlimited"),
            ("Max connections", "maxconn", "open connections of all devices, 0 = unlimited"),
            ("Note", "note", "optional: phone number, payment, ..."),
        ]
        for row, (label, key, hint) in enumerate(rows):
            ttk.Label(body, text=label).grid(row=row, column=0, sticky="w", pady=3, padx=(0, 8))
            widget = ttk.Entry(body, textvariable=self.vars[key], width=34)
            widget.grid(row=row, column=1, sticky="we", pady=3)
            if key == "name" and self.editing:
                widget.configure(state="disabled")
            if key == "password":
                ttk.Button(body, text="New", width=6,
                           command=lambda: self.vars["password"].set(secrets.token_urlsafe(12))).grid(row=row, column=2, padx=4)
            if key == "expires":
                quick = ttk.Frame(body)
                quick.grid(row=row, column=2, padx=4)
                for days in (30, 90, 365):
                    ttk.Button(quick, text=f"+{days}d", width=6,
                               command=lambda d=days: self._extend(d)).pack(side="left")
            if hint:
                ttk.Label(body, text=hint, foreground="#777").grid(row=row, column=3, sticky="w", padx=6)
        ttk.Label(body, text="Goes out through").grid(row=len(rows), column=0, sticky="w", pady=3)
        ttk.Combobox(body, textvariable=self.upstream, values=self.upstreams, state="readonly",
                     width=31).grid(row=len(rows), column=1, sticky="w", pady=3)
        ttk.Label(body, text="this user's default way out (Routing tab rules still apply first)",
                  foreground="#777").grid(row=len(rows), column=3, sticky="w", padx=6)
        rows = rows + [None]
        checks = ttk.Frame(body)
        checks.grid(row=len(rows), column=1, columnspan=3, sticky="w", pady=6)
        ttk.Checkbutton(checks, text="Enabled", variable=self.enabled).pack(side="left")
        ttk.Checkbutton(checks, text="Monthly quota (starts again on the 1st of every month)",
                        variable=self.monthly).pack(side="left", padx=16)
        ttk.Checkbutton(body, text="Permit client Smart DNS on/off for this account (otherwise Bridge default)",
                        variable=self.dns_choice).grid(row=len(rows) + 1, column=1, columnspan=3, sticky="w", pady=6)

        buttons = ttk.Frame(body)
        buttons.grid(row=len(rows) + 2, column=0, columnspan=4, sticky="e", pady=(8, 0))
        ttk.Button(buttons, text="Save", command=self._save).pack(side="right", padx=4)
        ttk.Button(buttons, text="Cancel", command=self.destroy).pack(side="right")
        self.bind("<Return>", lambda _e: self._save())
        self.bind("<Escape>", lambda _e: self.destroy())
        self.grab_set()
        self.wait_window(self)

    def _extend(self, days):
        try:
            base = datetime.date.fromisoformat(self.vars["expires"].get().strip())
            base = max(base, datetime.date.today())
        except ValueError:
            base = datetime.date.today()
        self.vars["expires"].set((base + datetime.timedelta(days=days)).isoformat())

    def _number(self, key, label, integer=False, optional=False):
        text = self.vars[key].get().strip()
        if not text:
            if optional:
                return None
            return 0
        try:
            value = int(text) if integer else float(text)
        except ValueError:
            raise ValueError(f"{label} must be a number.")
        if value < 0:
            raise ValueError(f"{label} cannot be negative.")
        return value

    def _save(self):
        try:
            name = self.vars["name"].get().strip()
            password = self.vars["password"].get().strip()
            if not name or len(name.encode("utf-8")) > 255:
                raise ValueError("Username is required (max 255 bytes).")
            if not password:
                raise ValueError("Password is required.")
            ports = []
            for part in re.split(r"[,\s]+", self.vars["ports"].get().strip()):
                if not part:
                    continue
                if not part.isdigit() or not 1 <= int(part) <= 65535:
                    raise ValueError(f"Invalid port: {part}")
                if int(part) not in ports:
                    ports.append(int(part))
            expires = self.vars["expires"].get().strip()
            if expires:
                datetime.date.fromisoformat(expires)
            self.result = {
                "name": name,
                "password": password,
                "ports": ports,
                "speed_mbps": self._number("speed", "Speed"),
                "upload_mbps": self._number("upload", "Upload", optional=True),
                "download_mbps": self._number("download", "Download", optional=True),
                "quota_gb": self._number("quota", "Quota"),
                "expires": expires,
                "max_connections": self._number("maxconn", "Max connections", integer=True),
                "max_devices": self._number("devices", "Devices", integer=True),
                "note": self.vars["note"].get().strip(),
                "monthly": self.monthly.get(),
                "smart_dns_client_choice": self.dns_choice.get(),
                "enabled": self.enabled.get(),
                "upstream": "" if self.upstream.get() == self.upstreams[0] else self.upstream.get(),
            }
        except ValueError as error:
            messagebox.showerror("Invalid value", str(error), parent=self)
            return
        self.destroy()


class PublishDialog(tk.Toplevel):
    def __init__(self, parent, platform):
        super().__init__(parent)
        self.platform = platform
        self.title(f"Publish {platform} update")
        self.resizable(False, False)
        self.transient(parent)
        self.result = None
        self.path = tk.StringVar()
        self.version = tk.StringVar()
        self.notes = tk.StringVar()
        self.mandatory = tk.BooleanVar(value=False)

        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        kind = "APK file" if platform == "android" else "Windows package (.zip) or TapikVPN folder"
        ttk.Label(body, text=kind).grid(row=0, column=0, sticky="w")
        ttk.Entry(body, textvariable=self.path, width=48).grid(row=0, column=1, pady=3)
        ttk.Button(body, text="Browse...", command=self._browse).grid(row=0, column=2, padx=4)
        ttk.Label(body, text="Version").grid(row=1, column=0, sticky="w")
        ttk.Entry(body, textvariable=self.version, width=16).grid(row=1, column=1, sticky="w", pady=3)
        ttk.Label(body, text="Notes").grid(row=2, column=0, sticky="w")
        ttk.Entry(body, textvariable=self.notes, width=48).grid(row=2, column=1, pady=3)
        ttk.Checkbutton(body, text="Mandatory (older clients must update before connecting)",
                        variable=self.mandatory).grid(row=3, column=1, sticky="w", pady=6)
        buttons = ttk.Frame(body)
        buttons.grid(row=4, column=0, columnspan=3, sticky="e")
        ttk.Button(buttons, text="Publish", command=self._ok).pack(side="right", padx=4)
        ttk.Button(buttons, text="Cancel", command=self.destroy).pack(side="right")
        self.grab_set()
        self.wait_window(self)

    def _browse(self):
        if self.platform == "android":
            path = filedialog.askopenfilename(parent=self, filetypes=[("Android package", "*.apk")])
        else:
            path = filedialog.askopenfilename(parent=self, filetypes=[("Zip", "*.zip")])
        if not path:
            return
        self.path.set(path)
        if not self.version.get():
            self.version.set(self._guess_version(path))

    @staticmethod
    def _guess_version(path):
        if path.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(path) as z:
                    text = z.read("vpn_client.py").decode("utf-8", "replace")
                found = re.search(r'CLIENT_VERSION\s*=\s*"([^"]+)"', text)
                if found:
                    return found.group(1)
            except Exception:
                pass
        found = re.search(r"(\d+\.\d+\.\d+)", os.path.basename(path))
        return found.group(1) if found else ""

    def _ok(self):
        path = self.path.get().strip()
        version = self.version.get().strip()
        if not path or not os.path.exists(path):
            messagebox.showerror("Publish", "Choose the file to publish.", parent=self)
            return
        if not re.fullmatch(r"v?\d+(\.\d+)*", version):
            messagebox.showerror("Publish", "Version must look like 0.2.1", parent=self)
            return
        self.result = {"path": path, "version": version.lstrip("vV"), "notes": self.notes.get().strip(),
                       "min_version": version.lstrip("vV") if self.mandatory.get() else ""}
        self.destroy()


class BridgePanel(tk.Tk):
    def __init__(self, config_path):
        super().__init__()
        self.config_path = os.path.abspath(config_path)
        self.base_dir = os.path.dirname(self.config_path)
        os.chdir(self.base_dir)
        if not os.path.exists(self.config_path):
            admin.save(self.config_path, dict(admin.CONFIG_TEMPLATE, users=[]))
        self.proc = None
        self.task_installed = False
        self.public_ip = "..."
        self.public_ip6 = ""
        self.log_offset = 0
        self.log_inode = None
        self.ui_queue = queue.Queue()
        self.live = {}
        self.user_rates = collections.defaultdict(lambda: collections.deque(maxlen=300))
        self.history_mtime = None
        self.quitting = False

        self.title(f"Tapik Bridge {__version__} - Server panel")
        # fit smaller or scaled (high-DPI) screens
        width = min(1220, max(900, self.winfo_screenwidth() - 60))
        height = min(780, max(560, self.winfo_screenheight() - 100))
        self.geometry(f"{width}x{height}")
        self.minsize(min(900, width), min(560, height))
        set_window_icon(self, "bridge")
        self._style()
        self._build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.tray = TrayIcon(f"Tapik Bridge {__version__}", asset("bridge.png"),
                             on_open=lambda: self.call_soon(self.show_window),
                             items=[("Start server", lambda: self.call_soon(self.start_server)),
                                    ("Stop server", lambda: self.call_soon(self.stop_server))],
                             on_exit=lambda: self.call_soon(self.quit_app))
        self.has_tray = self.tray.start()
        self.refresh_users()
        self.refresh_updates()
        self.load_settings()
        threading.Thread(target=self._load_public_ip, daemon=True).start()
        if IS_WINDOWS:
            threading.Thread(target=self._check_task, daemon=True).start()
        self.after(300, self._first_run)
        self.after(REFRESH_MS, self.tick)
        self.after(100, self._drain_ui_queue)

    def call_soon(self, func, *args):
        """Run func on the Tk thread (safe to call from worker threads)."""
        self.ui_queue.put((func, args))

    def _drain_ui_queue(self):
        while True:
            try:
                func, args = self.ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                func(*args)
            except Exception:
                traceback.print_exc()
        self.after(100, self._drain_ui_queue)

    # ------------------------------------------------------------------ paths and config
    def cfg(self):
        cfg = admin.load(self.config_path)
        cfg.setdefault("users", [])
        return cfg

    def data_dir(self, cfg=None):
        cfg = cfg or self.cfg()
        return os.path.join(self.base_dir, cfg.get("data_dir", "bridge_data"))

    def log_path(self):
        return os.path.join(self.data_dir(), "server.log")

    def all_ports(self, cfg=None):
        cfg = cfg or self.cfg()
        ports = [cfg.get("port")] if cfg.get("port") else []
        for user in cfg["users"]:
            ports.extend(user.get("ports", []))
        return [int(p) for p in dict.fromkeys(ports)]

    # ------------------------------------------------------------------ layout
    def _style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("vista" if IS_WINDOWS else "clam")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=24)
        style.configure("Card.TFrame", background="#FFFFFF")
        style.configure("Accent.TButton", font=("Segoe UI", 9, "bold"))

    def _card(self, parent, title, color):
        card = tk.Frame(parent, background="#FFFFFF", highlightbackground="#E3E6EC", highlightthickness=1)
        tk.Frame(card, background=color, width=4).pack(side="left", fill="y")
        inner = tk.Frame(card, background="#FFFFFF")
        inner.pack(side="left", fill="both", expand=True, padx=10, pady=6)
        tk.Label(inner, text=title, background="#FFFFFF", foreground="#6B7280", font=("Segoe UI", 9)).pack(anchor="w")
        value = tk.Label(inner, text="-", background="#FFFFFF", foreground="#111827", font=("Segoe UI", 15, "bold"))
        value.pack(anchor="w")
        return card, value

    def _build(self):
        header = tk.Frame(self, background="#2B2F3A")
        header.pack(fill="x")
        try:
            self._logo = tk.PhotoImage(file=asset("bridge.png")).subsample(6, 6)
            tk.Label(header, image=self._logo, background="#2B2F3A").pack(side="left", padx=(12, 6), pady=6)
        except tk.TclError:
            pass
        tk.Label(header, text="Tapik Bridge", background="#2B2F3A", foreground="white",
                 font=("Segoe UI", 15, "bold")).pack(side="left")
        tk.Label(header, text=f"  server {__version__}", background="#2B2F3A", foreground="#A0A7B4",
                 font=("Segoe UI", 10)).pack(side="left", pady=(6, 0))
        self.status_label = tk.Label(header, text="Stopped", font=("Segoe UI", 11, "bold"), fg="#FF6B6B",
                                     background="#2B2F3A")
        self.status_label.pack(side="right", padx=14)

        top = ttk.Frame(self, padding=(10, 8, 10, 4))
        top.pack(fill="x")
        buttons = ttk.Frame(top)
        buttons.grid(row=0, column=0, sticky="w")
        self.start_btn = ttk.Button(buttons, text="▶ Start", command=self.start_server)
        self.start_btn.pack(side="left", padx=(0, 4))
        self.stop_btn = ttk.Button(buttons, text="■ Stop", command=self.stop_server)
        self.stop_btn.pack(side="left", padx=4)
        ttk.Button(buttons, text="⟳ Restart", command=self.restart_server).pack(side="left", padx=4)
        self.autostart = tk.BooleanVar(value=False)
        self.autostart_cb = ttk.Checkbutton(top, text="Start with Windows (background)",
                                            variable=self.autostart, command=self.toggle_autostart)
        self.autostart_cb.grid(row=0, column=1, sticky="w", padx=20)
        if not IS_WINDOWS:
            self.autostart_cb.configure(state="disabled")
        self.info_label = ttk.Label(top, text="", foreground="#444")
        self.info_label.grid(row=1, column=0, columnspan=3, sticky="w", pady=(6, 0))
        self.fp_label = ttk.Label(top, text="", foreground="#888")
        self.fp_label.grid(row=2, column=0, columnspan=3, sticky="w")

        self.cert_status = ttk.Label(top, text="Chrome HTTPS: preparing automatic certificate…", foreground="#777", wraplength=950)
        self.cert_status.grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 0))

        self.cert_retry = ttk.Button(top, text="Retry certificate", command=lambda: self.send_command({"action": "certificate_retry"}))
        self.cert_retry.grid(row=4, column=0, sticky="w", pady=(2, 0))

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        self.notebook = notebook
        notebook.add(self._build_overview(notebook), text=" Overview ")
        notebook.add(self._build_users(notebook), text=" Users ")
        notebook.add(self._build_devices(notebook), text=" Devices ")
        notebook.add(self._build_usage(notebook), text=" Usage ")
        notebook.add(self._build_history(notebook), text=" History ")
        self.vpn_tab = VpnServersTab(notebook, self)
        notebook.add(self.vpn_tab, text=" Servers ")
        self.routing_tab = RoutingTab(notebook, self)
        notebook.add(self.routing_tab, text=" Routing ")
        self.doctor_tab = DoctorTab(notebook, self)
        notebook.add(self.doctor_tab, text=" Doctor ")
        from .gui_issue_admin import IssueReviewTab
        self.issue_review_tab = IssueReviewTab(notebook)
        notebook.add(self.issue_review_tab, text=" Reports ")
        notebook.add(self._build_updates(notebook), text=" Updates ")
        notebook.add(self._build_settings(notebook), text=" Settings ")
        notebook.add(self._build_log(notebook), text=" Log ")

    def _build_overview(self, parent):
        frame = ttk.Frame(parent, padding=10)
        cards = ttk.Frame(frame)
        cards.pack(fill="x")
        self.cards = {}
        for i, (key, title, color) in enumerate((
                ("online", "Users online", "#16A34A"), ("devices", "Devices connected", "#0EA5E9"),
                ("down", "Download now", "#2563EB"), ("up", "Upload now", "#F59E0B"),
                ("today", "Traffic today", "#7C3AED"), ("month", "Traffic this month", "#DB2777"))):
            card, value = self._card(cards, title, color)
            card.grid(row=0, column=i, sticky="we", padx=(0 if i == 0 else 8, 0))
            cards.columnconfigure(i, weight=1)
            self.cards[key] = value
        ttk.Label(frame, text="All users, last 10 minutes", foreground="#555").pack(anchor="w", pady=(12, 2))
        self.total_graph = SpeedGraph(frame, seconds=600, interval=REFRESH_MS / 1000, height=210)
        self.total_graph.pack(fill="x")
        lower = ttk.Frame(frame)
        lower.pack(fill="both", expand=True, pady=(12, 0))
        ttk.Label(lower, text="Who is online", foreground="#555").pack(anchor="w")
        self.online_tree = ttk.Treeview(lower, columns=("devices", "down", "up", "session", "left"), height=6)
        self.online_tree.heading("#0", text="User")
        for col, text, width in (("devices", "Devices", 80), ("down", "Download now", 120), ("up", "Upload now", 120),
                                 ("session", "Used", 110), ("left", "Quota left", 110)):
            self.online_tree.heading(col, text=text)
            self.online_tree.column(col, width=width, anchor="center")
        self.online_tree.pack(fill="both", expand=True)
        return frame

    def _build_users(self, parent):
        frame = ttk.Frame(parent, padding=8)
        search = ttk.Frame(frame)
        search.grid(row=0, column=0, sticky="we", pady=(0, 6))
        ttk.Label(search, text="Search").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh_users(keep_selection=True))
        ttk.Entry(search, textvariable=self.search_var, width=28).pack(side="left", padx=6)
        self.users_summary = ttk.Label(search, text="", foreground="#666")
        self.users_summary.pack(side="left", padx=12)

        columns = ("state", "online", "now", "used", "quota", "expires", "speed", "devices", "seen", "note")
        self.tree = ttk.Treeview(frame, columns=columns, selectmode="browse")
        self.tree.heading("#0", text="User")
        self.tree.column("#0", width=130)
        for col, text, width in (("state", "State", 90), ("online", "Online", 60), ("now", "Now ↓/↑", 120),
                                 ("used", "Used", 90), ("quota", "Quota (used %)", 120),
                                 ("expires", "Expires", 130), ("speed", "Speed Mbps", 90),
                                 ("devices", "Devices", 65), ("seen", "Last seen", 120), ("note", "Note", 140)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w" if col == "note" else "center")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=1, column=0, sticky="nsew")
        scroll.grid(row=1, column=1, sticky="ns")
        self.tree.bind("<Double-1>", lambda _e: self.edit_user())
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.refresh_user_detail())
        self.tree.tag_configure("off", foreground="#999")
        self.tree.tag_configure("bad", foreground="#C0392B")
        self.tree.tag_configure("online", foreground="#15803D")

        side = ttk.Frame(frame)
        side.grid(row=1, column=2, rowspan=2, sticky="ns", padx=(10, 0))
        groups = (
            ("Account", (("➕ Add user", self.add_user), ("✎ Edit", self.edit_user),
                         ("Client settings / copy", self.show_client_settings), ("🗑 Remove", self.remove_user))),
            ("Access", (("Connection options…", self.edit_route_access), ("⏻ Enable / Disable", self.toggle_user), ("⛔ Disconnect now", self.kick_user),
                        ("📊 What uses the traffic", self.show_top_sites))),
            ("Volume and time", (("+ Add traffic (GB)...", self.topup_user), ("+ Extend days...", self.extend_user),
                                 ("↺ Reset traffic", self.reset_user))),
        )
        for title, items in groups:
            box = ttk.LabelFrame(side, text=title, padding=4)
            box.pack(fill="x", pady=(0, 6))
            for text, cmd in items:
                ttk.Button(box, text=text, command=cmd, width=24).pack(fill="x", pady=1)

        detail = ttk.Frame(frame)
        detail.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(10, 0))
        self.user_graph_title = ttk.Label(detail, text="Select a user to see its live speed and daily traffic",
                                          foreground="#555")
        self.user_graph_title.grid(row=0, column=0, columnspan=2, sticky="w")
        self.user_graph = SpeedGraph(detail, seconds=600, interval=REFRESH_MS / 1000, height=140)
        self.user_graph.grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        self.user_bars = DailyBars(detail, height=140)
        self.user_bars.grid(row=1, column=1, sticky="nsew", padx=(6, 0))
        detail.columnconfigure(0, weight=1)
        detail.columnconfigure(1, weight=1)
        frame.rowconfigure(1, weight=1)
        frame.columnconfigure(0, weight=1)
        return frame

    def _build_devices(self, parent):
        frame = ttk.Frame(parent, padding=8)
        columns = ("user", "platform", "ip", "since", "streams", "down", "up", "traffic")
        self.dev_tree = ttk.Treeview(frame, columns=columns, selectmode="browse")
        self.dev_tree.heading("#0", text="Device")
        self.dev_tree.column("#0", width=170)
        for col, text, width in (("user", "User", 110), ("platform", "App", 120), ("ip", "IP address", 140),
                                 ("since", "Connected for", 110), ("streams", "Connections", 85),
                                 ("down", "Download now", 110), ("up", "Upload now", 110),
                                 ("traffic", "Traffic this session", 140)):
            self.dev_tree.heading(col, text=text)
            self.dev_tree.column(col, width=width, anchor="center")
        self.dev_tree.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.dev_tree.yview)
        self.dev_tree.configure(yscrollcommand=scroll.set)
        scroll.grid(row=0, column=1, sticky="ns")
        side = ttk.Frame(frame)
        side.grid(row=0, column=2, sticky="n", padx=(10, 0))
        ttk.Button(side, text="⛔ Disconnect device", width=24, command=self.kick_device).pack(fill="x", pady=2)
        ttk.Button(side, text="🚫 Block this device", width=24, command=self.block_device).pack(fill="x", pady=2)
        ttk.Button(side, text="Blocked devices...", width=24, command=self.show_blocked).pack(fill="x", pady=2)
        ttk.Separator(side).pack(fill="x", pady=8)
        ttk.Button(side, text="Disconnect everyone", width=24, command=self.kick_all).pack(fill="x", pady=2)
        ttk.Label(side, foreground="#777", wraplength=190, justify="left", text=(
            "Disconnect: the device may connect again by itself.\n\nBlock: the device cannot use this account any more "
            "(other devices of the user keep working).\n\nTo stop a user completely, disable it in Users.")).pack(pady=10)
        self.dev_summary = ttk.Label(frame, text="", foreground="#555")
        self.dev_summary.grid(row=1, column=0, sticky="w", pady=(6, 0))
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return frame

    def _build_history(self, parent):
        frame = ttk.Frame(parent, padding=8)
        bar = ttk.Frame(frame)
        bar.grid(row=0, column=0, sticky="we", pady=(0, 6))
        ttk.Label(bar, text="User").pack(side="left")
        self.hist_user = tk.StringVar(value="(all)")
        self.hist_combo = ttk.Combobox(bar, textvariable=self.hist_user, width=20, state="readonly")
        self.hist_combo.pack(side="left", padx=6)
        self.hist_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_connection_history(force=True))
        ttk.Button(bar, text="Refresh", command=lambda: self.refresh_connection_history(force=True)).pack(side="left")
        ttk.Button(bar, text="Export CSV...", command=self.export_history).pack(side="left", padx=6)
        self.hist_summary = ttk.Label(bar, text="", foreground="#666")
        self.hist_summary.pack(side="left", padx=12)
        columns = ("user", "app", "ip", "start", "duration", "down", "up", "result")
        self.hist_tree = ttk.Treeview(frame, columns=columns)
        self.hist_tree.heading("#0", text="Device")
        self.hist_tree.column("#0", width=160)
        for col, text, width in (("user", "User", 110), ("app", "App", 110), ("ip", "IP address", 130),
                                 ("start", "Connected at", 140), ("duration", "Duration", 90),
                                 ("down", "Downloaded", 100), ("up", "Uploaded", 100), ("result", "Result", 220)):
            self.hist_tree.heading(col, text=text)
            self.hist_tree.column(col, width=width, anchor="w" if col == "result" else "center")
        self.hist_tree.tag_configure("bad", foreground="#C0392B")
        self.hist_tree.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.hist_tree.yview)
        self.hist_tree.configure(yscrollcommand=scroll.set)
        scroll.grid(row=1, column=1, sticky="ns")
        frame.rowconfigure(1, weight=1)
        frame.columnconfigure(0, weight=1)
        return frame

    def _build_updates(self, parent):
        frame = ttk.Frame(parent, padding=12)
        box = ttk.LabelFrame(frame, text="This bridge server", padding=10)
        box.grid(row=0, column=0, sticky="we", pady=6)
        self.self_update_label = ttk.Label(box, text=f"Version {__version__}", justify="left")
        self.self_update_label.pack(side="left", fill="x", expand=True)
        self.reopen_btn = ttk.Button(box, text="Reopen panel", command=self.reopen_panel)
        self.self_update_btn = ttk.Button(box, text="Update now from GitHub", command=self.update_bridge_now)
        self.self_update_btn.pack(side="right", padx=4)
        self.auto_update = tk.BooleanVar(value=bool(self.cfg().get("auto_update", True)))
        ttk.Checkbutton(box, text="Update automatically (checks GitHub every 6 hours)", variable=self.auto_update,
                        command=self.toggle_auto_update).pack(side="right", padx=8)
        self.update_labels = {}
        for row, platform in enumerate(("android", "windows"), start=1):
            box = ttk.LabelFrame(frame, text="Android client" if platform == "android" else "Windows client", padding=10)
            box.grid(row=row, column=0, sticky="we", pady=6)
            label = ttk.Label(box, text="", justify="left")
            label.pack(side="left", fill="x", expand=True)
            self.update_labels[platform] = label
            ttk.Button(box, text="Remove", command=lambda p=platform: self.unpublish(p)).pack(side="right", padx=4)
            ttk.Button(box, text="Publish new version...", command=lambda p=platform: self.publish(p)).pack(side="right")
        frame.columnconfigure(0, weight=1)
        github = ttk.Frame(frame)
        github.grid(row=3, column=0, sticky="we", pady=(6, 0))
        self.github_btn = ttk.Button(github, text="Get the latest release from GitHub and publish it",
                                     command=self.publish_from_github)
        self.github_btn.pack(side="left")
        self.github_status = ttk.Label(github, text="", foreground="#777")
        self.github_status.pack(side="left", padx=10)
        ttk.Label(frame, foreground="#777", justify="left", text=(
            "Clients that connect to this bridge are told about a newer version and download it from here\n"
            "(useful when GitHub is filtered for them).\n"
            "Mandatory: clients older than this version must update before they can connect.\n"
            "The bridge server updates itself: it downloads the new version from GitHub, checks its SHA-256 and that it\n"
            "starts, keeps a backup, restarts within seconds (clients reconnect by themselves) and goes back to the\n"
            "previous version if the new one fails to start. Users, settings and certificates are never touched.")
        ).grid(row=4, column=0, sticky="w", pady=8)
        return frame

    def toggle_auto_update(self):
        cfg = self.cfg()
        cfg["auto_update"] = bool(self.auto_update.get())
        admin.save(self.config_path, cfg)

    def update_bridge_now(self):
        running, _ = self.server_running()
        if running and self.live:
            self.send_command({"action": "update_now"})
            self.self_update_label.configure(text=f"Version {__version__}: asking the server to update...")
            return
        self.self_update_btn.configure(state="disabled")

        def status(text):
            self.call_soon(lambda: self.self_update_label.configure(text=text))

        def work():
            try:
                status("Checking GitHub...")
                manifest, entry = selfupdate.check()
                if entry is None:
                    latest = ((manifest.get("files") or {}).get("server") or {}).get("version") or manifest["version"]
                    status(f"Version {__version__}: up to date (GitHub: {latest}).")
                    return
                version = selfupdate.entry_version(manifest, entry)
                selfupdate.install(manifest, entry, self.data_dir(), progress=lambda d, t: status(
                    f"Downloading {version}... {d * 100 // t if t else 0}%"))
                status(f"Installed {version}. Reopen the panel to use it.")
                self.call_soon(self._offer_reopen, version)
            except Exception as error:
                status(f"Update failed: {error}"[:300])
            finally:
                self.call_soon(lambda: self.self_update_btn.configure(state="normal"))

        threading.Thread(target=work, daemon=True).start()

    def _offer_reopen(self, version):
        self.reopen_btn.pack(side="right", padx=4)
        if messagebox.askyesno("Tapik Bridge", f"Bridge {version} is installed. Reopen the panel now?"):
            self.reopen_panel()

    def reopen_panel(self):
        """Start the panel again with the new files (the server keeps running or is restarted by the new panel)."""
        start = self.proc is not None and self.proc.poll() is None
        if start:
            self.stop_server()
        command = [sys.executable, "-m", "tapik_bridge.gui", "--config", self.config_path] + (["--start"] if start else [])
        try:
            subprocess.Popen(command, cwd=selfupdate.INSTALL_DIR, creationflags=NO_WINDOW)
        except OSError as error:
            messagebox.showerror("Tapik Bridge", str(error))
            return
        self.quitting = True
        self.destroy()

    def _watch_self_update(self):
        """Restart a panel-started server that exited to load a new version; show the update state."""
        if self.proc is not None and self.proc.poll() == selfupdate.EXIT_RESTART:
            self.proc = None
            self.append_log("--- server restarting (new version) ---\n")
            self.start_server()
        state = self.live.get("self_update") or {}
        running = self.live.get("server_version")
        text = f"Version {running or __version__}" + (f"  (panel {__version__})" if running and running != __version__ else "")
        shown = {"checking": "checking GitHub...", "installing": f"installing {state.get('latest')}...",
                 "restarting": f"restarting into {state.get('latest')}...",
                 "current": f"up to date (GitHub: {state.get('latest')})",
                 "off": "automatic update is off", "idle": "first check a few minutes after the start", "skipped": f"{state.get('latest')}: {state.get('error')}",
                 "error": f"last check failed: {state.get('error')}"}.get(state.get("state"))
        if shown:
            text += f"    {shown}"
        if state.get("checked"):
            text += time.strftime("    (checked %H:%M)", time.localtime(state["checked"]))
        if running and selfupdate.parse_version(running) > selfupdate.parse_version(__version__):
            text += "\nThe server was updated: reopen the panel to use the new panel too."
            if not self.reopen_btn.winfo_ismapped():
                self.reopen_btn.pack(side="right", padx=4)
        if self.self_update_btn.cget("state") != "disabled":
            self.self_update_label.configure(text=text)

    def publish_from_github(self):
        """Download the newest Android and Windows clients from the GitHub repository and publish them here."""
        self.github_btn.configure(state="disabled")
        self.github_status.configure(text="Checking GitHub...")

        def status(text):
            self.call_soon(lambda: self.github_status.configure(text=text))

        def work():
            try:
                manifest = github_update.fetch_latest()
                published = (self.cfg().get("client_updates") or {})
                done = []
                for platform in ("android", "windows"):
                    entry = (manifest.get("files") or {}).get(platform)
                    current = (published.get(platform) or {}).get("version", "0")
                    # Each file has its own version (the manifest's version is the release as a whole).
                    version = str((entry or {}).get("version") or manifest["version"])
                    if not entry or github_update.parse_version(version) <= github_update.parse_version(current):
                        continue
                    status(f"Downloading {entry['name']}...")
                    with tempfile.TemporaryDirectory() as tmp:
                        path = github_update.download(manifest, entry, tmp, lambda d, t: status(
                            f"Downloading {entry['name']}... {d * 100 // t if t else 0}%"))
                        args = argparse.Namespace(config=self.config_path, platform=platform, path=path,
                                                  version=version, min_version="",
                                                  notes=manifest.get("notes", "")[:500])
                        admin.publish(args, self.cfg())
                    done.append(f"{platform} {version}")
                status(github_update.publish_summary(manifest, done, __version__))
                self.call_soon(self.refresh_updates)
            except (github_update.UpdateError, SystemExit, OSError, ValueError, KeyError) as error:
                status(f"Failed: {error}"[:200])
            finally:
                self.call_soon(lambda: self.github_btn.configure(state="normal"))

        threading.Thread(target=work, daemon=True).start()

    def _build_settings(self, parent):
        frame = ttk.Frame(parent, padding=12)
        self.set_vars = {
            "port": tk.StringVar(), "path": tk.StringVar(), "fallback": tk.StringVar(),
            "cert_name": tk.StringVar(), "cert": tk.StringVar(), "key": tk.StringVar(),
            "ws_path": tk.StringVar(), "proxy_ports": tk.StringVar(),
        }
        self.set_protocols = {name: tk.BooleanVar(value=True) for name in ("vless", "trojan", "socks", "http")}
        self.set_auto_cert = tk.BooleanVar(value=IS_WINDOWS)
        self.set_tls = tk.BooleanVar(value=True)
        self.set_private = tk.BooleanVar(value=False)
        self.set_doh = tk.BooleanVar(value=False)
        rows = [
            ("Main port", "port", "used by users without their own ports (443 looks like normal HTTPS)"),
            ("WebSocket path", "path", "optional, e.g. /ws (must match the client's Path)"),
            ("Fallback web site", "fallback", "optional host:port shown to anyone who is not a client"),
            ("Certificate name", "cert_name", "name in the self-signed certificate"),
            ("Certificate file", "cert", "optional: real certificate (PEM), empty = self-signed"),
            ("Key file", "key", "optional: private key of that certificate"),
            ("VLESS/Trojan WebSocket path", "ws_path", "default /tapik (raw VLESS/Trojan over TLS needs no path)"),
            ("SOCKS5/HTTP proxy ports", "proxy_ports", "plain ports, e.g. 1080 (comma separated), empty = off"),
        ]
        for row, (label, key, hint) in enumerate(rows):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=4, padx=(0, 8))
            ttk.Entry(frame, textvariable=self.set_vars[key], width=40).grid(row=row, column=1, sticky="w")
            ttk.Label(frame, text=hint, foreground="#777").grid(row=row, column=2, sticky="w", padx=8)
        ttk.Checkbutton(frame, text="TLS (keep on unless a CDN/reverse proxy adds TLS)",
                        variable=self.set_tls).grid(row=len(rows), column=1, columnspan=2, sticky="w", pady=4)
        ttk.Checkbutton(frame, text="Allow clients to reach private/LAN addresses of this server's network",
                        variable=self.set_private).grid(row=len(rows) + 1, column=1, columnspan=2, sticky="w", pady=4)
        protos = ttk.Frame(frame)
        protos.grid(row=len(rows) + 2, column=1, columnspan=2, sticky="w", pady=4)
        ttk.Label(protos, text="Also accept:").pack(side="left", padx=(0, 6))
        for name, label in (("vless", "VLESS"), ("trojan", "Trojan"), ("socks", "SOCKS5"), ("http", "HTTP/HTTPS proxy")):
            ttk.Checkbutton(protos, text=label, variable=self.set_protocols[name]).pack(side="left", padx=4)
        ttk.Checkbutton(frame, text="Automatic Chrome IP certificate (Windows): issuance, renewal and temporary firewall rules",
                        variable=self.set_auto_cert).grid(row=len(rows) + 3, column=1, columnspan=2, sticky="w", pady=4)
        ttk.Checkbutton(frame, text="Resolve destination names with DoH (1.1.1.1, 8.8.8.8): for a bridge on a filtered network",
                        variable=self.set_doh).grid(row=len(rows) + 4, column=1, columnspan=2, sticky="w", pady=4)
        ttk.Button(frame, text="Smart DNS (optional)...", command=self.edit_smart_dns).grid(
            row=len(rows) + 5, column=1, sticky="w", pady=4)
        ttk.Button(frame, text="Save settings", command=self.save_settings).grid(row=len(rows) + 6, column=1, sticky="w", pady=10)
        ttk.Label(frame, text=f"Config file: {self.config_path}", foreground="#777").grid(
            row=len(rows) + 7, column=0, columnspan=3, sticky="w")
        return frame

    def _build_usage(self, parent):
        frame = ttk.Frame(parent, padding=8)
        columns = ("conns", "speed", "used", "up", "down", "quota", "left", "today", "month", "seen", "ip", "state")
        heads = (("conns", "Conns", 55), ("speed", "Now Mbps ↑/↓", 110), ("used", "Used GB", 70),
                 ("up", "Up GB", 65), ("down", "Down GB", 70), ("quota", "Quota GB", 70),
                 ("left", "Left GB", 65), ("today", "Today GB", 70), ("month", "Month GB", 72),
                 ("seen", "Last connection", 125), ("ip", "Last IP", 115), ("state", "State", 80))
        self.usage_tree = ttk.Treeview(frame, columns=columns, selectmode="browse", height=8)
        self.usage_tree.heading("#0", text="User")
        self.usage_tree.column("#0", width=100)
        for col, text, width in heads:
            self.usage_tree.heading(col, text=text)
            self.usage_tree.column(col, width=width, anchor="center")
        self.usage_tree.tag_configure("online", foreground="#1E8449")
        self.usage_tree.tag_configure("bad", foreground="#C0392B")
        self.usage_tree.grid(row=0, column=0, sticky="nsew")
        xscroll = ttk.Scrollbar(frame, orient="horizontal", command=self.usage_tree.xview)
        self.usage_tree.configure(xscrollcommand=xscroll.set)
        xscroll.grid(row=1, column=0, sticky="we")
        self.usage_tree.bind("<<TreeviewSelect>>", lambda _e: self.refresh_history())

        self.usage_total = ttk.Label(frame, text="", foreground="#444")
        self.usage_total.grid(row=2, column=0, sticky="w", pady=(6, 2))

        lower = ttk.Frame(frame)
        lower.grid(row=3, column=0, sticky="nsew", pady=(4, 0))
        self.history_title = ttk.Label(lower, text="Daily traffic: select a user above")
        self.history_title.pack(anchor="w")
        self.history_tree = ttk.Treeview(lower, columns=("up", "down", "total"), height=8)
        self.history_tree.heading("#0", text="Date")
        self.history_tree.column("#0", width=120)
        for col, text in (("up", "Upload MB"), ("down", "Download MB"), ("total", "Total MB")):
            self.history_tree.heading(col, text=text)
            self.history_tree.column(col, width=120, anchor="e")
        self.history_tree.pack(side="left", fill="both", expand=True)
        buttons = ttk.Frame(lower)
        buttons.pack(side="left", fill="y", padx=10)
        ttk.Button(buttons, text="Export CSV...", command=self.export_usage).pack(fill="x", pady=2)
        ttk.Button(buttons, text="Reset traffic", command=self.reset_user_from_usage).pack(fill="x", pady=2)
        ttk.Label(buttons, foreground="#777", wraplength=170, justify="left",
                  text="Connections and speed are live while the server runs. Totals are saved every 15 s.").pack(pady=8)
        frame.rowconfigure(0, weight=1)
        frame.rowconfigure(3, weight=1)
        frame.columnconfigure(0, weight=1)
        return frame

    def usage_data(self, cfg=None):
        cfg = cfg or self.cfg()
        usage = admin.usage_of(self.config_path, cfg)
        live = self.live.get("users", {})
        # The running server's live totals are newer than usage.json (saved every 15 s).
        for name, now in live.items():
            if "bytes" not in now:
                continue
            rec = usage.setdefault(name, {})
            for key in ("bytes", "up", "down", "last_seen", "last_ip"):
                if key in now:
                    rec[key] = now[key]
            if now.get("today"):
                rec.setdefault("days", {})[now["today"]] = list(now.get("today_bytes") or [0, 0])
        return usage, live

    def refresh_usage(self):
        cfg = self.cfg()
        usage, live = self.usage_data(cfg)
        selected = self.usage_tree.selection()
        selected = selected[0] if selected else None
        self.usage_tree.delete(*self.usage_tree.get_children())
        today = datetime.date.today().isoformat()
        month = today[:7]
        totals = [0, 0, 0, 0]
        online = 0
        for user in cfg["users"]:
            name = user["name"]
            rec = usage.get(name, {})
            now = live.get(name, {})
            used = rec.get("bytes", 0)
            days = rec.get("days") or {}
            today_bytes = sum(days.get(today, [0, 0]))
            month_bytes = sum(sum(v) for k, v in days.items() if k.startswith(month))
            quota = (user.get("quota_gb") or 0) * GB
            conns = now.get("connections", 0)
            sessions = now.get("sessions", 0)
            seen = rec.get("last_seen") or 0
            state, tag = "online" if sessions or conns else "offline", "online" if sessions or conns else ""
            if not user.get("enabled", True):
                state, tag = "disabled", "bad"
            elif user.get("expires") and user["expires"] < today:
                state, tag = "expired", "bad"
            elif quota and used >= quota:
                state, tag = "quota used", "bad"
            online += 1 if sessions or conns else 0
            totals[0] += used
            totals[1] += today_bytes
            totals[2] += month_bytes
            totals[3] += conns
            speed = "-"
            if now and (now.get("up_bps") or now.get("down_bps")):
                speed = f"{now.get('up_bps', 0) * 8 / 1e6:.2f} / {now.get('down_bps', 0) * 8 / 1e6:.2f}"
            self.usage_tree.insert("", "end", iid=name, text=name, tags=(tag,), values=(
                conns if (sessions or conns) else "-", speed,
                f"{used / GB:.3f}", f"{rec.get('up', 0) / GB:.3f}", f"{rec.get('down', 0) / GB:.3f}",
                f"{quota / GB:g}" if quota else "-", f"{max(quota - used, 0) / GB:.3f}" if quota else "-",
                f"{today_bytes / GB:.3f}", f"{month_bytes / GB:.3f}",
                time.strftime("%Y-%m-%d %H:%M", time.localtime(seen)) if seen else "never",
                rec.get("last_ip") or "-", state))
        if selected and self.usage_tree.exists(selected):
            self.usage_tree.selection_set(selected)
        self.usage_total.configure(text=(
            f"All users: {totals[0] / GB:.3f} GB total, {totals[1] / GB:.3f} GB today, "
            f"{totals[2] / GB:.3f} GB this month     Online users: {online}     Open connections: {totals[3]}"))

    def refresh_history(self):
        selection = self.usage_tree.selection()
        self.history_tree.delete(*self.history_tree.get_children())
        if not selection:
            return
        name = selection[0]
        usage, _ = self.usage_data()
        days = (usage.get(name, {}).get("days") or {})
        self.history_title.configure(text=f"Daily traffic of {name}")
        for day in sorted(days, reverse=True):
            up, down = days[day]
            self.history_tree.insert("", "end", text=day, values=(
                f"{up / 1048576:,.1f}", f"{down / 1048576:,.1f}", f"{(up + down) / 1048576:,.1f}"))

    def export_usage(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="tapik-bridge-usage.csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        cfg = self.cfg()
        usage, _ = self.usage_data(cfg)
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                out = csv.writer(f)
                out.writerow(["user", "date", "upload_bytes", "download_bytes", "total_bytes"])
                for user in cfg["users"]:
                    days = usage.get(user["name"], {}).get("days") or {}
                    for day in sorted(days):
                        up, down = days[day]
                        out.writerow([user["name"], day, up, down, up + down])
                out.writerow([])
                out.writerow(["user", "used_bytes", "upload_bytes", "download_bytes", "quota_gb", "last_connection", "last_ip"])
                for user in cfg["users"]:
                    rec = usage.get(user["name"], {})
                    seen = rec.get("last_seen") or 0
                    out.writerow([user["name"], rec.get("bytes", 0), rec.get("up", 0), rec.get("down", 0),
                                  user.get("quota_gb") or 0,
                                  time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(seen)) if seen else "",
                                  rec.get("last_ip", "")])
        except OSError as error:
            messagebox.showerror("Export", str(error))
            return
        messagebox.showinfo("Export", f"Saved {path}")

    def reset_user_from_usage(self):
        selection = self.usage_tree.selection()
        if not selection:
            messagebox.showinfo("Usage", "Select a user first.")
            return
        self.tree.selection_set(selection[0])
        self.reset_user()

    def _build_log(self, parent):
        frame = ttk.Frame(parent, padding=4)
        self.log_text = tk.Text(frame, wrap="none", state="disabled", font=("Consolas", 9),
                                background="#111", foreground="#ddd", insertbackground="#ddd")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        return frame

    # ------------------------------------------------------------------ server process
    def server_command(self, supervised=False):
        return [console_python(), "-m", "tapik_bridge.server", "--config", self.config_path,
                "--log-file", self.log_path()] + (["--supervised"] if supervised else [])

    def server_running(self):
        if self.proc is not None and self.proc.poll() is None:
            return True, "this panel"
        ports = self.all_ports()
        if ports and any(port_listening(p) for p in ports[:4]):
            return True, "Windows startup task" if self.task_installed else "another window/process"
        return False, ""

    def start_server(self):
        running, source = self.server_running()
        if running:
            self.append_log(f"Server is already running ({source}).\n")
            return
        if self.task_installed:
            code, out = run_powershell(f"Start-ScheduledTask -TaskName {ps_quote(TASK_NAME)}")
            self.append_log("Started the Windows startup task.\n" if code == 0 else out)
            return
        os.makedirs(self.data_dir(), exist_ok=True)
        err = open(os.path.join(self.data_dir(), "server_console.log"), "w", encoding="utf-8")
        try:
            self.proc = subprocess.Popen(self.server_command(supervised=True), cwd=self.base_dir, stdin=subprocess.DEVNULL,
                                         stdout=err, stderr=err, creationflags=NO_WINDOW)
        except OSError as error:
            messagebox.showerror("Start failed", str(error))
            return
        finally:
            err.close()
        self.append_log("--- server starting ---\n")
        self.after(2500, self._check_started)

    def _check_started(self):
        if self.proc is not None and self.proc.poll() is not None:
            try:
                with open(os.path.join(self.data_dir(), "server_console.log"), "r", encoding="utf-8", errors="replace") as f:
                    tail = f.read()[-3000:]
            except OSError:
                tail = ""
            self.append_log(tail)
            hint = ""
            if "Errno 10048" in tail or "address already in use" in tail.lower() or "only one usage" in tail.lower():
                hint = "\n\nThe port is used by another program (or another bridge window). Close it or change the port."
            elif "10013" in tail or "permission" in tail.lower():
                hint = "\n\nThe port is blocked or needs administrator rights. Run bridge_server.bat again."
            messagebox.showerror("Server stopped", (tail.strip().splitlines() or ["Unknown error"])[-1] + hint)

    def stop_server(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
            self._cleanup_certificate_rules()
            self.append_log("--- server stopped ---\n")
            return
        if self.task_installed:
            run_powershell(f"Stop-ScheduledTask -TaskName {ps_quote(TASK_NAME)}")
            self._cleanup_certificate_rules()
            self.append_log("Stopped the Windows startup task.\n")
            return
        running, source = self.server_running()
        if running:
            messagebox.showinfo("Stop", f"The server was started by {source}. Close that window to stop it.")

    def _cleanup_certificate_rules(self):
        if IS_WINDOWS:
            try:
                from .auto_cert import cleanup_installation
                cleanup_installation(self.data_dir())
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                self.append_log(f"Certificate firewall cleanup: {error}. The expiry watchdog remains active.\n")

    def restart_server(self):
        self.stop_server()
        self.after(1500, self.start_server)

    # ------------------------------------------------------------------ Windows startup task
    def _check_task(self):
        code, out = run_powershell(
            f"$t = Get-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -ErrorAction SilentlyContinue; if ($t) {{ 'yes' }}")
        installed = "yes" in out
        self.call_soon(self._set_task_state, installed)

    def _set_task_state(self, installed):
        self.task_installed = installed
        self.autostart.set(installed)

    def toggle_autostart(self):
        want = self.autostart.get()
        if want:
            if self.proc is not None and self.proc.poll() is None:
                self.stop_server()
            cmd = self.server_command()
            arguments = " ".join(f'"{a}"' if " " in a else a for a in cmd[1:])
            script = (
                f"$a = New-ScheduledTaskAction -Execute {ps_quote(cmd[0])} -Argument {ps_quote(arguments)} "
                f"-WorkingDirectory {ps_quote(self.base_dir)}; "
                "$t = New-ScheduledTaskTrigger -AtStartup; "
                "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
                "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 "
                "-RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable; "
                f"Register-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null; "
                f"Start-ScheduledTask -TaskName {ps_quote(TASK_NAME)}"
            )
        else:
            script = (f"Stop-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -ErrorAction SilentlyContinue; "
                      f"Unregister-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -Confirm:$false")
        code, out = run_powershell(script)
        if code != 0:
            self.autostart.set(not want)
            messagebox.showerror("Start with Windows", out.strip()[-800:] or "Failed (administrator rights are needed).")
            return
        self.task_installed = want
        if want:
            self.append_log("Server registered to start with Windows and started in the background.\n")
        else:
            self.append_log("Server no longer starts with Windows.\n")
            self.after(1500, self.start_server)

    # ------------------------------------------------------------------ periodic refresh
    def read_live(self):
        try:
            with open(os.path.join(self.data_dir(), LIVE_FILE), "r", encoding="utf-8") as f:
                data = json.load(f)
            if time.time() - float(data.get("time", 0)) < 15:
                return data
        except (OSError, ValueError):
            pass
        return {}

    def tick(self):
        try:
            self.live = self.read_live()
            self._update_status()
            self._update_overview()
            self._tail_log()
            self.refresh_users(keep_selection=True)
            self.refresh_user_detail(graph_only=True)
            self.refresh_devices()
            self.refresh_usage()
            if self.usage_tree.selection():
                self.refresh_history()
            self.refresh_connection_history()
            self.routing_tab.refresh()
            self.vpn_tab.refresh()
            self._watch_self_update()
        except Exception:
            traceback.print_exc()
        self.after(REFRESH_MS, self.tick)

    def _update_overview(self):
        live = self.live
        users = live.get("users", {})
        for name, rec in users.items():
            self.user_rates[name].append((rec.get("up_bps", 0), rec.get("down_bps", 0)))
        self.total_graph.add(live.get("up_bps", 0), live.get("down_bps", 0))
        usage, _ = self.usage_data()
        today = datetime.date.today().isoformat()
        month = today[:7]
        today_total = month_total = 0
        for rec in usage.values():
            days = rec.get("days") or {}
            today_total += sum(days.get(today, [0, 0]))
            month_total += sum(sum(v) for k, v in days.items() if k.startswith(month))
        online = [n for n, r in users.items() if r.get("sessions") or r.get("connections")]
        self.cards["online"].configure(text=str(len(online)))
        self.cards["devices"].configure(text=str(len(live.get("sessions", []))))
        self.cards["down"].configure(text=fmt_rate(live.get("down_bps", 0)))
        self.cards["up"].configure(text=fmt_rate(live.get("up_bps", 0)))
        self.cards["today"].configure(text=fmt_bytes(today_total))
        self.cards["month"].configure(text=fmt_bytes(month_total))
        quotas = {u["name"]: (u.get("quota_gb") or 0) * GB for u in self.cfg()["users"]}
        self.online_tree.delete(*self.online_tree.get_children())
        for name in sorted(online, key=lambda n: -users[n].get("down_bps", 0)):
            rec = users[name]
            quota = quotas.get(name, 0)
            self.online_tree.insert("", "end", text=name, values=(
                rec.get("devices", rec.get("sessions", 0)), fmt_rate(rec.get("down_bps", 0)),
                fmt_rate(rec.get("up_bps", 0)), fmt_bytes(rec.get("bytes", 0)),
                fmt_bytes(max(quota - rec.get("bytes", 0), 0)) if quota else "unlimited"))
        if self.has_tray:
            self.tray.set_title(f"Tapik Bridge - {len(online)} online, ↓ {fmt_rate(live.get('down_bps', 0))}")

    # ------------------------------------------------------------------ connected devices
    def refresh_devices(self):
        sessions = self.live.get("sessions", [])
        selected = self.dev_tree.selection()
        selected = selected[0] if selected else None
        self.dev_tree.delete(*self.dev_tree.get_children())
        now = time.time()
        for rec in sorted(sessions, key=lambda r: (r.get("user", ""), r.get("started", 0))):
            minutes = int(now - rec.get("started", now)) // 60
            since = f"{minutes // 60}h {minutes % 60:02d}m" if minutes >= 60 else f"{minutes} min"
            app = f"{rec.get('platform', '?')} {rec.get('version', '')}".strip()
            self.dev_tree.insert("", "end", iid=rec["id"], text=rec.get("name") or rec.get("device", "?"), values=(
                rec.get("user"), app, rec.get("ip"), since, rec.get("streams", 0),
                fmt_rate(rec.get("down_bps", 0)), fmt_rate(rec.get("up_bps", 0)),
                f"↓ {fmt_bytes(rec.get('down', 0))}  ↑ {fmt_bytes(rec.get('up', 0))}"))
        if selected and self.dev_tree.exists(selected):
            self.dev_tree.selection_set(selected)
        running, _ = self.server_running()
        self.dev_summary.configure(text=(f"{len(sessions)} device(s) connected" if self.live else
                                         ("Waiting for the server..." if running else "The server is not running.")))

    def _selected_session(self):
        selection = self.dev_tree.selection()
        if not selection:
            messagebox.showinfo("Devices", "Select a device first.")
            return None
        return next((r for r in self.live.get("sessions", []) if r["id"] == selection[0]), None)

    def send_command(self, command):
        folder = os.path.join(self.data_dir(), CONTROL_DIR)
        os.makedirs(folder, exist_ok=True)
        name = f"{int(time.time() * 1000)}-{secrets.token_hex(3)}.json"
        with open(os.path.join(folder, name + ".tmp"), "w", encoding="utf-8") as f:
            json.dump(command, f)
        os.replace(os.path.join(folder, name + ".tmp"), os.path.join(folder, name))

    def kick_device(self):
        rec = self._selected_session()
        if rec and messagebox.askyesno("Disconnect", f"Disconnect {rec.get('name') or rec.get('device')} "
                                                     f"of {rec['user']} now?"):
            self.send_command({"action": "kick_session", "session": rec["id"]})

    def block_device(self):
        rec = self._selected_session()
        if not rec:
            return
        label = rec.get("name") or rec.get("device")
        if not messagebox.askyesno("Block device", f"Block {label} for user {rec['user']}?\n\n"
                                                   "It is disconnected and cannot log in with this account again "
                                                   "until you unblock it."):
            return
        cfg = self.cfg()
        entry = next((u for u in cfg["users"] if u["name"] == rec["user"]), None)
        if entry is None:
            return
        blocked = entry.setdefault("blocked_devices", [])
        if rec["device"] not in blocked:
            blocked.append(rec["device"])
        names = entry.setdefault("device_names", {})
        names[rec["device"]] = label
        admin.save(self.config_path, cfg)

    def show_blocked(self):
        cfg = self.cfg()
        rows = [(u["name"], d, (u.get("device_names") or {}).get(d, d))
                for u in cfg["users"] for d in u.get("blocked_devices", [])]
        win = tk.Toplevel(self)
        win.title("Blocked devices")
        win.transient(self)
        tree = ttk.Treeview(win, columns=("user",), height=10)
        tree.heading("#0", text="Device")
        tree.heading("user", text="User")
        tree.column("#0", width=260)
        tree.pack(fill="both", expand=True, padx=10, pady=10)
        for i, (user, device, label) in enumerate(rows):
            tree.insert("", "end", iid=str(i), text=label, values=(user,))

        def unblock():
            selection = tree.selection()
            if not selection:
                return
            user, device, _ = rows[int(selection[0])]
            cfg2 = self.cfg()
            for u in cfg2["users"]:
                if u["name"] == user and device in u.get("blocked_devices", []):
                    u["blocked_devices"].remove(device)
                    if not u["blocked_devices"]:
                        u.pop("blocked_devices")
                    (u.get("device_names") or {}).pop(device, None)
                    if not u.get("device_names"):
                        u.pop("device_names", None)
            admin.save(self.config_path, cfg2)
            tree.delete(selection[0])

        ttk.Button(win, text="Unblock", command=unblock).pack(side="left", padx=10, pady=(0, 10))
        ttk.Button(win, text="Close", command=win.destroy).pack(side="right", padx=10, pady=(0, 10))
        if not rows:
            ttk.Label(win, text="No blocked devices.").pack(pady=(0, 10))

    def kick_all(self):
        if messagebox.askyesno("Disconnect everyone", "Disconnect every connected device now?"):
            self.send_command({"action": "kick_all"})

    # ------------------------------------------------------------------ connection history
    def _history_records(self):
        path = os.path.join(self.data_dir(), HISTORY_FILE)
        records = []
        for name in (path + ".1", path):
            try:
                with open(name, "r", encoding="utf-8") as f:
                    for line in f:
                        try:
                            records.append(json.loads(line))
                        except ValueError:
                            pass
            except OSError:
                pass
        return records

    def refresh_connection_history(self, force=False):
        path = os.path.join(self.data_dir(), HISTORY_FILE)
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            mtime = None
        names = ["(all)"] + [u["name"] for u in self.cfg()["users"]]
        if list(self.hist_combo["values"]) != names:
            self.hist_combo["values"] = names
        if not force and mtime == self.history_mtime:
            return
        self.history_mtime = mtime
        who = self.hist_user.get()
        records = [r for r in self._history_records() if who in ("(all)", "", r.get("user"))]
        records = records[-2000:]
        self.hist_tree.delete(*self.hist_tree.get_children())
        total = 0
        for r in reversed(records):
            seconds = max(0, int(r.get("end", 0) - r.get("start", 0)))
            duration = f"{seconds // 3600}h {seconds % 3600 // 60:02d}m" if seconds >= 3600 else f"{seconds // 60}m {seconds % 60:02d}s"
            total += r.get("up", 0) + r.get("down", 0)
            refused = r.get("refused")
            self.hist_tree.insert("", "end", text=r.get("name") or r.get("device", "?"), tags=("bad",) if refused else (),
                                  values=(r.get("user"), f"{r.get('platform', '')} {r.get('version', '')}".strip(),
                                          r.get("ip"), time.strftime("%Y-%m-%d %H:%M", time.localtime(r.get("start", 0))),
                                          "-" if refused else duration, fmt_bytes(r.get("down", 0)),
                                          fmt_bytes(r.get("up", 0)), f"refused: {refused}" if refused else "ok"))
        self.hist_summary.configure(text=f"{len(records)} connection(s), {fmt_bytes(total)}")

    def export_history(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="tapik-bridge-connections.csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                out = csv.writer(f)
                out.writerow(["user", "device", "name", "app", "version", "ip", "start", "end", "download_bytes",
                              "upload_bytes", "refused"])
                for r in self._history_records():
                    out.writerow([r.get("user"), r.get("device"), r.get("name"), r.get("platform"), r.get("version"),
                                  r.get("ip"), time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.get("start", 0))),
                                  time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.get("end", 0))),
                                  r.get("down", 0), r.get("up", 0), r.get("refused", "")])
        except OSError as error:
            messagebox.showerror("Export", str(error))
            return
        messagebox.showinfo("Export", f"Saved {path}")

    def _update_status(self):
        cfg = self.cfg()
        running, source = self.server_running()
        if running:
            self.status_label.configure(text=f"Running  ({source})", fg="#1E8449")
        else:
            self.status_label.configure(text="Stopped", fg="#C0392B")
        ports = ", ".join(str(p) for p in self.all_ports(cfg)) or "-"
        tls = "TLS on" if cfg.get("tls", True) else "TLS off"
        address = self.public_ip + (f"  /  IPv6 {self.public_ip6}" if self.public_ip6 else "")
        proxy = ", ".join(str(p) for p in cfg.get("proxy_ports") or [])
        self.info_label.configure(text=f"Server address for clients: {address}     Ports: {ports}     {tls}     "
                                       + (f"SOCKS/HTTP: {proxy}     " if proxy else "")
                                       + f"Users: {len(cfg['users'])}")
        status = (self.live.get("auto_certificate") or {}) if running else {}
        text = status.get("message", "Waiting for server status." if running else "Start the server to prepare the certificate.")
        retry_at = status.get("next_retry_at")
        if retry_at:
            seconds = max(0, int(retry_at - time.time()))
            text += f" Next attempt in {seconds // 60:02d}:{seconds % 60:02d}."
        if status.get("last_error") and status.get("phase") in ("waiting", "warning"):
            text += " Previous error: " + status["last_error"]
        if status.get("stage_started_at") and status.get("busy"):
            text += f" ({int(max(0, time.time() - status['stage_started_at']))}s)"
        self.cert_retry.configure(state="normal" if running and not status.get("busy") and status.get("phase") != "disabled" else "disabled")
        if status.get("endpoint"):
            text = status["endpoint"] + " — " + text
        if status.get("expires_at"):
            text += " Expires: " + time.strftime("%Y-%m-%d %H:%M", time.localtime(status["expires_at"]))
        self.cert_status.configure(text="Chrome HTTPS: " + text,
                                   foreground="#B03A2E" if status.get("phase") == "error" else "#A06600" if status.get("phase") in ("waiting", "warning") else "#147D68")
        cert = cfg.get("cert") or os.path.join(self.data_dir(cfg), "bridge_cert.pem")
        try:
            with open(cert, "r", encoding="ascii") as f:
                self.fp_label.configure(text="Certificate SHA-256: " + fingerprint(ssl.PEM_cert_to_DER_cert(f.read())))
        except (OSError, ValueError):
            self.fp_label.configure(text="")

    def _tail_log(self):
        path = self.log_path()
        try:
            stat = os.stat(path)
        except OSError:
            return
        if stat.st_size < self.log_offset:
            self.log_offset = 0
        if stat.st_size == self.log_offset:
            return
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            if self.log_offset == 0 and stat.st_size > 200_000:
                f.seek(stat.st_size - 200_000)
            else:
                f.seek(self.log_offset)
            text = f.read()
            self.log_offset = f.tell()
        self.append_log(text)

    def append_log(self, text):
        if not text:
            return
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text)
        lines = int(self.log_text.index("end-1c").split(".")[0])
        if lines > 3000:
            self.log_text.delete("1.0", f"{lines - 3000}.0")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _load_public_ip(self):
        ip = fetch_public_ip()
        self.call_soon(setattr, self, "public_ip", ip)
        ip6 = fetch_public_ipv6()
        self.call_soon(setattr, self, "public_ip6", ip6)

    def _first_run(self):
        if not self.cfg()["users"]:
            if messagebox.askyesno("Tapik Bridge", "No users yet. Add the first user now?"):
                self.add_user()
        running, _ = self.server_running()
        if not running:
            self.start_server()

    # ------------------------------------------------------------------ users
    def refresh_users(self, keep_selection=False):
        cfg = self.cfg()
        usage, live = self.usage_data(cfg)
        selected = self.selected_name() if keep_selection else None
        self.tree.delete(*self.tree.get_children())
        today = datetime.date.today()
        query = self.search_var.get().strip().lower() if hasattr(self, "search_var") else ""
        counts = collections.Counter()
        for user in cfg["users"]:
            name = user["name"]
            if query and query not in name.lower() and query not in str(user.get("note", "")).lower():
                continue
            rec = usage.get(name, {})
            now = live.get(name, {})
            used = rec.get("bytes", 0)
            quota = (user.get("quota_gb") or 0) * GB
            speed = fmt_number(user.get("speed_mbps") or 0)
            if "upload_mbps" in user or "download_mbps" in user:
                speed = f"{fmt_number(user.get('upload_mbps', user.get('speed_mbps')))}/" \
                        f"{fmt_number(user.get('download_mbps', user.get('speed_mbps')))}"
            expires = user.get("expires") or ""
            days_left = None
            if expires:
                try:
                    days_left = (datetime.date.fromisoformat(expires[:10]) - today).days
                except ValueError:
                    days_left = -1
            online = now.get("devices", now.get("sessions", 0)) or (1 if now.get("connections") else 0)
            state, tag = ("online", "online") if online else ("offline", "")
            if not user.get("enabled", True):
                state, tag = "disabled", "off"
            elif days_left is not None and days_left < 0:
                state, tag = "expired", "bad"
            elif quota and used >= quota:
                state, tag = "quota used", "bad"
            counts[state] += 1
            quota_text = "unlimited"
            if quota:
                quota_text = f"{quota / GB:g} GB ({min(used / quota * 100, 999):.0f}%)"
                if user.get("quota_period") == "month":
                    quota_text += " /mo"
            seen = rec.get("last_seen") or 0
            now_text = f"{fmt_rate(now.get('down_bps', 0))} / {fmt_rate(now.get('up_bps', 0))}" if online else "-"
            self.tree.insert("", "end", iid=name, text=name, tags=(tag,), values=(
                state, online or "-", now_text, fmt_bytes(used), quota_text,
                (f"{expires} ({days_left}d)" if days_left is not None and days_left >= 0 else expires) or "never",
                speed, user.get("max_devices") or "∞",
                time.strftime("%m-%d %H:%M", time.localtime(seen)) if seen else "never", user.get("note", "")))
        if selected and self.tree.exists(selected):
            self.tree.selection_set(selected)
        if hasattr(self, "users_summary"):
            self.users_summary.configure(text=f"{len(cfg['users'])} users: " + ", ".join(
                f"{n} {k}" for k, n in sorted(counts.items())))

    def refresh_user_detail(self, graph_only=False):
        name = self.selected_name()
        if not name:
            return
        samples = list(self.user_rates.get(name, []))
        self.user_graph.samples = samples[-self.user_graph.size:]
        self.user_graph.redraw()
        self.user_graph_title.configure(text=f"{name}: live speed (left) and traffic of the last 30 days (right)")
        if graph_only and getattr(self, "_bars_for", None) == (name, datetime.date.today()):
            return
        usage, _ = self.usage_data()
        days = (usage.get(name, {}).get("days") or {})
        data = []
        for i in range(29, -1, -1):
            day = datetime.date.today() - datetime.timedelta(days=i)
            up, down = days.get(day.isoformat(), [0, 0])
            data.append((day.strftime("%m-%d"), up, down))
        total = sum(u + d for _, u, d in data)
        self.user_bars.set_data(data, f"Last 30 days: {fmt_bytes(total)}  (orange = upload, blue = download)")
        self._bars_for = (name, datetime.date.today())

    def selected_name(self):
        selection = self.tree.selection()
        return selection[0] if selection else None

    def _require_selection(self):
        name = self.selected_name()
        if not name:
            messagebox.showinfo("Users", "Select a user first.")
        return name

    def _apply_user(self, entry, values):
        entry["password"] = values["password"]
        entry["enabled"] = values["enabled"]
        if "smart_dns_client_choice" in values:
            entry["smart_dns_client_choice"] = values["smart_dns_client_choice"] is True
        if values["ports"]:
            entry["ports"] = values["ports"]
        else:
            entry.pop("ports", None)
        entry["speed_mbps"] = values["speed_mbps"]
        for key in ("upload_mbps", "download_mbps"):
            if values[key] is None:
                entry.pop(key, None)
            else:
                entry[key] = values[key]
        entry["quota_gb"] = values["quota_gb"]
        if values["expires"]:
            entry["expires"] = values["expires"]
        else:
            entry.pop("expires", None)
        for key in ("max_connections", "max_devices", "note"):
            if values.get(key):
                entry[key] = values[key]
            else:
                entry.pop(key, None)
        if values.get("monthly"):
            entry["quota_period"] = "month"
        else:
            entry.pop("quota_period", None)
        if values.get("upstream"):
            entry["upstream"] = values["upstream"]
        else:
            entry.pop("upstream", None)

    def _port_conflicts(self, cfg, name, ports):
        busy = []
        for port in ports:
            if port == cfg.get("port"):
                continue
            mine = any(port in u.get("ports", []) for u in cfg["users"])
            if not mine and port_listening(port):
                busy.append(port)
        return busy

    def add_user(self):
        cfg = self.cfg()
        dialog = UserDialog(self, "Add user", default_port=cfg.get("port"),
                            upstreams=upstream_choices(cfg, with_default=True))
        if not dialog.result:
            return
        values = dialog.result
        cfg = self.cfg()
        if any(u.get("name") == values["name"] for u in cfg["users"]):
            messagebox.showerror("Add user", f"User {values['name']} already exists.")
            return
        busy = self._port_conflicts(cfg, values["name"], values["ports"])
        if busy and not messagebox.askyesno("Port in use", f"Port(s) {busy} are already used by another program. Save anyway?"):
            return
        entry = {"name": values["name"]}
        self._apply_user(entry, values)
        cfg["users"].append(entry)
        admin.save(self.config_path, cfg)
        self.refresh_users()
        self.tree.selection_set(entry["name"])
        self.show_client_settings()

    def edit_user(self):
        name = self._require_selection()
        if not name:
            return
        cfg = self.cfg()
        entry = next((u for u in cfg["users"] if u["name"] == name), None)
        if entry is None:
            return
        dialog = UserDialog(self, f"Edit {name}", dict(entry), default_port=cfg.get("port"),
                            upstreams=upstream_choices(cfg, with_default=True))
        if not dialog.result:
            return
        cfg = self.cfg()
        entry = next((u for u in cfg["users"] if u["name"] == name), None)
        if entry is None:
            return
        self._apply_user(entry, dialog.result)
        admin.save(self.config_path, cfg)
        self.refresh_users(keep_selection=True)

    def edit_route_access(self):
        from .gui_route_access import show
        name = self._require_selection()
        if name:
            show(self, name)

    def remove_user(self):
        name = self._require_selection()
        if not name or not messagebox.askyesno("Remove user", f"Remove {name}? Its connections are closed."):
            return
        cfg = self.cfg()
        cfg["users"] = [u for u in cfg["users"] if u["name"] != name]
        admin.save(self.config_path, cfg)
        self.refresh_users()

    def toggle_user(self):
        name = self._require_selection()
        if not name:
            return
        cfg = self.cfg()
        for user in cfg["users"]:
            if user["name"] == name:
                user["enabled"] = not user.get("enabled", True)
        admin.save(self.config_path, cfg)
        self.refresh_users(keep_selection=True)

    def reset_user(self):
        name = self._require_selection()
        if not name or not messagebox.askyesno("Reset traffic", f"Set the used traffic of {name} to zero?"):
            return
        cfg = self.cfg()
        for user in cfg["users"]:
            if user["name"] == name:
                user["reset_usage"] = secrets.token_hex(4)
        admin.save(self.config_path, cfg)
        running, _ = self.server_running()
        if not running:
            messagebox.showinfo("Reset traffic", "The counter is reset when the server starts.")

    def kick_user(self):
        name = self._require_selection()
        if name and messagebox.askyesno("Disconnect", f"Disconnect every device of {name} now?\n\n"
                                                      "Their apps may connect again; disable the user to block it."):
            self.send_command({"action": "kick_user", "user": name})

    def _ask_number(self, title, prompt, initial):
        from tkinter import simpledialog
        return simpledialog.askfloat(title, prompt, initialvalue=initial, minvalue=0, parent=self)

    def show_top_sites(self):
        name = self._require_selection()
        if not name:
            return
        top = (self.live.get("users", {}).get(name) or {}).get("top") or []
        win = tk.Toplevel(self)
        win.title(f"Traffic of {name} today, by destination")
        win.transient(self)
        tree = ttk.Treeview(win, columns=("bytes",), height=16)
        tree.heading("#0", text="Site / address")
        tree.heading("bytes", text="Traffic today")
        tree.column("#0", width=360)
        tree.column("bytes", width=120, anchor="e")
        for host, n in top:
            tree.insert("", "end", text=host, values=(fmt_bytes(n),))
        if not top:
            tree.insert("", "end", text="(no data yet: the server must be running; counted since it started today)")
        tree.pack(fill="both", expand=True, padx=10, pady=10)
        ttk.Label(win, foreground="#777", justify="left", wraplength=480, text=(
            "Large unexpected entries are usually background downloads of the device (Windows Update, "
            "Microsoft Store, OneDrive, Steam, cloud backup, video sites)."
        )).pack(padx=10, anchor="w")
        ttk.Button(win, text="Close", command=win.destroy).pack(pady=8)

    def topup_user(self):
        name = self._require_selection()
        if not name:
            return
        amount = self._ask_number("Add traffic", f"GB to add to the quota of {name}:", 10)
        if not amount:
            return
        cfg = self.cfg()
        for user in cfg["users"]:
            if user["name"] == name:
                user["quota_gb"] = round(float(user.get("quota_gb") or 0) + amount, 3)
        admin.save(self.config_path, cfg)
        self.refresh_users(keep_selection=True)

    def extend_user(self):
        name = self._require_selection()
        if not name:
            return
        days = self._ask_number("Extend", f"Days to add to the expiry of {name}:", 30)
        if not days:
            return
        cfg = self.cfg()
        for user in cfg["users"]:
            if user["name"] == name:
                base = datetime.date.today()
                try:
                    base = max(base, datetime.date.fromisoformat(str(user.get("expires"))[:10]))
                except ValueError:
                    pass
                user["expires"] = (base + datetime.timedelta(days=int(days))).isoformat()
        admin.save(self.config_path, cfg)
        self.refresh_users(keep_selection=True)

    def show_client_settings(self):
        name = self._require_selection()
        if not name:
            return
        cfg = self.cfg()
        entry = next((u for u in cfg["users"] if u["name"] == name), None)
        if entry is None:
            return
        ports = entry.get("ports") or [cfg.get("port")]
        lines = [
            "TapikVPN -> Add profile -> Tapik Bridge",
            f"Server   : {self.public_ip}",
            f"Port     : {', '.join(str(p) for p in ports)}",
            f"Username : {entry['name']}",
            f"Password : {entry['password']}",
            f"TLS      : {'on' if cfg.get('tls', True) else 'off'}",
        ]
        if cfg.get("path"):
            lines.append(f"Path     : {cfg['path']}")
        if self.public_ip6:
            lines.append(f"IPv6     : {self.public_ip6}  (use it as Server on networks with IPv6)")
        lines += ["", "Other apps (v2rayNG, Hiddify, NekoBox, Streisand, sing-box, ...):"]
        from .engine import load_state as engine_state
        links = user_links(cfg, entry, self.public_ip, engine_state(self.data_dir(cfg)))
        for kind, link in links.items():
            lines += [f"{kind.upper()}:", link]
        if cfg.get("tls", True) and not cfg.get("cert"):
            lines.append("(self-signed certificate: these links use allowInsecure; a real certificate is safer)")
        wg_conf = wireguard_conf_for(self, cfg, name, self.public_ip)
        if wg_conf is not None:
            lines += ["", "WireGuard (official WireGuard app: + -> Create from file/QR, or TapikVPN -> Import):"]
            lines += wg_conf.splitlines() if wg_conf else [
                "(keys are made when the server starts with WireGuard on: start/restart the server, then open this again)"]
        text = "\n".join(lines)

        win = tk.Toplevel(self)
        win.title(f"Client settings - {name}")
        win.transient(self)
        box = tk.Text(win, width=100, height=min(len(lines) + 1, 40), font=("Consolas", 10), wrap="char")
        box.insert("1.0", text)
        box.configure(state="disabled")
        box.pack(padx=12, pady=12)

        def copy():
            self.clipboard_clear()
            self.clipboard_append(text)
            copy_btn.configure(text="Copied")

        copy_btn = ttk.Button(win, text="Copy", command=copy)
        copy_btn.pack(side="left", padx=12, pady=(0, 12))
        qr_items = [(kind.upper(), link) for kind, link in links.items()]
        if wg_conf:
            qr_items.append(("WireGuard .conf", wg_conf))
        if qr_items:
            from .gui_qr import QrWindow
            ttk.Button(win, text="QR code...", command=lambda: QrWindow(win, f"QR code - {name}", qr_items,
                                                                       f"tapik-{name}")).pack(
                side="left", padx=(0, 12), pady=(0, 12))
        if wg_conf:
            def save_conf():
                path = filedialog.asksaveasfilename(parent=win, defaultextension=".conf",
                                                    initialfile=f"tapik-{name}.conf",
                                                    filetypes=[("WireGuard config", "*.conf")])
                if path:
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(wg_conf)
            ttk.Button(win, text="Save WireGuard .conf", command=save_conf).pack(side="left", pady=(0, 12))
        ttk.Button(win, text="Close", command=win.destroy).pack(side="right", padx=12, pady=(0, 12))

    # ------------------------------------------------------------------ client updates
    def refresh_updates(self):
        updates = self.cfg().get("client_updates") or {}
        for platform, label in self.update_labels.items():
            entry = updates.get(platform)
            if not entry:
                label.configure(text="No update published.")
                continue
            text = f"Version {entry.get('version')}    {entry.get('size', 0) / 1048576:.1f} MB    {entry.get('file')}"
            if entry.get("min_version"):
                text += f"\nMandatory for clients older than {entry['min_version']}"
            if entry.get("notes"):
                text += f"\nNotes: {entry['notes']}"
            label.configure(text=text)

    def publish(self, platform):
        dialog = PublishDialog(self, platform)
        if not dialog.result:
            return
        values = dialog.result
        args = argparse.Namespace(config=self.config_path, platform=platform, path=values["path"],
                                  version=values["version"], min_version=values["min_version"], notes=values["notes"])

        def work():
            try:
                admin.publish(args, self.cfg())
            except (SystemExit, Exception) as error:
                self.call_soon(messagebox.showerror, "Publish failed", str(error))
                return
            self.call_soon(self.refresh_updates)
            self.call_soon(messagebox.showinfo, "Published",
                           f"{platform} {values['version']} published. Clients see it on their next connection.")

        threading.Thread(target=work, daemon=True).start()

    def unpublish(self, platform):
        cfg = self.cfg()
        if platform not in (cfg.get("client_updates") or {}):
            return
        if not messagebox.askyesno("Remove update", f"Stop offering the {platform} update?"):
            return
        cfg["client_updates"].pop(platform, None)
        admin.save(self.config_path, cfg)
        self.refresh_updates()

    # ------------------------------------------------------------------ settings
    def edit_smart_dns(self):
        """Separate settings dialog: changes only smart_dns, never other settings."""
        from . import smartdns_config
        dialog = tk.Toplevel(self)
        dialog.title("Bridge Smart DNS (optional)")
        dialog.transient(self)
        dialog.resizable(False, False)
        frame = ttk.Frame(dialog, padding=12)
        frame.pack(fill="both", expand=True)
        status = tk.StringVar()
        domains = tk.StringVar()
        servers = tk.StringVar()
        dns_transport = tk.StringVar(value="tcp")
        default_mode = tk.StringVar(value="off")
        default_options = ("off", "on")
        shecan = tk.BooleanVar(value=False)
        approved = tk.BooleanVar(value=False)
        try:
            policy = smartdns_config.current_policy(self.config_path)
            status.set("Provider available" if policy else "Disabled (default)")
            if policy:
                domains.set(", ".join(policy["domains"]))
                servers.set(", ".join(policy["servers"]))
                dns_transport.set(policy["transport"])
                shecan.set(policy.get("provider") == "shecan")
                if "default_mode" not in policy:
                    default_options = ("legacy", "off", "on")
                    default_mode.set("legacy")
                else:
                    default_mode.set(policy["default_mode"])
        except (ValueError, OSError, SystemExit):
            status.set("Invalid or unreadable configuration; correct or explicitly disable it.")
        ttk.Label(frame, textvariable=status).grid(row=0, column=0, columnspan=2, sticky="w", pady=4)
        ttk.Label(frame, text="Domain suffixes (comma-separated)").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=domains, width=42).grid(row=1, column=1, sticky="ew")
        ttk.Label(frame, text="Public resolver IPs (comma-separated)").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=servers, width=42).grid(row=2, column=1, sticky="ew")
        ttk.Label(frame, text="DNS transport").grid(row=3, column=0, sticky="w", pady=4)
        ttk.Combobox(frame, textvariable=dns_transport, values=("tcp", "udp"), state="readonly").grid(
            row=3, column=1, sticky="w")
        ttk.Label(frame, text="Bridge default (off = normal; on = Smart DNS)").grid(row=4, column=0, sticky="w", pady=4)
        ttk.Combobox(frame, textvariable=default_mode, values=default_options, state="readonly").grid(
            row=4, column=1, sticky="w")
        ttk.Label(frame, wraplength=530, justify="left",
                  text="Off keeps the provider available for an authorized client opt-in; legacy preserves previous inheritance. "
                       "Direct named TCP only. No fallback for selected Smart DNS; scoped UDP is dropped. "
                       "DNS over UDP or TCP/53 is unencrypted; valid UDP truncation retries TCP at the same provider. "
                       "End-to-end destination TLS is unchanged. "
                       "Use only a trusted, authorized provider. Existing upstream/block routes are unchanged.").grid(
            row=5, column=0, columnspan=2, sticky="w", pady=8)
        ttk.Checkbutton(frame, text="I confirm provider authorization and selected DNS transport support",
                        variable=approved).grid(row=6, column=0, columnspan=2, sticky="w")
        ttk.Checkbutton(frame, text="These are my authorized Shecan (شکن) resolvers; label them for permitted clients",\
                        variable=shecan).grid(row=7, column=0, columnspan=2, sticky="w")
        def save(enable):
            try:
                if enable:
                    smartdns_config.save_policy(self.config_path,
                        [part.strip() for part in domains.get().split(",")],
                        [part.strip() for part in servers.get().split(",")],
                        approved=approved.get(), transport=dns_transport.get(), provider="shecan" if shecan.get() else None,
                        default_mode=None if default_mode.get() == "legacy" else default_mode.get())
                else:
                    smartdns_config.save_policy(self.config_path)
            except (ValueError, OSError, SystemExit) as error:
                messagebox.showerror("Smart DNS", str(error), parent=dialog)
                return
            messagebox.showinfo("Smart DNS", "Saved. Running Bridge reloads configuration automatically.", parent=dialog)
            dialog.destroy()
        buttons = ttk.Frame(frame)
        buttons.grid(row=8, column=0, columnspan=2, sticky="e", pady=8)
        ttk.Button(buttons, text="Configure / Save", command=lambda: save(True)).pack(side="left", padx=4)
        ttk.Button(buttons, text="Disable", command=lambda: save(False)).pack(side="left", padx=4)
        ttk.Button(buttons, text="Cancel", command=dialog.destroy).pack(side="left", padx=4)
        dialog.grab_set()

    def load_settings(self):
        cfg = self.cfg()
        for key, var in self.set_vars.items():
            value = cfg.get(key, "")
            if key == "proxy_ports":
                value = ", ".join(str(p) for p in value or [])
            if key == "ws_path":
                value = value or "/tapik"
            var.set(str(value or ""))
        protocols = cfg.get("protocols") or {}
        for name, var in self.set_protocols.items():
            var.set(bool(protocols.get(name, True)))
        ac = cfg.get("auto_certificate", {})
        self.set_auto_cert.set(ac.get("enabled", IS_WINDOWS and not cfg.get("cert")) if isinstance(ac, dict) else False)
        self.set_tls.set(cfg.get("tls", True))
        self.set_private.set(cfg.get("allow_private", False))
        self.set_doh.set(str(cfg.get("dns_mode", "system")).lower() == "doh")

    def save_settings(self):
        cfg = self.cfg()
        port = self.set_vars["port"].get().strip()
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            messagebox.showerror("Settings", "Main port must be 1-65535.")
            return
        path = self.set_vars["path"].get().strip()
        if path and not path.startswith("/"):
            path = "/" + path
        for key in ("cert", "key"):
            value = self.set_vars[key].get().strip()
            if value and not os.path.exists(value):
                messagebox.showerror("Settings", f"{value} not found.")
                return
        try:
            proxy_ports = sorted({int(p) for p in re.split(r"[,\s]+", self.set_vars["proxy_ports"].get().strip()) if p})
        except ValueError:
            messagebox.showerror("Settings", "Proxy ports: numbers separated by commas.")
            return
        if any(not 1 <= p <= 65535 for p in proxy_ports) or int(port) in proxy_ports:
            messagebox.showerror("Settings", "Proxy ports must be 1-65535 and different from the main port.")
            return
        ws_path = self.set_vars["ws_path"].get().strip() or "/tapik"
        if not ws_path.startswith("/"):
            ws_path = "/" + ws_path
        changed_restart = (int(port) != cfg.get("port") or self.set_tls.get() != cfg.get("tls", True)
                           or self.set_vars["cert"].get().strip() != (cfg.get("cert") or "")
                           or self.set_vars["key"].get().strip() != (cfg.get("key") or ""))
        cfg.update({
            "port": int(port),
            "path": path,
            "fallback": self.set_vars["fallback"].get().strip(),
            "cert_name": self.set_vars["cert_name"].get().strip() or "localhost",
            "cert": self.set_vars["cert"].get().strip(),
            "key": self.set_vars["key"].get().strip(),
            "tls": self.set_tls.get(),
            "allow_private": self.set_private.get(),
            "dns_mode": "doh" if self.set_doh.get() else "system",
            "ws_path": ws_path,
            "proxy_ports": proxy_ports,
            "protocols": {name: var.get() for name, var in self.set_protocols.items()},
        })
        ac = cfg.get("auto_certificate")
        cfg["auto_certificate"] = {**(ac if isinstance(ac, dict) else {}), "enabled": self.set_auto_cert.get()}
        admin.save(self.config_path, cfg)
        self.load_settings()
        running, _ = self.server_running()
        if running and changed_restart and messagebox.askyesno("Settings saved", "Restart the server now to apply them?"):
            self.restart_server()
        else:
            messagebox.showinfo("Settings", "Saved.")

    # ------------------------------------------------------------------ close
    def show_window(self):
        self.deiconify()
        self.lift()
        self.focus_force()

    def on_close(self):
        if self.has_tray and not self.quitting:
            self.withdraw()
            if not getattr(self, "_tray_told", False):
                self._tray_told = True
                self.tray.notify("The panel is still running here. Right-click the icon to open or exit.")
            return
        self.quit_app()

    def quit_app(self):
        self.quitting = True
        self.show_window()
        if self.proc is not None and self.proc.poll() is None:
            answer = messagebox.askyesnocancel(
                "Close", "Keep the server running in the background after closing this window?\n\n"
                         "Yes = keep running    No = stop the server")
            if answer is None:
                self.quitting = False
                return
            if answer is False:
                self.stop_server()
        self.tray.stop()
        self.destroy()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Tapik Bridge server panel")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--start", action="store_true", help="start the server when the panel opens")
    args = parser.parse_args(argv)
    set_app_id("Tapik.Bridge.Panel")
    try:
        panel = BridgePanel(args.config)
        if args.start:
            panel.after(1500, panel.start_server)
        panel.mainloop()
    except Exception:
        text = traceback.format_exc()
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(args.config)), "bridge_gui_error.log"),
                      "w", encoding="utf-8") as f:
                f.write(text)
            messagebox.showerror("Tapik Bridge", text[-1500:])
        except Exception:
            pass
        raise
    return 0


if __name__ == "__main__":
    sys.exit(main())
