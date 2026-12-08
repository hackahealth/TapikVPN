"""Control panel for the Tapik Bridge server (Windows, also works on Linux desktops).

    python -m tapik_bridge.gui [--config bridge_server.json]

Start/stop the server, start it with Windows, manage users (ports, speed, traffic, expiry),
publish client updates and edit the main settings. The server itself is unchanged: the panel
edits bridge_server.json (the running server reloads users automatically) and runs
"python -m tapik_bridge.server" in the background.
"""

import argparse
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
import threading
import traceback
import urllib.request
import zipfile

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__, admin
from .protocol import fingerprint
from .server import DEFAULT_CONFIG, GB, LIVE_FILE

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


def fmt_number(value):
    if value in (None, "", 0, 0.0):
        return "-"
    return f"{value:g}" if isinstance(value, float) else str(value)


class UserDialog(tk.Toplevel):
    def __init__(self, parent, title, entry=None, default_port=443):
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
        }
        self.enabled = tk.BooleanVar(value=entry.get("enabled", True))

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
            ("Max connections", "maxconn", "0 = unlimited"),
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
        ttk.Checkbutton(body, text="Enabled", variable=self.enabled).grid(row=len(rows), column=1, sticky="w", pady=6)

        buttons = ttk.Frame(body)
        buttons.grid(row=len(rows) + 1, column=0, columnspan=4, sticky="e", pady=(8, 0))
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
                "enabled": self.enabled.get(),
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
        self.log_offset = 0
        self.log_inode = None
        self.ui_queue = queue.Queue()

        self.title(f"Tapik Bridge {__version__} - Server panel")
        self.geometry("1160x700")
        self.minsize(900, 560)
        try:
            ttk.Style(self).theme_use("vista" if IS_WINDOWS else "clam")
        except tk.TclError:
            pass
        self._build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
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
    def _build(self):
        top = ttk.LabelFrame(self, text="Server", padding=10)
        top.pack(fill="x", padx=10, pady=(10, 6))
        self.status_label = tk.Label(top, text="Stopped", font=("Segoe UI", 12, "bold"), fg="#C0392B")
        self.status_label.grid(row=0, column=0, sticky="w")
        buttons = ttk.Frame(top)
        buttons.grid(row=0, column=1, sticky="w", padx=20)
        self.start_btn = ttk.Button(buttons, text="Start", command=self.start_server)
        self.start_btn.pack(side="left", padx=2)
        self.stop_btn = ttk.Button(buttons, text="Stop", command=self.stop_server)
        self.stop_btn.pack(side="left", padx=2)
        ttk.Button(buttons, text="Restart", command=self.restart_server).pack(side="left", padx=2)
        self.autostart = tk.BooleanVar(value=False)
        self.autostart_cb = ttk.Checkbutton(top, text="Start with Windows (background)",
                                            variable=self.autostart, command=self.toggle_autostart)
        self.autostart_cb.grid(row=0, column=2, sticky="w")
        if not IS_WINDOWS:
            self.autostart_cb.configure(state="disabled")
        self.info_label = ttk.Label(top, text="", foreground="#444")
        self.info_label.grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self.fp_label = ttk.Label(top, text="", foreground="#777")
        self.fp_label.grid(row=2, column=0, columnspan=3, sticky="w")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        notebook.add(self._build_users(notebook), text="  Users  ")
        notebook.add(self._build_usage(notebook), text="  Usage report  ")
        notebook.add(self._build_updates(notebook), text="  Client updates  ")
        notebook.add(self._build_settings(notebook), text="  Settings  ")
        notebook.add(self._build_log(notebook), text="  Log  ")

    def _build_users(self, parent):
        frame = ttk.Frame(parent, padding=8)
        columns = ("ports", "speed", "used", "quota", "expires", "maxconn", "state")
        self.tree = ttk.Treeview(frame, columns=columns, selectmode="browse")
        self.tree.heading("#0", text="User")
        self.tree.column("#0", width=160)
        for col, text, width in (("ports", "Ports", 120), ("speed", "Speed Mbps (up/down)", 140),
                                 ("used", "Used GB", 90), ("quota", "Quota GB", 90),
                                 ("expires", "Expires", 100), ("maxconn", "Max conn", 80),
                                 ("state", "State", 90)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="center")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.tree.bind("<Double-1>", lambda _e: self.edit_user())
        self.tree.tag_configure("off", foreground="#999")
        self.tree.tag_configure("bad", foreground="#C0392B")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        bar = ttk.Frame(frame)
        bar.grid(row=1, column=0, columnspan=2, sticky="w", pady=(8, 0))
        for text, cmd in (("Add user", self.add_user), ("Edit", self.edit_user), ("Remove", self.remove_user),
                          ("Enable / Disable", self.toggle_user), ("Reset traffic", self.reset_user),
                          ("Client settings / copy", self.show_client_settings)):
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=(0, 6))
        ttk.Label(frame, text="Changes apply to the running server within a few seconds. Traffic is saved every 15 s.",
                  foreground="#777").grid(row=2, column=0, sticky="w", pady=(6, 0))
        return frame

    def _build_updates(self, parent):
        frame = ttk.Frame(parent, padding=12)
        self.update_labels = {}
        for row, platform in enumerate(("android", "windows")):
            box = ttk.LabelFrame(frame, text="Android client" if platform == "android" else "Windows client", padding=10)
            box.grid(row=row, column=0, sticky="we", pady=6)
            label = ttk.Label(box, text="", justify="left")
            label.pack(side="left", fill="x", expand=True)
            self.update_labels[platform] = label
            ttk.Button(box, text="Remove", command=lambda p=platform: self.unpublish(p)).pack(side="right", padx=4)
            ttk.Button(box, text="Publish new version...", command=lambda p=platform: self.publish(p)).pack(side="right")
        frame.columnconfigure(0, weight=1)
        ttk.Label(frame, foreground="#777", justify="left", text=(
            "Clients that connect to this bridge are told about a newer version and download it from here.\n"
            "Mandatory: clients older than this version must update before they can connect.")).grid(row=2, column=0, sticky="w", pady=8)
        return frame

    def _build_settings(self, parent):
        frame = ttk.Frame(parent, padding=12)
        self.set_vars = {
            "port": tk.StringVar(), "path": tk.StringVar(), "fallback": tk.StringVar(),
            "cert_name": tk.StringVar(), "cert": tk.StringVar(), "key": tk.StringVar(),
        }
        self.set_tls = tk.BooleanVar(value=True)
        self.set_private = tk.BooleanVar(value=False)
        rows = [
            ("Main port", "port", "used by users without their own ports (443 looks like normal HTTPS)"),
            ("WebSocket path", "path", "optional, e.g. /ws (must match the client's Path)"),
            ("Fallback web site", "fallback", "optional host:port shown to anyone who is not a client"),
            ("Certificate name", "cert_name", "name in the self-signed certificate"),
            ("Certificate file", "cert", "optional: real certificate (PEM), empty = self-signed"),
            ("Key file", "key", "optional: private key of that certificate"),
        ]
        for row, (label, key, hint) in enumerate(rows):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=4, padx=(0, 8))
            ttk.Entry(frame, textvariable=self.set_vars[key], width=40).grid(row=row, column=1, sticky="w")
            ttk.Label(frame, text=hint, foreground="#777").grid(row=row, column=2, sticky="w", padx=8)
        ttk.Checkbutton(frame, text="TLS (keep on unless a CDN/reverse proxy adds TLS)",
                        variable=self.set_tls).grid(row=len(rows), column=1, columnspan=2, sticky="w", pady=4)
        ttk.Checkbutton(frame, text="Allow clients to reach private/LAN addresses of this server's network",
                        variable=self.set_private).grid(row=len(rows) + 1, column=1, columnspan=2, sticky="w", pady=4)
        ttk.Button(frame, text="Save settings", command=self.save_settings).grid(row=len(rows) + 2, column=1, sticky="w", pady=10)
        ttk.Label(frame, text=f"Config file: {self.config_path}", foreground="#777").grid(
            row=len(rows) + 3, column=0, columnspan=3, sticky="w")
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
        live = {}
        try:
            with open(os.path.join(self.data_dir(cfg), LIVE_FILE), "r", encoding="utf-8") as f:
                data = json.load(f)
            if time.time() - float(data.get("time", 0)) < 15:
                live = data.get("users", {})
        except (OSError, ValueError):
            pass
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
    def server_command(self):
        return [console_python(), "-m", "tapik_bridge.server", "--config", self.config_path,
                "--log-file", self.log_path()]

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
            self.proc = subprocess.Popen(self.server_command(), cwd=self.base_dir, stdin=subprocess.DEVNULL,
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
            self.append_log("--- server stopped ---\n")
            return
        if self.task_installed:
            run_powershell(f"Stop-ScheduledTask -TaskName {ps_quote(TASK_NAME)}")
            self.append_log("Stopped the Windows startup task.\n")
            return
        running, source = self.server_running()
        if running:
            messagebox.showinfo("Stop", f"The server was started by {source}. Close that window to stop it.")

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
    def tick(self):
        try:
            self._update_status()
            self._tail_log()
            self.refresh_users(keep_selection=True)
            self.refresh_usage()
            if self.usage_tree.selection():
                self.refresh_history()
        except Exception:
            traceback.print_exc()
        self.after(REFRESH_MS, self.tick)

    def _update_status(self):
        cfg = self.cfg()
        running, source = self.server_running()
        if running:
            self.status_label.configure(text=f"Running  ({source})", fg="#1E8449")
        else:
            self.status_label.configure(text="Stopped", fg="#C0392B")
        ports = ", ".join(str(p) for p in self.all_ports(cfg)) or "-"
        tls = "TLS on" if cfg.get("tls", True) else "TLS off"
        self.info_label.configure(text=f"Server address for clients: {self.public_ip}     Ports: {ports}     {tls}     "
                                       f"Users: {len(cfg['users'])}")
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
        usage = admin.usage_of(self.config_path, cfg)
        selected = self.selected_name() if keep_selection else None
        self.tree.delete(*self.tree.get_children())
        today = datetime.date.today().isoformat()
        for user in cfg["users"]:
            used = usage.get(user["name"], {}).get("bytes", 0) / GB
            quota = user.get("quota_gb") or 0
            speed = fmt_number(user.get("speed_mbps") or 0)
            if "upload_mbps" in user or "download_mbps" in user:
                speed = f"{fmt_number(user.get('upload_mbps', user.get('speed_mbps')))}/" \
                        f"{fmt_number(user.get('download_mbps', user.get('speed_mbps')))}"
            ports = ", ".join(str(p) for p in user.get("ports", [])) or f"{cfg.get('port')} (main)"
            expires = user.get("expires") or "-"
            enabled = user.get("enabled", True)
            state, tag = "on", ""
            if not enabled:
                state, tag = "disabled", "off"
            elif expires != "-" and expires < today:
                state, tag = "expired", "bad"
            elif quota and used >= quota:
                state, tag = "quota used", "bad"
            self.tree.insert("", "end", iid=user["name"], text=user["name"], tags=(tag,), values=(
                ports, speed, f"{used:.2f}", fmt_number(quota), expires,
                fmt_number(user.get("max_connections") or 0), state))
        if selected and self.tree.exists(selected):
            self.tree.selection_set(selected)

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
        if values["max_connections"]:
            entry["max_connections"] = values["max_connections"]
        else:
            entry.pop("max_connections", None)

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
        dialog = UserDialog(self, "Add user", default_port=cfg.get("port"))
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
        dialog = UserDialog(self, f"Edit {name}", dict(entry), default_port=cfg.get("port"))
        if not dialog.result:
            return
        cfg = self.cfg()
        entry = next((u for u in cfg["users"] if u["name"] == name), None)
        if entry is None:
            return
        self._apply_user(entry, dialog.result)
        admin.save(self.config_path, cfg)
        self.refresh_users(keep_selection=True)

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
        text = "\n".join(lines)

        win = tk.Toplevel(self)
        win.title(f"Client settings - {name}")
        win.transient(self)
        box = tk.Text(win, width=56, height=len(lines) + 1, font=("Consolas", 11))
        box.insert("1.0", text)
        box.configure(state="disabled")
        box.pack(padx=12, pady=12)

        def copy():
            self.clipboard_clear()
            self.clipboard_append(text)
            copy_btn.configure(text="Copied")

        copy_btn = ttk.Button(win, text="Copy", command=copy)
        copy_btn.pack(side="left", padx=12, pady=(0, 12))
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
    def load_settings(self):
        cfg = self.cfg()
        for key, var in self.set_vars.items():
            var.set(str(cfg.get(key, "") or ""))
        self.set_tls.set(cfg.get("tls", True))
        self.set_private.set(cfg.get("allow_private", False))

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
        })
        admin.save(self.config_path, cfg)
        self.load_settings()
        running, _ = self.server_running()
        if running and changed_restart and messagebox.askyesno("Settings saved", "Restart the server now to apply them?"):
            self.restart_server()
        else:
            messagebox.showinfo("Settings", "Saved.")

    # ------------------------------------------------------------------ close
    def on_close(self):
        if self.proc is not None and self.proc.poll() is None:
            answer = messagebox.askyesnocancel(
                "Close", "Keep the server running in the background after closing this window?\n\n"
                         "Yes = keep running    No = stop the server")
            if answer is None:
                return
            if answer is False:
                self.stop_server()
        self.destroy()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Tapik Bridge server panel")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    args = parser.parse_args(argv)
    try:
        BridgePanel(args.config).mainloop()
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
