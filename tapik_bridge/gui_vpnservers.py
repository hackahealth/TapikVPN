"""Panel tab "Servers": the bridge's own WireGuard server, optional OpenVPN / SSTP / L2TP / PPTP servers and
client files (.conf, .ovpn, MikroTik commands) for a user."""

import ipaddress
import secrets
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import admin, vpnserver
from .wireguard import DEFAULT_DNS, DEFAULT_KEEPALIVE, DEFAULT_MTU, DEFAULT_PORT, DEFAULT_SUBNET, LEGACY_MTU, SAFE_DEFAULTS

LABELS = {"openvpn": "OpenVPN", "sstp": "SSTP", "l2tp": "L2TP/IPsec", "pptp": "PPTP"}
EXPORTS = (("WireGuard .conf (phone / PC WireGuard app)", "wireguard"),
           ("OpenVPN .ovpn (OpenVPN apps)", "ovpn"),
           ("MikroTik: WireGuard (recommended)", "mikrotik-wireguard"),
           ("MikroTik: OpenVPN", "mikrotik-ovpn"),
           ("MikroTik: SSTP", "mikrotik-sstp"),
           ("MikroTik: L2TP/IPsec", "mikrotik-l2tp"),
           ("MikroTik: PPTP", "mikrotik-pptp"),
           ("Encrypted DNS: iPhone / Mac profile", "dns-mobileconfig"),
           ("Encrypted DNS: Android", "dns-android"),
           ("Encrypted DNS: Chrome policy", "dns-chrome"),
           ("Encrypted DNS: Linux systemd-resolved", "dns-resolved"),
           ("Encrypted DNS: dnscrypt-proxy", "dns-dnscrypt"))
GREY = "#666"


class VpnServersTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=10)
        self.app = app
        self._build_wireguard()
        self._build_engine()
        self._build_vpn()
        self._build_export()
        self.load()

    # -------------------------------------------------- layout
    def _build_wireguard(self):
        wg = ttk.LabelFrame(self, text="WireGuard server (built into the bridge: quotas, speed limits and routing apply)",
                            padding=8)
        wg.pack(fill="x")
        self.wg_enabled = tk.BooleanVar()
        self.wg_vars = {k: tk.StringVar() for k in ("port", "subnet", "dns", "mtu", "keepalive", "endpoint")}
        ttk.Checkbutton(wg, text="WireGuard", variable=self.wg_enabled, width=12).grid(row=0, column=0, sticky="w")
        column = 1
        for label, key, width in (("UDP port", "port", 7), ("Subnet", "subnet", 15), ("DNS", "dns", 14),
                                  ("MTU", "mtu", 6), ("Keepalive", "keepalive", 4)):
            ttk.Label(wg, text=label).grid(row=0, column=column, sticky="e", padx=(10, 3))
            ttk.Entry(wg, textvariable=self.wg_vars[key], width=width).grid(row=0, column=column + 1, sticky="w")
            column += 2
        ttk.Button(wg, text="Safe defaults", command=self.safe_defaults).grid(row=0, column=column, padx=(10, 0))
        self.wg_state = ttk.Label(wg, text="", foreground=GREY)
        self.wg_state.grid(row=1, column=0, columnspan=column + 1, sticky="w", pady=(4, 0))
        ttk.Label(wg, foreground=GREY, text="MTU 1280 and keepalive 25 work on most Iranian mobile and ADSL links; "
                  "users need a new .conf after a change.").grid(row=2, column=0, columnspan=column + 1, sticky="w")

    def _build_engine(self):
        box = ttk.LabelFrame(self, text="Anti-filter protocols through sing-box (same users, quotas, speed limits "
                                        "and routing)", padding=8)
        box.pack(fill="x", pady=(10, 0))
        self.eng_enabled = {"reality": tk.BooleanVar(), "hysteria2": tk.BooleanVar()}
        self.eng_port = {"reality": tk.StringVar(), "hysteria2": tk.StringVar()}
        self.eng_sni = tk.StringVar()
        self.eng_obfs = tk.BooleanVar()
        ttk.Checkbutton(box, text="VLESS+Reality", variable=self.eng_enabled["reality"], width=14).grid(
            row=0, column=0, sticky="w")
        ttk.Label(box, text="TCP port").grid(row=0, column=1, sticky="e", padx=(10, 3))
        ttk.Entry(box, textvariable=self.eng_port["reality"], width=7).grid(row=0, column=2, sticky="w")
        ttk.Label(box, text="SNI (real TLS 1.3 site)").grid(row=0, column=3, sticky="e", padx=(10, 3))
        ttk.Entry(box, textvariable=self.eng_sni, width=22).grid(row=0, column=4, sticky="w")
        ttk.Checkbutton(box, text="Hysteria2", variable=self.eng_enabled["hysteria2"], width=14).grid(
            row=1, column=0, sticky="w", pady=(4, 0))
        ttk.Label(box, text="UDP port").grid(row=1, column=1, sticky="e", padx=(10, 3), pady=(4, 0))
        ttk.Entry(box, textvariable=self.eng_port["hysteria2"], width=7).grid(row=1, column=2, sticky="w", pady=(4, 0))
        ttk.Checkbutton(box, text="Obfuscation (salamander)", variable=self.eng_obfs).grid(
            row=1, column=3, columnspan=2, sticky="w", padx=(10, 0), pady=(4, 0))
        self.eng_state = ttk.Label(box, text="", foreground=GREY)
        self.eng_state.grid(row=2, column=0, columnspan=5, sticky="w", pady=(4, 0))
        ttk.Label(box, foreground=GREY, text="Links per user: Export > Links. Reality needs a TCP port of its own; "
                  "Hysteria2 needs UDP (check QUIC with the doctor first). Windows/Linux clients and v2rayNG/"
                  "Hiddify/NekoBox can use them; the Android app and Chrome cannot yet.").grid(
            row=3, column=0, columnspan=5, sticky="w")

    def safe_defaults(self):
        """Fill MTU 1280 and keepalive 25 (saved with Save, like any other change)."""
        self.wg_vars["mtu"].set(str(SAFE_DEFAULTS["mtu"]))
        self.wg_vars["keepalive"].set(str(SAFE_DEFAULTS["keepalive"]))

    def _build_vpn(self):
        box = ttk.LabelFrame(self, text="Classic VPN servers (off until you need them)", padding=8)
        box.pack(fill="x", pady=(10, 0))
        box.columnconfigure(3, weight=1)   # long notes below must not widen the first columns
        self.enabled = {n: tk.BooleanVar() for n in vpnserver.PROTOCOLS}
        self.port = {n: tk.StringVar() for n in ("openvpn", "sstp", "l2tp")}
        self.state = {}
        self.supported = [n for n in vpnserver.PROTOCOLS if not vpnserver.platform_support(n)]
        for row, name in enumerate(self.supported):
            ttk.Checkbutton(box, text=LABELS[name], variable=self.enabled[name], width=12).grid(
                row=row, column=0, sticky="w", pady=2)
            if name in self.port:
                ttk.Label(box, text="port").grid(row=row, column=1, sticky="e", padx=(10, 3))
                ttk.Entry(box, textvariable=self.port[name], width=7).grid(row=row, column=2, sticky="w")
            label = ttk.Label(box, text="", foreground=GREY, wraplength=700, justify="left")
            label.grid(row=row, column=3, sticky="w", padx=(12, 0))
            self.state[name] = label
        row = len(self.supported)
        missing = [LABELS[n] for n in vpnserver.PROTOCOLS if n not in self.supported]
        if missing:
            ttk.Label(box, foreground=GREY, text=f"{', '.join(missing)}: only on a Linux bridge (accel-ppp).").grid(
                row=row, column=0, columnspan=4, sticky="w", pady=(2, 0))
            row += 1
        self.tls_crypt = tk.BooleanVar(value=True)
        ttk.Checkbutton(box, text="OpenVPN tls-crypt (harder to detect; turn off when a MikroTik connects with OpenVPN)",
                        variable=self.tls_crypt).grid(row=row, column=0, columnspan=4, sticky="w", pady=(6, 0))
        row += 1
        self.psk = tk.StringVar()
        if "l2tp" in self.supported:
            ttk.Label(box, text="L2TP IPsec key").grid(row=row, column=0, sticky="w", pady=(6, 0))
            ttk.Entry(box, textvariable=self.psk, width=22).grid(row=row, column=1, columnspan=3, sticky="w",
                                                                 pady=(6, 0))
            row += 1
        ttk.Label(box, foreground=GREY, wraplength=980, justify="left", text=(
            "Same users and passwords as the bridge. Missing programs are installed and the port is opened in the "
            "system firewall automatically (the bridge runs as administrator / root). Quotas and speed limits do not "
            "apply to these servers.")).grid(row=row, column=0, columnspan=4, sticky="w", pady=(6, 0))

        bottom = ttk.Frame(self)
        bottom.pack(fill="x", pady=(8, 0))
        ttk.Label(bottom, text="Server address in client files").pack(side="left")
        self.endpoint = tk.StringVar()
        ttk.Entry(bottom, textvariable=self.endpoint, width=30).pack(side="left", padx=6)
        ttk.Label(bottom, text="(empty = this server's public IP)", foreground=GREY).pack(side="left")
        ttk.Button(bottom, text="Save", command=self.save).pack(side="right")
        ttk.Label(self, foreground=GREY, text="Open the same ports in your cloud provider's firewall, if it has one.").pack(
            anchor="w", pady=(2, 0))

    def _build_export(self):
        out = ttk.LabelFrame(self, text="Client file for a user", padding=8)
        out.pack(fill="x", pady=(10, 0))
        self.user = tk.StringVar()
        self.kind = tk.StringVar(value=EXPORTS[0][0])
        self.lan = tk.StringVar(value="192.168.88.0/24")
        ttk.Label(out, text="User").grid(row=0, column=0, sticky="w")
        self.user_box = ttk.Combobox(out, textvariable=self.user, state="readonly", width=20)
        self.user_box.grid(row=0, column=1, sticky="w", padx=6)
        ttk.Label(out, text="File").grid(row=0, column=2, sticky="e", padx=(10, 0))
        ttk.Combobox(out, textvariable=self.kind, state="readonly", width=40,
                     values=[label for label, _ in EXPORTS]).grid(row=0, column=3, sticky="w", padx=6)
        ttk.Button(out, text="Show", command=self.show_export).grid(row=0, column=4, sticky="w", padx=6)
        ttk.Label(out, text="MikroTik LAN").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(out, textvariable=self.lan, width=20).grid(row=1, column=1, sticky="w", padx=6, pady=(6, 0))
        ttk.Label(out, foreground=GREY, text="only this network of the router goes through the bridge").grid(
            row=1, column=2, columnspan=3, sticky="w", padx=(10, 0), pady=(6, 0))

    # -------------------------------------------------- data
    def load(self):
        cfg = self.app.cfg()
        wg = cfg.get("wireguard") or {}
        self.wg_enabled.set(bool(wg.get("enabled", False)))
        self.wg_vars["port"].set(str(wg.get("port") or DEFAULT_PORT))
        self.wg_vars["subnet"].set(wg.get("subnet") or DEFAULT_SUBNET)
        self.wg_vars["dns"].set(wg.get("dns") or DEFAULT_DNS)
        self.wg_vars["mtu"].set(str(wg.get("mtu") or (LEGACY_MTU if wg else DEFAULT_MTU)))
        self.wg_vars["keepalive"].set(str(wg["keepalive"] if wg.get("keepalive") is not None else DEFAULT_KEEPALIVE))
        s = vpnserver.settings(cfg)
        for name in vpnserver.PROTOCOLS:
            self.enabled[name].set(s[name]["enabled"] and name in self.supported)
        for name, var in self.port.items():
            var.set(str(s[name]["port"]))
        self.psk.set(s["l2tp"].get("psk") or "")
        self.tls_crypt.set(bool(s["openvpn"].get("tls_crypt", True)))
        self.endpoint.set(s["endpoint"] or wg.get("endpoint") or "")
        from . import engine
        try:
            eng = engine.settings(cfg)
        except ValueError:
            eng = engine.settings({"port": cfg.get("port", 443)})
        for proto in engine.PROTOCOLS:
            self.eng_enabled[proto].set(eng[proto]["enabled"])
            self.eng_port[proto].set(str(eng[proto]["port"]))
        self.eng_sni.set(eng["reality"]["sni"])
        self.eng_obfs.set(bool(eng["hysteria2"].get("obfs")))
        self.refresh()

    def refresh(self):
        cfg = self.app.cfg()
        names = [u.get("name", "") for u in cfg.get("users") or []]
        self.user_box.configure(values=names)
        if self.user.get() not in names:
            self.user.set(names[0] if names else "")
        live = getattr(self.app, "live", {}) or {}
        wg = live.get("wireguard") or {}
        if not live:
            text = "Bridge is stopped." if self.wg_enabled.get() else ""
        elif not wg.get("enabled"):
            text = "Off"
        elif wg.get("error"):
            text = "ERROR: " + wg["error"]
        else:
            text = (f"Running on UDP port {wg.get('port')}" if wg.get("running")
                    else "Starting... " + (wg.get("last") or ""))
        self.wg_state.configure(text=text, foreground="#B91C1C" if text.startswith("ERROR") else GREY)
        eng = live.get("engine") or {}
        if not any(v.get() for v in self.eng_enabled.values()) and not eng.get("enabled"):
            text = ""
        elif not live:
            text = "Bridge is stopped."
        elif eng.get("error"):
            text = "ERROR: " + eng["error"]
        elif not eng.get("enabled"):
            text = "Not saved yet."
        elif eng.get("running"):
            text = "Running: " + ", ".join(f"{k} {v}" for k, v in (eng.get("protocols") or {}).items())
        else:
            text = "Starting... (sing-box is downloaded the first time) " + (eng.get("last") or "")
        self.eng_state.configure(text=text, foreground="#B91C1C" if text.startswith("ERROR") else GREY)
        servers = (live.get("vpn_servers") or {}).get("servers") or {}
        for name, label in self.state.items():
            info = servers.get(name) or {}
            if not self.enabled[name].get() and not info.get("enabled"):
                text = ""
            elif not live:
                text = "Bridge is stopped."
            elif not info.get("enabled"):
                text = "Not saved yet."
            elif info.get("error"):
                text = "ERROR: " + info["error"]
            elif info.get("running"):
                text = f"Running on port {info.get('port')}" + (f"  ({info['note']})" if info.get("note") else "")
            else:
                text = "Starting... (installing a missing program can take a few minutes)"
            label.configure(text=text, foreground="#B91C1C" if text.startswith("ERROR") else GREY)

    def save(self):
        values = {k: v.get().strip() for k, v in self.wg_vars.items()}
        try:
            wg_port, mtu, keepalive = int(values["port"]), int(values["mtu"]), int(values["keepalive"] or 0)
            subnet = ipaddress.ip_network(values["subnet"], strict=False)
            if (not 1 <= wg_port <= 65535 or not 1280 <= mtu <= 1500 or not 0 <= keepalive <= 600
                    or subnet.version != 4 or subnet.prefixlen > 30):
                raise ValueError
            ipaddress.ip_address(values["dns"])
        except ValueError:
            messagebox.showerror("WireGuard", "WireGuard: port 1-65535, MTU 1280-1500, keepalive 0-600, an IPv4 subnet "
                                              "(e.g. 10.77.0.0/16) and a DNS IP address are needed.")
            return
        try:
            ports = {}
            for name, var in self.port.items():
                ports[name] = int(var.get().strip())
                if not 1 <= ports[name] <= 65535:
                    raise ValueError
        except ValueError:
            messagebox.showerror("VPN servers", "Ports must be numbers from 1 to 65535.")
            return
        endpoint = self.endpoint.get().strip()
        cfg = self.app.cfg()
        from . import engine
        trial = dict(cfg, engine={
            "reality": {"enabled": self.eng_enabled["reality"].get(), "port": self.eng_port["reality"].get().strip(),
                        "sni": self.eng_sni.get().strip()},
            "hysteria2": {"enabled": self.eng_enabled["hysteria2"].get(),
                          "port": self.eng_port["hysteria2"].get().strip(), "obfs": self.eng_obfs.get()}})
        try:
            eng = engine.settings(trial)
        except ValueError as error:
            messagebox.showerror("Anti-filter protocols", str(error))
            return
        cfg["engine"] = {p: {k: v for k, v in eng[p].items()} for p in engine.PROTOCOLS}
        cfg["wireguard"] = {"enabled": self.wg_enabled.get(), "port": wg_port, "subnet": str(subnet),
                            "dns": values["dns"], "mtu": mtu, "keepalive": keepalive, "endpoint": endpoint}
        vs = cfg.setdefault("vpn_servers", {})
        for name in vpnserver.PROTOCOLS:
            entry = vs.setdefault(name, {})
            entry["enabled"] = self.enabled[name].get() and name in self.supported
            if name in ports:
                entry["port"] = ports[name]
        vs["openvpn"]["tls_crypt"] = self.tls_crypt.get()
        l2tp = vs["l2tp"]
        l2tp["psk"] = self.psk.get().strip() or (secrets.token_urlsafe(12) if l2tp["enabled"] else "")
        vs["endpoint"] = endpoint
        admin.save(self.app.config_path, cfg)
        self.load()
        messagebox.showinfo("Servers", "Saved. The running bridge applies it within a few seconds; the state is "
                                       "shown next to each server.")

    def show_export(self):
        name = self.user.get()
        kind = {label: key for label, key in EXPORTS}.get(self.kind.get(), "wireguard")
        if kind.startswith("dns-"):
            from .dnsconfig import render
            sub = kind[4:]
            extension = {"mobileconfig": ".mobileconfig", "chrome": ".json", "resolved": ".conf",
                         "dnscrypt": ".toml"}.get(sub, ".txt")
            ExportWindow(self, self.kind.get(), render(sub), extension, f"tapik-dns{extension}")
            return
        if not name:
            messagebox.showinfo("Client file", "Add a user first (Users tab).")
            return
        cfg = self.app.cfg()
        try:
            text = vpnserver.export(cfg, self.app.data_dir(cfg), name, kind, "",
                                    self.lan.get().strip() or "192.168.88.0/24")
        except (ValueError, OSError) as error:
            messagebox.showerror("Client file", str(error))
            return
        extension = {"wireguard": ".conf", "ovpn": ".ovpn"}.get(kind, ".rsc")
        ExportWindow(self, f"{name}: {self.kind.get()}", text, extension, f"{name}{extension}")


class ExportWindow(tk.Toplevel):
    def __init__(self, parent, title, text, extension, filename):
        super().__init__(parent)
        self.title(title)
        self.geometry("860x480")
        frame = ttk.Frame(self)
        frame.pack(fill="both", expand=True, padx=8, pady=8)
        self.text = tk.Text(frame, wrap="none", font=("Consolas", 10))
        scroll_y = ttk.Scrollbar(frame, orient="vertical", command=self.text.yview)
        scroll_x = ttk.Scrollbar(frame, orient="horizontal", command=self.text.xview)
        self.text.configure(yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        scroll_y.grid(row=0, column=1, sticky="ns")
        scroll_x.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        self.text.insert("1.0", text)
        self.extension, self.filename = extension, filename
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Button(bar, text="Copy", command=self.copy).pack(side="left")
        ttk.Button(bar, text="Save as file...", command=self.save).pack(side="left", padx=8)
        if extension in (".conf", ".ovpn"):
            ttk.Button(bar, text="QR code...", command=self.show_qr).pack(side="left")
        ttk.Button(bar, text="Close", command=self.destroy).pack(side="right")

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.text.get("1.0", "end").rstrip() + "\n")

    def show_qr(self):
        from .gui_qr import QrWindow
        QrWindow(self, self.title(), [(self.filename, self.text.get("1.0", "end").rstrip() + "\n")],
                 self.filename.rsplit(".", 1)[0])

    def save(self):
        path = filedialog.asksaveasfilename(defaultextension=self.extension, initialfile=self.filename, parent=self)
        if path:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(self.text.get("1.0", "end").rstrip() + "\n")
