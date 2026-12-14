"""Panel tab: the bridge also acting as an OpenVPN / SSTP / L2TP / PPTP server, and client files (.ovpn, MikroTik)."""

import secrets
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import admin, vpnserver

LABELS = {"openvpn": "OpenVPN", "sstp": "SSTP", "l2tp": "L2TP/IPsec", "pptp": "PPTP"}
EXPORTS = (("OpenVPN client file (.ovpn)", "ovpn"),
           ("MikroTik: WireGuard (recommended)", "mikrotik-wireguard"),
           ("MikroTik: SSTP", "mikrotik-sstp"),
           ("MikroTik: L2TP/IPsec", "mikrotik-l2tp"),
           ("MikroTik: PPTP", "mikrotik-pptp"),
           ("MikroTik: OpenVPN", "mikrotik-ovpn"))


class VpnServersTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=10)
        self.app = app
        ttk.Label(self, wraplength=900, foreground="#555", justify="left", text=(
            "The bridge stays a bridge. Switch a server on only when you need it: the bridge then also accepts that "
            "VPN with the same users and passwords, installs what is missing and opens the firewall port. Quotas and "
            "speed limits of the bridge do not apply to these servers.")).pack(anchor="w", pady=(0, 8))

        box = ttk.LabelFrame(self, text="VPN servers", padding=8)
        box.pack(fill="x")
        box.columnconfigure(3, weight=1)
        self.enabled = {n: tk.BooleanVar() for n in vpnserver.PROTOCOLS}
        self.port = {n: tk.StringVar() for n in ("openvpn", "sstp", "l2tp")}
        self.state = {}
        for row, name in enumerate(vpnserver.PROTOCOLS):
            reason = vpnserver.platform_support(name)
            check = ttk.Checkbutton(box, text=LABELS[name], variable=self.enabled[name], width=12)
            check.grid(row=row, column=0, sticky="w", pady=2)
            if reason:
                check.configure(state="disabled")
            if name in self.port:
                ttk.Label(box, text="port").grid(row=row, column=1, sticky="e", padx=(8, 2))
                ttk.Entry(box, textvariable=self.port[name], width=7).grid(row=row, column=2, sticky="w")
            label = ttk.Label(box, text=reason, foreground="#B45309" if reason else "#555", wraplength=620,
                              justify="left")
            label.grid(row=row, column=3, sticky="w", padx=(12, 0))
            self.state[name] = (label, bool(reason))
        self.psk = tk.StringVar()
        self.endpoint = tk.StringVar()
        ttk.Label(box, text="L2TP IPsec key").grid(row=4, column=0, sticky="w", pady=(8, 0))
        ttk.Entry(box, textvariable=self.psk, width=22).grid(row=4, column=1, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Label(box, text="Address in client files").grid(row=5, column=0, sticky="w", pady=(4, 0))
        ttk.Entry(box, textvariable=self.endpoint, width=30).grid(row=5, column=1, columnspan=3, sticky="w", pady=(4, 0))
        ttk.Button(box, text="Save", command=self.save).grid(row=6, column=0, sticky="w", pady=(8, 0))
        ttk.Label(box, text="Empty address = this server's address. Needs administrator / root. Cloud provider "
                            "firewalls must be opened in the provider's panel.", foreground="#777").grid(
            row=6, column=1, columnspan=3, sticky="w", padx=(8, 0), pady=(8, 0))

        out = ttk.LabelFrame(self, text="Client file for a user", padding=8)
        out.pack(fill="x", pady=(10, 0))
        self.user = tk.StringVar()
        self.kind = tk.StringVar(value=EXPORTS[0][0])
        self.lan = tk.StringVar(value="192.168.88.0/24")
        ttk.Label(out, text="User").grid(row=0, column=0, sticky="w")
        self.user_box = ttk.Combobox(out, textvariable=self.user, state="readonly", width=22)
        self.user_box.grid(row=0, column=1, sticky="w", padx=6)
        ttk.Label(out, text="For").grid(row=0, column=2, sticky="e", padx=(10, 0))
        ttk.Combobox(out, textvariable=self.kind, state="readonly", width=34,
                     values=[label for label, _ in EXPORTS]).grid(row=0, column=3, sticky="w", padx=6)
        ttk.Label(out, text="MikroTik LAN").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(out, textvariable=self.lan, width=22).grid(row=1, column=1, sticky="w", padx=6, pady=(6, 0))
        ttk.Button(out, text="Show file / commands", command=self.show_export).grid(row=1, column=3, sticky="w",
                                                                                   padx=6, pady=(6, 0))
        ttk.Label(out, text="MikroTik (RouterOS 7): paste the commands in the router's Terminal. Only the LAN above "
                            "goes through the bridge. WireGuard needs the WireGuard server of the Routing tab.",
                  foreground="#777", wraplength=900, justify="left").grid(row=2, column=0, columnspan=4, sticky="w",
                                                                         pady=(6, 0))
        self.load()

    def load(self):
        cfg = self.app.cfg()
        s = vpnserver.settings(cfg)
        for name in vpnserver.PROTOCOLS:
            self.enabled[name].set(s[name]["enabled"] and not vpnserver.platform_support(name))
        for name, var in self.port.items():
            var.set(str(s[name]["port"]))
        self.psk.set(s["l2tp"].get("psk") or "")
        self.endpoint.set(s["endpoint"])
        self.refresh()

    def refresh(self):
        cfg = self.app.cfg()
        self.user_box.configure(values=[u.get("name", "") for u in cfg.get("users") or []])
        if not self.user.get() and cfg.get("users"):
            self.user.set(cfg["users"][0].get("name", ""))
        live = getattr(self.app, "live", {}) or {}
        servers = (live.get("vpn_servers") or {}).get("servers") or {}
        for name, (label, unsupported) in self.state.items():
            if unsupported:
                continue
            info = servers.get(name) or {}
            if not live:
                text = "server stopped"
            elif not info.get("enabled"):
                text = "off"
            elif info.get("error"):
                text = "ERROR: " + info["error"]
            elif info.get("running"):
                text = f"running on port {info.get('port')}" + (f"  ({info['note']})" if info.get("note") else "")
            else:
                text = "starting... (installing what is missing can take a few minutes)"
            label.configure(text=text, foreground="#B91C1C" if text.startswith("ERROR") else "#555")

    def save(self):
        cfg = self.app.cfg()
        try:
            ports = {}
            for name, var in self.port.items():
                ports[name] = int(var.get().strip())
                if not 1 <= ports[name] <= 65535:
                    raise ValueError
        except ValueError:
            messagebox.showerror("VPN servers", "Ports must be numbers from 1 to 65535.")
            return
        vs = cfg.setdefault("vpn_servers", {})
        for name in vpnserver.PROTOCOLS:
            entry = vs.setdefault(name, {})
            entry["enabled"] = self.enabled[name].get() and not vpnserver.platform_support(name)
            if name in ports:
                entry["port"] = ports[name]
        l2tp = vs["l2tp"]
        l2tp["psk"] = self.psk.get().strip() or (secrets.token_urlsafe(12) if l2tp["enabled"] else "")
        vs["endpoint"] = self.endpoint.get().strip()
        admin.save(self.app.config_path, cfg)
        self.load()
        messagebox.showinfo("VPN servers", "Saved. The running server applies it within a few seconds.\n"
                                           "Installing a missing program (OpenVPN) can take a few minutes; the state "
                                           "is shown here.")

    def show_export(self):
        name = self.user.get()
        kind = {label: key for label, key in EXPORTS}.get(self.kind.get(), "ovpn")
        if not name:
            messagebox.showinfo("Client file", "Choose a user first.")
            return
        cfg = self.app.cfg()
        try:
            text = vpnserver.export(cfg, self.app.data_dir(cfg), name, kind, "", self.lan.get().strip() or "192.168.88.0/24")
        except (ValueError, OSError) as error:
            messagebox.showerror("Client file", str(error))
            return
        ExportWindow(self, f"{name}: {self.kind.get()}", text, ".ovpn" if kind == "ovpn" else ".rsc")


class ExportWindow(tk.Toplevel):
    def __init__(self, parent, title, text, extension):
        super().__init__(parent)
        self.title(title)
        self.geometry("820x480")
        self.text = tk.Text(self, wrap="none", font=("Consolas", 10))
        self.text.pack(fill="both", expand=True, padx=8, pady=8)
        self.text.insert("1.0", text)
        self.extension = extension
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Button(bar, text="Copy", command=self.copy).pack(side="left")
        ttk.Button(bar, text="Save as file...", command=self.save).pack(side="left", padx=8)
        ttk.Button(bar, text="Close", command=self.destroy).pack(side="right")

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.text.get("1.0", "end").rstrip() + "\n")

    def save(self):
        path = filedialog.asksaveasfilename(defaultextension=self.extension, parent=self)
        if path:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(self.text.get("1.0", "end").rstrip() + "\n")
