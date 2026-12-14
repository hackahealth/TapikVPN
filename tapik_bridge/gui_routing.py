"""Panel tab "Routing & WireGuard": upstream VPNs (double VPN), per-service routing and the WireGuard server."""

import ipaddress
import os
import secrets
import tkinter as tk
from tkinter import messagebox, ttk

from . import admin
from .links import LinkError, link_to_outbound
from .routing import SERVICE_GROUPS
from . import vpnserver
from .upstream import BLOCK, DIRECT, rule_summary, upstream_summary
from .wireguard import DEFAULT_DNS, DEFAULT_MTU, DEFAULT_PORT, DEFAULT_SUBNET, client_conf, load_state

TYPE_LABELS = {
    "tor": "Tor",
    "link": "VPN link / WireGuard config",
    "socks5": "SOCKS5 proxy",
    "http": "HTTP proxy",
}
SPECIAL = {DIRECT: "direct (this server's internet)", BLOCK: "block"}


def upstream_choices(cfg, with_default=False):
    names = [DIRECT, BLOCK] + [u.get("name") for u in cfg.get("upstreams") or [] if u.get("name")]
    return (["(bridge default)"] if with_default else []) + names


class UpstreamDialog(tk.Toplevel):
    def __init__(self, parent, entry=None, existing=()):
        super().__init__(parent)
        self.title("Upstream VPN" if not entry else f"Edit {entry.get('name')}")
        self.transient(parent)
        self.resizable(False, False)
        self.result = None
        self.existing = set(existing)
        entry = entry or {"type": "tor"}
        self.editing = bool(entry.get("name"))
        self.vars = {
            "name": tk.StringVar(value=entry.get("name", "")),
            "type": tk.StringVar(value=TYPE_LABELS.get(entry.get("type"), TYPE_LABELS["tor"])),
            "server": tk.StringVar(value=entry.get("server", "")),
            "port": tk.StringVar(value=str(entry.get("port", "") or "")),
            "username": tk.StringVar(value=entry.get("username", "")),
            "password": tk.StringVar(value=entry.get("password", "")),
            "countries": tk.StringVar(value=entry.get("exit_countries", "")),
        }
        self.udp = tk.BooleanVar(value=entry.get("udp", True))
        self.own_tor = tk.BooleanVar(value=entry.get("start", True) is not False)
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Name").grid(row=0, column=0, sticky="w", pady=3)
        name = ttk.Entry(body, textvariable=self.vars["name"], width=30)
        name.grid(row=0, column=1, sticky="w")
        if self.editing:
            name.configure(state="disabled")
        ttk.Label(body, text="e.g. tor, warp, germany", foreground="#777").grid(row=0, column=2, sticky="w", padx=6)
        ttk.Label(body, text="Type").grid(row=1, column=0, sticky="w", pady=3)
        box = ttk.Combobox(body, textvariable=self.vars["type"], values=list(TYPE_LABELS.values()),
                           state="readonly", width=32)
        box.grid(row=1, column=1, sticky="w")
        box.bind("<<ComboboxSelected>>", lambda _e: self._show())

        self.frames = {}
        # Tor
        tor = ttk.Frame(body)
        ttk.Checkbutton(tor, text="Start a private Tor for the bridge (needs tor: setup installs it)",
                        variable=self.own_tor).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(tor, text="Exit countries").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(tor, textvariable=self.vars["countries"], width=30).grid(row=1, column=1, sticky="w")
        ttk.Label(tor, text="optional, e.g. de, nl", foreground="#777").grid(row=1, column=2, sticky="w", padx=6)
        ttk.Label(tor, text="Tor bridges").grid(row=2, column=0, sticky="nw", pady=3)
        self.bridges = tk.Text(tor, width=70, height=4, font=("Consolas", 9))
        self.bridges.grid(row=2, column=1, columnspan=2, sticky="w")
        self.bridges.insert("1.0", "\n".join(entry.get("bridges") or []))
        ttk.Label(tor, text="optional (obfs4 / snowflake / webtunnel lines) when Tor itself is blocked",
                  foreground="#777").grid(row=3, column=1, columnspan=2, sticky="w")
        self.frames["tor"] = tor
        # link
        link = ttk.Frame(body)
        ttk.Label(link, text="Link or config").grid(row=0, column=0, sticky="nw", pady=3)
        self.link = tk.Text(link, width=70, height=10, font=("Consolas", 9))
        self.link.grid(row=0, column=1, sticky="w")
        self.link.insert("1.0", entry.get("link", ""))
        ttk.Label(link, text="vless:// vmess:// trojan:// ss:// hysteria2:// tuic:// socks:// http:// wireguard://\n"
                             "or a whole WireGuard .conf file (e.g. Cloudflare WARP, a VPN provider)",
                  foreground="#777").grid(row=1, column=1, sticky="w")
        self.frames["link"] = link
        # proxy
        proxy = ttk.Frame(body)
        for row, (label, key) in enumerate((("Server", "server"), ("Port", "port"), ("Username", "username"),
                                            ("Password", "password"))):
            ttk.Label(proxy, text=label).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(proxy, textvariable=self.vars[key], width=30).grid(row=row, column=1, sticky="w")
        self.udp_check = ttk.Checkbutton(proxy, text="Supports UDP (SOCKS5 UDP ASSOCIATE)", variable=self.udp)
        self.udp_check.grid(row=4, column=1, sticky="w")
        self.frames["proxy"] = proxy
        self.frame_row = 2
        buttons = ttk.Frame(body)
        buttons.grid(row=3, column=0, columnspan=3, sticky="e", pady=(10, 0))
        ttk.Button(buttons, text="Save", command=self._save).pack(side="right", padx=4)
        ttk.Button(buttons, text="Cancel", command=self.destroy).pack(side="right")
        self._show()
        self.bind("<Escape>", lambda _e: self.destroy())
        self.grab_set()
        self.wait_window(self)

    def _kind(self):
        label = self.vars["type"].get()
        return next((k for k, v in TYPE_LABELS.items() if v == label), "tor")

    def _show(self):
        kind = self._kind()
        wanted = "proxy" if kind in ("socks5", "http") else kind
        for key, frame in self.frames.items():
            if key == wanted:
                frame.grid(row=self.frame_row, column=0, columnspan=3, sticky="w", pady=6)
            else:
                frame.grid_remove()
        self.udp_check.configure(state="normal" if kind == "socks5" else "disabled")

    def _save(self):
        name = self.vars["name"].get().strip()
        kind = self._kind()
        if not name or name in (DIRECT, BLOCK) or " " in name:
            messagebox.showerror("Upstream", "Name: one word, not 'direct' or 'block'.", parent=self)
            return
        if not self.editing and name in self.existing:
            messagebox.showerror("Upstream", f"{name} already exists.", parent=self)
            return
        entry = {"name": name, "type": kind}
        if kind == "tor":
            if not self.own_tor.get():
                entry.update({"start": False, "server": "127.0.0.1", "port": 9050})
            countries = self.vars["countries"].get().strip()
            if countries:
                entry["exit_countries"] = countries
            bridges = [b.strip() for b in self.bridges.get("1.0", "end").splitlines() if b.strip()]
            if bridges:
                entry["bridges"] = bridges
        elif kind == "link":
            text = self.link.get("1.0", "end").strip()
            try:
                link_to_outbound(text, "x")
            except (LinkError, ValueError) as error:
                messagebox.showerror("Upstream", f"This link cannot be used: {error}", parent=self)
                return
            entry["link"] = text
        else:
            server = self.vars["server"].get().strip()
            port = self.vars["port"].get().strip()
            if not server or not port.isdigit() or not 1 <= int(port) <= 65535:
                messagebox.showerror("Upstream", "Server and port (1-65535) are required.", parent=self)
                return
            entry.update({"server": server, "port": int(port)})
            if self.vars["username"].get().strip():
                entry["username"] = self.vars["username"].get().strip()
                entry["password"] = self.vars["password"].get()
            if kind == "socks5":
                entry["udp"] = self.udp.get()
        self.result = entry
        self.destroy()


class RuleDialog(tk.Toplevel):
    def __init__(self, parent, cfg, entry=None):
        super().__init__(parent)
        self.title("Routing rule")
        self.transient(parent)
        self.resizable(False, False)
        self.result = None
        entry = entry or {}
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Services").grid(row=0, column=0, sticky="nw", pady=3)
        services = ttk.Frame(body)
        services.grid(row=0, column=1, sticky="w")
        self.services = {}
        for i, (key, spec) in enumerate(SERVICE_GROUPS.items()):
            var = tk.BooleanVar(value=key in (entry.get("services") or []))
            self.services[key] = var
            ttk.Checkbutton(services, text=spec.get("title", key), variable=var).grid(
                row=i // 3, column=i % 3, sticky="w", padx=(0, 12))
        ttk.Label(body, text="Domains").grid(row=1, column=0, sticky="nw", pady=3)
        self.domains = tk.Text(body, width=60, height=5, font=("Consolas", 9))
        self.domains.grid(row=1, column=1, sticky="w")
        self.domains.insert("1.0", "\n".join(entry.get("domains") or []))
        ttk.Label(body, text="one per line, sub-domains included: gemini.google.com, openai.com, ...",
                  foreground="#777").grid(row=2, column=1, sticky="w")
        ttk.Label(body, text="IP ranges").grid(row=3, column=0, sticky="w", pady=3)
        self.cidrs = tk.StringVar(value=", ".join(entry.get("ip_cidr") or []))
        ttk.Entry(body, textvariable=self.cidrs, width=60).grid(row=3, column=1, sticky="w")
        ttk.Label(body, text="Only users").grid(row=4, column=0, sticky="w", pady=3)
        self.users = tk.StringVar(value=", ".join(entry.get("users") or []))
        ttk.Entry(body, textvariable=self.users, width=60).grid(row=4, column=1, sticky="w")
        ttk.Label(body, text="empty = every user", foreground="#777").grid(row=5, column=1, sticky="w")
        ttk.Label(body, text="Go out through").grid(row=6, column=0, sticky="w", pady=6)
        self.upstream = tk.StringVar(value=entry.get("upstream", DIRECT))
        ttk.Combobox(body, textvariable=self.upstream, values=upstream_choices(cfg), state="readonly",
                     width=30).grid(row=6, column=1, sticky="w")
        buttons = ttk.Frame(body)
        buttons.grid(row=7, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(buttons, text="Save", command=self._save).pack(side="right", padx=4)
        ttk.Button(buttons, text="Cancel", command=self.destroy).pack(side="right")
        self.bind("<Escape>", lambda _e: self.destroy())
        self.grab_set()
        self.wait_window(self)

    def _save(self):
        services = [k for k, v in self.services.items() if v.get()]
        domains = []
        for line in self.domains.get("1.0", "end").replace(",", "\n").splitlines():
            d = line.strip().lower()
            for prefix in ("https://", "http://"):
                if d.startswith(prefix):
                    d = d[len(prefix):]
            d = d.split("/")[0].lstrip("*.").rstrip(".")
            if d and d not in domains:
                domains.append(d)
        cidrs = [c.strip() for c in self.cidrs.get().replace(";", ",").split(",") if c.strip()]
        for cidr in cidrs:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                messagebox.showerror("Rule", f"Not an IP range: {cidr}", parent=self)
                return
        if not services and not domains and not cidrs:
            messagebox.showerror("Rule", "Choose at least one service, domain or IP range.", parent=self)
            return
        rule = {"upstream": self.upstream.get() or DIRECT}
        if services:
            rule["services"] = services
        if domains:
            rule["domains"] = domains
        if cidrs:
            rule["ip_cidr"] = cidrs
        users = [u.strip() for u in self.users.get().split(",") if u.strip()]
        if users:
            rule["users"] = users
        self.result = rule
        self.destroy()


class RoutingTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=8)
        self.app = app
        intro = ("Double VPN: the bridge itself can leave through Tor, a proxy or any VPN link. Only the bridge "
                 "program uses it - the server's own network (and your SSH / remote desktop) is not changed.")
        ttk.Label(self, text=intro, foreground="#555", wraplength=1000).pack(anchor="w", pady=(0, 6))

        ups = ttk.LabelFrame(self, text="Upstream VPNs (ways out of the bridge)", padding=6)
        ups.pack(fill="x")
        self.up_tree = ttk.Treeview(ups, columns=("type", "details", "state"), height=4)
        self.up_tree.heading("#0", text="Name")
        self.up_tree.heading("type", text="Type")
        self.up_tree.heading("details", text="Details")
        self.up_tree.heading("state", text="State")
        self.up_tree.column("#0", width=120)
        self.up_tree.column("type", width=180)
        self.up_tree.column("details", width=380)
        self.up_tree.column("state", width=300)
        self.up_tree.pack(side="left", fill="x", expand=True)
        self.up_tree.bind("<Double-1>", lambda _e: self.edit_upstream())
        col = ttk.Frame(ups)
        col.pack(side="left", padx=6)
        ttk.Button(col, text="Add", command=self.add_upstream).pack(fill="x")
        ttk.Button(col, text="Edit", command=self.edit_upstream).pack(fill="x", pady=2)
        ttk.Button(col, text="Remove", command=self.remove_upstream).pack(fill="x")

        rules = ttk.LabelFrame(self, text="Which traffic goes where (first matching rule wins)", padding=6)
        rules.pack(fill="both", expand=True, pady=6)
        self.rule_tree = ttk.Treeview(rules, columns=("match", "users", "upstream"), height=6, show="headings")
        self.rule_tree.heading("match", text="Services / domains / IPs")
        self.rule_tree.heading("users", text="Users")
        self.rule_tree.heading("upstream", text="Goes out through")
        self.rule_tree.column("match", width=560)
        self.rule_tree.column("users", width=160)
        self.rule_tree.column("upstream", width=180)
        self.rule_tree.pack(side="left", fill="both", expand=True)
        self.rule_tree.bind("<Double-1>", lambda _e: self.edit_rule())
        col = ttk.Frame(rules)
        col.pack(side="left", padx=6, anchor="n")
        ttk.Button(col, text="Add", command=self.add_rule).pack(fill="x")
        ttk.Button(col, text="Edit", command=self.edit_rule).pack(fill="x", pady=2)
        ttk.Button(col, text="Remove", command=self.remove_rule).pack(fill="x")
        ttk.Button(col, text="Up", command=lambda: self.move_rule(-1)).pack(fill="x", pady=(10, 2))
        ttk.Button(col, text="Down", command=lambda: self.move_rule(1)).pack(fill="x")

        bottom = ttk.Frame(self)
        bottom.pack(fill="x")
        ttk.Label(bottom, text="Everything else goes out through").pack(side="left")
        self.default = tk.StringVar()
        self.default_box = ttk.Combobox(bottom, textvariable=self.default, state="readonly", width=24)
        self.default_box.pack(side="left", padx=6)
        self.fallback = tk.BooleanVar()
        ttk.Checkbutton(bottom, text="If an upstream is down, go direct (otherwise those sites fail)",
                        variable=self.fallback).pack(side="left", padx=12)
        ttk.Button(bottom, text="Save", command=self.save_general).pack(side="left", padx=6)
        ttk.Label(self, text="Each user can also have its own way out (Users -> Edit -> Goes out through).",
                  foreground="#777").pack(anchor="w", pady=(2, 6))

        wg = ttk.LabelFrame(self, text="WireGuard server (for the official WireGuard apps and TapikVPN)", padding=6)
        wg.pack(fill="x")
        self.wg_enabled = tk.BooleanVar()
        self.wg_vars = {k: tk.StringVar() for k in ("port", "subnet", "dns", "mtu", "endpoint")}
        ttk.Checkbutton(wg, text="Enabled", variable=self.wg_enabled).grid(row=0, column=0, sticky="w")
        fields = (("UDP port", "port", 8), ("Subnet", "subnet", 16), ("DNS", "dns", 16), ("MTU", "mtu", 6),
                  ("Address in .conf files", "endpoint", 24))
        column = 1
        for label, key, width in fields:
            ttk.Label(wg, text=label).grid(row=0, column=column, sticky="e", padx=(10, 4))
            ttk.Entry(wg, textvariable=self.wg_vars[key], width=width).grid(row=0, column=column + 1, sticky="w")
            column += 2
        ttk.Button(wg, text="Save", command=self.save_wireguard).grid(row=0, column=column, padx=10)
        self.wg_state = ttk.Label(wg, text="", foreground="#555")
        self.wg_state.grid(row=1, column=0, columnspan=column + 1, sticky="w", pady=(4, 0))
        ttk.Label(wg, text="Open this UDP port in the server's firewall / cloud panel. Each user gets a key; "
                           "Users -> Client settings shows the .conf.", foreground="#777").grid(
            row=2, column=0, columnspan=column + 1, sticky="w")

        vs = ttk.LabelFrame(self, text="Also be a VPN server (OpenVPN, SSTP, L2TP, PPTP) - the bridge stays a bridge",
                            padding=6)
        vs.pack(fill="x", pady=(8, 0))
        self.vs_enabled = {n: tk.BooleanVar() for n in vpnserver.PROTOCOLS}
        self.vs_port = {n: tk.StringVar() for n in ("openvpn", "sstp", "l2tp")}
        self.vs_endpoint = tk.StringVar()
        self.vs_psk = tk.StringVar()
        for column, (name, label) in enumerate((("openvpn", "OpenVPN"), ("sstp", "SSTP"), ("l2tp", "L2TP/IPsec"),
                                                ("pptp", "PPTP"))):
            ttk.Checkbutton(vs, text=label, variable=self.vs_enabled[name]).grid(row=0, column=column * 2, sticky="w",
                                                                                  padx=(0 if column == 0 else 12, 2))
            if name in self.vs_port:
                ttk.Entry(vs, textvariable=self.vs_port[name], width=6).grid(row=0, column=column * 2 + 1, sticky="w")
        ttk.Label(vs, text="L2TP IPsec key").grid(row=1, column=0, sticky="e", pady=(4, 0))
        ttk.Entry(vs, textvariable=self.vs_psk, width=18).grid(row=1, column=1, columnspan=2, sticky="w", pady=(4, 0))
        ttk.Label(vs, text="Address in client files").grid(row=1, column=3, columnspan=2, sticky="e", pady=(4, 0))
        ttk.Entry(vs, textvariable=self.vs_endpoint, width=24).grid(row=1, column=5, columnspan=3, sticky="w",
                                                                    pady=(4, 0))
        ttk.Button(vs, text="Save", command=self.save_vpn_servers).grid(row=1, column=8, padx=10, pady=(4, 0))
        self.vs_state = ttk.Label(vs, text="", foreground="#555", justify="left")
        self.vs_state.grid(row=2, column=0, columnspan=9, sticky="w", pady=(4, 0))
        ttk.Label(vs, text="Linux + root only. Needs the openvpn and accel-ppp programs on the server. Users and passwords "
                           "are the bridge's. Quotas and speed limits do not apply to these.\n"
                           "Client files: admin ovpn NAME / admin mikrotik NAME wireguard|sstp|l2tp|pptp|ovpn.",
                  foreground="#777", justify="left").grid(row=3, column=0, columnspan=9, sticky="w")
        self.load()

    # -------------------------------------------------- data
    def load(self):
        cfg = self.app.cfg()
        self.default_box.configure(values=upstream_choices(cfg))
        self.default.set(cfg.get("default_upstream") or DIRECT)
        self.fallback.set(cfg.get("upstream_fallback", "block") == "direct")
        wg = cfg.get("wireguard") or {}
        self.wg_enabled.set(bool(wg.get("enabled", False)))
        self.wg_vars["port"].set(str(wg.get("port") or DEFAULT_PORT))
        self.wg_vars["subnet"].set(wg.get("subnet") or DEFAULT_SUBNET)
        self.wg_vars["dns"].set(wg.get("dns") or DEFAULT_DNS)
        self.wg_vars["mtu"].set(str(wg.get("mtu") or DEFAULT_MTU))
        self.wg_vars["endpoint"].set(wg.get("endpoint") or "")
        vs = vpnserver.settings(cfg)
        for name in vpnserver.PROTOCOLS:
            self.vs_enabled[name].set(vs[name]["enabled"])
        for name, var in self.vs_port.items():
            var.set(str(vs[name]["port"]))
        self.vs_psk.set(vs["l2tp"].get("psk") or "")
        self.vs_endpoint.set(vs["endpoint"])
        self.refresh()

    def refresh(self):
        cfg = self.app.cfg()
        live = getattr(self.app, "live", {}) or {}
        states = live.get("upstreams") or {}
        selected = self.up_tree.selection()
        self.up_tree.delete(*self.up_tree.get_children())
        for entry in cfg.get("upstreams") or []:
            name = entry.get("name", "")
            state = states.get(name)
            if not live:
                text = "server stopped"
            elif state is None:
                text = "-"
            elif state.get("error"):
                text = "ERROR: " + state["error"]
            elif state.get("state") == "starting":
                text = "starting: " + (state.get("last") or "")[-60:]
            else:
                text = "ready"
            self.up_tree.insert("", "end", iid=name, text=name,
                                values=(TYPE_LABELS.get(entry.get("type"), entry.get("type")),
                                        upstream_summary(entry), text))
        for iid in selected:
            if self.up_tree.exists(iid):
                self.up_tree.selection_add(iid)
        selected = self.rule_tree.selection()
        self.rule_tree.delete(*self.rule_tree.get_children())
        for i, rule in enumerate(cfg.get("route_rules") or []):
            self.rule_tree.insert("", "end", iid=str(i), values=(
                rule_summary(rule), ", ".join(rule.get("users") or []) or "everyone",
                SPECIAL.get(rule.get("upstream"), rule.get("upstream"))))
        for iid in selected:
            if self.rule_tree.exists(iid):
                self.rule_tree.selection_add(iid)
        wg = live.get("wireguard") or {}
        if not wg.get("enabled"):
            self.wg_state.configure(text="Off" if live else "")
        elif wg.get("error"):
            self.wg_state.configure(text="ERROR: " + wg["error"])
        else:
            self.wg_state.configure(text=f"Running on UDP port {wg.get('port')}" if wg.get("running")
                                    else "Starting... " + (wg.get("last") or ""))

        vss = live.get("vpn_servers") or {}
        if not vss.get("enabled"):
            self.vs_state.configure(text="Off" if live else "")
        else:
            parts = []
            for name, info in (vss.get("servers") or {}).items():
                if info.get("enabled"):
                    parts.append(f"{name}: " + (f"ERROR {info['error']}" if info.get("error")
                                                else f"running on port {info.get('port')}" if info.get("running")
                                                else "starting"))
            self.vs_state.configure(text="\n".join(parts))

    def _save(self, cfg):
        admin.save(self.app.config_path, cfg)
        self.load()

    # -------------------------------------------------- upstreams
    def add_upstream(self):
        cfg = self.app.cfg()
        dialog = UpstreamDialog(self, existing=[u.get("name") for u in cfg.get("upstreams") or []])
        if dialog.result:
            cfg = self.app.cfg()
            cfg.setdefault("upstreams", []).append(dialog.result)
            self._save(cfg)

    def edit_upstream(self):
        selection = self.up_tree.selection()
        if not selection:
            return
        cfg = self.app.cfg()
        entry = next((u for u in cfg.get("upstreams") or [] if u.get("name") == selection[0]), None)
        if entry is None:
            return
        dialog = UpstreamDialog(self, dict(entry))
        if dialog.result:
            cfg = self.app.cfg()
            cfg["upstreams"] = [dialog.result if u.get("name") == selection[0] else u for u in cfg.get("upstreams", [])]
            self._save(cfg)

    def remove_upstream(self):
        selection = self.up_tree.selection()
        if not selection:
            return
        name = selection[0]
        cfg = self.app.cfg()
        used = [r for r in cfg.get("route_rules") or [] if r.get("upstream") == name]
        users = [u["name"] for u in cfg["users"] if u.get("upstream") == name]
        note = ""
        if used or users or cfg.get("default_upstream") == name:
            note = "\n\nIt is still used by rules/users; they will go direct instead."
        if not messagebox.askyesno("Remove upstream", f"Remove {name}?{note}"):
            return
        cfg["upstreams"] = [u for u in cfg.get("upstreams", []) if u.get("name") != name]
        for rule in cfg.get("route_rules") or []:
            if rule.get("upstream") == name:
                rule["upstream"] = DIRECT
        for user in cfg["users"]:
            if user.get("upstream") == name:
                user.pop("upstream", None)
        if cfg.get("default_upstream") == name:
            cfg["default_upstream"] = DIRECT
        self._save(cfg)

    # -------------------------------------------------- rules
    def _rule_index(self):
        selection = self.rule_tree.selection()
        return int(selection[0]) if selection else None

    def add_rule(self):
        dialog = RuleDialog(self, self.app.cfg())
        if dialog.result:
            cfg = self.app.cfg()
            cfg.setdefault("route_rules", []).append(dialog.result)
            self._save(cfg)

    def edit_rule(self):
        index = self._rule_index()
        if index is None:
            return
        cfg = self.app.cfg()
        dialog = RuleDialog(self, cfg, dict(cfg["route_rules"][index]))
        if dialog.result:
            cfg = self.app.cfg()
            cfg["route_rules"][index] = dialog.result
            self._save(cfg)

    def remove_rule(self):
        index = self._rule_index()
        if index is None:
            return
        cfg = self.app.cfg()
        cfg["route_rules"].pop(index)
        self._save(cfg)

    def move_rule(self, step):
        index = self._rule_index()
        if index is None:
            return
        cfg = self.app.cfg()
        rules = cfg.get("route_rules") or []
        target = index + step
        if not 0 <= target < len(rules):
            return
        rules[index], rules[target] = rules[target], rules[index]
        self._save(cfg)
        self.rule_tree.selection_set(str(target))

    def save_general(self):
        cfg = self.app.cfg()
        cfg["default_upstream"] = self.default.get() or DIRECT
        cfg["upstream_fallback"] = "direct" if self.fallback.get() else "block"
        self._save(cfg)
        messagebox.showinfo("Routing", "Saved. The running server applies it within a few seconds.")

    # -------------------------------------------------- WireGuard
    def save_wireguard(self):
        values = {k: v.get().strip() for k, v in self.wg_vars.items()}
        try:
            port = int(values["port"])
            mtu = int(values["mtu"])
            subnet = ipaddress.ip_network(values["subnet"], strict=False)
            if not 1 <= port <= 65535 or not 1280 <= mtu <= 1500 or subnet.version != 4 or subnet.prefixlen > 30:
                raise ValueError
            ipaddress.ip_address(values["dns"])
        except ValueError:
            messagebox.showerror("WireGuard", "Port 1-65535, MTU 1280-1500, an IPv4 subnet (e.g. 10.77.0.0/16) "
                                              "and a DNS IP address are needed.")
            return
        cfg = self.app.cfg()
        cfg["wireguard"] = {"enabled": self.wg_enabled.get(), "port": port, "subnet": str(subnet),
                            "dns": values["dns"], "mtu": mtu, "endpoint": values["endpoint"]}
        self._save(cfg)
        messagebox.showinfo("WireGuard", "Saved. The running server applies it within a few seconds."
                            + ("\nRemember to open UDP port %d in the firewall." % port if self.wg_enabled.get() else ""))

    def save_vpn_servers(self):
        cfg = self.app.cfg()
        ports = {}
        try:
            for name, var in self.vs_port.items():
                ports[name] = int(var.get().strip())
                if not 1 <= ports[name] <= 65535:
                    raise ValueError
        except ValueError:
            messagebox.showerror("VPN servers", "Ports must be numbers from 1 to 65535.")
            return
        vs = cfg.setdefault("vpn_servers", {})
        for name in vpnserver.PROTOCOLS:
            entry = vs.setdefault(name, {})
            entry["enabled"] = self.vs_enabled[name].get()
            if name in ports:
                entry["port"] = ports[name]
        l2tp = vs["l2tp"]
        l2tp["psk"] = self.vs_psk.get().strip() or (secrets.token_urlsafe(12) if l2tp["enabled"] else "")
        vs["endpoint"] = self.vs_endpoint.get().strip()
        self._save(cfg)
        messagebox.showinfo("VPN servers", "Saved. The running server applies it within a few seconds.\n"
                                           "Open the chosen ports in the firewall.")



def wireguard_conf_for(app, cfg, name, host):
    """The user's WireGuard .conf from the server's key file, or None (off / not generated yet)."""
    wg = cfg.get("wireguard") or {}
    if not wg.get("enabled"):
        return None
    state = load_state(app.data_dir(cfg))
    peer = state.get("peers", {}).get(name)
    if not peer or not state.get("server", {}).get("public_key") or not peer.get("address"):
        return ""
    info = {"port": int(wg.get("port") or DEFAULT_PORT), "public_key": state["server"]["public_key"],
            "private_key": peer["private_key"], "address": peer["address"], "dns": wg.get("dns") or DEFAULT_DNS,
            "mtu": int(wg.get("mtu") or DEFAULT_MTU)}
    return client_conf(info, wg.get("endpoint") or host, name)


def wireguard_conf_path(app, cfg):
    return os.path.join(app.data_dir(cfg), "wireguard.json")
