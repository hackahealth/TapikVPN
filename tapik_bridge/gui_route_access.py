"""Bridge Manager: register local services and grant per-account choices."""
import tkinter as tk
from tkinter import messagebox, ttk
from . import route_access, quick_setup
from .service_routing_setup import reconcile_revocations


def show(panel, name):
    win = tk.Toplevel(panel)
    win.title(f"Connection options · {name}")
    win.transient(panel)
    frame = ttk.Frame(win, padding=12)
    frame.pack(fill="both", expand=True)
    form = ttk.Frame(frame)
    form.pack(fill="both", expand=True)
    choices = {}
    allow_default, dns = tk.BooleanVar(win), tk.BooleanVar(win)

    before = None

    def redraw():
        nonlocal before
        cfg = before = panel.cfg()
        user = next((u for u in cfg.get("users", []) if u.get("name") == name), {})
        granted = ((cfg.get("egress_policy") or {}).get("users") or {}).get(name, {}).get("allowed", [])
        choices.clear()
        for child in form.winfo_children():
            child.destroy()
        ttk.Label(form, text=f"Routes visible to {name} (configured choices; live health not tested)", font=("TkDefaultFont", 10, "bold")).pack(anchor="w")
        for key, kind in sorted(route_access.eligible(cfg).items()):
            choices[key] = tk.BooleanVar(win, key in granted)
            ttk.Checkbutton(form, text=f"{key}   ({kind})", variable=choices[key]).pack(anchor="w")
        allow_default.set(not user.get("require_named_egress", False))
        dns.set(user.get("smart_dns_client_choice") is True)
        ttk.Separator(form).pack(fill="x", pady=6)
        ttk.Checkbutton(form, text="Also allow the Bridge default and legacy clients", variable=allow_default).pack(anchor="w")
        ttk.Checkbutton(form, text="Allow Smart DNS selection on the default path", variable=dns).pack(anchor="w")
        ttk.Label(form, wraplength=480, text="Uncheck Bridge default for named routes only. Legacy clients then cannot connect. The default path follows the server’s routing rules. Smart DNS is a resolver, not a VPN.").pack(anchor="w")

    redraw()
    reg = ttk.LabelFrame(frame, text="Register an existing service (no automatic grant)", padding=6)
    reg.pack(fill="x", pady=8)
    route, port, kind = tk.StringVar(win), tk.StringVar(win), tk.StringVar(win, "tor")
    for label, widget in [("Public route ID", ttk.Entry(reg, textvariable=route)),
                          ("Local SOCKS5 port", ttk.Entry(reg, textvariable=port)),
                          ("Service", ttk.Combobox(reg, textvariable=kind, state="readonly", values=("tor", "openvpn-sidecar", "socks5")))]:
        ttk.Label(reg, text=label).pack(anchor="w")
        widget.pack(fill="x")

    def add():
        isolated = kind.get() == "openvpn-sidecar"
        if isolated and not messagebox.askyesno("OpenVPN sidecar", "Already running separately, with a loopback SOCKS5 port and no traffic escape when OpenVPN stops? This does not import a .ovpn file.", parent=win):
            return
        try:
            draft = route_access.register(before, route.get(), kind.get(), int(port.get()), isolated)
            summary = f"Register {route.get()} ({kind.get()}) only? No account access granted; connectivity is not tested."
            if not messagebox.askyesno("Review route registration", summary, parent=win):
                return
            quick_setup.save_reviewed(panel.config_path, before, draft)
        except (OSError, ValueError, SystemExit) as exc:
            messagebox.showerror("Route not added", str(exc), parent=win)
            return
        old = {k: v.get() for k, v in choices.items()}
        default, smart = allow_default.get(), dns.get()
        redraw()
        for k, value in old.items():
            if k in choices:
                choices[k].set(value)
        allow_default.set(default)
        dns.set(smart)
        route.set("")
        port.set("")

    ttk.Button(reg, text="Register service", command=add).pack(anchor="e", pady=4)

    def save():
        try:
            selected = [k for k, v in choices.items() if v.get()]
            target = route_access.set_access(before, name, selected,
                                             allow_default=allow_default.get(), allow_dns=dns.get())
            reconcile_revocations(target)
            old = ((before.get("service_routing") or {}).get("users") or {})
            new = ((target.get("service_routing") or {}).get("users") or {})
            revoked = set(old)-set(new)
            summary = ("Named choices: " + (", ".join(selected) or "(none)")
                       + "\nBridge default: " + ("allowed" if allow_default.get() else "blocked")
                       + "\nSmart DNS selection: " + ("allowed" if dns.get() else "blocked")
                       + "\nDependent service policies revoked: " + str(len(revoked))
                       + "\nConfiguration only; route health not tested.")
            if not messagebox.askyesno("Review account permissions", summary, parent=win):
                return
            quick_setup.save_reviewed(panel.config_path, before, target)
        except (ValueError, OSError, SystemExit) as exc:
            messagebox.showerror("Permissions not saved", str(exc), parent=win)
            return
        win.destroy()
        panel.refresh_users(keep_selection=True)
        panel.quick_start.refresh()

    ttk.Button(frame, text="Save account permissions", command=save).pack(side="right")
    ttk.Button(frame, text="Configure Smart DNS…", command=panel.edit_smart_dns).pack(side="left")

    def service_editor(groups=False):
        from . import gui_service_routing
        win.destroy()
        if groups:
            gui_service_routing.edit_groups(panel)
        else:
            gui_service_routing.edit_account(panel, name)

    services = ttk.Frame(reg)
    services.pack(fill="x", pady=4)
    ttk.Button(services, text="Service groups…", command=lambda: service_editor(True)).pack(side="left")
    ttk.Button(services, text="Per-service permissions…", command=service_editor).pack(side="left", padx=4)
    win.grab_set()
