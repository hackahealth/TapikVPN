"""Optional Tk Linux desktop frontend. Run as your ordinary desktop account."""
from __future__ import annotations

import queue
import threading
from pathlib import Path

from .linux_gui_control import Commands, GuiError, ROOT_PROFILE, USER_PROFILE, read_profile, save_profile
from .linux_client import PROFILE_TEMPLATE
from .routing import SERVICE_GROUPS

_TEXT = (("server", "Bridge server"), ("port", "Bridge port"), ("username", "Username"),
         ("password", "Password (optional if CLI environment supplies it)"), ("domain", "TLS certificate domain"),
         ("sni", "TLS SNI"), ("path", "WebSocket path"), ("custom", "Custom domains/IPs, comma-separated"))
_FLAGS = (("tls", "Use TLS"), ("allow_lan", "Allow LAN"), ("block_quic", "Block QUIC"),
          ("iran_direct", "Iran direct in full mode"))
_CHOICES = (("mode", "Traffic scope", ("services", "full")),
            ("direct_dns", "Ordinary direct DNS (services mode)", ("system", "doh")))


def route_settings(choice):
    if not choice.enabled:
        raise GuiError("Route is unavailable")
    if choice.route:
        return choice.route, "inherit"
    if choice.mode in ("inherit", "on", "off"):
        return None, choice.mode
    raise GuiError("Unsupported account route choice")


def account_selection_reset(profile):
    """Return the explicit reset needed before saving a different account identity."""
    if (profile.get("service_routing") is not None or profile.get("egress_route")
            or profile.get("smart_dns_mode", "inherit") != "inherit" or profile.get("service_udp")):
        return {"service_routing": None, "egress_route": None, "smart_dns_mode": "inherit",
                "service_udp": False}
    return {}


def main(*, _test_hook=None, _commands=None, _initial_profile=None):
    try:
        import tkinter as tk
        from tkinter import ttk, messagebox, filedialog
    except ImportError:
        print("Linux GUI needs Tk (for example, install python3-tk). CLI remains available.", file=__import__("sys").stderr)
        return 1

    try:
        root = tk.Tk()
    except tk.TclError:
        print("No desktop display available; use tapik-linux CLI.", file=__import__("sys").stderr)
        return 1

    class Desktop:
        def __init__(self):
            root.title("Tapik VPN — Linux")
            root.geometry("800x890")
            root.minsize(680, 650)
            self.commands = _commands if _commands is not None else Commands()
            self.runtime_window=None
            self.results = queue.Queue()
            self.busy = False
            self.original = None
            self.fingerprint = None
            self.path = USER_PROFILE
            self.values = {}
            self.path_label = tk.StringVar()
            self.status_label = tk.StringVar(value="Service, tunnel and lock: not yet checked")
            self.activity = tk.StringVar(value="Ready. No privileged command has been run.")
            frame = ttk.Frame(root, padding=12)
            frame.pack(fill="both", expand=True)
            ttk.Label(frame, text="Tapik VPN — Linux", font=("TkDefaultFont", 16, "bold")).pack(anchor="w")
            ttk.Label(frame, text="Edit a private profile; service actions require existing administrator/service authorization.",
                      wraplength=700).pack(anchor="w", pady=(3, 8))
            tools = ttk.Frame(frame)
            tools.pack(fill="x")
            self.actions = []
            for title, fn in (("New user profile", self.new_user), ("Open profile", self.open_profile),
                              ("Save", self.save), ("Dry-run", self.dry_run)):
                self.button(tools, title, fn)
            ttk.Label(frame, textvariable=self.path_label, wraplength=700).pack(anchor="w", pady=4)
            form = ttk.LabelFrame(frame, text="Tapik Bridge profile", padding=8)
            form.pack(fill="x")
            row = 0
            for key, label in _TEXT:
                ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", pady=2)
                v = self.values[key] = tk.StringVar()
                ttk.Entry(form, textvariable=v, show="*" if key == "password" else "", width=44).grid(
                    row=row, column=1, sticky="ew", pady=2)
                row += 1
            checks = ttk.Frame(form)
            checks.grid(row=row, column=0, columnspan=2, sticky="w", pady=3)
            for key, label in _FLAGS:
                v = self.values[key] = tk.BooleanVar()
                ttk.Checkbutton(checks, text=label, variable=v).pack(side="left", padx=5)
            row += 1
            for key, label, choices in _CHOICES:
                ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", pady=3)
                v = self.values[key] = tk.StringVar()
                ttk.Combobox(form, textvariable=v, state="readonly", values=choices, width=30).grid(
                    row=row, column=1, sticky="w", pady=3)
                row += 1
            self.grants = ()
            self.service_catalog = None
            self.grant_epoch = 0
            self.selection = tk.StringVar()
            self.summary = tk.StringVar()
            self.route_menu = ttk.Combobox(form, textvariable=self.selection, width=49, state="disabled")
            self.route_menu.grid(row=row, column=1, sticky="ew", pady=2)
            self.button_grid = ttk.Button(form, text="Refresh account routes", command=self.refresh_account)
            self.actions.append(self.button_grid)
            self.button_grid.grid(row=row, column=0, sticky="w")
            row += 1
            ttk.Label(form, textvariable=self.summary, wraplength=650).grid(row=row, column=0, columnspan=2, sticky="w")
            for key in ("server", "port", "username", "password", "tls", "domain", "sni", "path"):
                self.values[key].trace_add("write", lambda *_: self.clear_account())
            row += 1
            groups = ttk.Frame(form)
            groups.grid(row=row, column=0, columnspan=2, sticky="w", pady=6)
            self.services = {key: tk.BooleanVar() for key in SERVICE_GROUPS}
            ttk.Label(groups, text="Selected services:").pack(side="left")
            for key, variable in self.services.items():
                ttk.Checkbutton(groups, text=key, variable=variable).pack(side="left", padx=2)
            form.columnconfigure(1, weight=1)
            ttk.Label(frame, text="Standalone Smart DNS (without Bridge) is not an available Linux VPN mode.",
                      wraplength=700).pack(anchor="w", pady=(6, 4))
            policybar = ttk.Frame(frame)
            policybar.pack(fill="x", pady=3)
            self.button(policybar, "Per-service routes…", self.edit_service_policy)
            ttk.Label(policybar, text="Choose a single authorized route to replace the policy.").pack(side="left", padx=4)
            ttk.Label(frame, text="Multiple routes use one local app proxy; UDP only if approved direct hostname policy, no TUN or automatic fallback.",
                      wraplength=700).pack(anchor="w")
            proxybar = ttk.Frame(frame)
            proxybar.pack(fill="x")
            self.button(proxybar, "Start saved app proxy", self.start_proxy)
            self.button(proxybar, "Stop app proxy", lambda: self.work(self.commands.stop_proxy))
            self.button(proxybar,"Independent local SOCKS runtime…",self.open_runtime_proxy)
            service = ttk.LabelFrame(frame, text="Installed system service", padding=8)
            service.pack(fill="x", pady=8)
            ttk.Label(service, text=f"Service profile: {ROOT_PROFILE} (not an alternate user profile).",
                      wraplength=700).pack(anchor="w")
            bar = ttk.Frame(service)
            bar.pack(fill="x", pady=4)
            for title, fn in (("Refresh status", self.status), ("Start service", lambda: self.service("start")),
                              ("Stop service", lambda: self.service("stop")),
                              ("Recover lock / disconnect", self.disconnect)):
                self.button(bar, title, fn)
            ttk.Label(service, textvariable=self.status_label, wraplength=700).pack(anchor="w")
            ttk.Label(frame, textvariable=self.activity, wraplength=700).pack(anchor="w", pady=8)
            ttk.Label(frame, text="If the service profile is inaccessible, an administrator can edit it using sudoedit. "
                      "This GUI does not request or store a sudo password.", wraplength=700).pack(anchor="w")
            self.load(_initial_profile if _initial_profile is not None else USER_PROFILE)
            root.after(100, self.poll)

        def button(self, parent, title, fn):
            button = ttk.Button(parent, text=title, command=fn)
            button.pack(side="left", padx=3)
            self.actions.append(button)

        def load(self, path):
            try:
                data, fingerprint = read_profile(path)
            except GuiError as error:
                messagebox.showerror("Profile", str(error), parent=root)
                return
            if fingerprint is not None and any(type(data.get(key)) is not bool for key, _ in _FLAGS):
                messagebox.showerror("Profile", "Malformed boolean in profile. Correct it explicitly in the CLI editor; the file was not changed.", parent=root)
                return
            self.path = Path(path).expanduser().absolute()
            self.original, self.fingerprint = data, fingerprint
            self.path_label.set(f"Editing: {self.path}" + (" (new, unsaved)" if fingerprint is None else ""))
            for key, v in self.values.items():
                value = data.get(key, PROFILE_TEMPLATE[key])
                if key == "custom" and isinstance(value, list):
                    value = ", ".join(str(item) for item in value)
                if key in dict(_FLAGS):
                    value = value is True
                v.set(value if isinstance(value, (str, int, bool)) else "")
            for key, variable in self.services.items():
                variable.set(isinstance(data.get("services"), list) and key in data["services"])
            self.clear_account()
            self.activity.set("Profile loaded. Save before dry-run or refreshing account.")

        def clear_account(self):
            self.grants = ()
            self.service_catalog = None
            self.grant_epoch += 1
            self.route_menu.configure(state="disabled", values=())
            self.selection.set("")
            prof = self.original or {}
            selected = ("per-service policy" if prof.get("service_routing") is not None else
                        prof.get("egress_route") or prof.get("smart_dns_mode", "inherit"))
            self.summary.set(f"Saved choice: {selected}. Refresh to see authorized routes, balance and validity.")

        def identity_matches(self):
            if self.original is None:
                return False
            for key in ("server", "port", "username", "password", "tls", "domain", "sni", "path"):
                if str(self.values[key].get()) != str(self.original.get(key)):
                    return False
            return True

        def refresh_account(self):
            self.clear_account()
            if self.fingerprint is None or not self.identity_matches():
                self.activity.set("Save the current Bridge account and TLS settings first.")
                return
            epoch, path, digest = self.grant_epoch, self.path, self.fingerprint
            def show(card):
                if epoch != self.grant_epoch or digest != self.fingerprint:
                    self.activity.set("Profile changed. Refresh account routes again.")
                    return
                self.service_catalog = getattr(card, "service_catalog", None)
                self.grants = tuple(item for item in card.choices if item.enabled)
                names = tuple(item.label for item in self.grants)
                self.route_menu.configure(state="readonly" if names else "disabled", values=names)
                self.selection.set("")
                unavailable = [item.label for item in card.choices if not item.enabled]
                self.summary.set(" · ".join(filter(None, (card.balance, card.state,
                    ("Unavailable: " + ", ".join(unavailable)) if unavailable else ""))))
                self.activity.set("Choose an authorized route, then Save. An active session is not changed.")
            self.work(lambda: self.commands.account(path, digest), show)

        def edit_service_policy(self):
            catalog = self.service_catalog
            if catalog is None or not self.identity_matches() or self.fingerprint is None:
                self.activity.set("Refresh the saved account first; the Bridge must advertise service routing.")
                return
            epoch = self.grant_epoch
            from .linux_gui_control import service_policy_rows, selected_service_policy
            try:
                rows = service_policy_rows(catalog)
            except GuiError as error:
                self.activity.set(str(error))
                return
            dialog = tk.Toplevel(root)
            dialog.title("Per-service Bridge routes (one authenticated app proxy)")
            dialog.geometry("640x520")
            dialog.transient(root)
            dialog.grab_set()
            ttk.Label(dialog, text="Choose routes for the Bridge administrator's service groups, including custom groups. "
                      "Block is explicit. Other destinations use the default below. Missing/unavailable routes do not fall back.",
                      wraplength=610, padding=8).pack(anchor="w")
            udp=tk.BooleanVar(value=bool(self.original.get("service_udp",False) and getattr(catalog,"udp_direct",False)))
            check=ttk.Checkbutton(dialog,text="Enable named direct UDP (Block QUIC preference still applies)",variable=udp)
            check.pack(anchor="w",padx=8)
            if not getattr(catalog,"udp_direct",False): check.configure(state="disabled")
            selectors = {}
            saved = self.original.get("service_routing")
            saved = saved if isinstance(saved, dict) else {}
            default = saved.get("default", "")
            groups = saved.get("groups", {})
            groups = groups if isinstance(groups, dict) else {}
            container = ttk.Frame(dialog)
            container.pack(fill="both", expand=True)
            canvas = tk.Canvas(container, highlightthickness=0)
            scroll = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
            canvas.configure(yscrollcommand=scroll.set)
            scroll.pack(side="right", fill="y")
            canvas.pack(side="left", fill="both", expand=True)
            form = ttk.Frame(canvas, padding=8)
            canvas.create_window((0, 0), window=form, anchor="nw")
            form.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
            for row, (group, label, routes) in enumerate(rows):
                ttk.Label(form, text=label, wraplength=300).grid(row=row, column=0, sticky="w", pady=4)
                v = tk.StringVar(value=default if group == "" and default in routes else
                    groups.get(group, "") if groups.get(group, "") in routes else "")
                selectors[group] = v
                ttk.Combobox(form, values=routes, textvariable=v, state="readonly", width=28).grid(row=row,column=1,sticky="w")
            def apply():
                if epoch != self.grant_epoch or not self.identity_matches():
                    messagebox.showerror("Routes", "Saved account changed. Refresh again.", parent=dialog)
                    return
                try:
                    policy = selected_service_policy(catalog, {g:v.get() for g,v in selectors.items()})
                    self.original, self.fingerprint = save_profile(self.path, self.original,
                        {"service_routing":policy, "egress_route":None, "smart_dns_mode":"inherit","service_udp":udp.get()},self.fingerprint)
                except (GuiError, ValueError) as err:
                    messagebox.showerror("Routes", str(err), parent=dialog)
                    return
                self.clear_account()
                self.activity.set("Policy saved to the profile. Start saved app proxy when ready. Active session unchanged.")
                dialog.destroy()
            buttons = ttk.Frame(dialog,padding=8)
            buttons.pack(fill="x")
            ttk.Button(buttons,text="Save policy",command=apply).pack(side="left")
            ttk.Button(buttons,text="Cancel",command=dialog.destroy).pack(side="left",padx=5)

        def new_user(self):
            self.load(USER_PROFILE)

        def open_profile(self):
            path = filedialog.askopenfilename(parent=root, title="Open a private 0600 profile",
                filetypes=[("JSON profile", "*.json"), ("All files", "*")])
            if path:
                self.load(path)

        def save(self):
            if self.original is None:
                messagebox.showwarning("Profile", "Open a readable profile or choose New user profile.", parent=root)
                return
            try:
                edits = {key: value.get() for key, value in self.values.items()}
                edits["port"] = int(edits["port"])
                edits["custom"] = [x.strip() for x in edits["custom"].split(",") if x.strip()]
                edits["services"] = [key for key, variable in self.services.items() if variable.get()]
                same_account = self.identity_matches()
                reset = {} if same_account else account_selection_reset(self.original)
                if reset:
                    if not messagebox.askyesno("Change Bridge account",
                            "Changing the Bridge identity will clear the saved account-specific routes and Smart DNS "
                            "choice. The Bridge default may be unavailable for the new account. Save the new profile "
                            "without those selections and refresh its account routes? No active session is changed.",
                            parent=root):
                        self.activity.set("Account change cancelled; saved profile unchanged.")
                        return
                    edits.update(reset)
                index = self.route_menu.current()
                if index >= 0 and index < len(self.grants) and same_account:
                    # Choice types come only from the authenticated account parser.
                    route = self.grants[index]
                    edits["egress_route"], edits["smart_dns_mode"] = route_settings(route)
                    edits["service_routing"] = None
                    edits["service_udp"] = False
                self.original, self.fingerprint = save_profile(self.path, self.original, edits, self.fingerprint)
            except (GuiError, ValueError) as error:
                messagebox.showerror("Profile", str(error) if isinstance(error, GuiError) else "Invalid profile field.", parent=root)
                return
            self.path_label.set(f"Editing: {self.path}")
            self.clear_account()
            self.activity.set("Saved securely (0600). No connection changed.")

        def work(self, fn, done=None):
            if self.busy:
                return
            self.busy = True
            for button in self.actions:
                button.configure(state="disabled")
            self.activity.set("Working…")
            def run():
                try:
                    self.results.put((True, fn(), done))
                except GuiError as error:
                    self.results.put((False, str(error), None))
                except Exception:
                    self.results.put((False, "Operation failed; inspect the local CLI without sharing secrets.", None))
            threading.Thread(target=run, daemon=True).start()

        def poll(self):
            try:
                ok, result, done = self.results.get_nowait()
            except queue.Empty:
                pass
            else:
                self.busy = False
                for button in self.actions:
                    button.configure(state="normal")
                if ok and done:
                    done(result)
                else:
                    self.activity.set(str(result))
            root.after(100, self.poll)

        def start_proxy(self):
            if self.fingerprint is None or not self.identity_matches() or self.selection.get():
                self.activity.set("Save the verified named route first.")
                return
            if not self.original.get("egress_route") and self.original.get("service_routing") is None:
                self.activity.set("The saved profile does not select a named TCP route or per-service policy.")
                return
            if messagebox.askyesno("Start app proxy", "Open a loopback SOCKS5 proxy for the saved route? "
                    "Only applications configured to use the proxy will use it; other traffic is unchanged.", parent=root):
                path, digest = self.path, self.fingerprint
                self.work(lambda: self.commands.start_proxy(path, digest))

        def open_runtime_proxy(self):
            if self.runtime_window is not None and self.runtime_window.winfo_exists():
                self.runtime_window.lift()
                return
            from .linux_runtime_dialog import open_runtime_dialog
            self.runtime_window=open_runtime_dialog(root,self.commands)

        def dry_run(self):
            if self.fingerprint is None:
                self.activity.set("Save the profile first.")
                return
            if messagebox.askyesno("Dry-run", "Check the saved profile (may resolve its Bridge hostname). "
                                   "No TUN, DNS or firewall policy changes and no login.", parent=root):
                selected = self.path
                self.work(lambda: self.commands.dry_run(selected))

        def status(self):
            def get():
                return self.commands.service_status(), self.commands.status()
            def show(result):
                service, native = result
                def state(value):
                    return "unknown/permission restricted" if value is None else ("yes" if value else "no")
                self.status_label.set(f"Service: {service}; tunnel connected: {state(native['connected'])}; "
                                      f"lock installed: {state(native['locked'])}; Smart DNS: {native['smart_dns_mode'] or 'unknown'}")
                self.activity.set("Status queried (read-only).")
            self.work(get, show)

        def service(self, action):
            prompt = (f"{action.capitalize()} installed {ROOT_PROFILE} service profile? "
                      "The GUI-selected user profile will not be copied or used. "
                      "This is an explicit systemd action and requires existing service authorization.")
            if messagebox.askyesno("System service", prompt, parent=root):
                self.work(lambda: self.commands.service_action(action, confirmed=True))

        def disconnect(self):
            if messagebox.askyesno("Disconnect / release lock",
                    "Explicitly request disconnect and release Tapik's kill switch, restoring network settings? "
                    "This requires administrator privileges; it is not an automatic recovery.", parent=root):
                self.work(lambda: self.commands.disconnect(confirmed=True))

    desktop = Desktop()
    if _test_hook is not None:
        try:
            root.update_idletasks()
            _test_hook(root, desktop)
        finally:
            desktop.commands.close_local_runtime()
            root.destroy()
        return 0
    try:
        root.mainloop()
    finally:
        try: desktop.commands.close_local_runtime()
        finally: desktop.commands.stop_proxy()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
