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
            ("direct_dns", "Ordinary direct DNS (services mode)", ("system", "doh")),
            ("smart_dns_mode", "Bridge Smart DNS (authorized account)", ("inherit", "on", "off")))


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
            root.geometry("760x780")
            root.minsize(680, 650)
            self.commands = _commands if _commands is not None else Commands()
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
            ttk.Label(form, text="inherit = Bridge default; on/off require administrator grant and TLS/MUX.",
                      wraplength=650).grid(row=row, column=0, columnspan=2, sticky="w")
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
            self.activity.set("Profile loaded. Save before dry-run.")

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
                self.original, self.fingerprint = save_profile(self.path, self.original, edits, self.fingerprint)
            except (GuiError, ValueError) as error:
                messagebox.showerror("Profile", str(error) if isinstance(error, GuiError) else "Invalid profile field.", parent=root)
                return
            self.path_label.set(f"Editing: {self.path}")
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
            root.destroy()
        return 0
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
