"""Bridge Manager Smart DNS setup: a small review-and-save workflow."""
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import smartdns_setup as setup


def show(panel):
    win = tk.Toplevel(panel)
    win.title("Smart DNS / Shecan (optional)")
    win.transient(panel)
    win.minsize(620, 520)
    frame = ttk.Frame(win, padding=12)
    frame.pack(fill="both", expand=True)
    status = tk.StringVar(win)
    provider = tk.StringVar(win, "generic")
    servers = tk.StringVar(win)
    transport = tk.StringVar(win, "tcp")
    mode = tk.StringVar(win, "preserve")
    approved = tk.BooleanVar(win, False)
    try:
        before = setup.read_settings(panel.config_path)
    except (ValueError, OSError, SystemExit) as exc:
        messagebox.showerror("Configuration unavailable", str(exc), parent=win)
        win.destroy()
        return
    original = before
    ttk.Label(frame, textvariable=status, wraplength=570).pack(anchor="w", pady=4)
    basic = ttk.LabelFrame(frame, text="1. Your authorized provider", padding=8)
    basic.pack(fill="x")
    ttk.Label(basic, text="Provider").grid(row=0, column=0, sticky="w")
    ttk.Combobox(basic, textvariable=provider, values=("shecan", "generic"), state="readonly").grid(row=0, column=1, sticky="ew")
    ttk.Label(basic, text="Resolver IPs (comma-separated)").grid(row=1, column=0, sticky="w")
    ttk.Entry(basic, textvariable=servers).grid(row=1, column=1, sticky="ew", padx=4)
    basic.columnconfigure(1, weight=1)
    ttk.Label(basic, text="Use your own account's authorized resolver IPs. No provider addresses are guessed.",
              wraplength=550).grid(row=2, column=0, columnspan=2, sticky="w", pady=4)

    group = ttk.LabelFrame(frame, text="2. Authorized domain scope", padding=8)
    group.pack(fill="both", expand=True, pady=8)
    ttk.Label(group, text="Paste allowed domain suffixes or import a local list. One per line, comma or whitespace separated; # comments.",
              wraplength=550).pack(anchor="w")
    domains = tk.Text(group, height=7, width=50, wrap="word")
    domains.pack(fill="both", expand=True)

    def load_list():
        path = filedialog.askopenfilename(parent=win, title="Authorized domain list",
                                          filetypes=[("Text files", "*.txt"), ("All files", "*")])
        if not path:
            return
        try:
            contents = setup.read_list(path)
            setup.parse_list(contents)
        except (ValueError, OSError) as exc:
            messagebox.showerror("List not loaded", str(exc), parent=win)
            return
        if domains.get("1.0", "end-1c").strip() and not messagebox.askyesno(
                "Replace draft?", "Replace the unsaved domain list? Your saved configuration is unchanged.", parent=win):
            return
        domains.delete("1.0", "end")
        domains.insert("1.0", contents)

    ttk.Button(group, text="Import authorized text list…", command=load_list).pack(anchor="e", pady=4)
    advanced = ttk.LabelFrame(frame, text="Advanced (optional)", padding=8)
    show_advanced = tk.BooleanVar(win, False)

    def toggle_adv():
        if show_advanced.get():
            advanced.pack(fill="x", after=adv_toggle, pady=4)
        else:
            advanced.pack_forget()

    adv_toggle = ttk.Checkbutton(frame, text="Show advanced transport and default options", variable=show_advanced, command=toggle_adv)
    adv_toggle.pack(anchor="w")
    ttk.Label(advanced, text="DNS transport").grid(row=0, column=0, sticky="w")
    ttk.Combobox(advanced, textvariable=transport, values=("tcp", "udp"), state="readonly").grid(row=0, column=1)
    ttk.Label(advanced, text="Default mode (preserve recommended)").grid(row=1, column=0, sticky="w")
    ttk.Combobox(advanced, textvariable=mode, values=("preserve", "off", "on"), state="readonly").grid(row=1, column=1)
    ttk.Label(advanced, text="TCP/UDP DNS is unencrypted. This is not a VPN tunnel.",
              wraplength=550).grid(row=2, column=0, columnspan=2, sticky="w")

    valid_original = True
    try:
        setup.preview(before)
        status.set("Configured, not connection-tested." if before else "Disabled (ordinary name resolution).")
        if before:
            provider.set(before.get("provider", "generic"))
            servers.set(", ".join(before["servers"]))
            transport.set(before.get("transport", "tcp"))
            domains.insert("1.0", "\n".join(before["domains"]))
    except ValueError:
        valid_original = False
        status.set("Invalid saved policy. Repair or disable explicitly.")
        mode.set("off")

    ttk.Checkbutton(frame, text="I am authorized to use these resolvers and confirm the selected DNS transport is supported.",
                    variable=approved).pack(anchor="w", pady=4)

    def make_draft():
        return setup.draft(domains.get("1.0", "end-1c"), servers.get(), provider=provider.get(),
                           transport=transport.get(), mode=mode.get(), before=before)

    def review(save=False):
        nonlocal before
        try:
            policy = make_draft()
            summary = setup.preview(policy)
            if not save:
                messagebox.showinfo("Review only", summary, parent=win)
                return
            if not approved.get():
                raise ValueError("confirm provider authorization first")
            if not messagebox.askyesno("Confirm scope and save", summary + "\n\nApply this policy? Incompatible dependent service permissions may be revoked.", parent=win):
                return
            before = setup.apply(panel.config_path, before, policy, approved=approved.get())
            status.set("Saved, provider connection still untested. Undo is available for this dialog.")
        except (ValueError, OSError, SystemExit) as exc:
            messagebox.showerror("Smart DNS not changed", str(exc), parent=win)

    def disable():
        nonlocal before
        if not messagebox.askyesno("Disable Smart DNS?", "Restore ordinary resolution and revoke dependent service permissions?", parent=win):
            return
        try:
            before = setup.apply(panel.config_path, before, None)
            status.set("Disabled. Undo is available for this dialog.")
        except (ValueError, OSError, SystemExit) as exc:
            messagebox.showerror("Smart DNS not changed", str(exc), parent=win)

    def undo():
        nonlocal before
        if not valid_original:
            messagebox.showerror("Undo unavailable", "Original policy was invalid.", parent=win)
            return
        if not messagebox.askyesno("Restore initial settings?", setup.preview(original), parent=win):
            return
        try:
            before = setup.apply(panel.config_path, before, original, approved=True)
            status.set("Initial DNS policy restored. Revoked account grants are not recreated; review them separately.")
        except (ValueError, OSError, SystemExit) as exc:
            messagebox.showerror("Smart DNS not changed", str(exc), parent=win)

    buttons = ttk.Frame(frame)
    buttons.pack(fill="x", pady=8)
    for label, action in (("Preview", review), ("Save approved…", lambda: review(True)), ("Disable", disable),
                          ("Undo", undo), ("Close", win.destroy)):
        ttk.Button(buttons, text=label, command=action).pack(side="left", padx=4)
    win.grab_set()
