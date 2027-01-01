"""Service group and account-grant editor for Bridge Manager."""
import tkinter as tk
from tkinter import filedialog, messagebox, ttk, simpledialog

from . import service_routing_setup as setup
from .smartdns_setup import read_list, parse_list


def _window(panel, title):
    win = tk.Toplevel(panel)
    win.title(title)
    win.transient(panel)
    frame = ttk.Frame(win, padding=12)
    frame.pack(fill="both", expand=True)
    win.grab_set()
    return win, frame


def edit_groups(panel):
    win, frame = _window(panel, "Service groups · Bridge")
    current = panel.cfg()
    before = current.get("service_routing")
    spec = before or {}
    enabled = tk.BooleanVar(win, bool(spec.get("enabled")))
    ttk.Checkbutton(frame, text="Enable optional per-account service routing", variable=enabled).pack(anchor="w")
    udp_direct = tk.BooleanVar(win, spec.get("udp_direct") is True)
    ttk.Checkbutton(frame, text="Optional: hostname-bound direct UDP only (never named provider UDP)", variable=udp_direct).pack(anchor="w")
    ttk.Label(frame, wraplength=580,
              text="Use approved named TCP routes. Domain suffix groups must not overlap. Add your own authorized groups.").pack(anchor="w", pady=6)
    rows = tk.Text(frame, width=76, height=12, wrap="word")
    rows.pack(fill="both", expand=True)
    ttk.Label(frame, text="One group per line: id | label | domain1.example, domain2.example").pack(anchor="w")
    for group in spec.get("groups", []):
        rows.insert("end", f"{group['id']} | {group['label']} | {', '.join(group['domains'])}\n")

    def import_group():
        path = filedialog.askopenfilename(parent=win, title="Import an authorized domain list",
                                          filetypes=[("Text lists", "*.txt"), ("All files", "*")])
        if not path:
            return
        gid = simpledialog.askstring("Group ID", "Unique lowercase group ID", parent=win)
        if not gid:
            return
        label = simpledialog.askstring("Group name", "Display label", parent=win)
        if not label:
            return
        try:
            domains = parse_list(read_list(path))
            if "|" in gid or "|" in label or "\n" in gid or "\n" in label:
                raise ValueError("group ID/label cannot contain separators")
            rows.insert("end", "\n" + gid + " | " + label + " | " + ", ".join(domains) + "\n")
        except (ValueError, OSError) as exc:
            messagebox.showerror("Import failed", str(exc), parent=win)

    def review(save):
        try:
            candidate = setup.configure_groups(current, setup.groups_from_text(rows.get("1.0", "end-1c"))
                                               if enabled.get() else [], enabled.get(), udp_direct=udp_direct.get() if enabled.get() else None)
            target = candidate["service_routing"]
            summary = (f"{len(target.get('groups', []))} groups; {len(target.get('users', {}))} account policies.\n"
                       "Configuration valid; external destinations NOT tested.\n" +
                       ("Direct-only UDP is enabled.\n" if udp_direct.get() and enabled.get() else "UDP remains blocked.\n") +
                       "Disabling removes service-specific policies, not existing named routes.")
            if not save:
                messagebox.showinfo("Preview", summary, parent=win)
                return
            if messagebox.askyesno("Apply group configuration?", summary, parent=win):
                setup.save(panel.config_path, before, target)
                win.destroy()
        except (ValueError, OSError, SystemExit) as exc:
            messagebox.showerror("Group configuration unchanged", str(exc), parent=win)

    imports = ttk.Frame(frame)
    imports.pack(fill="x", pady=8)
    ttk.Button(imports, text="Import plain suffix list…", command=import_group).pack(side="left")
    def import_community():
        from .gui_domain_list_intake import open_dialog
        open_dialog(win, rows)
    ttk.Button(imports, text="Review community category… (offline)", command=import_community).pack(side="left", padx=8)
    ttk.Label(frame, text="Community formats: use the reviewed offline import, not the plain list importer.",
              wraplength=580).pack(anchor="w")
    bar = ttk.Frame(frame)
    bar.pack(fill="x")
    ttk.Button(bar, text="Preview", command=lambda: review(False)).pack(side="left")
    ttk.Button(bar, text="Save", command=lambda: review(True)).pack(side="right")
    ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="right", padx=4)


def edit_account(panel, name):
    win, frame = _window(panel, f"Service routing permissions · {name}")
    cfg = panel.cfg()
    before = cfg.get("service_routing")
    if not before or not before.get("enabled"):
        messagebox.showinfo("Service groups", "First configure the global service groups.", parent=win)
        win.destroy()
        edit_groups(panel)
        return
    spec = before
    grant = spec.get("users", {}).get(name, {})
    groups = {g["id"]: g for g in spec["groups"]}
    use_policy = tk.BooleanVar(win, name in spec.get("users", {}))
    ttk.Checkbutton(frame, text="Allow this account to choose per-service routes", variable=use_policy).pack(anchor="w")
    ttk.Label(frame, wraplength=540,
              text="Choose permitted routes for each group and unmatched default. Only existing approved routes appear. Unselected groups are blocked. Smart DNS is scoped named TCP only.").pack(anchor="w", pady=6)
    ids = ["(unmatched default)"] + list(groups)
    chosen = {"(unmatched default)": set(grant.get("default_routes", []))}
    chosen.update({gid: set(grant.get("groups", {}).get(gid, [])) for gid in groups})
    group_choice = tk.StringVar(win, ids[0])
    ttk.Combobox(frame, textvariable=group_choice, values=ids, state="readonly").pack(fill="x")
    options = tk.Listbox(frame, selectmode="multiple", exportselection=False, height=9)
    options.pack(fill="both", expand=True)
    old = [ids[0]]
    values = []

    def keep():
        chosen[old[0]] = {values[i] for i in options.curselection()}

    def redraw(*_):
        if values:
            keep()
        old[0] = group_choice.get()
        values[:] = setup.route_choices(cfg, name, groups.get(old[0]))
        options.delete(0, "end")
        for i, route in enumerate(values):
            options.insert("end", route)
            if route in chosen[old[0]]:
                options.selection_set(i)

    try:
        redraw()
    except (ValueError, OSError, SystemExit) as exc:
        messagebox.showerror("Invalid route permissions", str(exc), parent=win)
        win.destroy()
        return
    group_choice.trace_add("write", redraw)

    def review(save):
        keep()
        try:
            candidate = setup.configure_account(cfg, name,
                ({gid: sorted(chosen[gid]) for gid in groups if chosen[gid]} if use_policy.get() else None),
                sorted(chosen[ids[0]]))
            target = candidate["service_routing"]
            summary = ("Allowed choices (live route health not tested):\n" +
                       "\n".join(f"{gid}: {', '.join(sorted(chosen[gid])) or '(none)'}" for gid in ids)
                       if use_policy.get() else "Remove this account's optional service routing permissions.")
            if not save:
                messagebox.showinfo("Review", summary, parent=win)
                return
            if messagebox.askyesno("Apply account policy?", summary, parent=win):
                setup.save(panel.config_path, before, target)
                win.destroy()
        except (ValueError, OSError, SystemExit) as exc:
            messagebox.showerror("Account permissions unchanged", str(exc), parent=win)

    bar = ttk.Frame(frame)
    bar.pack(fill="x", pady=8)
    ttk.Button(bar, text="Preview", command=lambda: review(False)).pack(side="left")
    ttk.Button(bar, text="Save", command=lambda: review(True)).pack(side="right")
    ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="right", padx=4)
