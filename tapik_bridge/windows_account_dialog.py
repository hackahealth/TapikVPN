"""Display authenticated native Bridge routes; saving an explicitly selected route never connects."""
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from .client import BridgeClient
from .client_route_catalog import account, apply_choice


def native(profile):
    return (profile.get("protocol") == "Tapik Bridge" and profile.get("bridge_tls", True) is True
            and profile.get("bridge_transport", "tapik") == "tapik")


def fetch(profile, *, known_hosts, version, device_id, device_name, factory=BridgeClient):
    """One authenticated status-only PING to the saved Bridge; never starts a relay."""
    if not native(profile):
        raise ValueError("Native TLS Bridge required")
    client = factory(profile["server"], int(profile["port"]), profile["username"], profile["password"],
                     use_tls=True, use_mux=True, domain=profile.get("bridge_domain", ""),
                     sni=profile.get("bridge_sni", ""), path=profile.get("bridge_path") or "/",
                     known_hosts_path=known_hosts, client_version=version, client_platform="windows",
                     device_id=device_id, device_name=device_name, smart_dns_mode="inherit",
                     tls_fragment=profile.get("bridge_fragment", ""))
    return account(client.test())


def open_dialog(app, *, known_hosts, version, device_name, profiles_file, fetcher=fetch):
    idx = app.selected_profile_idx
    if idx is None or idx not in range(len(app.profiles)):
        messagebox.showinfo("Bridge", "ابتدا پروفایل بریج را انتخاب کنید.")
        return
    profile = dict(app.profiles[idx])
    if not native(profile):
        messagebox.showinfo("Bridge", "فهرست حساب فقط برای پروفایل Tapik Bridge با TLS در دسترس است.")
        return

    def current():
        return app.selected_profile_idx == idx and idx < len(app.profiles) and app.profiles[idx] == profile

    def idle():
        return not (app.is_connected or app.is_connecting or app.is_disconnecting)

    win = tk.Toplevel(app)
    win.title("مسیرها و اعتبار حساب بریج")
    win.transient(app)
    win.grab_set()
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill="both", expand=True)
    status = ttk.Label(frame, text="در حال دریافت از بریج…", wraplength=510)
    status.pack(anchor="e")
    body = ttk.Frame(frame)
    body.pack(fill="both", expand=True)

    def display(snap):
        if not current():
            status.configure(text="پروفایل تغییر کرده؛ پنجره را دوباره باز کنید.")
            return
        status.configure(text=snap.balance + "\n" + snap.state)
        if snap.service_routing is not None:
            def save_service(updated):
                if not current() or not idle():
                    return False
                result=list(app.profiles)
                result[idx]=updated
                try:
                    app.save_json(profiles_file,result)
                except (OSError,ValueError):
                    messagebox.showerror("Bridge","انتخاب ذخیره نشد.",parent=win)
                    return False
                app.profiles[idx]=updated
                app.select_profile(idx)
                win.after(10,win.destroy)
                return True
            def edit_services():
                if not current() or not idle():
                    return
                from .windows_service_dialog import open_editor
                open_editor(win, profile=profile, catalog=snap.service_routing,
                            current=lambda:current() and idle(), save=save_service)
            ttk.Button(body,text="تنظیم مسیر جداگانه هر خدمت",command=edit_services,
                       state="normal" if idle() else "disabled").pack(fill="x",pady=(6,2))
        if not snap.choices:
            return
        holder = ttk.Frame(body)
        holder.pack(fill="both", expand=True, pady=6)
        opts = tk.Listbox(holder, height=min(9,len(snap.choices)), width=52, exportselection=False)
        sb = ttk.Scrollbar(holder, orient="vertical", command=opts.yview)
        opts.configure(yscrollcommand=sb.set)
        opts.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for i, row in enumerate(snap.choices):
            opts.insert("end", row.label)
            if not row.enabled:
                opts.itemconfig(i, foreground="gray")

        def chosen():
            selection = opts.curselection()
            i = int(selection[0]) if selection else -1
            if idle() and current() and 0 <= i < len(snap.choices) and snap.choices[i].enabled:
                return snap.choices[i]
            return None

        def select(_event=None):
            save.configure(state="normal" if chosen() is not None else "disabled")

        def apply():
            row = chosen()
            if row is None:
                return
            if row.mode == "named" and not messagebox.askyesno("SOCKS محلی",
                    "این مسیر فقط برای برنامه‌های متصل به SOCKS محلی است. حالت تمام دستگاه در این پروفایل خاموش می‌شود. ذخیره شود؟", parent=win):
                return
            if chosen() != row:
                return
            try:
                updated = apply_choice(profile, snap, row)
                result = list(app.profiles)
                result[idx] = updated
                app.save_json(profiles_file, result)
            except (OSError, ValueError):
                messagebox.showerror("Bridge", "انتخاب ذخیره نشد.", parent=win)
                return
            app.profiles[idx] = updated
            app.select_profile(idx)
            win.destroy()

        save = ttk.Button(body, text="ذخیره برای اتصال بعدی", command=apply, state="disabled")
        save.pack(fill="x")
        opts.bind("<<ListboxSelect>>", select)
        if not idle():
            ttk.Label(body, text="برای تغییر مسیر ابتدا قطع اتصال کنید.").pack(anchor="e")

    outcomes = queue.Queue(maxsize=1)
    device_id = app.settings.get("device_id", "")

    def work():
        try:
            item = fetcher(profile, known_hosts=known_hosts, version=version,
                           device_id=device_id, device_name=device_name)
        except Exception:
            item = None  # do not render raw server errors, credentials or provider details
        outcomes.put(item)

    def poll():
        try:
            item = outcomes.get_nowait()
        except queue.Empty:
            win.after(100, poll)
            return
        if item is None:
            status.configure(text="ورود یا دریافت وضعیت تأیید نشد؛ هیچ مسیری تغییر نکرد.")
        else:
            display(item)

    threading.Thread(target=work, daemon=True).start()
    win.after(100, poll)
    ttk.Button(frame, text="بستن", command=win.destroy).pack(anchor="w", pady=4)
    return win
