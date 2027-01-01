"""One-account editor for server-managed service policy; saves but never connects."""
import tkinter as tk
from tkinter import ttk, messagebox

from .client_service_routing import PROFILE_KEY, normalize_policy


def profile_with_policy(profile, catalog, assignments, default, service_udp=False):
    policy = normalize_policy({"version":1,"groups":assignments,"default":default},catalog)
    if (profile.get("protocol") != "Tapik Bridge" or profile.get("bridge_tls", True) is not True
            or profile.get("bridge_transport", "tapik") != "tapik"):
        raise ValueError("Native TLS required")
    if type(service_udp) is not bool or (service_udp and (not getattr(catalog,"udp_direct",False) or "direct" not in (*policy["groups"].values(),policy["default"]))):
        raise ValueError("Named direct UDP capability and direct route are required")
    return dict(profile, bridge_egress_route="", bridge_smart_dns="inherit", bridge_service_udp=service_udp,
                use_tun=False, **{PROFILE_KEY:policy})


def open_editor(parent, *, profile, catalog, current, save):
    win = tk.Toplevel(parent)
    win.title("مسیرهای جداگانه خدمات")
    win.transient(parent)
    win.grab_set()
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill="both",expand=True)
    ttk.Label(frame,text="گروه‌های تعریف‌شده توسط مدیر بریج. TCP از طریق SOCKS محلی؛ برنامه باید نام مقصد را ارسال کند. UDP فقط با مجوز صریح مدیر در مسیر مستقیم نام‌دار؛ سایر مسیرها مسدود. سلامت مسیر هنگام اتصال بررسی می‌شود.",
              wraplength=550).pack(pady=(0,8))
    udp=tk.BooleanVar(master=win,value=bool(profile.get('bridge_service_udp',False) and getattr(catalog,'udp_direct',False)))
    check=ttk.Checkbutton(frame,text='UDP/QUIC مستقیمِ نام‌دار (فقط SOCKS محلی)',variable=udp)
    check.pack(anchor='w')
    if not getattr(catalog,'udp_direct',False):
        check.configure(state='disabled')
    names = {g.id:g for g in catalog.groups}
    slots = [None, *names]
    def choice_label(value):
        return {"block":"block — مسدود","direct":"direct — مستقیم بریج",
                "smartdns":"smartdns — DNS هوشمند بریج"}.get(value,value)
    assignment = {}
    try:
        prior = normalize_policy(profile.get(PROFILE_KEY),catalog)
        assignment.update(prior["groups"])
        assignment[None]=prior["default"]
    except ValueError:
        pass
    holder=ttk.Frame(frame); holder.pack(fill="both",expand=True)
    rows=tk.Listbox(holder,height=min(12,len(slots)),width=60,exportselection=False)
    bar=ttk.Scrollbar(holder,orient="vertical",command=rows.yview)
    rows.configure(yscrollcommand=bar.set)
    rows.pack(side="left",expand=True,fill="both");bar.pack(side="right",fill="y")
    route=tk.StringVar(master=win)
    selector=ttk.Combobox(frame,textvariable=route,state="readonly",width=42)
    selector.pack(anchor="w",pady=4)

    def redraw(index=None):
        if index is None:
            cur=rows.curselection()
            index=int(cur[0]) if cur else 0
        rows.delete(0,"end")
        for key in slots:
            caption="پیش‌فرض (سایر مقاصد)" if key is None else names[key].label + " [" + key + "]"
            rows.insert("end",caption + " → " + choice_label(assignment.get(key,"انتخاب نشده")))
        rows.selection_set(index)
        rows.activate(index)
        change()

    def change(_event=None):
        pos=rows.curselection()
        if not pos:return
        key=slots[int(pos[0])]
        choices=catalog.default_routes if key is None else names[key].routes
        selector.configure(values=[choice_label(value) for value in choices])
        route.set(choice_label(assignment.get(key,"")))

    def set_route(_event=None):
        pos=rows.curselection()
        if not pos:return
        index=int(pos[0]); key=slots[index]
        choices=catalog.default_routes if key is None else names[key].routes
        value=next((value for value in choices if choice_label(value)==route.get()),None)
        if value is not None:
            assignment[key]=value
            redraw(index)

    def block_all():
        for key in slots:
            assignment[key]="block"
        redraw()

    def commit():
        if not current():
            messagebox.showerror("Bridge","پروفایل یا اتصال تغییر کرده است؛ دوباره باز کنید.",parent=win)
            return
        try:
            updated=profile_with_policy(profile,catalog,
                {key:assignment[key] for key in names if key in assignment},assignment.get(None),udp.get())
        except ValueError:
            messagebox.showerror("Bridge","برای همه گروه‌ها مسیر مجاز انتخاب کنید؛ UDP به مجوز و مسیر direct نیاز دارد.",parent=win)
            return
        if not messagebox.askyesno("Bridge","برای این پروفایل حالت تمام دستگاه غیرفعال می‌شود. تنظیمات برای اتصال بعدی ذخیره شود؟",parent=win):
            return
        if current() and save(updated):
            win.destroy()

    selector.bind("<<ComboboxSelected>>",set_route)
    rows.bind("<<ListboxSelect>>",change)
    ttk.Button(frame,text="مسدود کردن همه (برای شروع امن)",command=block_all).pack(fill="x",pady=4)
    ttk.Button(frame,text="ذخیره برای اتصال بعدی",command=commit).pack(fill="x")
    ttk.Button(frame,text="انصراف",command=win.destroy).pack(anchor="w",pady=4)
    redraw(0)
    return win
