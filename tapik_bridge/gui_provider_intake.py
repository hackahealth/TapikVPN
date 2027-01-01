"""Local, operator-owned input intake. No network requests or running processes."""
import os
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


def profile_summary(data):
    return (f"OpenVPN profile: {data['remote_count']} configured remotes; "
            f"transport {', '.join(data['transports'])}.\n"
            f"Authentication: {data['authentication']}.\n"
            "Prepared only. No runtime, connection, host routing or grant created.\n"
            "Activation requires an independently managed fail-closed loopback sidecar.")


def subscription_summary(data):
    counts={}
    for row in data["items"]:
        protocol=row["protocol"]
        counts[protocol]=counts.get(protocol,0)+1
    detail="; ".join(f"{k}: {n}" for k,n in sorted(counts.items()))
    return (f"{len(data['items'])} syntactically accepted entries ({detail}).\n"
            "Endpoint health unknown; authorization is operator-attested.\n"
            "No provider connection, runtime route, or credentials exported.\n"
            "Approval covers metadata from this exact local export only.")


def show_openvpn(panel):
    from . import openvpn_profile as intake
    from . import route_access, quick_setup
    win=tk.Toplevel(panel);win.title("OpenVPN profile / فایل OpenVPN");win.transient(panel)
    frame=ttk.Frame(win,padding=12);frame.pack(fill="both",expand=True)
    path=None
    prepared=None
    private_dir=None
    status=tk.StringVar(win,"Choose an operator-owned .ovpn file. File contents and secrets are not displayed.")
    profile_id=tk.StringVar(win)
    port=tk.StringVar(win)
    ttk.Label(frame,textvariable=status,wraplength=570).pack(anchor="w",pady=4)
    def select():
        nonlocal path,prepared
        selected=filedialog.askopenfilename(parent=win,title="Select authorized local profile",filetypes=[("OpenVPN profiles","*.ovpn")])
        if not selected:return
        try:
            preview=intake.read_profile(selected)
            path,prepared=selected,preview
            status.set(profile_summary(prepared.summary()))
            if os.name!="posix":
                status.set(status.get()+"\nWindows: preview only; private pending-file staging not enabled.")
        except intake.ProfileError as exc:
            path=prepared=None
            status.set(str(exc))
    ttk.Button(frame,text="Select and preview local .ovpn…",command=select).pack(anchor="w",pady=4)
    ttk.Label(frame,text="Unique pending profile / route ID").pack(anchor="w")
    ttk.Entry(frame,textvariable=profile_id).pack(fill="x")
    def stage():
        nonlocal private_dir
        if path is None or prepared is None:
            messagebox.showinfo("Preview first","Select and preview an owned local file.",parent=win);return
        directory=filedialog.askdirectory(parent=win,title="Choose a parent for a private pending-profile directory")
        if not directory:return
        target=os.path.join(directory,"tapik-openvpn-pending")
        if not messagebox.askyesno("Stage pending profile?",profile_summary(prepared.summary())+"\nStore a private pending copy? You must configure activation separately.",parent=win):return
        try:
            result=intake.stage_profile(path,target,profile_id.get(),approved=True,expected_sha256=prepared.review_token())
            private_dir=target
            status.set(profile_summary(result)+"\nPrivate pending copy staged. No connection.")
        except intake.ProfileError as exc:messagebox.showerror("Not staged",str(exc),parent=win)
    ttk.Button(frame,text="Stage reviewed pending file…",command=stage,state="normal" if os.name=="posix" else "disabled").pack(anchor="w",pady=4)
    row=ttk.LabelFrame(frame,text="Separate optional binding (existing, externally activated sidecar)",padding=8)
    row.pack(fill="x",pady=6)
    ttk.Label(row,text="Existing loopback SOCKS5 TCP port").pack(anchor="w")
    ttk.Entry(row,textvariable=port).pack(fill="x")
    def bind():
        if private_dir is None:
            messagebox.showinfo("No pending profile staged","Use registration of an existing independent route instead.",parent=win);return
        if not messagebox.askyesno("Confirm external setup","Have you independently activated and verified a fail-closed isolated OpenVPN sidecar for this pending profile? This does not run OpenVPN or test the sidecar.",parent=win):return
        try:
            candidate=intake.preview_prepared_binding(private_dir,profile_id.get(),int(port.get()),activated_and_verified=True)
            before=panel.cfg()
            route=candidate["route"]
            target=route_access.register(before,route["name"],"openvpn-sidecar",route["port"],True)
            if not messagebox.askyesno("Review registration",f"Register {route['name']} only? Provider health has not been probed by Bridge. No account access is granted.",parent=win):return
            quick_setup.save_reviewed(panel.config_path,before,target)
            status.set("Registered, not probed. Grant account permissions separately.")
            panel.quick_start.refresh()
        except (ValueError,OSError,SystemExit) as exc:messagebox.showerror("Not registered",str(exc),parent=win)
    ttk.Button(row,text="Review/register independently activated sidecar…",command=bind,
               state="normal" if os.name=="posix" else "disabled").pack(anchor="w",pady=4)
    ttk.Button(frame,text="Close",command=win.destroy).pack(anchor="e",pady=4)
    win.grab_set()


def show_subscription(panel):
    from . import subscription_intake as intake
    win=tk.Toplevel(panel);win.title("Authorized local subscription / اشتراک مجاز");win.transient(panel)
    frame=ttk.Frame(win,padding=12);frame.pack(fill="both",expand=True)
    source,terms,days,basis,fmt=[tk.StringVar(win,x) for x in ("","","7","operator-owned","auto")]
    approved=tk.BooleanVar(win,False)
    status=tk.StringVar(win,"Only an authorized local export is accepted. No URL fetching, endpoint probes, or live route activation.")
    ttk.Label(frame,textvariable=status,wraplength=560).pack(anchor="w",pady=4)
    for title,widget in (
        ("Non-secret source ID",ttk.Entry(frame,textvariable=source)),
        ("Non-secret authorization/terms reference",ttk.Entry(frame,textvariable=terms)),
        ("Validity days (1–31)",ttk.Entry(frame,textvariable=days)),
        ("Authorization basis",ttk.Combobox(frame,textvariable=basis,values=sorted(intake.BASIS),state="readonly")),
        ("Local export format",ttk.Combobox(frame,textvariable=fmt,values=("auto","links","base64","sing-box"),state="readonly"))):
        ttk.Label(frame,text=title).pack(anchor="w");widget.pack(fill="x",pady=(0,4))
    ttk.Checkbutton(frame,text="I own this export or am authorized by its provider's applicable terms.",variable=approved).pack(anchor="w")
    path=None
    review=None
    approved_data=None
    def fields():
        return (source.get(),basis.get(),terms.get(),days.get(),approved.get(),fmt.get())
    def choose():
        nonlocal path,review,approved_data
        approved_data=None
        path=filedialog.askopenfilename(parent=win,title="Authorized local export")
        review=None
        if not path:return
        try:
            a,b,c,d,e,f=fields()
            now=int(time.time())
            number=int(d)
            if not 1<=number<=31:raise intake.IntakeError("Validity days must be 1–31")
            origin=intake.Provenance(a,b,c,now+number*86400,e)
            reader=getattr(intake,"read_local_export",None) or intake._read_local
            result=intake.preview(reader(path),origin,now=now,fmt=f)
            review=(fields(),origin,result["confirmation_sha256"])
            status.set(subscription_summary(result))
        except (ValueError,OSError) as exc:
            # Parser messages are intentionally safe/redacted. Never render raw input.
            status.set(str(exc) if isinstance(exc,intake.IntakeError) else "Invalid review fields or local export.")
    def accept():
        nonlocal approved_data
        approved_data=None
        if not review or not path or review[0]!=fields():
            messagebox.showinfo("Review required","Fields changed. Review the selected file again.",parent=win);return
        if not messagebox.askyesno("Approve metadata only","Approve the exact reviewed file and authorization record? No endpoint is activated or made available to any client.",parent=win):return
        try:
            reader=getattr(intake,"read_local_export",None) or intake._read_local
            result=intake.approve(reader(path),review[1],now=int(time.time()),confirmation=review[2],fmt=review[0][-1])
            approved_data=result
            status.set(subscription_summary(result)+"\nMetadata approved for this review session only. No persistent route added.")
        except (ValueError,OSError) as exc:messagebox.showerror("Approval refused",str(exc) if isinstance(exc,intake.IntakeError) else "Local input changed or is unavailable.",parent=win)
    allowed=os.name=="posix" and hasattr(os,"O_NOFOLLOW")
    if not allowed:status.set("Secure credential-bearing local file import is not available on this platform. No file is read.")
    ttk.Button(frame,text="Select file and review metadata…",command=choose,state="normal" if allowed else "disabled").pack(anchor="w",pady=6)
    ttk.Button(frame,text="Approve reviewed metadata…",command=accept,state="normal" if allowed else "disabled").pack(anchor="w",pady=4)

    def open_stage():
        if approved_data is None or review is None or fields()!=review[0] or not path:
            messagebox.showinfo("Approve first","Review and approve the exact authorized local export first.",parent=win);return
        stage_subscription(win,intake,path,review,approved_data)
    ttk.Button(frame,text="Review private sidecar handoff…",command=open_stage,state="normal" if allowed else "disabled").pack(anchor="w",pady=4)
    def open_community():
        from . import gui_patterniha_intake
        gui_patterniha_intake.open_dialog(win)
    ttk.Button(frame,text="Review Patterniha community export… (offline)",command=open_community).pack(anchor="w",pady=4)
    ttk.Button(frame,text="Close",command=win.destroy).pack(anchor="e")
    win.grab_set()


def subscription_stage_summary(data):
    return (f"Item: {data['item_id']} ({data['protocol']}). Candidate route: {data['registration_candidate']['name']}.\n"
            "TCP-only loopback sidecar configuration; provider health unknown.\n"
            "Contains private credentials. No process start, connection, route registration or grants.\n"
            "Staging only. Independently manage and verify the isolated runtime before registration.")


def stage_subscription(parent,intake,path,review,approved_data):
    win=tk.Toplevel(parent);win.title("Private sidecar handoff / آماده‌سازی خصوصی");win.transient(parent)
    frame=ttk.Frame(win,padding=12);frame.pack(fill="both",expand=True)
    items=sorted(x["id"] for x in approved_data["items"])
    item,route,port,pin=[tk.StringVar(win,v) for v in (items[0],"","","")]
    isolated=tk.BooleanVar(win,False)
    status=tk.StringVar(win,"Offline staging only. Use the independently verified public literal endpoint; no lookup is performed here.")
    ttk.Label(frame,textvariable=status,wraplength=520).pack(anchor="w",pady=4)
    for title,widget in (("Reviewed item",ttk.Combobox(frame,textvariable=item,values=items,state="readonly")),
                         ("Unique route ID",ttk.Entry(frame,textvariable=route)),
                         ("Local loopback SOCKS5 port",ttk.Entry(frame,textvariable=port)),
                         ("Independently verified public endpoint IP",ttk.Entry(frame,textvariable=pin))):
        ttk.Label(frame,text=title).pack(anchor="w");widget.pack(fill="x",pady=(0,4))
    ttk.Checkbutton(frame,text="I will independently operate the isolated, fail-closed runtime.",variable=isolated).pack(anchor="w")
    token=None
    frozen=None
    reader=getattr(intake,"read_local_export",None) or intake._read_local
    def fields():
        return dict(fmt=review[0][-1],subscription_confirmation=review[2],item_id=item.get(),
                    route_id=route.get(),listen_port=int(port.get()),pinned_ip=pin.get(),isolated=isolated.get())
    def preview():
        nonlocal token,frozen
        try:
            frozen=fields()
            data=intake.stage_preview(reader(path),review[1],now=int(time.time()),**frozen)
            token=data["confirmation_sha256"]
            status.set(subscription_stage_summary(data))
        except (ValueError,OSError) as exc:
            token=frozen=None
            messagebox.showerror("Preview refused",str(exc) if isinstance(exc,intake.IntakeError) else "Invalid configuration fields.",parent=win)
    def save():
        try:
            if token is None or fields()!=frozen:
                messagebox.showinfo("Review required","Preview these exact handoff settings first.",parent=win);return
            directory=filedialog.askdirectory(parent=win,title="Private existing operator-owned directory (0700)")
            if not directory:return
            if not messagebox.askyesno("Write private candidate file?","Write a private credential-bearing configuration, no overwrite or automatic activation. Make sure this directory is private.",parent=win):return
            result=intake.stage(reader(path),review[1],now=int(time.time()),out_dir=directory,confirmation=token,**frozen)
            status.set(subscription_stage_summary(result)+"\nPending file staged. Runtime remains unverified.")
        except (ValueError,OSError) as exc:messagebox.showerror("Not staged",str(exc) if isinstance(exc,intake.IntakeError) else "Invalid or changed handoff fields.",parent=win)
    ttk.Button(frame,text="Preview exact handoff",command=preview).pack(anchor="w",pady=4)
    ttk.Button(frame,text="Stage privately…",command=save).pack(anchor="w")
    ttk.Button(frame,text="Close",command=win.destroy).pack(anchor="e")
    win.grab_set()
