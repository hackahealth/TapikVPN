"""Quick Start panel. Review-only configuration, separate from runtime operation."""
import secrets
import tkinter as tk
from tkinter import messagebox, ttk

from . import quick_setup, route_access


class QuickStart(ttk.Frame):
    def __init__(self,parent,panel):
        super().__init__(parent,padding=12)
        self.panel=panel
        from .gui_local_dashboard import DashboardControls
        self.local_dashboard=DashboardControls(panel)
        ttk.Label(self,text="Quick Start  |  راه‌اندازی سریع",font=("TkDefaultFont",15,"bold")).pack(anchor="w")
        ttk.Label(self,text="Configure first, then verify from your client. Optional services are not enabled automatically.",
                  wraplength=720).pack(anchor="w",pady=(2,10))
        self.rows=[]
        for title,action,label in (
            ("1. Bridge settings / تنظیمات بریج",lambda:self.go("Settings"),"Review TLS & port"),
            ("2. Optional exit routes / مسیرهای ارتباطی",lambda:register_service(panel),"Register existing route…"),
            ("3. Optional Smart DNS / شکن",panel.edit_smart_dns,"Configure Smart DNS…"),
            ("4. User account / کاربر",lambda:account_dialog(panel),"Create account…"),
            ("5. User route permissions / دسترسی",self.account_permissions,"Select account & routes…"),
            ("6. Service groups / گروه‌های سرویس",self.groups,"Configure service groups…"),
        ):
            box=ttk.LabelFrame(self,text=title,padding=6)
            box.pack(fill="x",pady=3)
            labelvar=tk.StringVar(self)
            ttk.Label(box,textvariable=labelvar,wraplength=650).pack(side="left",fill="x",expand=True)
            ttk.Button(box,text=label,command=action).pack(side="right")
            self.rows.append(labelvar)
        intake=ttk.LabelFrame(self,text="Optional provider files / فایل اشتراک",padding=6)
        intake.pack(fill="x",pady=3)
        ttk.Button(intake,text="OpenVPN file preview…",command=lambda:self.open_provider("openvpn")).pack(side="left")
        ttk.Button(intake,text="Authorized subscription preview…",command=lambda:self.open_provider("subscription")).pack(side="left",padx=5)
        ttk.Button(intake,text="External route review…",command=self.review_routes).pack(side="left",padx=5)
        bar=ttk.Frame(self)
        bar.pack(fill="x",pady=8)
        ttk.Button(bar,text="Refresh configuration summary",command=self.refresh).pack(side="left")
        ttk.Button(bar,text="Local dashboard…",command=self.local_dashboard.show).pack(side="left",padx=5)
        ttk.Button(bar,text="Advanced routing",command=lambda:self.go("Routing")).pack(side="right")
        ttk.Button(bar,text="Overview / connection status",command=lambda:self.go("Overview")).pack(side="right",padx=5)
        self.refresh()

    def review_routes(self):
        from .gui_local_dashboard import show_route_review
        show_route_review(self.panel)

    def open_provider(self,kind):
        try:
            from . import gui_provider_intake
            (gui_provider_intake.show_openvpn if kind=="openvpn" else gui_provider_intake.show_subscription)(self.panel)
        except ImportError:
            messagebox.showinfo("Setup component unavailable","This preview installation lacks the provider intake helper.",parent=self)

    def go(self,title):
        for tab in self.panel.notebook.tabs():
            if self.panel.notebook.tab(tab,"text").strip()==title:
                self.panel.notebook.select(tab)
                return

    def refresh(self):
        try:
            config=self.panel.cfg()
            state=quick_setup.dashboard(config,getattr(self.panel,"live",{}))
            if self.local_dashboard.viewer.running:
                self.local_dashboard.update(state,config)
            text=(
                f"TLS: {state['tls']}; heartbeat: {state['heartbeat']}. Not a remote connection test.",
                f"{state['registered']} registered; {state['named_candidates']} eligible named providers. Provider health not tested.",
                {"disabled":"Disabled (ordinary resolver).","generic":"Generic Smart DNS configured; provider health not tested.",
                 "shecan":"Shecan configured by operator; provider health not tested.","invalid":"Invalid saved policy; repair explicitly."}[state["smart_dns"]],
                f"{state['accounts']} accounts, {state['enabled_accounts']} enabled. Login not tested.",
                f"{state['named_grants']} named route grants; defaults and legacy paths remain separate.",
                ("Invalid or incomplete service policy; review before use." if state["service_groups"] is None else
                 f"{state['service_groups']} groups and {state['service_accounts']} account policies. Optional, not a live routing test."),
            )
            for var,value in zip(self.rows,text):var.set(value)
        except (ValueError,TypeError,KeyError,OSError,SystemExit):
            if self.local_dashboard.viewer.running:
                self.local_dashboard.viewer.update({})
            for var in self.rows:var.set("Configuration unavailable; review Settings.")

    def account_permissions(self):
        options=sorted(u["name"] for u in self.panel.cfg().get("users",[]) if u.get("enabled",True) is True)
        if not options:
            messagebox.showinfo("Create account first","Create an enabled account before granting routes.",parent=self)
            return
        win=tk.Toplevel(self)
        win.title("Account permissions / دسترسی کاربر")
        win.transient(self.winfo_toplevel())
        value=tk.StringVar(win,options[0])
        ttk.Combobox(win,textvariable=value,values=options,state="readonly").pack(fill="x",padx=10,pady=10)
        def proceed():
            from .gui_route_access import show
            name=value.get()
            win.destroy()
            show(self.panel,name)
        ttk.Button(win,text="Review connections…",command=proceed).pack(pady=8)
        win.grab_set()

    def groups(self):
        from .gui_service_routing import edit_groups
        edit_groups(self.panel)


def account_dialog(panel):
    win=tk.Toplevel(panel)
    win.title("Create account / ساخت کاربر")
    win.transient(panel)
    frame=ttk.Frame(win,padding=14)
    frame.pack(fill="both",expand=True)
    before=panel.cfg()
    name,password,quota,days,devices=[tk.StringVar(win,v) for v in ("",secrets.token_urlsafe(18),"0","30","1")]
    after=None
    for title,var in (("Account name",name),("Generated password",password),("Traffic GB (0 = unlimited)",quota),
                      ("Validity days (0 = no expiry)",days),("Concurrent devices (0 = unlimited)",devices)):
        ttk.Label(frame,text=title).pack(anchor="w")
        ttk.Entry(frame,textvariable=var,show="•" if var==password else "",width=40).pack(fill="x",pady=(0,5))
    ttk.Button(frame,text="Generate new password",command=lambda:password.set(secrets.token_urlsafe(18))).pack(anchor="w")
    status=tk.StringVar(win,"Draft not saved; no login or service is started.")
    ttk.Label(frame,textvariable=status,wraplength=430).pack(anchor="w",pady=6)
    def draft():
        return quick_setup.first_user(before,name.get().strip(),password.get(),float(quota.get()),int(days.get()),int(devices.get()))
    def review(save):
        nonlocal after
        try:
            target=draft()
            summary=quick_setup.preview_account(target,name.get().strip())
            if not save:messagebox.showinfo("Review account",summary,parent=win);return
            if not messagebox.askyesno("Save this account?",summary,parent=win):return
            after=quick_setup.save_reviewed(panel.config_path,before,target)
            status.set("Saved. Undo is allowed only if the configuration is unchanged.")
            panel.refresh_users(keep_selection=True)
            panel.quick_start.refresh()
            save_button.configure(state="disabled")
        except (ValueError,KeyError,OSError,SystemExit) as exc:
            messagebox.showerror("Account not saved",str(exc),parent=win)
    def undo():
        nonlocal after
        if after is None:return
        if not messagebox.askyesno("Remove new account?","Undo only this reviewed save. A changed configuration is never overwritten.",parent=win):return
        try:
            quick_setup.save_reviewed(panel.config_path,after,before)
            after=None
            status.set("Restored initial configuration.")
            panel.refresh_users(keep_selection=True);panel.quick_start.refresh()
            save_button.configure(state="normal")
        except (ValueError,OSError,SystemExit) as exc:messagebox.showerror("Undo refused",str(exc),parent=win)
    def copy_password():
        if after is None:
            messagebox.showinfo("Save first","Save the reviewed account before copying its password.",parent=win);return
        committed=next(u for u in after["users"] if not any(v["name"]==u["name"] for v in before["users"]))
        panel.clipboard_clear();panel.clipboard_append(committed["password"])
        status.set("Saved account password copied. Keep it private.")
    bar=ttk.Frame(frame);bar.pack(fill="x")
    ttk.Button(bar,text="Review",command=lambda:review(False)).pack(side="left")
    save_button=ttk.Button(bar,text="Save…",command=lambda:review(True));save_button.pack(side="left")
    ttk.Button(bar,text="Undo",command=undo).pack(side="left")
    ttk.Button(bar,text="Close",command=win.destroy).pack(side="right")
    ttk.Button(frame,text="Copy saved password",command=copy_password).pack(anchor="w",pady=5)
    win.grab_set()


def register_service(panel):
    win=tk.Toplevel(panel);win.title("Existing local exit route / مسیر محلی")
    win.transient(panel)
    frame=ttk.Frame(win,padding=12);frame.pack(fill="both",expand=True)
    ttk.Label(frame,text="Register a previously running authorized service. This does not install, start or test a tunnel.",
              wraplength=430).pack(anchor="w",pady=5)
    before=panel.cfg()
    name,kind,port=tk.StringVar(win),tk.StringVar(win,"tor"),tk.StringVar(win)
    isolated=tk.BooleanVar(win,False)
    for title,widget in (("Route ID",ttk.Entry(frame,textvariable=name)),
                         ("Local provider",ttk.Combobox(frame,textvariable=kind,state="readonly",values=("tor","openvpn-sidecar","socks5"))),
                         ("Existing loopback SOCKS5 port",ttk.Entry(frame,textvariable=port))):
        ttk.Label(frame,text=title).pack(anchor="w");widget.pack(fill="x",pady=(0,5))
    ttk.Checkbutton(frame,variable=isolated,text="OpenVPN is a separately isolated fail-closed sidecar").pack(anchor="w")
    def review(save):
        try:
            target=route_access.register(before,name.get(),kind.get(),int(port.get()),isolated.get())
            summary=f"Register {name.get()} ({kind.get()}) as an existing local service.\nNo account access granted. Health not tested."
            if not save:messagebox.showinfo("Review only",summary,parent=win);return
            if messagebox.askyesno("Save registration?",summary,parent=win):
                quick_setup.save_reviewed(panel.config_path,before,target)
                panel.quick_start.refresh();win.destroy()
        except (ValueError,OSError,SystemExit) as exc:messagebox.showerror("Not registered",str(exc),parent=win)
    ttk.Button(frame,text="Review",command=lambda:review(False)).pack(side="left")
    ttk.Button(frame,text="Register…",command=lambda:review(True)).pack(side="left")
    ttk.Button(frame,text="Cancel",command=win.destroy).pack(side="right")
    win.grab_set()
