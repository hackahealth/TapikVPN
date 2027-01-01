"""Explicit, session-only viewer controls, separated from provider/Bridge operations."""
import tkinter as tk
from tkinter import messagebox, ttk
import webbrowser
from .local_dashboard import LocalDashboard, route_summary
from .local_status_dashboard import DashboardError


class DashboardControls:
    def __init__(self,panel):
        self.panel=panel
        self.viewer=None
        self.dialog=None
        self._refresh=None
    def stop(self):
        if self.viewer is not None:self.viewer.stop()
        if self.dialog is not None and self.dialog.winfo_exists() and self._refresh is not None:
            self._refresh()
    def show(self):
        if self.dialog is not None and self.dialog.winfo_exists():
            self.dialog.lift();return
        win=tk.Toplevel(self.panel)
        self.dialog=win
        win.title("Local read-only dashboard / داشبورد محلی")
        win.transient(self.panel.winfo_toplevel())
        frame=ttk.Frame(win,padding=12);frame.pack(fill="both",expand=True)
        status=tk.StringVar(win)
        ttk.Label(frame,text="Temporary authenticated status viewer on 127.0.0.1 only. No public port, provider test, account data, or configuration changes.",
                  wraplength=520).pack(anchor="w",pady=4)
        ttk.Label(frame,textvariable=status,wraplength=520).pack(anchor="w",pady=6)
        ttk.Label(frame,text="Browser username: local; copy the temporary session password separately. It is not a Bridge account.").pack(anchor="w",pady=6)
        buttons=ttk.Frame(frame);buttons.pack(fill="x")
        def refresh():
            running=self.viewer is not None and self.viewer.running
            status.set("Local viewer URL: "+self.viewer.url if running else "Stopped. No dashboard port is open.")
            for w in (copy,open_page,stop):
                w.configure(state="normal" if running else "disabled")
            start.configure(state="disabled" if running else "normal")
        def activate():
            if not messagebox.askyesno("Start temporary dashboard?","Start an authenticated read-only web viewer on loopback? No Bridge/provider process or external network changes.",parent=win):return
            try:
                self.viewer=LocalDashboard(self.panel.config_path,data_dir=self.panel.data_dir())
                self.viewer.start()
                refresh()
            except (OSError,DashboardError,ValueError,TypeError):
                messagebox.showerror("Viewer not started","Could not read a valid local snapshot or bind a loopback port.",parent=win)
        def deactivate():
            self.stop()
            refresh()
        def copy_secret():
            if self.viewer is None or self.viewer.password is None:return
            self.panel.clipboard_clear();self.panel.clipboard_append(self.viewer.password)
            status.set("Temporary password copied. Clear your clipboard after sign-in. Stop to invalidate it.")
        def browse():
            if self.viewer is not None and self.viewer.url:
                # No credentials are embedded in the URL or browser history.
                webbrowser.open(self.viewer.url,new=2)
        def close():
            self.stop()
            self.dialog=None
            self._refresh=None
            win.destroy()
        start=ttk.Button(buttons,text="Start local viewer…",command=activate)
        stop=ttk.Button(buttons,text="Stop",command=deactivate)
        copy=ttk.Button(buttons,text="Copy temporary password",command=copy_secret)
        open_page=ttk.Button(buttons,text="Open local browser",command=browse)
        for w in (start,stop,copy,open_page):w.pack(side="left",padx=3)
        ttk.Button(frame,text="Close & stop",command=close).pack(anchor="e",pady=8)
        win.protocol("WM_DELETE_WINDOW",close)
        self._refresh=refresh
        refresh()


def show_route_review(panel):
    win=tk.Toplevel(panel);win.title("External routes / مسیرهای بیرونی")
    win.transient(panel)
    frame=ttk.Frame(win,padding=12);frame.pack(fill="both",expand=True)
    ttk.Label(frame,text="Status of existing registered loopback providers. Counts are configuration evidence, not a live health test. New grants are made separately.",
              wraplength=560).pack(anchor="w",pady=4)
    table=ttk.Treeview(frame,columns=("registered","eligible","approved","grant_links"),height=4)
    table.heading("#0",text="Type");table.column("#0",width=125)
    for key,label in (("registered","Registered"),("eligible","Eligible"),("approved","Approved"),("grant_links","Grant links")):
        table.heading(key,text=label);table.column(key,width=90,anchor="center")
    table.pack(fill="both",expand=True)
    def refresh():
        try:rows=route_summary(panel.cfg())
        except (ValueError,TypeError,KeyError,OSError,SystemExit):
            messagebox.showerror("Configuration unavailable","Review saved route configuration.",parent=win);return
        table.delete(*table.get_children())
        for key,state in rows.items():table.insert("","end",text=key,values=tuple(state[k] for k in ("registered","eligible","approved","grant_links")))
    def register():
        from .gui_quick_setup import register_service
        win.destroy();register_service(panel)
    ttk.Button(frame,text="Register an existing local sidecar…",command=register).pack(side="left",pady=6)
    ttk.Button(frame,text="Refresh summary",command=refresh).pack(side="left",padx=4)
    ttk.Button(frame,text="Close",command=win.destroy).pack(side="right")
    refresh()
    win.grab_set()
