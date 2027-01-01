"""Private Tk dialog for a separately owned local SOCKS runtime app proxy."""
import queue
import threading

from .linux_gui_control import GuiError

def parse_port(value):
    if not isinstance(value,str) or not value.isascii() or not value.isdecimal() or len(value)>5:
        raise GuiError("Enter the running local SOCKS port (1–65535).")
    port=int(value)
    if not 1<=port<=65535:
        raise GuiError("Enter the running local SOCKS port (1–65535).")
    return port


def open_runtime_dialog(parent,commands):
    import tkinter as tk
    from tkinter import ttk,messagebox
    win=tk.Toplevel(parent)
    win.title("Local SOCKS runtime — application-only, not VPN")
    win.transient(parent)
    frame=ttk.Frame(win,padding=14)
    frame.pack(fill="both",expand=True)
    ttk.Label(frame,text="Use an already-running, trusted SOCKS5 runtime on literal 127.0.0.1. "
        "This will not start or configure PattN/PattNG, Xray, sing-box or a provider. The runtime controls remote DNS and traffic. "
        "Only apps explicitly set to use the new local endpoint are affected; existing Bridge/system routing stays unchanged. "
        "TCP CONNECT only; no TUN, UDP or direct fallback.",wraplength=565).pack(anchor="w",pady=(0,10))
    port=tk.StringVar(master=win,value="10808")
    address=tk.StringVar(master=win,value="Not started")
    username=tk.StringVar(master=win)
    password=tk.StringVar(master=win)
    status=tk.StringVar(master=win,value="Inactive — no listener")
    reveal=tk.BooleanVar(master=win,value=False)
    form=ttk.Frame(frame); form.pack(fill="x")
    ttk.Label(form,text="Runtime address:").grid(row=0,column=0,sticky="w")
    ttk.Label(form,text="127.0.0.1 :").grid(row=0,column=1,sticky="w")
    portentry=ttk.Entry(form,textvariable=port,width=10); portentry.grid(row=0,column=2,sticky="w")
    for idx,(caption,var) in enumerate((("Local app SOCKS5 endpoint",address),("Temporary username",username),("Temporary password",password)),1):
        ttk.Label(form,text=caption).grid(row=idx,column=0,sticky="w",pady=4)
        ent=ttk.Entry(form,textvariable=var,state="readonly",width=49,show="*" if idx==3 else "")
        ent.grid(row=idx,column=1,columnspan=2,sticky="ew")
        if idx==3: pwentry=ent
    ttk.Checkbutton(frame,text="Reveal temporary password (private screen only)",variable=reveal,
        command=lambda:pwentry.configure(show="" if reveal.get() else "*")).pack(anchor="w")
    ttk.Label(frame,textvariable=status,wraplength=565).pack(anchor="w",pady=8)
    bar=ttk.Frame(frame);bar.pack(fill="x")
    output=queue.Queue()
    busy=False
    closing=False

    def clear_fields():
        address.set("Not started"); username.set(""); password.set(""); reveal.set(False)
        pwentry.configure(show="*")

    def display(endpoint):
        clear_fields()
        if endpoint is not None:
            address.set(f"{endpoint.host}:{endpoint.port}")
            username.set(endpoint.username); password.set(endpoint.password)
            status.set("Local app SOCKS5 active — TCP only; runtime health beyond SOCKS negotiation not tested.")
        else:
            status.set("Inactive — no listener")

    def controls():
        active=commands.local_runtime_endpoint() is not None
        start.configure(state="disabled" if busy or active or closing else "normal")
        stop.configure(state="disabled" if busy or not active else "normal")
        portentry.configure(state="disabled" if busy or active else "normal")

    def work(action,fn):
        nonlocal busy
        busy=True
        controls()
        def worker():
            try: output.put((action,True,fn()))
            except GuiError as error: output.put((action,False,str(error)))
            except Exception:
                output.put((action,False,"Local runtime operation failed. No direct fallback."))
        threading.Thread(target=worker,name="tapik-runtime-dialog",daemon=True).start()

    def begin():
        if busy or closing: return
        try: target=parse_port(port.get())
        except GuiError as error:
            status.set(str(error)); return
        consent=messagebox.askyesno("Trust this local runtime?",
            f"Use the independently managed local SOCKS5 runtime at 127.0.0.1:{target}? "
            "It can see application traffic and controls destination DNS. The new local proxy uses temporary credentials. "
            "No host network changes or direct fallback. Do not proceed unless you trust this runtime.",parent=win)
        if not consent: return
        clear_fields(); status.set("Checking local SOCKS5 method agreement…")
        work("start",lambda:commands.start_local_runtime(target,confirmed=True))

    def end():
        if busy: return
        clear_fields(); status.set("Stopping owned application connections…")
        work("stop",commands.stop_local_runtime)

    def close():
        nonlocal closing
        closing=True
        clear_fields(); controls()
        if busy:
            status.set("Closing after current local operation…")
        else:
            end()

    def poll():
        nonlocal busy
        try: action,ok,value=output.get_nowait()
        except queue.Empty: pass
        else:
            busy=False
            if closing:
                # Never expose credentials when the dialog was closed mid-start.
                if action=="start" and commands.local_runtime_endpoint() is not None:
                    end()
                elif action=="stop" and not ok:
                    closing=False
                    status.set(str(value))
                    controls()
                else:
                    win.destroy(); return
            elif ok and action=="start":
                current=commands.local_runtime_endpoint()
                display(value if current is value else None)
            elif ok:
                display(None); status.set(str(value))
            else:
                clear_fields(); status.set(str(value))
            controls()
        if win.winfo_exists(): win.after(75,poll)

    start=ttk.Button(bar,text="Start local runtime app proxy",command=begin);start.pack(side="left")
    stop=ttk.Button(bar,text="Stop local runtime app proxy",command=end);stop.pack(side="left",padx=5)
    ttk.Button(bar,text="Close",command=close).pack(side="right")
    win.protocol("WM_DELETE_WINDOW",close)
    display(commands.local_runtime_endpoint()); controls()
    win.after(75,poll)
    return win
