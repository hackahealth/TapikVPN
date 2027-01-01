"""Focused real CustomTkinter smoke for the direct local app dialog.

Loads actual production Windows GUI action bodies, not a parallel UI mock.
The listener backend alone is synthetic; no sockets, PowerShell, OS settings,
credentials persistence, or upstream requests are used. On Windows and when
TAPIK_REQUIRE_GUI_TESTS=1 this is a mandatory display/dependency gate.
"""
import ast
import asyncio
import os
from pathlib import Path
import queue
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

from tapik_bridge.windows_direct_smartdns import DIRECT_PROFILE, profile_settings
from tapik_bridge.windows_direct_proxy_session import (
    DIRECT_PROXY_PROFILE, DIRECT_PROFILE_TYPES, is_direct_profile, proxy_profile_config)
from tapik_bridge.direct_smartdns_proxy import LocalProxyEndpoint

SOURCE = Path(__file__).resolve().parents[1] / "vpn_client.py"
REQUIRED = os.name == "nt" or os.environ.get("TAPIK_REQUIRE_GUI_TESTS") == "1"

def profile():
    return {"name":"fixture", "protocol":DIRECT_PROXY_PROFILE, "direct_smart_dns_provider":"fixture",
            "direct_smart_dns":profile_settings(["example.org"],["8.8.8.8"],"tcp",True,True)}


class SyntheticSession:
    def __init__(self,profile,*,app_idle,os_clear,confirmed_this_attempt):
        self.app_idle=app_idle
        self.os_clear=os_clear
        self.confirmed=confirmed_this_attempt
        self.endpoint=LocalProxyEndpoint("127.0.0.1",32123,"fixture-user","fixture-password")
        self.cancelled=threading.Event()
        self.draining=threading.Event()
        self.allow_finish=threading.Event()
        self.finished=threading.Event()
        self.live=False

    def cancel(self):
        self.cancelled.set()

    def endpoint_active(self,endpoint):
        return self.live and endpoint is self.endpoint and self.app_idle() and not self.cancelled.is_set()

    async def run(self,ready):
        if not self.confirmed or not self.app_idle() or self.os_clear() is not True:
            raise ValueError("fixture refused")
        self.live=True
        ready(self.endpoint)
        try:
            while self.app_idle() and not self.cancelled.is_set():
                await asyncio.sleep(.005)
        finally:
            self.live=False
            self.draining.set()
            while not self.allow_finish.is_set():
                await asyncio.sleep(.005)
            self.finished.set()


class RealDirectDialog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import tkinter as tk
            import customtkinter as ctk
            probe=ctk.CTk()
            probe.withdraw()
            probe.update()
            probe.destroy()
        except Exception as error:
            # Missing GUI dependency or display may skip only on non-required local hosts.
            # On a configured display test, unexpected startup failure is also a hard failure.
            if REQUIRED:
                raise AssertionError("Required Windows/CustomTkinter display smoke unavailable") from error
            raise unittest.SkipTest(f"Optional local GUI display/dependency unavailable: {type(error).__name__}")
        cls.ctk=ctk
        cls.tk=tk

    def setUp(self):
        ctk=self.ctk
        source=ast.parse(SOURCE.read_text(encoding="utf-8"))
        node=next(n for n in source.body if isinstance(n,ast.ClassDef) and n.name=="VPNClientApp")
        methods={"_direct_test_idle","_direct_profile_current","_cancel_direct_operation",
                 "open_direct_smart_dns_proxy","_direct_proxy_ready","_finish_direct_proxy",
                 "toggle_connection","on_closing","quit_app","_restore_network"}
        selected=[n for n in node.body if isinstance(n,ast.FunctionDef) and n.name in methods]
        self.assertEqual({n.name for n in selected},methods)
        self.msg=Mock()
        self.sessions=[]
        def factory(*a,**k):
            s=SyntheticSession(*a,**k)
            self.sessions.append(s)
            return s
        self.ns={"ctk":ctk,"os":os,"threading":threading,"time":time,
                 "DIRECT_PROXY_PROFILE":DIRECT_PROXY_PROFILE,"DIRECT_SMART_DNS_PROFILE":DIRECT_PROFILE,
                 "DIRECT_PROFILE_TYPES":DIRECT_PROFILE_TYPES,"is_direct_profile":is_direct_profile,
                 "proxy_profile_config":proxy_profile_config,"WindowsDirectProxySession":factory,
                 "messagebox":self.msg,
                 "_PROXY_STATE":types.SimpleNamespace(saved=None,error=None,path="fixture-absent.proxy")}
        exec(compile(ast.Module(body=selected,type_ignores=[]),str(SOURCE),"exec"),self.ns)
        class Fixture(ctk.CTk):
            def __init__(self):
                super().__init__()
                self.withdraw()
                self._ui_queue=queue.Queue()
                self.selected_profile_idx=0
                self.profiles=[profile()]
                self.is_connected=self.is_connecting=self.is_disconnecting=self.quitting=False
                self.direct_smart_dns_running=self.direct_smart_dns_cancelled=False
                self.direct_proxy_session=self.direct_proxy_worker=self.direct_proxy_window=None
                self.connection_worker=None
                self.settings={}
                self.ks_manager=types.SimpleNamespace(active=False,policy=types.SimpleNamespace(
                    saved=None,error=None,path="fixture-absent.ks"),disable=Mock())
                self.leak_manager=types.SimpleNamespace(active=False,recovery_path="fixture-absent.leak",
                                                       disable_protection=Mock())
                self._restore_lock=threading.RLock()
                self.watchdog_stop=threading.Event()
                self.traffic_stop=threading.Event()
                self.has_tray=False
                self.tray=Mock()
                self.active_process=None
                self.active_proxy_mode=None
                self.bridge_client=None
                self.log=Mock()
                self.clipboard_append=Mock()
                self.clipboard_clear=Mock()
                self.lbl_status=ctk.CTkLabel(self,text="IDLE")
                self.lbl_status.pack()
                self.lbl_connection_hint=ctk.CTkLabel(self,text="Ready")
                self.lbl_connection_hint.pack()
                self.lbl_ip=ctk.CTkLabel(self,text="Not checked")
                self.lbl_ip.pack()
                self.btn_connect=ctk.CTkButton(self,text="Start",command=self.toggle_connection)
                self.btn_connect.pack()
                self.open_direct_smart_dns_test=Mock()
                self.connect_vpn=Mock()
                self._restore_network_locked=Mock(side_effect=AssertionError("OS restore must not execute"))
            def after(self,ms,callback=None,*args):
                if threading.current_thread() is not threading.main_thread():
                    self._ui_queue.put((ms,callback,args))
                    return None
                return super().after(ms,callback,*args)
            def pump(self):
                while True:
                    try:
                        ms,cb,args=self._ui_queue.get_nowait()
                    except queue.Empty:
                        break
                    if cb is not None:
                        super().after(ms,cb,*args)
                self.update()
        for name in methods:
            setattr(Fixture,name,self.ns[name])
        self.ns["VPNClientApp"]=Fixture
        self.root=Fixture()
        self.root.protocol("WM_DELETE_WINDOW",self.root.on_closing)
        self.addCleanup(self.cleanup)
        self.os_guard=patch("tapik_bridge.windows_direct_smartdns.windows_network_clear",return_value=True)
        self.os_guard.start()
        self.addCleanup(self.os_guard.stop)
        # Explicitly fake local fixture paths rather than read/change actual recovery markers.
        original_exists=os.path.exists
        self.markers=patch("os.path.exists",side_effect=lambda path:False if str(path).startswith("fixture-absent.") else original_exists(path))
        self.markers.start()
        self.addCleanup(self.markers.stop)

    def cleanup(self):
        for session in self.sessions:
            session.cancel()
            session.allow_finish.set()
        worker=getattr(self.root,"direct_proxy_worker",None)
        if worker is not None:
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(),"synthetic listener worker did not drain")
        try:
            self.root.destroy()
        except self.tk.TclError:
            pass

    def wait(self,predicate,timeout=3):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            try:
                self.root.pump()
            except self.tk.TclError:
                if predicate():
                    return
                raise
            if predicate():
                return
            time.sleep(.01)
        self.fail("Focused GUI action did not reach expected state")

    def widgets(self,w):
        return [child for c in w.winfo_children() for child in [c,*self.widgets(c)]]

    def button(self,w,label):
        return next(c for c in self.widgets(w) if isinstance(c,self.ctk.CTkButton) and c.cget("text")==label)

    def texts(self,w):
        return [c.cget("text") for c in self.widgets(w)
                if isinstance(c,(self.ctk.CTkLabel,self.ctk.CTkButton))]

    def start(self):
        self.msg.askyesno.return_value=True
        self.root.btn_connect.invoke()
        self.wait(lambda:self.root.direct_proxy_window is not None)
        return self.sessions[-1],self.root.direct_proxy_window

    def test_real_buttons_consent_stale_reveal_stop(self):
        root=self.root
        self.msg.askyesno.return_value=False
        root.btn_connect.invoke()
        self.assertEqual(self.sessions,[])
        self.assertFalse(root.direct_smart_dns_running)
        def stale(*args,**kwargs):
            root.profiles[0]["name"]="changed during confirmation"
            return True
        self.msg.askyesno.side_effect=stale
        root.btn_connect.invoke()
        self.assertEqual(self.sessions,[])
        self.assertFalse(root.direct_smart_dns_running)
        root.profiles=[profile()]
        self.msg.askyesno.side_effect=None
        session,window=self.start()
        self.assertIn("LOCAL SOCKS ACTIVE",root.lbl_status.cget("text"))
        self.assertNotIn("fixture-password"," ".join(self.texts(window)))
        self.assertNotIn("fixture-user"," ".join(self.texts(window)))
        self.button(window,"Show temporary credentials").invoke()
        self.assertIn("fixture-password"," ".join(self.texts(window)))
        self.assertNotIn("fixture-password",str(root.log.mock_calls))
        root.clipboard_append.assert_not_called()
        root.clipboard_clear.assert_not_called()
        self.assertFalse(root._restore_network())
        root._restore_network_locked.assert_not_called()
        self.button(window,"Stop local SOCKS").invoke()
        self.wait(session.draining.is_set)
        self.assertTrue(root.direct_smart_dns_running,"reservation released before drain")
        self.assertFalse(session.endpoint_active(session.endpoint))
        session.allow_finish.set()
        self.wait(lambda:not root.direct_smart_dns_running)
        self.assertTrue(session.finished.is_set())
        self.assertIsNone(root.direct_proxy_window)
        self.assertIsNone(root.direct_proxy_session)
        root._direct_proxy_ready(session,session.endpoint)
        self.assertIsNone(root.direct_proxy_window,"stale readiness recreated local credentials")
        root.connect_vpn.assert_not_called()
        root.open_direct_smart_dns_test.assert_not_called()

    def test_real_popup_close_and_window_exit_drain(self):
        root=self.root
        first,window=self.start()
        window.tk.call(window.protocol("WM_DELETE_WINDOW"))
        self.wait(first.draining.is_set)
        self.assertTrue(root.direct_smart_dns_running)
        first.allow_finish.set()
        self.wait(lambda:not root.direct_smart_dns_running)
        self.wait(lambda:not root.direct_proxy_worker.is_alive())
        second,window=self.start()
        # The window's actual WM_DELETE_WINDOW callback must cancel and wait, not run restore.
        root.tk.call(root.protocol("WM_DELETE_WINDOW"))
        self.wait(second.draining.is_set)
        self.assertTrue(root.quitting)
        self.assertTrue(root.direct_smart_dns_running)
        root._restore_network_locked.assert_not_called()
        second.allow_finish.set()
        self.wait(lambda:not root.direct_smart_dns_running)
        self.assertTrue(second.finished.is_set())
        root._restore_network_locked.assert_not_called()
        # A scheduled quit callback will now destroy the window (no fallback or network restoration).
        deadline=time.monotonic()+2
        while time.monotonic()<deadline:
            try:
                root.pump()
                if not root.winfo_exists():
                    break
            except self.tk.TclError:
                break
            time.sleep(.01)
        else:
            self.fail("Direct session drained but GUI quit did not complete")

if __name__=="__main__":
    unittest.main()
