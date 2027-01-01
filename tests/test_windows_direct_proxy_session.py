"""Windows local direct app proxy lifecycle and actual GUI guard tests."""
import asyncio
import json
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

from tapik_bridge.direct_smartdns import DirectSmartDnsDenied
from tapik_bridge.windows_direct_smartdns import DIRECT_PROFILE, profile_settings
from tapik_bridge.windows_direct_proxy_session import (
    DIRECT_PROXY_PROFILE, WindowsDirectProxySession, is_direct_profile, proxy_profile_config)
from tapik_bridge import windows_direct_proxy_session as module


def profile():
    return {"name":"fixture","protocol":DIRECT_PROXY_PROFILE,"direct_smart_dns_provider":"Shecan",
            "direct_smart_dns":profile_settings(["example.org"],["8.8.8.8"],"tcp",True,True)}

class Lifecycle(unittest.IsolatedAsyncioTestCase):
    def test_distinct_saved_profile_and_legacy_head(self):
        p=json.loads(json.dumps(profile()))
        self.assertTrue(is_direct_profile(p))
        self.assertTrue(proxy_profile_config(p).enabled)
        p["protocol"]=DIRECT_PROFILE
        self.assertTrue(is_direct_profile(p))
        with self.assertRaises(DirectSmartDnsDenied):
            proxy_profile_config(p)

    async def test_consent_and_os_unknown_never_open(self):
        for app,os_clear,confirmed in ((False,True,True),(True,False,True),(True,None,True),
                                      (True,True,False),(True,True,1)):
            s=WindowsDirectProxySession(profile(),app_idle=lambda:app,os_clear=lambda:os_clear,
                                        confirmed_this_attempt=confirmed)
            with patch.object(module,"DirectSmartDNSProxy") as proxy, self.assertRaises(DirectSmartDnsDenied):
                await s.run(Mock())
            proxy.assert_not_called()

    async def test_actual_listener_ready_cancel_and_drain(self):
        s=WindowsDirectProxySession(profile(),app_idle=lambda:True,os_clear=lambda:True,confirmed_this_attempt=True)
        ready=asyncio.get_running_loop().create_future()
        task=asyncio.create_task(s.run(ready.set_result))
        endpoint=await asyncio.wait_for(ready,2)
        self.assertTrue(s.endpoint_active(endpoint))
        r,w=await asyncio.open_connection(endpoint.host,endpoint.port)
        w.write(b"\x05\x01\x02")
        await w.drain()
        self.assertEqual(await asyncio.wait_for(r.readexactly(2),2),b"\x05\x02")
        s.cancel()
        self.assertFalse(s.endpoint_active(endpoint))
        await asyncio.wait_for(task,2)
        self.assertEqual(await asyncio.wait_for(r.read(),2),b"")
        w.close()
        await w.wait_closed()
        with self.assertRaises(OSError):
            await asyncio.open_connection(endpoint.host,endpoint.port)
        with self.assertRaises(DirectSmartDnsDenied):
            await s.run(Mock())

    async def test_observed_os_state_change_closes_active_listener(self):
        values=iter([True,False])
        s=WindowsDirectProxySession(profile(),app_idle=lambda:True,os_clear=lambda:next(values),
                                    confirmed_this_attempt=True)
        with patch.object(module,"_OS_REFRESH",.01):
            ready=asyncio.get_running_loop().create_future()
            task=asyncio.create_task(s.run(ready.set_result))
            e=await asyncio.wait_for(ready,2)
            await asyncio.wait_for(task,2)
        self.assertFalse(s.endpoint_active(e))
        with self.assertRaises(OSError):
            await asyncio.open_connection(e.host,e.port)

    async def test_live_owner_or_stale_snapshot_fails_closed(self):
        allowed=True
        s=WindowsDirectProxySession(profile(),app_idle=lambda:allowed,os_clear=lambda:True,confirmed_this_attempt=True)
        ready=asyncio.get_running_loop().create_future()
        task=asyncio.create_task(s.run(ready.set_result))
        endpoint=await asyncio.wait_for(ready,2)
        s._os_at=time.monotonic()-20
        self.assertFalse(s.endpoint_active(endpoint))
        allowed=False
        await asyncio.wait_for(task,2)
        self.assertFalse(s.endpoint_active(endpoint))

    async def test_state_revoked_during_initial_snapshot(self):
        # Authoritative app state may change while the read-only OS command runs.
        allowed=True
        def clear():
            nonlocal allowed
            allowed=False
            return True
        s=WindowsDirectProxySession(profile(),app_idle=lambda:allowed,os_clear=clear,confirmed_this_attempt=True)
        with patch.object(module,"DirectSmartDNSProxy") as maker, self.assertRaises(DirectSmartDnsDenied):
            await s.run(Mock())
        maker.assert_not_called()

class ActualGui(unittest.TestCase):
    def setUp(self):
        from test_regressions import app,ns
        self.ns=ns
        self.obj=app()
        o=self.obj
        o.selected_profile_idx=0
        o.profiles=[profile()]
        o.is_connected=o.is_connecting=o.is_disconnecting=o.quitting=False
        o.direct_smart_dns_running=o.direct_smart_dns_cancelled=False
        o.direct_proxy_session=o.direct_proxy_worker=o.direct_proxy_window=None
        o.connection_worker=None
        o.lbl_status=o.lbl_ip=o.lbl_connection_hint=o.btn_connect=Mock()
        o.after=Mock()
        o._direct_test_idle=Mock(return_value=True)

    def test_toggle_dispatches_proxy_not_head_or_vpn(self):
        o=self.obj
        o.open_direct_smart_dns_proxy=Mock()
        o.open_direct_smart_dns_test=Mock()
        o.connect_vpn=Mock()
        o.toggle_connection()
        o.open_direct_smart_dns_proxy.assert_called_once_with(o.profiles[0])
        o.open_direct_smart_dns_test.assert_not_called()
        o.connect_vpn.assert_not_called()
        o._connect_vpn(o.profiles[0])
        # Call the real method despite the earlier mock assignment.
        type(o).connect_vpn(o,o.profiles[0])

    def test_stale_consent_never_reserves_or_starts(self):
        o=self.obj
        def change(*a,**kw):
            o.profiles[0]["name"]="changed"
            return True
        msg=Mock()
        msg.askyesno.side_effect=change
        with patch.dict(self.ns,messagebox=msg),patch.object(threading,"Thread") as thread:
            o.open_direct_smart_dns_proxy(profile())
        thread.assert_not_called()
        self.assertFalse(o.direct_smart_dns_running)
        self.assertIsNone(o.direct_proxy_session)

    def test_no_consent_no_worker(self):
        o=self.obj
        msg=Mock()
        msg.askyesno.return_value=False
        with patch.dict(self.ns,messagebox=msg),patch.object(threading,"Thread") as thread:
            o.open_direct_smart_dns_proxy(profile())
        thread.assert_not_called()
        self.assertFalse(o.direct_smart_dns_running)

    def test_reservation_stale_callback_cancel_and_guard(self):
        o=self.obj
        msg=Mock()
        msg.askyesno.return_value=True
        with patch.dict(self.ns,messagebox=msg),patch.object(threading,"Thread") as thread:
            o.open_direct_smart_dns_proxy(profile())
            thread.return_value.start.assert_called_once()
        s=o.direct_proxy_session
        self.assertTrue(o.direct_smart_dns_running)
        self.assertTrue(s._app_ok())
        o.toggle_connection()  # manually stop, not ordinary VPN cancel
        self.assertTrue(o.direct_smart_dns_running)  # stays reserved until actual worker returns
        self.assertFalse(s._app_ok())
        self.assertFalse(o._restore_network())
        o._direct_proxy_ready(s,object())  # stale callback must not construct/reveal credential UI
        o._finish_direct_proxy(s,False)
        self.assertFalse(o.direct_smart_dns_running)
        self.assertIsNone(o.direct_proxy_session)

    def test_real_state_checks_ongoing_activity(self):
        o=self.obj
        o.ks_manager=types.SimpleNamespace(active=False,policy=types.SimpleNamespace(saved=None,error=None,path="ks"))
        o.leak_manager=types.SimpleNamespace(active=False,recovery_path="leak")
        p=types.SimpleNamespace(saved=None,error=None,path="proxy")
        with patch.dict(self.ns,_PROXY_STATE=p),patch("os.path.exists",return_value=False):
            self.assertTrue(type(o)._direct_test_idle(o))
            for field in ("_update_busy","_bridge_update_busy","_public_ip_busy","fakeip_used","target_diagnostics_running"):
                setattr(o,field,True)
                self.assertFalse(type(o)._direct_test_idle(o))
                setattr(o,field,False)
            o.direct_smart_dns_running=True
            self.assertTrue(type(o)._direct_test_idle(o,reserved=True))
            o.direct_smart_dns_cancelled=True
            self.assertFalse(type(o)._direct_test_idle(o,reserved=True))

if __name__=="__main__":
    unittest.main()
