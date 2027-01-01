"""Real loopback SOCKS fixture for the Windows app-only runtime reservation."""
import asyncio
import unittest
from unittest.mock import patch
from tapik_bridge.windows_runtime_session import (
    RUNTIME_PROFILE, WindowsRuntimeSession, runtime_profile, runtime_port)
from tapik_bridge.windows_direct_proxy_session import (
    DIRECT_PROFILE_TYPES, is_direct_profile)
from tapik_bridge.local_runtime_proxy import RuntimeProxyError
from tapik_bridge.protocol import encode_address, read_socks_address

class ProfileTest(unittest.TestCase):
    def test_profile_saves_only_port(self):
        p = runtime_profile("Approved local runtime", "1080")
        self.assertEqual(p, {"name":"Approved local runtime", "protocol":RUNTIME_PROFILE, "runtime_port":1080})
        self.assertTrue(is_direct_profile(p))
        self.assertNotIn(RUNTIME_PROFILE, DIRECT_PROFILE_TYPES)
        self.assertFalse(is_direct_profile({"protocol":"Tapik Bridge"}))
        for bad in [True, -1, "", "0", "99999", "127.0.0.1:1080", "١٠٨٠"]:
            with self.assertRaises(RuntimeProxyError):
                runtime_profile("test",bad)
        with self.assertRaises(RuntimeProxyError):
            runtime_port(dict(p,host="remote.example"))

class SessionTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.methods = []
        self.requests = []
        self.clients = []
        self.ready = asyncio.Queue()
        self.idle = True
        self.session = None
        self.worker = None
        self.runtime = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.profile = runtime_profile("Local fixture", str(self.runtime.sockets[0].getsockname()[1]))

    async def asyncTearDown(self):
        if self.session:
            self.session.cancel()
        if self.worker:
            await asyncio.wait_for(self.worker,2)
        for writer in self.clients:
            writer.close()
        self.runtime.close()
        await self.runtime.wait_closed()

    async def handle(self, r, w):
        try:
            self.methods.append(await r.readexactly(3))
            w.write(b"\x05\x00"); await w.drain()
            if await r.readexactly(3) != b"\x05\x01\x00":
                return
            self.requests.append(await read_socks_address(r))
            w.write(b"\x05\x00\x00"+encode_address("0.0.0.0",0)); await w.drain()
            while data := await r.read(4096):
                w.write(data); await w.drain()
        except (OSError,asyncio.IncompleteReadError):
            pass
        finally:
            w.close()

    async def start(self):
        self.session = WindowsRuntimeSession(self.profile, app_idle=lambda:self.idle,
                                             confirmed_this_attempt=True)
        self.worker = asyncio.create_task(self.session.run(self.ready.put_nowait))
        return await asyncio.wait_for(self.ready.get(),2)

    async def test_real_listener_tcp_and_drain(self):
        ep = await self.start()
        self.assertTrue(self.session.endpoint_active(ep))
        self.assertEqual(self.requests, [])
        self.assertNotEqual(ep.port,self.profile["runtime_port"])
        self.assertEqual(ep.host,"127.0.0.1")
        self.assertNotIn(ep.password,repr(ep))
        r,w = await asyncio.open_connection(ep.host,ep.port)
        self.clients.append(w)
        w.write(b"\x05\x01\x02"); await w.drain()
        self.assertEqual(await r.readexactly(2),b"\x05\x02")
        u,p=ep.username.encode(),ep.password.encode()
        w.write(bytes([1,len(u)])+u+bytes([len(p)])+p); await w.drain()
        self.assertEqual(await r.readexactly(2),b"\x01\x00")
        w.write(b"\x05\x01\x00"+encode_address("fixture.example.com",443)); await w.drain()
        self.assertEqual((await r.readexactly(10))[1],0)
        w.write(b"fixture");await w.drain()
        self.assertEqual(await r.readexactly(7),b"fixture")
        self.assertEqual(self.requests,[("fixture.example.com",443)])
        self.session.cancel()
        self.assertFalse(self.session.endpoint_active(ep))
        await asyncio.wait_for(self.worker,2)
        self.assertEqual(await asyncio.wait_for(r.read(1),2),b"")
        with self.assertRaises(OSError):
            await asyncio.open_connection(ep.host,ep.port)
        with self.assertRaises(RuntimeProxyError):
            await self.session.run(self.ready.put_nowait)

    async def test_consent_and_no_probe(self):
        self.session=WindowsRuntimeSession(self.profile,app_idle=lambda:True,confirmed_this_attempt=False)
        with self.assertRaises(RuntimeProxyError):
            await self.session.run(self.ready.put_nowait)
        self.assertEqual(self.methods,[])
        self.assertTrue(self.ready.empty())
        self.session=WindowsRuntimeSession(self.profile,app_idle=lambda:False,confirmed_this_attempt=True)
        with self.assertRaises(RuntimeProxyError):
            await self.session.run(self.ready.put_nowait)
        self.assertEqual(self.methods,[])

    async def test_changed_state_stops(self):
        ep = await self.start()
        self.idle=False
        self.assertFalse(self.session.endpoint_active(ep))
        await asyncio.wait_for(self.worker,2)
        with self.assertRaises(OSError):
            await asyncio.open_connection(ep.host,ep.port)

    async def test_cancel_during_start(self):
        async def stall(r,w):
            try:
                await r.readexactly(3)
                await r.read()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                w.close()
        server = await asyncio.start_server(stall,"127.0.0.1",0)
        try:
            self.session = WindowsRuntimeSession(runtime_profile("fixture",str(server.sockets[0].getsockname()[1])),
                                                 app_idle=lambda:self.idle,confirmed_this_attempt=True)
            self.worker = asyncio.create_task(self.session.run(self.ready.put_nowait))
            await asyncio.sleep(.1)
            self.session.cancel()
            await asyncio.wait_for(self.worker,1)
            self.assertTrue(self.ready.empty())
        finally:
            server.close();await server.wait_closed()

    async def test_refused_runtime_no_fallback(self):
        self.runtime.close(); await self.runtime.wait_closed()
        self.session=WindowsRuntimeSession(self.profile,app_idle=lambda:True,confirmed_this_attempt=True)
        with self.assertRaises(RuntimeProxyError):
            await self.session.run(self.ready.put_nowait)
        self.assertTrue(self.ready.empty())

class GuiEntryPoint(unittest.TestCase):
    def setUp(self):
        import threading
        from unittest.mock import Mock
        from test_regressions import app, ns
        self.ns=ns
        self.obj=app()
        o=self.obj
        o.selected_profile_idx=0
        o.profiles=[runtime_profile("Fixture","1080")]
        o.is_connected=o.is_connecting=o.is_disconnecting=o.quitting=False
        o.direct_smart_dns_running=o.direct_smart_dns_cancelled=False
        o.direct_proxy_session=o.direct_proxy_worker=o.direct_proxy_window=None
        o.connection_worker=None
        o.lbl_status=o.lbl_ip=o.lbl_connection_hint=o.btn_connect=Mock()
        o.after=Mock()
        o._direct_test_idle=Mock(return_value=True)
        self.msg=Mock()
        p=patch.dict(ns,messagebox=self.msg,WindowsRuntimeSession=WindowsRuntimeSession,
                     runtime_port=runtime_port)
        p.start(); self.addCleanup(p.stop)

    def test_manual_dispatch_never_uses_vpn_or_direct_dns(self):
        from unittest.mock import Mock
        o=self.obj
        o.open_local_runtime_proxy=Mock()
        o.open_direct_smart_dns_proxy=Mock()
        o.open_direct_smart_dns_test=Mock()
        o.connect_vpn=Mock()
        o.toggle_connection()
        o.open_local_runtime_proxy.assert_called_once_with(o.profiles[0])
        o.open_direct_smart_dns_proxy.assert_not_called()
        o.open_direct_smart_dns_test.assert_not_called()
        o.connect_vpn.assert_not_called()

    def test_declined_and_changed_profile_never_start_worker(self):
        import threading
        o=self.obj
        self.msg.askyesno.return_value=False
        with patch.object(threading,"Thread") as thread:
            o.open_local_runtime_proxy(o.profiles[0])
        thread.assert_not_called()
        def change(*a, **k):
            o.profiles[0]["runtime_port"]=1081
            return True
        self.msg.askyesno.side_effect=change
        with patch.object(threading,"Thread") as thread:
            o.open_local_runtime_proxy(o.profiles[0])
        thread.assert_not_called()
        self.assertFalse(o.direct_smart_dns_running)

    def test_session_reservation_and_revocation(self):
        import threading
        o=self.obj
        self.msg.askyesno.return_value=True
        with patch.object(threading,"Thread") as thread:
            o.open_local_runtime_proxy(o.profiles[0])
            thread.return_value.start.assert_called_once()
        s=o.direct_proxy_session
        self.assertTrue(o.direct_smart_dns_running)
        self.assertTrue(s.runtime_mode)
        self.assertTrue(s._allowed())
        o.toggle_connection()
        self.assertFalse(s._allowed())
        self.assertTrue(o.direct_smart_dns_running)
        o._direct_proxy_ready(s, object())
        o._finish_direct_proxy(s, False)
        self.assertFalse(o.direct_smart_dns_running)
        self.assertIsNone(o.direct_proxy_session)

if __name__=="__main__":
    unittest.main()
