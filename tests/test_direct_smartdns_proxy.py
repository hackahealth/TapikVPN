"""Local synthetic tests; no real SmartDNS provider or external destinations."""
import asyncio
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import AsyncMock, patch

from tapik_bridge.direct_smartdns import DirectAccessState, DirectDnsResult, DirectSmartDNS, DirectSmartDnsDenied
from tapik_bridge.direct_smartdns_proxy import DirectSmartDNSProxy, _verify_client_hello
from tapik_bridge import direct_smartdns_proxy as module

REAL_DIAL=asyncio.open_connection

def safe():
    return DirectAccessState(vpn_active=False,vpn_connecting=False,vpn_disconnecting=False,
        kill_switch_active=False,leak_protection_active=False,direct_egress_confirmed=True,
        device_egress_entitlement_confirmed=True)

def adapter():
    dns=DirectSmartDNS.from_config({"direct_smart_dns":{"enabled":True,
        "domains":["example.org"],"servers":["8.8.8.8"],"transport":"tcp",
        "direct_provider_authorized":True,"source_ip_visible_acknowledged":True}})
    dns._resolver.resolve=AsyncMock(return_value=["8.8.4.4"])
    return dns

def contexts():
    command=["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
             "-nodes","-days","1","-subj","/CN=example.org","-addext","subjectAltName=DNS:example.org"]
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Linux read-only environments can generate certificate fixture in anonymous RAM.
    if hasattr(os,"memfd_create") and os.path.isdir("/proc/self/fd"):
        cert=os.memfd_create("direct-proxy-test-certificate")
        key=os.memfd_create("direct-proxy-test-key")
        try:
            paths=[f"/proc/self/fd/{cert}",f"/proc/self/fd/{key}"]
            subprocess.run(command+["-out",paths[0],"-keyout",paths[1]],pass_fds=(cert,key),capture_output=True,check=True)
            server.load_cert_chain(*paths)
            trust=ssl.create_default_context(cafile=paths[0])
        finally:
            os.close(cert)
            os.close(key)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            cert,key=os.path.join(tmp,"cert.pem"),os.path.join(tmp,"key.pem")
            subprocess.run(command+["-out",cert,"-keyout",key],capture_output=True,check=True)
            server.load_cert_chain(cert,key)
            trust=ssl.create_default_context(cafile=cert)
    return server,trust

async def request(endpoint, *, name="example.org",port=443,cmd=1,atyp=3,auth=True,password=None):
    reader,writer=await REAL_DIAL(endpoint.host,endpoint.port)
    writer.write(b"\x05\x01"+(b"\x02" if auth else b"\x00"))
    await writer.drain()
    method=await reader.readexactly(2)
    if method!=b"\x05\x02":
        return reader,writer,method
    u=endpoint.username.encode()
    p=(endpoint.password if password is None else password).encode()
    writer.write(bytes([1,len(u)])+u+bytes([len(p)])+p)
    await writer.drain()
    reply=await reader.readexactly(2)
    if reply!=b"\x01\x00":
        return reader,writer,reply
    target=name.encode()
    payload=bytes([len(target)])+target if atyp==3 else bytes([127,0,0,1])
    writer.write(bytes([5,cmd,0,atyp])+payload+port.to_bytes(2,"big"))
    await writer.drain()
    try:
        reply=await asyncio.wait_for(reader.readexactly(10),2)
    except asyncio.IncompleteReadError as err:
        reply=err.partial
    return reader,writer,reply

class Guards(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dns=adapter()
        self.state=safe()
        self.lock=asyncio.Lock()
        self.proxy=DirectSmartDNSProxy(self.dns,state=lambda:self.state,transition_guard=self.lock)
        self.addAsyncCleanup(self.proxy.stop)
    async def start(self):
        e=await self.proxy.start(confirmed=True)
        self.assertEqual(e.host,"127.0.0.1")
        self.assertNotIn(e.password,repr(e))
        return e
    async def test_explicit_consent_and_protection_state(self):
        with self.assertRaises(DirectSmartDnsDenied):
            await self.proxy.start(confirmed=False)
        for field in ("vpn_active","vpn_connecting","vpn_disconnecting","kill_switch_active","leak_protection_active"):
            for value in (None,True):
                self.state=replace(safe(),**{field:value})
                with self.subTest(field=field,value=value),self.assertRaises(DirectSmartDnsDenied):
                    await self.proxy.start(confirmed=True)
        self.state=replace(safe(),device_egress_entitlement_confirmed=False)
        with self.assertRaises(DirectSmartDnsDenied):
            await self.proxy.start(confirmed=True)
        self.dns._resolver.resolve.assert_not_awaited()
    async def test_credentials_per_session_and_explicit_stop(self):
        e=await self.start()
        with self.assertRaises(DirectSmartDnsDenied):
            await self.proxy.start(confirmed=True)
        await self.proxy.stop()
        self.assertIsNone(self.proxy.endpoint)
        with self.assertRaises(OSError):
            await REAL_DIAL(e.host,e.port)
        later=await self.start()
        self.assertNotEqual((e.username,e.password),(later.username,later.password))
    async def test_noauth_wrong_password_and_scope_no_dns_or_dial(self):
        e=await self.start()
        with patch.object(module.asyncio,"open_connection",new=AsyncMock()) as dial:
            for kwargs in ({"auth":False},{"password":"wrong"},{"name":"unapproved.org"},{"atyp":1},
                           {"name":"127.0.0.1"},{"port":80},{"cmd":3},{"cmd":2}):
                with self.subTest(kwargs=kwargs):
                    r,w,response=await request(e,**kwargs)
                    self.assertNotEqual(response,module._OK)
                    self.assertEqual(await asyncio.wait_for(r.read(),2),b"")
                    w.close()
                    await w.wait_closed()
            self.dns._resolver.resolve.assert_not_awaited()
            dial.assert_not_awaited()
    async def test_unvetted_answer_and_failed_dial_no_fallback(self):
        e=await self.start()
        with patch.object(module.asyncio,"open_connection",new=AsyncMock(side_effect=OSError("fixture"))) as dial:
            for answer in ([],["8.8.4.4","10.0.0.1"],["64:ff9b::808:404"],["127.0.0.1"],["2001:db8::1"],["8.8.4.4","1.1.1.1"]):
                self.dns._resolver.resolve.return_value=answer
                r,w,response=await request(e)
                self.assertNotEqual(response,module._OK)
                w.close()
                await w.wait_closed()
            dial.assert_awaited_once()
            self.assertEqual(dial.call_args.args,("8.8.4.4",443))
            self.assertEqual(dial.call_args.kwargs["flags"],socket.AI_NUMERICHOST)
    async def test_revoked_during_resolution_prevents_connection(self):
        e=await self.start()
        async def revoke(host):
            self.state=replace(safe(),kill_switch_active=True)
            return ["8.8.4.4"]
        self.dns._resolver.resolve.side_effect=revoke
        with patch.object(module.asyncio,"open_connection",new=AsyncMock()) as dial:
            r,w,reply=await request(e)
            self.assertNotEqual(reply,module._OK)
            dial.assert_not_awaited()
            w.close()
            await w.wait_closed()
        await asyncio.sleep(.2)
        self.assertIsNone(self.proxy.endpoint)
    async def test_unknown_state_closes_idle_auth_listener(self):
        e=await self.start()
        r,w=await REAL_DIAL(e.host,e.port)
        self.state=None
        self.assertEqual(await asyncio.wait_for(r.read(),2),b"")
        self.assertIsNone(self.proxy.endpoint)
        w.close()
        await w.wait_closed()
    async def test_revoke_during_blocked_dns_cancels_resolution(self):
        e=await self.start()
        entered=asyncio.Event()
        canceled=asyncio.Event()
        async def resolve(host):
            entered.set()
            try:
                await asyncio.Future()
            finally:
                canceled.set()
        self.dns._resolver.resolve.side_effect=resolve
        pending=asyncio.create_task(request(e))
        await asyncio.wait_for(entered.wait(),2)
        self.state=replace(safe(),vpn_connecting=True)
        await asyncio.wait_for(canceled.wait(),2)
        r,w,reply=await pending
        self.assertNotEqual(reply,module._OK)
        self.assertIsNone(self.proxy.endpoint)
        w.close()
        await w.wait_closed()
    async def test_guard_blocked_prevents_resolution(self):
        e=await self.start()
        await self.lock.acquire()
        try:
            with patch.object(module,"_LOCK_TIMEOUT",.05):
                r,w,reply=await request(e)
                self.assertNotEqual(reply,module._OK)
                self.dns._resolver.resolve.assert_not_awaited()
                w.close()
                await w.wait_closed()
        finally:
            self.lock.release()

@unittest.skipUnless(shutil.which("openssl"),"openssl fixture needed")
class RealTLS(unittest.IsolatedAsyncioTestCase):
    start=Guards.start
    async def asyncSetUp(self):
        await Guards.asyncSetUp(self)
        context,self.trust=contexts()
        self.sni=[]
        self.received=[]
        self.closed=asyncio.Event()
        context.set_servername_callback(lambda sock,name,ctx:self.sni.append(name))
        async def echo(r,w):
            try:
                while True:
                    data=await r.read(1024)
                    if not data:
                        return
                    self.received.append(data)
                    w.write(data)
                    await w.drain()
            except OSError:
                pass
            finally:
                w.close()
                self.closed.set()
        self.target=await asyncio.start_server(echo,"127.0.0.1",0,ssl=context)
        self.addAsyncCleanup(self.close_target)
    async def close_target(self):
        self.target.close()
        await self.target.wait_closed()
    async def dial(self,ip,port,**kwargs):
        self.assertEqual((ip,port),("8.8.4.4",443))
        self.assertTrue(self.lock.locked())
        self.assertEqual(kwargs["flags"],socket.AI_NUMERICHOST)
        return await REAL_DIAL("127.0.0.1",self.target.sockets[0].getsockname()[1],**kwargs)
    async def test_actual_inner_tls_same_sni_and_data(self):
        e=await self.start()
        with patch.object(module.asyncio,"open_connection",side_effect=self.dial) as dial:
            r,w,reply=await request(e)
            self.assertEqual(reply,module._OK)
            await asyncio.wait_for(w.start_tls(self.trust,server_hostname="example.org"),2)
            w.write(b"synthetic fixture")
            await w.drain()
            self.assertEqual(await asyncio.wait_for(r.readexactly(17),2),b"synthetic fixture")
            self.assertEqual(self.sni,["example.org"])
            self.assertEqual(self.received,[b"synthetic fixture"])
            dial.assert_awaited_once()
            self.state=replace(safe(),device_egress_entitlement_confirmed=False)
            self.assertEqual(await asyncio.wait_for(r.read(),2),b"")
            await asyncio.wait_for(self.closed.wait(),2)
            self.assertIsNone(self.proxy.endpoint)
            w.close()
    async def test_wrong_sni_and_plaintext_never_forwarded(self):
        e=await self.start()
        seen=[]
        async def raw(r,w):
            try:
                seen.append(await asyncio.wait_for(r.read(),2))
            finally:
                w.close()
                await w.wait_closed()
        listener=await asyncio.start_server(raw,"127.0.0.1",0)
        async def raw_dial(ip,port,**kw):
            self.assertEqual((ip,port),("8.8.4.4",443))
            return await REAL_DIAL("127.0.0.1",listener.sockets[0].getsockname()[1],**kw)
        try:
            with patch.object(module.asyncio,"open_connection",side_effect=raw_dial):
                r,w,reply=await request(e)
                self.assertEqual(reply,module._OK)
                with self.assertRaises((ConnectionError,ssl.SSLError,asyncio.IncompleteReadError)):
                    await asyncio.wait_for(w.start_tls(self.trust,server_hostname="other.org"),2)
                w.close()
                r,w,reply=await request(e)
                self.assertEqual(reply,module._OK)
                w.write(b"GET / HTTP/1.1\r\n\r\n")
                await w.drain()
                self.assertEqual(await asyncio.wait_for(r.read(),2),b"")
                w.close()
                for _ in range(20):
                    if len(seen)==2:
                        break
                    await asyncio.sleep(.01)
            self.assertEqual(seen,[b"",b""])
        finally:
            listener.close()
            await listener.wait_closed()
    async def test_revocation_after_numeric_dial_before_hello(self):
        e=await self.start()
        saw=asyncio.Event()
        data=[]
        async def raw(r,w):
            try:
                data.append(await asyncio.wait_for(r.read(),2))
            finally:
                w.close()
                saw.set()
        listener=await asyncio.start_server(raw,"127.0.0.1",0)
        try:
            async def changed(ip,port,**kw):
                self.assertEqual((ip,port),("8.8.4.4",443))
                upstream=await REAL_DIAL("127.0.0.1",listener.sockets[0].getsockname()[1],**kw)
                self.state=replace(safe(),vpn_active=True)
                return upstream
            with patch.object(module.asyncio,"open_connection",side_effect=changed):
                r,w,reply=await request(e)
                self.assertNotEqual(reply,module._OK)
                w.close()
                await w.wait_closed()
            await asyncio.wait_for(saw.wait(),2)
            self.assertEqual(data,[b""])
        finally:
            listener.close()
            await listener.wait_closed()

if __name__=="__main__":
    unittest.main()
