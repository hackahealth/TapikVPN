"""Local runtime adapter: actual synthetic SOCKS5 loopback, no remote traffic."""
import asyncio
import contextlib
import socket
import unittest
from unittest.mock import patch
from tapik_bridge.local_runtime_proxy import LocalRuntimeProxy,RuntimeProxyError,main
from tapik_bridge.protocol import encode_address,read_socks_address

class RuntimeProxyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.requests=[]
        self.writers=set()
        self.runtime_modes=[]
        self.refuse=False
        self.runtime=await asyncio.start_server(self.local_runtime,"127.0.0.1",0)
        self.port=self.runtime.sockets[0].getsockname()[1]
        self.proxy=LocalRuntimeProxy("127.0.0.1",self.port)
        self.clients=[]

    async def asyncTearDown(self):
        await self.proxy.stop()
        for writer in self.clients:
            writer.close()
        for writer in self.writers.copy():
            writer.close()
        self.runtime.close()
        await self.runtime.wait_closed()
        await asyncio.sleep(0)

    async def local_runtime(self,reader,writer):
        self.writers.add(writer)
        try:
            hello=await reader.readexactly(3)
            self.runtime_modes.append(hello)
            writer.write(b"\x05\x00"); await writer.drain()
            head=await reader.readexactly(3)
            if head!=b"\x05\x01\x00": return
            host,port=await read_socks_address(reader)
            self.requests.append((host,port))
            if self.refuse:
                writer.write(b"\x05\x05\x00"+encode_address("0.0.0.0",0))
                await writer.drain()
                return
            writer.write(b"\x05\x00\x00"+encode_address("0.0.0.0",0)); await writer.drain()
            # Local echo only. Never resolve or connect to supplied host.
            while True:
                data=await reader.read(4096)
                if not data: break
                writer.write(data); await writer.drain()
        except (OSError,asyncio.IncompleteReadError): pass
        finally:
            writer.close(); self.writers.discard(writer)

    async def dial(self,endpoint,*,password=None,method=b"\x02"):
        reader,writer=await asyncio.open_connection(endpoint.host,endpoint.port)
        self.clients.append(writer)
        writer.write(b"\x05\x01"+method); await writer.drain()
        reply=await reader.readexactly(2)
        if reply!=b"\x05\x02": return reader,writer,reply
        username=endpoint.username.encode()
        pw=endpoint.password.encode() if password is None else password
        writer.write(bytes([1,len(username)])+username+bytes([len(pw)])+pw); await writer.drain()
        return reader,writer,await reader.readexactly(2)

    async def request(self,endpoint,host,port,cmd=1):
        r,w,auth=await self.dial(endpoint)
        self.assertEqual(auth,b"\x01\x00")
        w.write(bytes([5,cmd,0])+encode_address(host,port)); await w.drain()
        reply=await r.readexactly(10)
        return r,w,reply[1]

    async def test_real_application_entrypoint_original_hostname_and_public_ip(self):
        endpoint=await self.proxy.start(confirmed=True)
        self.assertEqual(endpoint.host,"127.0.0.1")
        self.assertNotIn(endpoint.password,repr(endpoint))
        self.assertNotEqual(endpoint.port,self.port)
        self.assertEqual(self.requests,[])  # probe alone does not connect a destination
        for host,port in (("www.example.com",443),("8.8.8.8",8443)):
            r,w,status=await self.request(endpoint,host,port)
            self.assertEqual(status,0)
            w.write(b"local fixture payload"); await w.drain()
            self.assertEqual(await r.readexactly(21),b"local fixture payload")
        self.assertEqual(self.requests,[("www.example.com",443),("8.8.8.8",8443)])
        self.assertTrue(all(m==b"\x05\x01\x00" for m in self.runtime_modes))
        # Stopping with active streams must end all accepted transports.
        await asyncio.wait_for(self.proxy.stop(),2)
        self.assertIsNone(self.proxy.endpoint)
        self.assertEqual(await asyncio.wait_for(r.read(1),2),b"")
        with self.assertRaises(OSError): await asyncio.open_connection(endpoint.host,endpoint.port)

    async def test_denied_local_auth_private_dns_udp_and_no_fallback(self):
        endpoint=await self.proxy.start(confirmed=True)
        r,w,auth=await self.dial(endpoint,password=b"not-correct")
        self.assertEqual(auth,b"\x01\x01")
        _,_,auth=await self.dial(endpoint,method=b"\x00")
        self.assertEqual(auth,b"\x05\xff")
        for host,port,cmd in (("127.0.0.1",80,1),("10.20.30.40",443,1),("::1",443,1),
                              ("localhost",443,1),("www.example.com",53,1),("www.example.com",853,1),
                              ("www.example.com",443,2),("www.example.com",443,3)):
            _,_,status=await self.request(endpoint,host,port,cmd)
            self.assertNotEqual(status,0)
        self.assertEqual(self.requests,[])
        self.refuse=True
        _,_,status=await self.request(endpoint,"www.example.com",443)
        self.assertNotEqual(status,0)
        self.assertEqual(self.requests,[("www.example.com",443)])
        self.runtime.close()
        await self.runtime.wait_closed()
        _,_,status=await self.request(endpoint,"www.example.com",443)
        self.assertNotEqual(status,0)
        self.assertEqual(len(self.requests),1)

    async def test_no_consent_no_probe_and_unavailable(self):
        with self.assertRaises(RuntimeProxyError): await self.proxy.start(confirmed=False)
        self.assertEqual(self.runtime_modes,[])
        self.runtime.close(); await self.runtime.wait_closed()
        with self.assertRaises(RuntimeProxyError): await self.proxy.start(confirmed=True)
        self.assertIsNone(self.proxy.endpoint)

    async def test_malformed_runtime_never_starts_listener(self):
        async def invalid(r,w):
            await r.readexactly(3)
            w.write(b"\x05\x02"); await w.drain()
            w.close()
        runtime=await asyncio.start_server(invalid,"127.0.0.1",0)
        try:
            proxy=LocalRuntimeProxy("127.0.0.1",runtime.sockets[0].getsockname()[1])
            with self.assertRaises(RuntimeProxyError): await proxy.start(confirmed=True)
            self.assertIsNone(proxy.endpoint)
        finally:
            runtime.close(); await runtime.wait_closed()

class InputTest(unittest.TestCase):
    def test_literal_loopback_and_port_limits(self):
        for host in ("localhost","::1","127.0.0.2","8.8.8.8","http://127.0.0.1"):
            with self.assertRaises(RuntimeProxyError): LocalRuntimeProxy(host,10080)
        for port in (True,False,0,65536,"1080"):
            with self.assertRaises(RuntimeProxyError): LocalRuntimeProxy("127.0.0.1",port)
        with self.assertRaises(RuntimeProxyError): LocalRuntimeProxy("127.0.0.1",1080,listen_port=1080)

    def test_cli_requires_confirmation_before_async_runner(self):
        with patch("tapik_bridge.local_runtime_proxy.asyncio.run") as runner,contextlib.redirect_stderr(__import__('io').StringIO()):
            with self.assertRaises(SystemExit): main(["--runtime-port","1080"])
            runner.assert_not_called()
