import asyncio
import functools
import io
import json
import os
import socket
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tapik_bridge.chrome_account_status import native, project, start_status, LiveAccount

ORIGIN = "chrome-extension://"+("a"*32)+"/"
REQ = {"nonce":"e"*32,"action":"inspect_account","version":1,"port":10808}
CAT = {"remaining_bytes":0,"days_remaining":None,"password":"do not expose this",
       "route_catalog":{"version":1,"bridge_default_allowed":True,"smart_dns_choice":False,
                        "routes":[{"kind":"socks5","transport":"tcp-ip-only","available":True,"id":"vpn","server":"private",
                                   "provider":"openvpn-sidecar"}]}}


def frame(v):
    raw = json.dumps(v).encode()
    return struct.pack("=I",len(raw))+raw


class Shape(unittest.TestCase):
    def test_private_values_are_not_projected(self):
        data=project(CAT)
        self.assertEqual(data["remaining_bytes"],0)
        self.assertIsNone(data["days_remaining"])
        self.assertNotIn("password",str(data)); self.assertNotIn("server",str(data))
        for bad in ({}, {**CAT,"days_remaining":False},{**CAT,"remaining_bytes":-1}):
            with self.assertRaises(ValueError):
                project(bad)

    def test_origin_fields(self):
        with patch.dict(os.environ,TAPIK_CHROME_EXTENSION_ID="a"*32):
            for origin,req in [("chrome-extension://"+"b"*32+"/",REQ),(ORIGIN,{**REQ,"server":"not allowed"}),
                               (ORIGIN,{**REQ,"port":False}),(ORIGIN,{**REQ,"action":"set_route"})]:
                out=io.BytesIO()
                self.assertEqual(native([origin],io.BytesIO(frame(req)),out),1)
                self.assertFalse(out.getvalue())


@unittest.skipUnless(sys.platform.startswith("linux"),"Linux peer credentials")
class ActualTransport(unittest.IsolatedAsyncioTestCase):
    async def test_tls_mux_positive_legacy_and_disconnect(self):
        await self.exercise(False)

    async def test_tls_mux_native_stdio_and_no_stale_account(self):
        try:
            with socket.socket(socket.AF_UNIX): pass
        except PermissionError:
            self.skipTest("AF_UNIX forbidden by execution environment")
        await self.exercise(True)

    async def exercise(self,test_native):
        from tapik_bridge.server import BridgeServer, generate_cert, build_ssl_context
        from tapik_bridge.client import BridgeClient
        with tempfile.TemporaryDirectory() as d:
            cert,key=str(Path(d)/"cert.pem"),str(Path(d)/"key.pem")
            generate_cert(cert,key,"bridge.test")
            ssl_ctx,_=build_ssl_context(cert,key)
            server=BridgeServer(str(Path(d)/"config.json"))
            server.apply_config({"users":[{"name":"test","password":"fixture-only"}]})
            # Existing legacy server, then same transport with new catalog fields.
            from tapik_bridge.protocol import WSStream
            extra={}
            class FixtureStream(WSStream):
                async def write_message(self, data, *args, **kwargs):
                    if data[:2] == b"\x00{" and b'"used_bytes"' in data:
                        value=json.loads(data[1:])
                        for k in ("route_catalog","remaining_bytes","days_remaining"):
                            value.pop(k,None)
                        data=b"\x00"+json.dumps({**value,**extra}).encode()
                    return await super().write_message(data,*args,**kwargs)
            upstream=await asyncio.start_server(functools.partial(server._handle,443),"127.0.0.1",0,ssl=ssl_ctx)
            client=BridgeClient("127.0.0.1",upstream.sockets[0].getsockname()[1],"test","fixture-only",
                                domain="bridge.test",listen_port=0,log=lambda *_:None)
            broker=None
            async def call():
                env={**os.environ,"TAPIK_CHROME_EXTENSION_ID":"a"*32}
                proc=await asyncio.create_subprocess_exec(sys.executable,"-m","tapik_bridge.chrome_account_status",ORIGIN,
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
                data,err=await asyncio.wait_for(proc.communicate(frame({**REQ,"port":client.listen_port})),10)
                self.assertEqual(proc.returncode,0,err)
                self.assertEqual(struct.unpack("=I",data[:4])[0],len(data)-4)
                return json.loads(data[4:])
            try:
                with patch.dict(os.environ,SSL_CERT_FILE=cert), patch("tapik_bridge.server.WSStream",FixtureStream):
                    await client.start_async(); self.assertIsNotNone(await client._get_session())
                    if test_native:
                        broker=await start_status(client)
                        self.assertEqual((await call())["status"],"unavailable")
                        broker.close();await broker.wait_closed()
                    else:
                        with self.assertRaises(ValueError): await LiveAccount(client).snapshot()
                    extra.update(CAT)
                    if test_native:
                        broker=await start_status(client)
                        got=await call();self.assertEqual(got["status"],"snapshot")
                        self.assertEqual(got["account"],project(CAT))
                    else:
                        source = LiveAccount(client)
                        got = await source.snapshot()
                        self.assertEqual(project(got),project(CAT))
                    await client.stop_async()
                    if test_native: self.assertEqual((await call())["status"],"unavailable")
                    else: self.assertIsNone(await source.snapshot())
            finally:
                if broker: broker.close();await broker.wait_closed()
                await client.stop_async();upstream.close();await upstream.wait_closed()
