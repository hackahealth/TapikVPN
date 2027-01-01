"""Loopback-only Chrome/Linux edit -> stage -> reconnect acceptance. No external provider."""
import asyncio
import copy
import functools
import io
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from tapik_bridge import chrome_service_policy as sp
from tapik_bridge.chrome_account_status import native
from tapik_bridge.client import BridgeClient
from tapik_bridge.server import BridgeServer, generate_cert, build_ssl_context
from tools import build_release

ORIGIN = "chrome-extension://"+"a"*32+"/"
REQ = {"version":1,"port":10808,"nonce":"b"*32,"action":sp.LIST}
POLICY={"version":1,"groups":{"ai":"direct","social":"block"},"default":"block"}
CFG={"upstream_fallback":"block","users":[{"name":"alice","password":"fixture-only","require_named_egress":True}],
     "egress_policy":{"enabled":True,"approved_routes":["direct"],"users":{"alice":{"allowed":["direct"],"default":"direct"}}},
     "service_routing":{"enabled":True,"groups":[{"id":"ai","label":"AI","domains":["ai.example"]},
         {"id":"social","label":"Social","domains":["social.example"]}],
         "users":{"alice":{"groups":{"ai":["direct"],"social":["block"]},"default_routes":["block"]}}}}
def frame(obj):
    raw=json.dumps(obj).encode(); return struct.pack("=I",len(raw))+raw


class LocalChecks(unittest.TestCase):
    def test_native_origin_fixed_shape_and_no_path_or_opaque_command(self):
        with patch.dict(os.environ,TAPIK_CHROME_EXTENSION_ID="a"*32):
            for origin,payload in [(ORIGIN,{**REQ,"file":"/tmp/ignored"}),(ORIGIN,{**REQ,"port":None}),
                                   (ORIGIN,{**REQ,"action":"stage_service_policy","token":"x","policy":POLICY}),
                                   ("chrome-extension://"+"b"*32+"/",REQ)]:
                out=io.BytesIO()
                self.assertEqual(native([origin],io.BytesIO(frame(payload)),out),1)
                self.assertFalse(out.getvalue())

    def test_store_per_account_private_and_no_secret(self):
        a=BridgeClient("127.0.0.1",443,"alice","fixture-only",domain="bridge.test")
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,XDG_RUNTIME_DIR=d):
            sp.save(a,POLICY); file=sp._store(a)
            self.assertEqual(file.stat().st_mode & 0o777,0o600)
            self.assertEqual(json.loads(file.read_text()),POLICY)
            b=copy.copy(a); b.username="bob"
            self.assertNotEqual(sp._store(a),sp._store(b))
            Path(d).chmod(0o755)
            with self.assertRaises(ValueError): sp._store(a)

    def test_popup_release_member_import_closure(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"chrome.zip"
            build_release.write_zip(target,build_release.members(build_release.CHROME,base=build_release.ROOT/"chrome-extension"))
            with ZipFile(target) as z:
                all=set(z.namelist())
                for name in all:
                    if name.endswith(".mjs"):
                        for dep in re.findall(r"from ['\"]\./([^'\"]+)['\"]",z.read(name).decode()):
                            self.assertIn(dep,all,name)


class ActualCLI(unittest.IsolatedAsyncioTestCase):
    async def test_native_stage_and_cli_reconnect_no_fallback(self):
        if not sys.platform.startswith("linux"): self.skipTest("Linux local sockets required")
        try:
            with socket.socket(socket.AF_UNIX): pass
        except PermissionError:
            self.skipTest("sandbox denied AF_UNIX")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); cert,key=str(root/'cert.pem'),str(root/'key.pem')
            generate_cert(cert,key,"bridge.test");ssl,_=build_ssl_context(cert,key)
            server=BridgeServer(str(root/'config.json'))
            async def configure(cfg):
                server.apply_config(cfg);await server.router.configure(cfg)
            await configure(CFG)
            upstream=await asyncio.start_server(functools.partial(server._handle,443),"127.0.0.1",0,ssl=ssl)
            port=upstream.sockets[0].getsockname()[1]
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1",0)); local=reserve.getsockname()[1]
            env={**os.environ,"XDG_RUNTIME_DIR":tmp,"SSL_CERT_FILE":cert,"PYTHONUNBUFFERED":"1",
                 "TAPIK_CHROME_EXTENSION_ID":"a"*32,"TAPIK_BRIDGE_PASSWORD":"fixture-only"}
            cli=None
            async def start(mode):
                return await asyncio.create_subprocess_exec(sys.executable,"-m","tapik_bridge.client",
                    "--server","127.0.0.1","--port",str(port),"--domain","bridge.test","--user","alice",
                    "--listen-port",str(local),"--chrome-service-policy",mode,
                    env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            async def call(action,**extra):
                proc=await asyncio.create_subprocess_exec(sys.executable,"-m","tapik_bridge.chrome_account_status",
                    ORIGIN,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                out,err=await asyncio.wait_for(proc.communicate(frame({**REQ,"port":local,"action":action,**extra})),10)
                self.assertEqual(proc.returncode,0,err); self.assertEqual(struct.unpack("=I",out[:4])[0],len(out)-4)
                return json.loads(out[4:])
            async def catalog():
                for _ in range(25):
                    if cli.returncode is not None: self.fail(str(await cli.communicate()))
                    result=await call(sp.LIST)
                    if result["status"]=="catalog":return result
                    await asyncio.sleep(.05)
                self.fail("no native catalog")
            async def stop():
                if cli and cli.returncode is None:
                    cli.terminate();await asyncio.wait_for(cli.communicate(),5)
            try:
                # A fresh apply without a staged policy must fail before binding SOCKS.
                cli=await start("apply");await asyncio.wait_for(cli.communicate(),5);self.assertEqual(cli.returncode,1)
                cli=await start("edit"); listing=await catalog()
                self.assertNotIn("alice",str(listing));self.assertNotIn("fixture-only",str(listing))
                invalid={**POLICY,"groups":{"ai":"forged","social":"block"}}
                self.assertEqual((await call(sp.STAGE,token=listing["token"],policy=invalid))["status"],"unavailable")
                listing=await catalog()
                changed=copy.deepcopy(CFG);changed["service_routing"]["users"]["alice"]["groups"]["ai"]=["block"]
                await configure(changed)
                self.assertEqual((await call(sp.STAGE,token=listing["token"],policy=POLICY))["status"],"unavailable")
                await stop(); await configure(CFG); cli=await start("edit"); listing=await catalog()
                self.assertEqual((await call(sp.STAGE,token=listing["token"],policy=POLICY))["status"],"staged")
                self.assertEqual((await call(sp.STAGE,token=listing["token"],policy=POLICY))["status"],"unavailable")
                await stop();cli=await start("apply")
                await catalog()  # running MUX: both explicit PING and the MUX handshake checked the exact ACK.
                reader,writer=await asyncio.open_connection("127.0.0.1",local)
                try:
                    writer.write(b"\x05\x01\x00");await writer.drain();self.assertEqual(await reader.readexactly(2),b"\x05\x00")
                    domain=b"social.example";writer.write(b"\x05\x01\x00\x03"+bytes([len(domain)])+domain+b"\x01\xbb");await writer.drain()
                    self.assertNotEqual((await asyncio.wait_for(reader.readexactly(2),2))[1],0)
                finally: writer.close();await writer.wait_closed()
                await stop();await configure(changed)
                cli=await start("apply");await asyncio.wait_for(cli.communicate(),5);self.assertEqual(cli.returncode,1)
                with self.assertRaises(OSError):await asyncio.open_connection("127.0.0.1",local)
            finally:
                await stop();upstream.close();await upstream.wait_closed();await server.router.close()

class LoopbackPolicy(unittest.IsolatedAsyncioTestCase):
    async def test_real_bridge_editor_fresh_grants_stage_reconnect_exact_mux_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); cert,key=str(root/'cert.pem'),str(root/'key.pem')
            generate_cert(cert,key,"bridge.test");ssl,_=build_ssl_context(cert,key)
            server=BridgeServer(str(root/'config.json'))
            async def configure(cfg):
                server.apply_config(cfg);await server.router.configure(cfg)
            await configure(CFG)
            upstream=await asyncio.start_server(functools.partial(server._handle,443),"127.0.0.1",0,ssl=ssl)
            port=upstream.sockets[0].getsockname()[1]
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1",0)); local=reserve.getsockname()[1]
            def client():
                return BridgeClient("127.0.0.1",port,"alice","fixture-only",domain="bridge.test",listen_port=local,log=lambda *_:None)
            trial=client()
            try:
                with patch.dict(os.environ,XDG_RUNTIME_DIR=tmp,SSL_CERT_FILE=cert):
                    with self.assertRaises(FileNotFoundError):await sp.read_for_reconnect(trial)
                    blocked=await sp.blocked_editor_policy(trial)
                    self.assertEqual(blocked,{"version":1,"groups":{"ai":"block","social":"block"},"default":"block"})
                    trial._service_routing=blocked;await trial.ping();await trial.start_async()
                    self.assertEqual(trial.negotiated_service_routing,blocked)
                    src=sp.Editor(trial)
                    req={**REQ,"port":local}
                    catalog=await src.handle(req)
                    self.assertEqual(catalog['status'],'catalog');self.assertNotIn('alice',str(catalog))
                    bad={**POLICY,"groups":{"ai":"unknown","social":"block"}}
                    def stage(token,policy):return {**req,"action":sp.STAGE,"token":token,"policy":policy}
                    with self.assertRaises(ValueError):await src.handle(stage(catalog['token'],bad))
                    cat=await src.handle(req)
                    changed=copy.deepcopy(CFG);changed["service_routing"]["users"]["alice"]["groups"]["ai"]=["block"]
                    await configure(changed)
                    with self.assertRaises((ValueError,sp.BridgeError)):await src.handle(stage(cat['token'],POLICY))
                    await trial.stop_async();await configure(CFG);trial=client()
                    trial._service_routing=await sp.blocked_editor_policy(trial);await trial.ping();await trial.start_async()
                    src=sp.Editor(trial);cat=await src.handle(req)
                    self.assertEqual((await src.handle(stage(cat['token'],POLICY)))['status'],'staged')
                    self.assertEqual(trial.negotiated_service_routing,blocked)
                    with self.assertRaises(ValueError):await src.handle(stage(cat['token'],POLICY))
                    await trial.stop_async();trial=client()
                    trial._service_routing=await sp.read_for_reconnect(trial);await trial.ping();await trial.start_async()
                    self.assertEqual(trial.negotiated_service_routing,POLICY)
                    reader,writer=await asyncio.open_connection("127.0.0.1",local)
                    try:
                        writer.write(b"\x05\x01\x00");await writer.drain();self.assertEqual(await reader.readexactly(2),b"\x05\x00")
                        dest=b"social.example";writer.write(b"\x05\x01\x00\x03"+bytes([len(dest)])+dest+b"\x01\xbb");await writer.drain()
                        self.assertNotEqual((await asyncio.wait_for(reader.readexactly(2),2))[1],0)
                    finally:writer.close();await writer.wait_closed()
                    await trial.stop_async();trial=client();await configure(changed)
                    with self.assertRaises(ValueError):await sp.read_for_reconnect(trial)
                    self.assertIsNone(trial._socks_server)
            finally:
                await trial.stop_async();upstream.close();await upstream.wait_closed();await server.router.close()
