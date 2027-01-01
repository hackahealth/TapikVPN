"""Trusted origin ingress: synthetic actual loopback native WebSockets only."""
import asyncio
import base64
import copy
import functools
import json
import os
import secrets
import shutil
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from tapik_bridge.protocol import AUTH_COOKIE, CMD_PING, CMD_MUX, ST_OK, ST_QUOTA, ST_TOO_MANY_DEVICES, WSStream, make_token, read_http_head
from tapik_bridge.server import BridgeServer
from tapik_bridge.trusted_edge import TrustedEdgePolicy, TrustedEdgeConfigError, TrustedEdgeDenied, AUTH_HEADER

PORT=443
DIRECT_PORT=8443
ENV="TAPIK_TEST_EDGE_SECRET"
HOST="origin.example.org"
PATH="/bridge"

def cfg():
    return {"port":PORT,"listen":"127.0.0.1","tls":False,"path":PATH,"users":[],
            "trusted_edge":{"enabled":True,"ports":[PORT],"peer_cidrs":["127.0.0.1/32"],"host":HOST,
                            "path":PATH,"secret_env":ENV,"allow_loopback_http":True,"client_ip_mode":"forwarded"}}

def header(secret,*,token=None,host=HOST,path=PATH,method="GET",extra=(),client_ip="8.8.4.4"):
    fields=[("Host",host),("Upgrade","websocket"),("Connection","Upgrade"),
            ("Sec-WebSocket-Version","13"),("Sec-WebSocket-Key",base64.b64encode(secrets.token_bytes(16)).decode())]
    if secret is not None:
        fields.append(("X-Tapik-Edge-Auth",secret))
    if client_ip is not None:
        fields.append(("X-Forwarded-For",client_ip))
    if token is not None:
        fields.append(("Cookie",AUTH_COOKIE+"="+token))
    fields.extend(extra)
    return (f"{method} {path} HTTP/1.1\r\n"+"".join(f"{k}: {v}\r\n" for k,v in fields)+"\r\n").encode("ascii")


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.secret=secrets.token_urlsafe(32)
        self.env={ENV:self.secret}
        self.policy=TrustedEdgePolicy.from_config(cfg(),self.env)

    def test_default_off_and_no_literal_secret(self):
        self.assertIsNone(TrustedEdgePolicy.from_config({}))
        self.assertIsNone(TrustedEdgePolicy.from_config({"trusted_edge":{"enabled":False}}))
        self.assertNotIn(self.secret,repr(self.policy))
        for update in ({"enabled":1},{"secret":self.secret},{"secret_env":self.secret},
                       {"ports":[]},{"ports":[8443]},{"ports":[PORT,PORT]},{"peer_cidrs":["0.0.0.0/0"]},
                       {"peer_cidrs":["127.0.0.0/8"]},{"path":"/bridge?x=1"},{"path":"/../bridge"},
                       {"host":"https://origin.example.org"},{"allow_loopback_http":1},{"client_ip_mode":"anything"}):
            x=cfg()
            x["trusted_edge"].update(update)
            with self.assertRaises(TrustedEdgeConfigError) as err:
                TrustedEdgePolicy.from_config(x,self.env)
            self.assertNotIn(self.secret,str(err.exception))
        x=cfg();x["proxy_ports"]=[PORT]
        with self.assertRaises(TrustedEdgeConfigError):
            TrustedEdgePolicy.from_config(x,self.env)
        x=cfg();x["listen"]="0.0.0.0"
        with self.assertRaises(TrustedEdgeConfigError):
            TrustedEdgePolicy.from_config(x,self.env)
        with self.assertRaises(TrustedEdgeConfigError):
            TrustedEdgePolicy.from_config(cfg(),{})

    def test_peer_and_tls_required(self):
        raw=header(self.secret)
        self.assertEqual(self.policy.admit(raw,"127.0.0.1",transport_tls=False,environ=self.env),"8.8.4.4")
        self.assertEqual(self.policy.admit(raw,"::ffff:127.0.0.1",transport_tls=False,environ=self.env),"8.8.4.4")
        with self.assertRaises(TrustedEdgeDenied):
            self.policy.admit(raw,"127.0.0.2",transport_tls=False,environ=self.env)
        x=cfg();x["listen"]="0.0.0.0";x["trusted_edge"]["allow_loopback_http"]=False
        x["trusted_edge"]["peer_cidrs"]=["104.16.0.0/13"]
        p=TrustedEdgePolicy.from_config(x,self.env)
        with self.assertRaises(TrustedEdgeDenied):
            p.admit(raw,"104.16.0.1",transport_tls=False,environ=self.env)
        self.assertEqual(p.admit(raw,"104.16.0.1",transport_tls=True,environ=self.env),"8.8.4.4")
        with self.assertRaises(TrustedEdgeDenied):
            p.admit(raw,"8.8.8.8",transport_tls=True,environ=self.env)

    def test_worker_peer_mode_ignores_unverified_platform_forwarding(self):
        x=cfg()
        x["trusted_edge"].pop("client_ip_mode")
        policy=TrustedEdgePolicy.from_config(x,self.env)
        for kw in ({"client_ip":None},{"client_ip":"spoof, synthetic","extra":[("CF-Connecting-IP","1.1.1.1")]}):
            self.assertEqual(policy.admit(header(self.secret,**kw),"127.0.0.1",transport_tls=False,environ=self.env),"127.0.0.1")
        with self.assertRaises(TrustedEdgeDenied):
            policy.admit(header(None,client_ip=None),"127.0.0.1",transport_tls=False,environ=self.env)

    def test_wrong_auth_missing_and_rotated_env(self):
        for raw,env in ((header(None),self.env),(header(secrets.token_urlsafe(32)),self.env),
                        (header(self.secret),{}),(header(self.secret),{ENV:secrets.token_urlsafe(32)}),
                        (header(self.secret,extra=[("x-tapik-edge-auth",self.secret)]),self.env)):
            with self.assertRaises(TrustedEdgeDenied) as err:
                self.policy.admit(raw,"127.0.0.1",transport_tls=False,environ=env)
            self.assertNotIn(self.secret,str(err.exception))

    def test_strict_request_shape_and_forwarded_addresses(self):
        for kwargs in ({"method":"CONNECT"},{"method":"POST"},{"host":"other.example.org"},{"path":"/bridge?test"},
                       {"path":"https://origin.example.org/bridge"},{"extra":[("host",HOST)]},
                       {"extra":[("Sec-WebSocket-Key","not valid")]},{"extra":[("Content-Length","2")]},
                       {"extra":[("Transfer-Encoding","chunked")]},{"extra":[("CF-Connecting-IP","1.1.1.1")]},
                       {"extra":[("X-Forwarded-For","8.8.4.4")]},{"client_ip":"8.8.4.4, 1.1.1.1"},
                       {"client_ip":"127.0.0.1"},{"client_ip":"::ffff:8.8.4.4"},{"client_ip":"64:ff9b::808:404"},
                       {"client_ip":"garbage"},{"client_ip":None}):
            with self.subTest(kwargs=kwargs),self.assertRaises(TrustedEdgeDenied):
                self.policy.admit(header(self.secret,**kwargs),"127.0.0.1",transport_tls=False,environ=self.env)
        for kw in ({"extra":[("CF-Connecting-IP","8.8.4.4")]},
                   {"client_ip":None,"extra":[("CF-Connecting-IP","8.8.4.4")]}):
            self.assertEqual(self.policy.admit(header(self.secret,**kw),"127.0.0.1",transport_tls=False,environ=self.env),"8.8.4.4")


class RealOrigin(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.secret=secrets.token_urlsafe(32)
        self.user_pass=secrets.token_urlsafe(24)
        self.environ=patch.dict(os.environ,{ENV:self.secret})
        self.environ.start()
        self.addCleanup(self.environ.stop)
        self.server=BridgeServer("unused.json")
        self.config=cfg()
        self.config["users"]=[{"name":"fixture","password":self.user_pass,"ports":[PORT,DIRECT_PORT],"max_devices":1}]
        self.server.apply_config(self.config)
        self.listeners=[]
        self.clients=[]
        self.server._decoy=AsyncMock(side_effect=AssertionError("protected traffic must not reach decoy"))
        self.server.inbounds.http_conn=AsyncMock(side_effect=AssertionError("protected port not an HTTP proxy"))
        self.server._serve_ws_proxy=AsyncMock(side_effect=AssertionError("protected port not a standard WS proxy"))
        await self.listen(PORT)
        await self.listen(DIRECT_PORT)

    async def listen(self,logical):
        listener=await asyncio.start_server(functools.partial(self.server._handle,logical),"127.0.0.1",0)
        self.listeners.append(listener)
        return listener

    async def asyncTearDown(self):
        for ws in self.clients:
            ws.close()
        for user in self.server.users.values():
            user.close_all()
        for listener in self.listeners:
            listener.close()
            await listener.wait_closed()
        await asyncio.sleep(.02)

    def token(self):
        return make_token("fixture",self.user_pass)

    async def handshake(self, raw, direct=False, listener=None, trust=None):
        listener=listener or self.listeners[1 if direct else 0]
        reader,writer=await asyncio.open_connection("127.0.0.1",listener.sockets[0].getsockname()[1],
                  **({"ssl":trust,"server_hostname":HOST} if trust else {}))
        try:
            writer.write(raw)
            await writer.drain()
            head=await asyncio.wait_for(read_http_head(reader),2)
        except (OSError,asyncio.IncompleteReadError):
            head=None
        if head and head.startswith(b"HTTP/1.1 101 "):
            ws=WSStream(reader,writer,is_client=True,initial=head.partition(b"\r\n\r\n")[2])
            self.clients.append(ws)
            return ws
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return head

    async def ping(self, ws):
        await ws.write_message(bytes([CMD_PING]))
        return await asyncio.wait_for(ws.read_message(),2)

    async def mux(self,ws,device):
        await ws.write_message(bytes([CMD_MUX])+json.dumps({"device":device,"client":"fixture"}).encode())
        return await asyncio.wait_for(ws.read_message(),2)

    async def test_valid_edge_still_native_hmac_and_quota(self):
        token=self.token()
        self.assertTrue((await self.handshake(header(self.secret,token=make_token("fixture","wrong")))).startswith(b"HTTP/1.1 404"))
        ws=await self.handshake(header(self.secret,token=token))
        self.assertIsInstance(ws,WSStream)
        response=await self.ping(ws)
        self.assertEqual(response[0],ST_OK)
        self.assertEqual(self.server.users["fixture"].last_ip,"8.8.4.4")
        self.assertTrue((await self.handshake(header(self.secret,token=token))).startswith(b"HTTP/1.1 404"))
        user=self.server.users["fixture"]
        user.quota=user.used=1
        ws=await self.handshake(header(self.secret,token=self.token()))
        self.assertEqual((await self.ping(ws))[0],ST_QUOTA)
        self.server._decoy.assert_not_awaited()

    async def test_worker_peer_mode_valid_native_without_forwarded_headers(self):
        peer=copy.deepcopy(self.config)
        peer["trusted_edge"].pop("client_ip_mode")
        self.server.apply_config(peer)
        ws=await self.handshake(header(self.secret,token=self.token(),client_ip=None))
        self.assertEqual((await self.ping(ws))[0],ST_OK)
        self.assertEqual(self.server.users["fixture"].last_ip,"127.0.0.1")

    @unittest.skipUnless(shutil.which("openssl"),"local certificate fixture requires openssl")
    async def test_actual_origin_tls_and_observed_peer(self):
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        command=["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                 "-nodes","-days","1","-subj",f"/CN={HOST}","-addext",f"subjectAltName=DNS:{HOST}"]
        if hasattr(os,"memfd_create") and os.path.isdir("/proc/self/fd"):
            cert=os.memfd_create("edge-test-certificate")
            key=os.memfd_create("edge-test-key")
            try:
                paths=[f"/proc/self/fd/{cert}",f"/proc/self/fd/{key}"]
                subprocess.run(command+["-out",paths[0],"-keyout",paths[1]],pass_fds=(cert,key),capture_output=True,check=True)
                context.load_cert_chain(*paths)
                trust=ssl.create_default_context(cafile=paths[0])
            finally:
                os.close(cert)
                os.close(key)
        else:
            with tempfile.TemporaryDirectory() as tmp:
                cert,key=os.path.join(tmp,"cert.pem"),os.path.join(tmp,"key.pem")
                subprocess.run(command+["-out",cert,"-keyout",key],capture_output=True,check=True)
                context.load_cert_chain(cert,key)
                trust=ssl.create_default_context(cafile=cert)
        cfg_tls=copy.deepcopy(self.config)
        cfg_tls["tls"]=True
        cfg_tls["trusted_edge"]["allow_loopback_http"]=False
        self.server.apply_config(cfg_tls)
        listener=await asyncio.start_server(functools.partial(self.server._handle,PORT),"127.0.0.1",0,ssl=context)
        self.listeners.append(listener)
        self.assertIsNone(await self.handshake(header(self.secret,token=self.token())))
        ws=await self.handshake(header(self.secret,token=self.token()),listener=listener,trust=trust)
        self.assertEqual((await self.ping(ws))[0],ST_OK)
        cfg_tls["trusted_edge"]["peer_cidrs"]=["127.0.0.2/32"]
        self.server.apply_config(cfg_tls)
        self.assertIsNone(await self.handshake(header(self.secret,token=self.token()),listener=listener,trust=trust))

    async def test_valid_edge_mux_device_limit(self):
        first=await self.handshake(header(self.secret,token=self.token()))
        self.assertEqual((await self.mux(first,"one"))[0],ST_OK)
        self.assertEqual(len(self.server.users["fixture"].sessions),1)
        session=next(iter(self.server.users["fixture"].sessions))
        self.assertEqual(session.ip,"8.8.4.4")
        second=await self.handshake(header(self.secret,token=self.token()))
        self.assertEqual((await self.mux(second,"two"))[0],ST_TOO_MANY_DEVICES)

    async def test_protected_port_denies_before_user_or_standard_inbounds(self):
        for kwargs in ({"method":"CONNECT"},{"path":"/other"},{"host":"other.example.org"},{"extra":[("CF-Connecting-IP","1.1.1.1")]}):
            result=await self.handshake(header(self.secret,token=self.token(),**kwargs))
            self.assertTrue(result.startswith(b"HTTP/1.1 404"))
            self.assertNotIn(self.secret.encode(),result)
        for secret in (None,secrets.token_urlsafe(32)):
            result=await self.handshake(header(secret,token=self.token()))
            self.assertTrue(result.startswith(b"HTTP/1.1 404"))
        self.assertEqual(self.server.seen_nonces,{})
        self.server._decoy.assert_not_awaited()
        self.server.inbounds.http_conn.assert_not_awaited()
        self.server._serve_ws_proxy.assert_not_awaited()

    async def test_direct_port_preserved_but_spoof_ignored_and_secret_refused(self):
        ws=await self.handshake(header(None,token=self.token(),extra=[("CF-Connecting-IP","1.1.1.1")]),direct=True)
        self.assertEqual((await self.ping(ws))[0],ST_OK)
        self.assertEqual(self.server.users["fixture"].last_ip,"127.0.0.1")
        result=await self.handshake(header(self.secret,token=self.token()),direct=True)
        self.assertTrue(result.startswith(b"HTTP/1.1 404"))
        self.server._decoy.assert_not_awaited()

    async def test_invalid_enable_rotation_pauses_then_explicit_rollback(self):
        first=await self.handshake(header(self.secret,token=self.token()))
        self.assertEqual((await self.mux(first,"one"))[0],ST_OK)
        listener=self.listeners[0]
        pending_reader,pending_writer=await asyncio.open_connection("127.0.0.1",listener.sockets[0].getsockname()[1])
        pending_writer.write(b"GET /bridge HTTP/1.1\\r\\n")
        await pending_writer.drain()
        await asyncio.sleep(.01)
        bad=copy.deepcopy(self.config)
        bad["trusted_edge"]["secret_env"]="TAPIK_ABSENT_TEST_SECRET"
        with self.assertRaises(TrustedEdgeConfigError):
            self.server.apply_config(bad)
        self.assertTrue(self.server.edge_admission_failed)
        self.assertEqual(await asyncio.wait_for(pending_reader.read(),2),b"")
        pending_writer.close()
        await pending_writer.wait_closed()
        await asyncio.sleep(.02)
        self.assertFalse(self.server.users["fixture"].sessions)
        self.assertIsNone(await self.handshake(header(self.secret,token=self.token())))
        self.assertIsNone(await self.handshake(header(None,token=self.token()),direct=True))
        rollback=copy.deepcopy(self.config)
        rollback["trusted_edge"]={"enabled":False}
        self.server.apply_config(rollback)
        ws=await self.handshake(header(None,token=self.token()))
        self.assertEqual((await self.ping(ws))[0],ST_OK)
        self.assertEqual(self.server.users["fixture"].last_ip,"127.0.0.1")
        self.assertFalse(self.server.edge_admission_failed)

    async def test_invalid_first_enable_from_legacy_pauses_admission(self):
        legacy=copy.deepcopy(self.config)
        legacy.pop("trusted_edge")
        self.server.apply_config(legacy)
        ws=await self.handshake(header(None,token=self.token()))
        self.assertEqual((await self.ping(ws))[0],ST_OK)
        bad=copy.deepcopy(self.config)
        bad["trusted_edge"]["secret_env"]="TAPIK_ABSENT_TEST_SECRET"
        with self.assertRaises(TrustedEdgeConfigError):
            self.server.apply_config(bad)
        self.assertIsNone(await self.handshake(header(None,token=self.token())))
        self.server.apply_config(self.config)
        ws=await self.handshake(header(self.secret,token=self.token()))
        self.assertEqual((await self.ping(ws))[0],ST_OK)

if __name__=="__main__":
    unittest.main()
