"""Synthetic tests for the optional local HTTP CONNECT companion. No external network."""
import asyncio
import base64
import socket
import ssl
import shutil
import unittest
from dataclasses import replace
from unittest.mock import AsyncMock, patch

from tapik_bridge.direct_http_connect import (parse_connect, ConnectError, HTTP_OK, HTTP_AUTH, HTTP_BAD,
                                             HTTP_FORBIDDEN, HTTP_FAILED, MAX_HEADER_BYTES)
from tapik_bridge.direct_smartdns import DirectSmartDnsDenied
from tapik_bridge.direct_smartdns_proxy import DirectSmartDNSProxy
from tapik_bridge import direct_smartdns_proxy as module
from test_direct_smartdns_proxy import adapter, safe, REAL_DIAL, contexts

REAL_LISTEN = asyncio.start_server


def header(endpoint, *, authority="example.org:443", host=None, auth=True, password=None,
           method="CONNECT", version="HTTP/1.1", extra=(), credential=None):
    host = authority if host is None else host
    fields = [f"{method} {authority} {version}", f"Host: {host}"]
    if auth:
        value = credential or base64.b64encode((endpoint.username + ":" +
                                (endpoint.password if password is None else password)).encode()).decode()
        fields.append("Proxy-Authorization: Basic " + value)
    fields.extend(extra)
    return ("\r\n".join(fields) + "\r\n\r\n").encode("ascii")


async def http_request(endpoint, raw=None, **kwargs):
    reader, writer = await REAL_DIAL(endpoint.host, endpoint.port)
    writer.write(raw if raw is not None else header(endpoint, **kwargs))
    try:
        await writer.drain()
        reply = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
    except asyncio.IncompleteReadError as error:
        reply = error.partial
    except (OSError, ConnectionError):
        reply = b""
    return reader, writer, reply


async def closed(reader):
    try:
        return await asyncio.wait_for(reader.read(), 3) == b""
    except (OSError, ConnectionError):
        return True


async def dispose(writer):
    writer.close()
    try:
        await writer.wait_closed()
    except (OSError, ConnectionError, ssl.SSLError):
        pass


class ParserTest(unittest.TestCase):
    class Endpoint:
        username = "local-user"
        password = "local-password"
    endpoint = Endpoint()

    def parse(self, raw):
        return parse_connect(raw, username=self.endpoint.username, password=self.endpoint.password)

    def test_valid_browser_like_connect(self):
        raw = header(self.endpoint, authority="Example.org:443", host="example.org:443",
                     extra=("Proxy-Connection: keep-alive", "User-Agent: Chromium fixture",
                            "Accept: */*", "Connection: keep-alive"))
        self.assertEqual(self.parse(raw), "example.org")

    def test_refuses_unsafe_or_ambiguous_fields(self):
        endpoint = self.endpoint
        for kwargs in ({"method":"GET"}, {"version":"HTTP/1.0"}, {"authority":"https://example.org:443"},
                       {"authority":"example.org:80"}, {"authority":"127.0.0.1:443"},
                       {"authority":"[::1]:443"}, {"authority":"user@example.org:443"},
                       {"authority":"example.org:443/path"}, {"host":"other.org:443"},
                       {"extra":("Host: example.org:443",)}, {"extra":("Content-Length: 0",)},
                       {"extra":("Transfer-Encoding: chunked",)}, {"extra":("Upgrade: websocket",)},
                       {"extra":("Cookie: secret",)}, {"extra":("Authorization: Bearer secret",)},
                       {"extra":("Proxy-Authorization: Basic abc",)}, {"extra":("X-Unknown: value",)},
                       {"extra":(" Connection: keep-alive",)}, {"extra":("Connection: Upgrade",)}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ConnectError):
                self.parse(header(endpoint, **kwargs))
        for raw in (b"", b"CONNECT example.org:443 HTTP/1.1\n\n",
                    b"x"*(MAX_HEADER_BYTES+1), header(endpoint) + b"body",
                    header(endpoint).replace(b"Host:", b"Host:\t"),
                    header(endpoint).replace(b"example.org", b"x\xff.org")):
            with self.subTest(raw=raw[:40]), self.assertRaises(ConnectError):
                self.parse(raw)

    def test_missing_bad_or_malformed_auth_gets_challenge(self):
        for kwargs in ({"auth":False}, {"password":"wrong"}, {"credential":"not-base64!"},
                       {"credential":base64.b64encode(b"no-colon").decode()}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ConnectError) as error:
                self.parse(header(self.endpoint, **kwargs))
            self.assertEqual(error.exception.reply, HTTP_AUTH)
            self.assertNotIn("local-password", str(error.exception))


class CompanionGuards(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dns=adapter()
        self.state=safe()
        self.lock=asyncio.Lock()
        self.proxy=DirectSmartDNSProxy(self.dns,state=lambda:self.state,transition_guard=self.lock)
        self.addAsyncCleanup(self.proxy.stop)

    async def start(self):
        socks=await self.proxy.start(confirmed=True,http_connect=True)
        http=self.proxy.http_endpoint
        self.assertIsNotNone(http)
        self.assertEqual((socks.host,http.host),("127.0.0.1","127.0.0.1"))
        self.assertNotEqual(socks.port,http.port)
        self.assertNotEqual((socks.username,socks.password),(http.username,http.password))
        self.assertNotIn(http.username,repr(http))
        self.assertNotIn(http.password,repr(http))
        return socks,http

    async def test_optional_and_consent_required(self):
        with self.assertRaises(DirectSmartDnsDenied):
            await self.proxy.start(confirmed=False,http_connect=True)
        with self.assertRaises(DirectSmartDnsDenied):
            await self.proxy.start(confirmed=True,http_connect="yes")
        self.state=replace(safe(),kill_switch_active=True)
        with self.assertRaises(DirectSmartDnsDenied):
            await self.proxy.start(confirmed=True,http_connect=True)
        self.assertIsNone(self.proxy.http_endpoint)
        self.state=safe()
        await self.proxy.start(confirmed=True)
        self.assertIsNone(self.proxy.http_endpoint)
        await self.proxy.stop()
        await self.start()
        self.dns._resolver.resolve.assert_not_awaited()

    async def test_unauth_invalid_out_of_scope_never_resolve_or_dial(self):
        socks,http=await self.start()
        with patch.object(module.asyncio,"open_connection",new=AsyncMock()) as dial:
            for kwargs,expected in (({"auth":False},HTTP_AUTH),({"password":"wrong"},HTTP_AUTH),
                                     ({"credential":base64.b64encode((socks.username+":"+socks.password).encode()).decode()},HTTP_AUTH),
                                     ({"authority":"unapproved.org:443"},HTTP_FORBIDDEN),
                                     ({"authority":"127.0.0.1:443"},HTTP_BAD),
                                     ({"authority":"example.org:80"},HTTP_BAD),
                                     ({"method":"GET"},HTTP_BAD),
                                     ({"host":"unapproved.org:443"},HTTP_BAD),
                                     ({"extra":("Content-Length: 1",)},HTTP_BAD)):
                with self.subTest(kwargs=kwargs):
                    r,w,reply=await http_request(http,**kwargs)
                    self.assertEqual(reply,expected)
                    self.assertTrue(await closed(r))
                    await dispose(w)
            self.dns._resolver.resolve.assert_not_awaited()
            dial.assert_not_awaited()

    async def test_oversized_header_no_resolve(self):
        _,http=await self.start()
        raw=b"CONNECT example.org:443 HTTP/1.1\r\nUser-Agent: "+b"a"*(MAX_HEADER_BYTES+100)+b"\r\n\r\n"
        with patch.object(module.asyncio,"open_connection",new=AsyncMock()) as dial:
            r,w,reply=await http_request(http,raw)
            self.assertNotEqual(reply,HTTP_OK)
            self.assertTrue(await closed(r))
            self.dns._resolver.resolve.assert_not_awaited()
            dial.assert_not_awaited()
            await dispose(w)

    async def test_joint_stop_and_rotation(self):
        socks,http=await self.start()
        sr,sw=await REAL_DIAL(socks.host,socks.port)
        hr,hw=await REAL_DIAL(http.host,http.port)
        await self.proxy.stop()
        self.assertIsNone(self.proxy.endpoint)
        self.assertIsNone(self.proxy.http_endpoint)
        self.assertTrue(await closed(sr))
        self.assertTrue(await closed(hr))
        for ep in (socks,http):
            with self.assertRaises(OSError):
                await REAL_DIAL(ep.host,ep.port)
        await dispose(sw)
        await dispose(hw)
        later,new_http=await self.start()
        self.assertNotEqual((http.username,http.password),(new_http.username,new_http.password))
        self.assertNotEqual((socks.username,socks.password),(later.username,later.password))

    async def test_unknown_state_aborts_both_idle_clients(self):
        socks,http=await self.start()
        sr,sw=await REAL_DIAL(socks.host,socks.port)
        hr,hw=await REAL_DIAL(http.host,http.port)
        self.state=None
        self.assertTrue(await closed(sr))
        self.assertTrue(await closed(hr))
        self.assertIsNone(self.proxy.endpoint)
        self.assertIsNone(self.proxy.http_endpoint)
        self.dns._resolver.resolve.assert_not_awaited()
        await dispose(sw)
        await dispose(hw)

    async def test_unvetted_answers_and_failed_numeric_dial_no_fallback(self):
        _,http=await self.start()
        with patch.object(module.asyncio,"open_connection",new=AsyncMock(side_effect=OSError("fixture"))) as dial:
            self.dns._resolver.resolve.return_value=["8.8.4.4","127.0.0.1"]
            r,w,reply=await http_request(http)
            self.assertEqual(reply,HTTP_FAILED)
            dial.assert_not_awaited()
            await dispose(w)
            self.dns._resolver.resolve.return_value=["8.8.4.4","1.1.1.1"]
            r,w,reply=await http_request(http)
            self.assertEqual(reply,HTTP_FAILED)
            dial.assert_awaited_once()
            self.assertEqual(dial.call_args.args,("8.8.4.4",443))
            self.assertEqual(dial.call_args.kwargs["flags"],socket.AI_NUMERICHOST)
            await dispose(w)

    async def test_companion_bind_failure_cleans_first_listener(self):
        created=[]
        async def listen(*args,**kwargs):
            if created:
                raise OSError("fixture bind failure")
            server=await REAL_LISTEN(*args,**kwargs)
            created.append(server)
            return server
        with patch.object(module.asyncio,"start_server",side_effect=listen):
            with self.assertRaises(OSError):
                await self.proxy.start(confirmed=True,http_connect=True)
        self.assertEqual(len(created),1)
        self.assertEqual(created[0].sockets,())
        self.assertIsNone(self.proxy.endpoint)
        self.assertIsNone(self.proxy.http_endpoint)
        await self.start()

    async def test_stop_during_companion_start_cleans_pending_listener(self):
        created=[]
        waiting=asyncio.Event()
        release=asyncio.Event()
        async def listen(*args,**kwargs):
            if created:
                waiting.set()
                await release.wait()
            server=await REAL_LISTEN(*args,**kwargs)
            created.append(server)
            return server
        with patch.object(module.asyncio,"start_server",side_effect=listen):
            pending=asyncio.create_task(self.proxy.start(confirmed=True,http_connect=True))
            await asyncio.wait_for(waiting.wait(),2)
            await self.proxy.stop()
            release.set()
            with self.assertRaises(DirectSmartDnsDenied):
                await pending
        self.assertEqual(len(created),2)
        self.assertTrue(all(server.sockets==() for server in created))
        self.assertIsNone(self.proxy.endpoint)
        self.assertIsNone(self.proxy.http_endpoint)

    async def test_stop_while_waiting_for_guard_refuses_start(self):
        await self.lock.acquire()
        try:
            pending=asyncio.create_task(self.proxy.start(confirmed=True,http_connect=True))
            await asyncio.sleep(.02)
            await self.proxy.stop()
        finally:
            self.lock.release()
        with self.assertRaises(DirectSmartDnsDenied):
            await pending
        self.assertIsNone(self.proxy.endpoint)
        self.assertIsNone(self.proxy.http_endpoint)
        self.dns._resolver.resolve.assert_not_awaited()

    async def test_shared_client_limit(self):
        socks,http=await self.start()
        with patch.object(module,"_MAX_CLIENTS",2):
            sr,sw=await REAL_DIAL(socks.host,socks.port)
            hr,hw=await REAL_DIAL(http.host,http.port)
            await asyncio.sleep(.03)
            r,w=await REAL_DIAL(http.host,http.port)
            self.assertTrue(await closed(r))
            await dispose(w)
            await self.proxy.stop()
            self.assertTrue(await closed(sr))
            self.assertTrue(await closed(hr))
            await dispose(sw)
            await dispose(hw)

    async def test_transition_guard_blocks_http_dial(self):
        _,http=await self.start()
        await self.lock.acquire()
        try:
            with patch.object(module,"_LOCK_TIMEOUT",.03), patch.object(module.asyncio,"open_connection",new=AsyncMock()) as dial:
                r,w,reply=await http_request(http)
                self.assertNotEqual(reply,HTTP_OK)
                self.dns._resolver.resolve.assert_not_awaited()
                dial.assert_not_awaited()
                await dispose(w)
        finally:
            self.lock.release()


@unittest.skipUnless(shutil.which("openssl"),"openssl fixture needed")
class CompanionTls(unittest.IsolatedAsyncioTestCase):
    asyncSetUp=CompanionGuards.asyncSetUp
    start=CompanionGuards.start
    async def test_actual_inner_tls_preserved_and_revocation_aborts_both(self):
        socks,http=await self.start()
        context,trust=contexts()
        sni=[]
        received=[]
        context.set_servername_callback(lambda sock,name,ctx:sni.append(name))
        async def echo(r,w):
            try:
                while True:
                    data=await r.read(1024)
                    if not data:
                        break
                    received.append(data)
                    w.write(data)
                    await w.drain()
            finally:
                w.close()
        target=await REAL_LISTEN(echo,"127.0.0.1",0,ssl=context)
        async def dial(ip,port,**kwargs):
            self.assertEqual((ip,port),("8.8.4.4",443))
            self.assertTrue(self.lock.locked())
            return await REAL_DIAL("127.0.0.1",target.sockets[0].getsockname()[1],**kwargs)
        try:
            with patch.object(module.asyncio,"open_connection",side_effect=dial):
                r,w,reply=await http_request(http)
                self.assertEqual(reply,HTTP_OK)
                await asyncio.wait_for(w.start_tls(trust,server_hostname="example.org"),2)
                w.write(b"opaque inner TLS")
                await w.drain()
                self.assertEqual(await asyncio.wait_for(r.readexactly(16),2),b"opaque inner TLS")
                self.assertEqual(sni,["example.org"])
                self.assertEqual(received,[b"opaque inner TLS"])
                sr,sw=await REAL_DIAL(socks.host,socks.port)
                self.state=replace(safe(),vpn_connecting=True)
                self.assertTrue(await closed(r))
                self.assertTrue(await closed(sr))
                self.assertIsNone(self.proxy.endpoint)
                self.assertIsNone(self.proxy.http_endpoint)
                await dispose(w)
                await dispose(sw)
        finally:
            target.close()
            await target.wait_closed()

    async def test_wrong_sni_and_plain_http_never_forward(self):
        _,http=await self.start()
        context,trust=contexts()
        seen=[]
        async def raw(r,w):
            try:
                seen.append(await asyncio.wait_for(r.read(),2))
            finally:
                await dispose(w)
        target=await REAL_LISTEN(raw,"127.0.0.1",0)
        async def dial(ip,port,**kwargs):
            self.assertEqual((ip,port),("8.8.4.4",443))
            return await REAL_DIAL("127.0.0.1",target.sockets[0].getsockname()[1],**kwargs)
        try:
            with patch.object(module.asyncio,"open_connection",side_effect=dial):
                r,w,reply=await http_request(http)
                self.assertEqual(reply,HTTP_OK)
                with self.assertRaises((ConnectionError,ssl.SSLError,asyncio.IncompleteReadError)):
                    await asyncio.wait_for(w.start_tls(trust,server_hostname="wrong.org"),2)
                await dispose(w)
                r,w,reply=await http_request(http)
                self.assertEqual(reply,HTTP_OK)
                w.write(b"GET / HTTP/1.1\r\n\r\n")
                await w.drain()
                self.assertTrue(await closed(r))
                await dispose(w)
                for _ in range(20):
                    if len(seen)==2: break
                    await asyncio.sleep(.01)
                self.assertEqual(seen,[b"",b""])
        finally:
            target.close()
            await target.wait_closed()
