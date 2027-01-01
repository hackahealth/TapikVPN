"""Synthetic local fixtures: real authenticated TLS, one MUX, two route choices."""
import asyncio
import copy
import json
import functools
import socket
import struct
import unittest
from unittest.mock import AsyncMock

from test_egress_sessions import NamedEgressSessions
from tapik_bridge.egress_policy import EgressDenied
from tapik_bridge.protocol import BridgeError
from tapik_bridge.service_routing import ServiceRouting

class ServiceRoutingTests(unittest.IsolatedAsyncioTestCase):
    tls_fixture=NamedEgressSessions.tls_fixture
    asyncSetUp=NamedEgressSessions.asyncSetUp
    configure=NamedEgressSessions.configure
    asyncTearDown=NamedEgressSessions.asyncTearDown
    client=NamedEgressSessions.client
    echo=NamedEgressSessions.echo

    async def socks(self,name,reader,writer):
        other=None
        try:
            if await reader.readexactly(3)!=b"\x05\x01\x00": return
            writer.write(b"\x05\x00"); await writer.drain()
            packet=await reader.readexactly(10)
            # Only a synthetic public fixture address; the fixture never
            # dials it, but captures the server-validated numeric target.
            if packet!=b"\x05\x01\x00\x01"+socket.inet_aton("8.8.8.8")+struct.pack("!H",self.target_port): return
            self.proxy_seen.append(name)
            peer,other=await asyncio.open_connection("127.0.0.1",self.target_port)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00"); await writer.drain()
            data=await reader.read(4096); other.write(data); await other.drain()
            writer.write(await peer.readexactly(len(data))); await writer.drain()
            await reader.read()
        except (OSError,asyncio.IncompleteReadError): pass
        finally:
            if other: other.close(); await other.wait_closed()
            writer.close(); await writer.wait_closed()

    def policy_cfg(self):
        cfg=copy.deepcopy(self.cfg)
        # Use two independent SOCKS fixture endpoints. No real Tor/OVPN.
        cfg["upstreams"][1].update(type="socks5",udp=False)
        cfg["upstreams"][1].pop("start",None)
        cfg["users"][0]["require_named_egress"]=True
        cfg["egress_policy"]["users"]["alice"]["allowed"].append("direct")
        cfg["smart_dns"]={"domains":["ai.example"],"servers":["8.8.8.8"],"provider":"shecan","default_mode":"off"}
        cfg["service_routing"]={"enabled":True,"groups":[
            {"id":"ai","label":"AI","domains":["ai.example"]},
            {"id":"social","label":"Social","domains":["social.example"]},
            {"id":"staff","label":"Staff","domains":["staff.example"]}],
            "users":{"alice":{"groups":{"ai":["office","smartdns","block"],"social":["local-tor","block"]},"default_routes":["block"]}}}
        return cfg

    def selected(self, groups=None, default="block", **kwargs):
        c=self.client(**kwargs)
        prior=c._hello
        selection={"version":1,"groups":groups if groups is not None else {"ai":"office","social":"local-tor"},"default":default}
        c._hello=lambda:json.dumps(dict(json.loads(prior()),service_routing=selection)).encode()
        return c,selection

    async def roundtrip_host(self,c,host,data):
        stream=await c._open_stream(host=host,port=self.target_port)
        try:
            await stream.write(data)
            self.assertEqual(await asyncio.wait_for(stream.read(),2),data)
        finally: stream.close()

    async def test_same_mux_two_named_destinations_and_accounting(self):
        await self.configure(self.policy_cfg())
        loop=asyncio.get_running_loop()
        real=loop.getaddrinfo
        async def resolver(host,port,*args,**kwargs):
            if host in ("ai.example","social.example"): return [(socket.AF_INET,socket.SOCK_STREAM,0,"",("8.8.8.8",port))]
            return await real(host,port,*args,**kwargs)
        loop.getaddrinfo=resolver
        try:
            c,selection=self.selected()
            self.assertEqual((await c.ping())["service_routing_ack"],dict(selection,accepted=True))
            await self.roundtrip_host(c,"ai.example",b"A")
            first=c._mux
            await self.roundtrip_host(c,"social.example",b"B")
            self.assertIs(first,c._mux)
            self.assertEqual(self.proxy_seen,["office","local-tor"])
            self.assertEqual(self.bridge.users["alice"].used,4)
            for host in ("staff.example","unlisted.example","8.8.8.8"):
                with self.assertRaises(BridgeError): await c._open_stream(host=host,port=self.target_port)
            with self.assertRaises(BridgeError): await c._open_stream(udp=True)
        finally: loop.getaddrinfo=real

    async def test_catalog_strict_unknown_and_revocation(self):
        cfg=self.policy_cfg()
        await self.configure(cfg)
        acct=await self.client(device="discovery").ping()
        cat=acct["service_routing"]
        self.assertEqual(set(g["id"] for g in cat["groups"]),{"ai","social"})
        self.assertNotIn("staff.example",repr(cat))
        self.assertFalse((await self.client(user="legacy").ping())["service_routing"]["enabled"])
        for opts in ({"groups":{"ai":"office"}},{"groups":{"ai":"office","social":"office"}},{"default":"office"},{"user":"legacy"}):
            c,_=self.selected(**opts)
            with self.assertRaises(BridgeError): await c.ping()
        c,_=self.selected(device="valid")
        await c.ping()
        self.bridge.smart_dns.resolve=AsyncMock(return_value=["8.8.8.8"])
        async def local(*args,**kwargs): return await asyncio.open_connection("127.0.0.1",self.target_port)
        self.bridge.egress_registry.connect=AsyncMock(side_effect=local)
        # Active connection revoked on ACL reload, not just later PING checks.
        smart,_=self.selected(groups={"ai":"smartdns","social":"block"},device="revoke-active")
        stream=await smart._open_stream(host="ai.example",port=self.target_port)
        await stream.write(b"active")
        self.assertEqual(await asyncio.wait_for(stream.read(),2),b"active")
        with self.assertRaises(BridgeError): await self.client(device="strict-default")._open_stream(host="127.0.0.1",port=self.target_port)
        cfg["service_routing"]["users"]["alice"]["groups"]["ai"]=["block"]
        await self.configure(cfg)
        with self.assertRaises(BridgeError): await c.ping()
        self.assertEqual(await asyncio.wait_for(stream.read(),2),b"")
        stream.close()
    
    async def test_scoped_smartdns_pins_address_without_network(self):
        await self.configure(self.policy_cfg())
        c,_=self.selected(groups={"ai":"smartdns","social":"local-tor"})
        self.bridge.smart_dns.resolve=AsyncMock(return_value=["8.8.8.8"])
        connect=AsyncMock(side_effect=lambda *args,**kwargs:asyncio.open_connection("127.0.0.1",self.target_port))
        async def local(*args,**kw):
            return await asyncio.open_connection("127.0.0.1",self.target_port)
        connect.side_effect=local
        self.bridge.egress_registry.connect=connect
        await self.roundtrip_host(c,"ai.example",b"S")
        self.bridge.smart_dns.resolve.assert_awaited_once_with("ai.example")
        self.assertEqual(connect.await_args.kwargs["requested"],"direct")
        self.assertEqual(connect.await_args.kwargs["validated_ip"],"8.8.8.8")
        self.bridge.smart_dns.resolve.side_effect=OSError("fixture resolver failure")
        with self.assertRaises(BridgeError): await c._open_stream(host="ai.example",port=self.target_port)
        self.assertEqual(connect.await_count,1)

    async def test_managed_group_schema_rejects_overlap_and_unauthorized_dns(self):
        cfg=self.policy_cfg()
        cfg["service_routing"]["groups"][1]["domains"]=["x.ai.example"]
        with self.assertRaises(EgressDenied): self.bridge.apply_config(cfg)
        cfg=self.policy_cfg()
        cfg["service_routing"]["users"]["alice"]["groups"]["social"].append("smartdns")
        with self.assertRaises(EgressDenied): self.bridge.apply_config(cfg)
    
    async def test_mandatory_block_and_quota(self):
        cfg=self.policy_cfg()
        cfg["route_rules"]=[{"domains":["ai.example"],"upstream":"block"}]
        await self.configure(cfg)
        self.bridge.smart_dns.resolve=AsyncMock(return_value=["8.8.8.8"])
        c,_=self.selected(groups={"ai":"smartdns","social":"block"})
        with self.assertRaises(BridgeError): await c._open_stream(host="ai.example",port=self.target_port)
        self.bridge.smart_dns.resolve.assert_not_awaited()
        cfg=self.policy_cfg(); cfg["users"][0]["quota_gb"]=1
        await self.configure(cfg)
        self.bridge.users["alice"].used=self.bridge.users["alice"].quota
        with self.assertRaises(BridgeError): await c.ping()
