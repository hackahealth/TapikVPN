"""Authenticated MUX UDP fixture, direct-only and hostname-bound."""
import asyncio
import copy
import json
import socket
import unittest
from unittest.mock import AsyncMock
from test_service_routing_server import ServiceRoutingTests
from tapik_bridge.protocol import BridgeError, encode_address, decode_address

class NamedUdpTests(unittest.IsolatedAsyncioTestCase):
    tls_fixture=ServiceRoutingTests.tls_fixture
    configure=ServiceRoutingTests.configure
    asyncTearDown=ServiceRoutingTests.asyncTearDown
    client=ServiceRoutingTests.client
    socks=ServiceRoutingTests.socks
    echo=ServiceRoutingTests.echo

    async def asyncSetUp(self):
        await ServiceRoutingTests.asyncSetUp(self)
        self.packets=[]
        outer=self
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self,transport): self.transport=transport
            def datagram_received(self,data,addr):
                outer.packets.append(data); self.transport.sendto(data,addr)
        self.udp_target,_=await asyncio.get_running_loop().create_datagram_endpoint(Echo,local_addr=("127.0.0.1",0))
        self.addCleanup(self.udp_target.close)
        self.udp_port=self.udp_target.get_extra_info("sockname")[1]
        self.cfg=ServiceRoutingTests.policy_cfg(self)
        self.cfg["service_routing"]["udp_direct"]=True
        self.cfg["service_routing"]["users"]["alice"]["groups"]["ai"].append("direct")
        await self.configure(self.cfg)
        loop=asyncio.get_running_loop()
        original=loop.getaddrinfo
        async def resolver(host,port,*args,**kwargs):
            if host in ("ai.example","social.example"):
                return [(socket.AF_INET,socket.SOCK_DGRAM,0,"",("8.8.8.8",port))]
            return await original(host,port,*args,**kwargs)
        loop.getaddrinfo=resolver
        self.addCleanup(setattr,loop,"getaddrinfo",original)
        self.binds=[]
        self.pinned="8.8.8.8"
        actual=self.bridge._bind_service_udp
        async def bind(address,port,replies):
            self.binds.append((address,port))
            self.assertEqual(address,self.pinned)
            self.assertEqual(port,self.udp_port)
            # Numeric pin verified at boundary; actual kernel UDP socket only
            # connects to the isolated loopback echo fixture, not public IP.
            return await actual("127.0.0.1",port,replies)
        self.bridge._bind_service_udp=bind

    def selected(self,udp=1,route="direct",device="selected",user="alice"):
        c=self.client(user=user,device=device)
        prior=c._hello
        policy={"version":1,"groups":{"ai":route,"social":"local-tor"},"default":"block"}
        def hello():
            data=dict(json.loads(prior()),service_routing=policy)
            if udp is not None: data["service_udp_version"]=udp
            return json.dumps(data).encode()
        c._hello=hello
        return c

    async def association(self,c,host="ai.example",port=None):
        m=await c._get_session()
        return await m.open_stream(udp=True,address=encode_address(host,port or self.udp_port))

    async def test_real_local_udp_one_named_peer_and_accounting(self):
        c=self.selected()
        info=await c.ping()
        caps=info["service_routing_capabilities"]
        self.assertEqual(info["service_udp_ack"],{"version":1,"accepted":True})
        self.assertTrue(caps["routes"]["direct"]["udp"])
        self.assertTrue(caps["routes"]["direct"]["quic"])
        self.assertFalse(caps["routes"]["local-tor"]["udp"])
        self.assertFalse(caps["routes"]["smartdns"]["udp"])
        stream=await self.association(c)
        try:
            for data in (b"first",b"second"):
                await stream.write_message(encode_address("ai.example",self.udp_port)+data)
                answer=await asyncio.wait_for(stream.read_message(),2)
                host,port,offset=decode_address(answer)
                self.assertEqual((host,port,answer[offset:]),("8.8.8.8",self.udp_port,data))
            self.assertEqual(self.packets,[b"first",b"second"])
            self.assertEqual(self.binds,[("8.8.8.8",self.udp_port)])
            self.assertEqual(self.bridge.users["alice"].used,2*(len(b"first")+len(b"second")))
            await stream.write_message(encode_address("social.example",self.udp_port)+b"wrong")
            self.assertIsNone(await asyncio.wait_for(stream.read_message(),2))
            self.assertEqual(self.packets,[b"first",b"second"])
        finally: stream.close()

    async def test_negotiation_and_denials(self):
        old=self.selected(udp=None,device="old")
        self.assertNotIn("service_udp_ack",await old.ping())
        with self.assertRaises(BridgeError): await self.association(old)
        c=self.selected(device="current")
        for host,port in [("8.8.8.8",self.udp_port),("social.example",self.udp_port),("staff.example",self.udp_port),("ai.example",53),("ai.example",853)]:
            with self.subTest(host=host,port=port),self.assertRaises(BridgeError):
                await self.association(c,host,port)
        for c in (self.selected(udp=True,device="wrongtype"),self.selected(route="smartdns",device="dns"),self.selected(user="legacy",device="wronguser")):
            with self.assertRaises(BridgeError): await c.ping()
        self.assertEqual(self.binds,[])
        cfg=copy.deepcopy(self.cfg); cfg["service_routing"].pop("udp_direct")
        await self.configure(cfg)
        discovery=await self.client().ping()
        self.assertFalse(discovery["service_routing_capabilities"]["routes"]["direct"]["udp"])
        with self.assertRaises(BridgeError): await self.selected(device="disabled").ping()

    async def test_mandatory_rules_private_and_revoke(self):
        for rule in ({"domains":["ai.example"],"upstream":"block"},{"ip_cidr":["8.8.8.8/32"],"upstream":"block"}):
            cfg=copy.deepcopy(self.cfg); cfg["route_rules"]=[rule]
            await self.configure(cfg)
            with self.assertRaises(BridgeError): await self.association(self.selected(device="rules"))
        self.assertEqual(self.binds,[])
        await self.configure(self.cfg)
        self.bridge.doh=type("Fixture",(),{"resolve":AsyncMock(return_value=["127.0.0.1"])})()
        with self.assertRaises(BridgeError): await self.association(self.selected(device="private"))
        self.bridge.doh=None
        c=self.selected(device="active")
        stream=await self.association(c)
        await stream.write_message(encode_address("ai.example",self.udp_port)+b"active")
        self.assertIsNotNone(await asyncio.wait_for(stream.read_message(),2))
        revoked=copy.deepcopy(self.cfg); revoked["service_routing"]["udp_direct"]=False
        await self.configure(revoked)
        self.assertIsNone(await asyncio.wait_for(stream.read_message(),2))
        stream.close()
        self.assertEqual(self.packets,[b"active"])

    async def test_invalid_setting_rejected(self):
        cfg=copy.deepcopy(self.cfg); cfg["service_routing"]["udp_direct"]="yes"
        with self.assertRaises(ValueError): self.bridge.apply_config(cfg)

    async def test_ipv6_header_payload_boundary_and_malformed_frame(self):
        self.pinned="2606:4700:4700::1111"
        self.bridge.doh=type("Fixture",(),{"resolve":AsyncMock(return_value=[self.pinned])})()
        c=self.selected(device="ipv6")
        stream=await self.association(c)
        data=b"x"*65507
        await stream.write_message(encode_address("ai.example",self.udp_port)+data)
        answer=await asyncio.wait_for(stream.read_message(),3)
        ip,port,offset=decode_address(answer)
        self.assertEqual((ip,port,answer[offset:]),(self.pinned,self.udp_port,data))
        self.assertLessEqual(len(answer),65535)
        await stream.write_message(encode_address("ai.example",self.udp_port)+b"x"*65508)
        self.assertIsNone(await asyncio.wait_for(stream.read_message(),2))
        self.assertEqual(self.packets,[data])
        second=await self.association(c)
        await second.write_message(b"\x03\xffbad")
        self.assertIsNone(await asyncio.wait_for(second.read_message(),2))
        self.assertEqual(self.packets,[data])

    async def test_concurrent_udp_associations_share_quota(self):
        c=self.selected(device="quota")
        a,b=await asyncio.gather(self.association(c),self.association(c))
        for stream,data in [(a,b"A"),(b,b"B")]:
            await stream.write_message(encode_address("ai.example",self.udp_port)+data)
            self.assertIsNotNone(await asyncio.wait_for(stream.read_message(),2))
        self.assertEqual(self.bridge.users["alice"].used,4)
        self.bridge.users["alice"].quota=5
        await a.write_message(encode_address("ai.example",self.udp_port)+b"blocked")
        self.assertIsNone(await asyncio.wait_for(a.read_message(),2))
        self.assertIsNone(await asyncio.wait_for(b.read_message(),2))
        self.assertNotIn(b"blocked",self.packets)
