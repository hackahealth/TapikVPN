"""Real desktop local SOCKS address -> authenticated TLS/MUX -> connected UDP."""
import asyncio
import json
import socket
import unittest
from types import SimpleNamespace
import test_service_udp_server as fixture
from tapik_bridge.protocol import BridgeError, encode_address, decode_address, read_socks_address
from tapik_bridge.client import BridgeClient
from tapik_bridge.client_service_routing import discovery, validate_udp_ack

class LocalSocksUdp(unittest.IsolatedAsyncioTestCase):
    tls_fixture=fixture.NamedUdpTests.tls_fixture
    configure=fixture.NamedUdpTests.configure
    async def asyncSetUp(self):
        await fixture.NamedUdpTests.asyncSetUp(self)
        for group in self.cfg['service_routing']['groups']:
            group['domains']=[name+'.com' for name in group['domains']]
        self.cfg['smart_dns']['domains']=['ai.example.com']
        await self.configure(self.cfg)
        class Lookup:
            async def resolve(self,name):
                if name not in ('ai.example.com','social.example.com'):
                    raise OSError('unexpected fixture DNS')
                return ['8.8.8.8']
        self.bridge.doh=Lookup()
    asyncTearDown=fixture.NamedUdpTests.asyncTearDown
    client=fixture.NamedUdpTests.client
    socks=fixture.NamedUdpTests.socks
    echo=fixture.NamedUdpTests.echo

    def selected(self,udp=True,**opts):
        return self.client(service_routing={"version":1,"groups":{"ai":"direct","social":"local-tor"},"default":"block"},
                           service_udp=udp,listen_port=0,**opts)

    async def connect_udp(self,client):
        info=await client.ping()
        self.assertTrue(discovery(info).udp_direct)
        await client.start_async()
        r,w=await asyncio.open_connection("127.0.0.1",client.listen_port)
        self.addAsyncCleanup(self.close_writer,w)
        w.write(b"\x05\x01\x00"); await w.drain()
        self.assertEqual(await r.readexactly(2),b"\x05\x00")
        w.write(b"\x05\x03\x00"+encode_address("0.0.0.0",0)); await w.drain()
        self.assertEqual(await r.readexactly(3),b"\x05\x00\x00")
        host,port=await read_socks_address(r)
        self.assertEqual(host,"127.0.0.1")
        queue=asyncio.Queue()
        class Receiver(asyncio.DatagramProtocol):
            def datagram_received(self,data,addr): queue.put_nowait(data)
        transport,_=await asyncio.get_running_loop().create_datagram_endpoint(Receiver,remote_addr=(host,port))
        self.addCleanup(transport.close)
        return transport,queue,(host,port)

    async def close_writer(self,w):
        w.close(); await asyncio.wait_for(w.wait_closed(),2)

    async def test_local_socks_original_host_and_peer_binding(self):
        c=self.selected()
        transport,queue,local=await self.connect_udp(c)
        def request(host,data):
            return b"\x00\x00\x00"+encode_address(host,self.udp_port)+data
        transport.sendto(request("ai.example.com",b"local"))
        answer=await asyncio.wait_for(queue.get(),2)
        ip,port,offset=decode_address(answer,3)
        self.assertEqual((ip,port,answer[offset:]),("8.8.8.8",self.udp_port,b"local"))
        self.assertTrue(c.negotiated_service_udp)
        intruder,_=await asyncio.get_running_loop().create_datagram_endpoint(asyncio.DatagramProtocol,remote_addr=local)
        self.addCleanup(intruder.close)
        intruder.sendto(request("ai.example.com",b"foreign-peer"))
        transport.sendto(request("8.8.8.8",b"numeric"))
        transport.sendto(request("social.example.com",b"blocked-upstream"))
        await asyncio.sleep(.1)
        self.assertEqual(self.packets,[b"local"])
        transport.sendto(request("ai.example.com",b"again"))
        self.assertEqual((await asyncio.wait_for(queue.get(),2))[-5:],b"again")
        self.assertEqual(self.packets,[b"local",b"again"])

    async def test_disabled_optin_and_missing_ack_refuse(self):
        c=self.selected(udp=False,device="tcp-only")
        self.assertNotIn("service_udp_ack",await c.ping())
        await c.start_async()
        self.assertFalse(c.negotiated_service_udp)
        with self.assertRaises(BridgeError): await c._open_stream(True,"ai.example.com",self.udp_port)
        config=self.cfg.copy()
        config["service_routing"]=dict(self.cfg["service_routing"],udp_direct=False)
        await self.configure(config)
        c=self.selected(device="denied")
        with self.assertRaises(BridgeError): await c.start_async()
        self.assertIsNone(c._socks_server)

    async def test_capability_ack_and_constructor_validation(self):
        c=self.selected()
        info=await c.ping()
        self.assertTrue(validate_udp_ack(info,c.service_routing))
        for invalid in ({"version":True,"accepted":True},{"version":1,"accepted":False},{"version":1,"accepted":True,"extra":1},None):
            with self.assertRaises(ValueError): validate_udp_ack(dict(info,service_udp_ack=invalid),c.service_routing)
        with self.assertRaises(ValueError):
            BridgeClient("127.0.0.1",1,"u","p",service_udp=True)
        with self.assertRaises(ValueError):
            BridgeClient("127.0.0.1",1,"u","p",service_routing={"version":1,"groups":{},"default":"block"},service_udp=True)

class DesktopProfiles(unittest.TestCase):
    def test_windows_and_linux_saved_udp_optin_requires_direct(self):
        from tapik_bridge.windows_service_dialog import profile_with_policy
        from tapik_bridge.windows_egress import route_for_profile, save_profile_mode
        from tapik_bridge.client_service_routing import Group,ServiceCatalog
        from tapik_bridge.linux_client import service_policy
        grant=ServiceCatalog((Group("ai","AI",("direct","block")),),("block",),True)
        profile=profile_with_policy({"protocol":"Tapik Bridge"},grant,{"ai":"direct"},"block",True)
        self.assertTrue(profile["bridge_service_udp"])
        self.assertEqual(route_for_profile(profile),"service-routing")
        self.assertNotIn("bridge_service_udp",save_profile_mode(profile,"inherit"))
        denied=ServiceCatalog(grant.groups,grant.default_routes,False)
        with self.assertRaises(ValueError):
            profile_with_policy({"protocol":"Tapik Bridge"},denied,{"ai":"direct"},"block",True)
        lp={"tls":True,"smart_dns_mode":"inherit","egress_route":None,"service_routing":profile["bridge_service_routing"],"service_udp":True}
        self.assertEqual(service_policy(lp),profile["bridge_service_routing"])
        with self.assertRaises(SystemExit): service_policy(dict(lp,service_routing=None))
