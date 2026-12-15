"""Run with SINGBOX_TEST_BINARY=<sing-box 1.12.25> for real DNS + bridge integration."""
import asyncio
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import unittest

import test_regressions as regression
from test_regressions import app, ns
from tapik_bridge.protocol import encode_address

CORE = os.environ.get('SINGBOX_TEST_BINARY', '')


@unittest.skipUnless(CORE and os.path.isfile(CORE), 'SINGBOX_TEST_BINARY is not available')
class FullBridgeDNS(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = regression.BridgeIntegration.asyncSetUp
    asyncTearDown = regression.BridgeIntegration.asyncTearDown
    client = regression.BridgeIntegration.client

    async def test_full_system_dns_and_domain_connection(self):
        client = self.client()
        client.listen_port = 0
        await client.start_async()
        obj = app({'route_mode':'full','bypass_updates':False})
        obj.active_protocol = 'Tapik Bridge'
        cfg = ns['build_singbox_config_from_outbound']({
            'type':'socks','tag':'proxy','server':'127.0.0.1','server_port':client.listen_port})
        cfg = obj._apply_route_policy(cfg, ipv6_ok=False)
        def free_port():
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0)); return sock.getsockname()[1]
        dns_port, socks_port = free_port(), free_port()
        # Replace TUN only; retain the production DNS/routing/outbound configuration.
        cfg['inbounds'] = [
            {'type':'direct','listen':'127.0.0.1','listen_port':dns_port,'override_address':'1.1.1.1','override_port':53},
            {'type':'mixed','listen':'127.0.0.1','listen_port':socks_port}]
        path = Path(self.tmp.name)/'singbox.json';path.write_text(json.dumps(cfg))
        names = []
        async def open_target(host,port):
            # Only the bridge sees the original name. No public DNS/network is used.
            names.append(host)
            self.assertEqual(host,'www.example.test')
            self.assertEqual(port,self.target_port)
            return await asyncio.open_connection('127.0.0.1',self.target_port)
        self.s._open_target = open_target
        with open(Path(self.tmp.name)/'singbox.log','w+') as log:
            proc = subprocess.Popen([CORE,'run','-c',str(path)],stdout=log,stderr=log)
            try:
                for _ in range(40):
                    if proc.poll() is not None:
                        log.seek(0);self.fail(log.read())
                    log.flush();log.seek(0)
                    if 'sing-box started' in log.read():break
                    await asyncio.sleep(.05)
                else:self.fail('sing-box did not start')
                def query(kind):
                    qname=b''.join(bytes([len(part)])+part.encode() for part in 'www.example.test'.split('.'))+b'\0'
                    request=struct.pack('!HHHHHH',42,0x100,1,0,0,0)+qname+struct.pack('!HH',kind,1)
                    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                        sock.settimeout(3);sock.sendto(request,('127.0.0.1',dns_port));return sock.recv(4096)
                answer=await asyncio.to_thread(query,1)
                self.assertEqual(struct.unpack('!H',answer[2:4])[0]&15,0)
                self.assertEqual(struct.unpack('!H',answer[6:8])[0],1)
                address=str(ipaddress.IPv4Address(answer[-4:]))
                self.assertIn(ipaddress.ip_address(address),ipaddress.ip_network('198.18.0.0/15'))
                answer6=await asyncio.to_thread(query,28)
                self.assertEqual(struct.unpack('!H',answer6[6:8])[0],0)
                reader,writer=await asyncio.open_connection('127.0.0.1',socks_port)
                try:
                    writer.write(b'\x05\x01\x00');await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(2),3),b'\x05\x00')
                    writer.write(b'\x05\x01\x00'+encode_address(address,self.target_port));await writer.drain()
                    reply=await asyncio.wait_for(reader.readexactly(10),3)
                    self.assertEqual(reply[1],0)
                    writer.write(b'full-system-test');await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(16),3),b'full-system-test')
                finally:writer.close();await writer.wait_closed()
                self.assertIn('www.example.test',names)
            finally:
                proc.terminate();await asyncio.to_thread(proc.wait,5)
