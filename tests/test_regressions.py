"""Regression scenarios from the initial review, now run against the current source.
Windows function bodies are loaded without winreg/GUI side effects; Bridge tests
use real loopback TCP/UDP/TLS. No Windows network commands execute in this suite.
"""
import ast
import asyncio
import base64
import collections
import fnmatch
import functools
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch
import urllib.parse
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).parent
sys.path.insert(0, str(ROOT))
from tapik_bridge import protocol as p, selfupdate, winproc
from tapik_bridge.client import BridgeClient, apply_windows_update
from tapik_bridge.windows_direct_proxy_session import (
    DIRECT_PROXY_PROFILE, DIRECT_PROFILE_TYPES, WindowsDirectProxySession, is_direct_profile, proxy_profile_config,
)
from tapik_bridge.windows_egress import (
    LOCAL_MODE, MODE_LABELS, PROFILE_KEY, NamedEgressCancelled, consent_text, current_scope,
    has_named_egress, preview as named_egress_preview, profile_mode, route_for_profile,
    save_profile_mode, scope_label, start_named_proxy,
)
from tapik_bridge.server import BridgeServer, generate_cert, build_ssl_context
from tapik_bridge.links import link_to_outbound, is_endpoint
from tapik_bridge.windows_network import FirewallPolicy, ProxyState, checked_ps, ps_literal, AL_PREFIX
from tapik_bridge.routing import services_match, DEFAULT_SERVICES, SERVICE_GROUPS, UPDATE_DOMAINS

# Load actual Windows function/class bodies without importing winreg or creating a GUI.
tree = ast.parse((ROOT / 'vpn_client.py').read_text(encoding='utf-8'))
ns = dict(globals(), ctk=types.SimpleNamespace(CTk=object),
          parse_qs=urllib.parse.parse_qs, unquote=urllib.parse.unquote,
          CRASH_WRITER=None, psutil=None, _PROXY_STATE=types.SimpleNamespace(saved=None))
for node in tree.body:
    if isinstance(node, ast.Assign):
        try:
            value = ast.literal_eval(node.value)
            for name in node.targets:
                if isinstance(name, ast.Name): ns[name.id] = value
        except (ValueError, TypeError): pass
defs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
exec(compile(ast.Module(body=defs, type_ignores=[]), str(ROOT/'vpn_client.py'), 'exec'), ns)
App = ns['VPNClientApp']

def app(settings=None):
    obj = App.__new__(App)
    obj.settings = settings or {}
    obj.log = lambda *a: None
    return obj

class WindowsLogic(unittest.TestCase):
    def test_literal_ipv6_resolution(self):
        self.assertEqual(ns['resolve_host_ips']('[2001:db8::1]:443'), ['2001:db8::1'])

    def test_vless_ws_link(self):
        result = link_to_outbound('vless://11111111-1111-4111-8111-111111111111@vpn.example:443?security=tls&type=ws&path=%2Fws')
        self.assertEqual(result['transport']['path'], '/ws')
        self.assertTrue(result['tls']['enabled'])

    def test_wireguard_endpoint_placement(self):
        cfg = {'outbounds': [{'type':'wireguard','tag':'proxy','_dns':['1.1.1.1']}]}
        ns['place_endpoints'](cfg)
        self.assertEqual(cfg['outbounds'], [])
        self.assertNotIn('_dns', cfg['endpoints'][0])

    def test_killswitch_preserves_antileak_rules(self):
        calls = []
        def fake(cmd):
            calls.append(' '.join(cmd))
            return types.SimpleNamespace(returncode=0, stderr='', stdout='')
        class Policy:
            saved = None
            def capture(self): self.saved = {'Profiles': []}
            def lock(self): pass
            def restore(self): self.saved = None
        with patch.dict(ns, is_admin=lambda:True, run_hidden=fake, FirewallPolicy=lambda run:Policy()):
            leak = ns['LeakProtectionManager'](lambda *a:None)
            leak.enable_protection('SOCKS5')
            ns['KillSwitchManager'](lambda *a:None).enable(['203.0.113.1'])
            self.assertTrue(leak.active)
            self.assertFalse(any('Remove-NetFirewallRule' in c for c in calls))

    def test_unused_killswitch_does_not_change_policy(self):
        calls=[]
        with patch.dict(ns, is_admin=lambda:True, run_hidden=lambda c:calls.append(c)):
            ns['KillSwitchManager'](lambda *a:None).disable()
        self.assertFalse(any('blockinbound,allowoutbound' in c for c in calls),
                         'disable changes global policy even if never enabled')

    def test_antileak_failure_not_reported_active(self):
        with patch.dict(ns, is_admin=lambda:True, run_hidden=lambda c:types.SimpleNamespace(returncode=1, stderr='test failure', stdout='')):
            leak=ns['LeakProtectionManager'](lambda *a:None)
            leak._set_smhnr_disabled=lambda *a:None
            with self.assertRaises(RuntimeError):
                leak.enable_protection()
            self.assertFalse(leak.active)

    def test_openvpn_exit_restores_antileak_without_killswitch(self):
        obj=app(); calls=[]
        obj._require_exe=lambda *a:'openvpn.exe'
        obj.cancel_requested=False; obj.is_disconnecting=False
        obj._activate_post_connect_protections=lambda:calls.append('enable')
        obj._cleanup_temp_files=lambda:None
        obj.set_connected_ui=lambda:None; obj.set_disconnected_ui=lambda:None
        obj.leak_manager=types.SimpleNamespace(disable_protection=lambda:calls.append('disable'))
        obj.ks_manager=types.SimpleNamespace(active=False)
        proc=types.SimpleNamespace(stdout=iter(['Initialization Sequence Completed\n']))
        with patch.object(subprocess,'Popen',return_value=proc):
            obj._connect_openvpn({'ovpn_path':'example.ovpn','username':'','password':''})
        self.assertIn('disable',calls,'unexpected OpenVPN exit leaves Anti-Leak enabled')

    def test_split_json_whitelist_includes_direct(self):
        cfg={'outbounds':[{'type':'socks','tag':'proxy','server':'127.0.0.1','server_port':1080}]}
        result=app({'split_mode':'Whitelist (Only Selected Apps)','split_apps':['browser.exe']})._inject_split_tunneling(cfg)
        self.assertIn(result['route']['final'], [o['tag'] for o in result['outbounds']],
                      'route.final refers to absent direct outbound')

    def test_json_settings_wrong_type_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'settings.json'; path.write_text('[]')
            self.assertIsInstance(app().load_json(str(path),{}),dict)

    def test_cancelled_connection_not_dispatched(self):
        obj=app(); obj.cancel_requested=True
        obj.ks_manager=types.SimpleNamespace(active=False)
        obj.watchdog_stop=threading.Event()
        calls=[]
        obj._connect_proxy_tun=lambda prof:calls.append('started')
        with patch.dict(ns, adapter_counters=lambda:{}, resolve_host_ips=lambda h:['127.0.0.1']):
            obj._connect_vpn({'name':'test','protocol':'SOCKS5','server':'127.0.0.1'})
        self.assertFalse(calls,'cancel flag is not checked before protocol dispatch')

class UpdateSafety(unittest.TestCase):
    def test_normal_client_update_protects_settings(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d); (path/'settings.json').write_text('ORIGINAL')
            with zipfile.ZipFile(path/'update.zip','w') as z:
                z.writestr('settings.json','REPLACED'); z.writestr('../outside.py','BAD')
            self.assertEqual(apply_windows_update(path/'update.zip',d),[])
            self.assertEqual((path/'settings.json').read_text(),'ORIGINAL')

    def test_client_update_dot_prefix_protects_settings(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d); (path/'settings.json').write_text('ORIGINAL')
            with zipfile.ZipFile(path/'update.zip','w') as z: z.writestr('./settings.json','REPLACED')
            apply_windows_update(path/'update.zip',d)
            self.assertEqual((path/'settings.json').read_text(),'ORIGINAL')

    def test_server_update_dot_prefix_protects_config(self):
        data=io.BytesIO()
        with zipfile.ZipFile(data,'w') as z: z.writestr('TapikBridge/./bridge_server.json','REPLACED')
        with zipfile.ZipFile(data) as z:
            self.assertEqual(selfupdate._members(z),[])

    def test_client_cert_pin_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            c=BridgeClient('127.0.0.1',443,'test','pw',known_hosts_path=str(Path(d)/'pins.json'))
            c._check_fingerprint(b'first')
            with self.assertRaises(p.BridgeError): c._check_fingerprint(b'second')

class ProtocolTests(unittest.TestCase):
    def test_address_roundtrip(self):
        for host in ['vpn.example','127.0.0.1','2001:db8::1']:
            with self.subTest(host=host):
                raw=p.encode_address(host,443)
                self.assertEqual(p.decode_address(raw),(host,443,len(raw)))

    def test_bad_address_rejected(self):
        for raw in [b'',b'\x01',b'\x04',b'\xff']:
            with self.subTest(raw=raw), self.assertRaises((p.BridgeError,ValueError,IndexError)):
                p.decode_address(raw)

    def test_token_mac_password_and_replay(self):
        s=BridgeServer('unused')
        s.apply_config({'users':[{'name':'test','password':'pw'}]})
        token=p.make_token('test','pw')
        headers={'cookie':p.AUTH_COOKIE+'='+token}
        self.assertIsNotNone(s._authenticate(headers,443)[0])
        self.assertIn('replayed',s._authenticate(headers,443)[1])
        bad={'cookie':p.AUTH_COOKIE+'='+p.make_token('test','wrong')}
        self.assertIn('wrong password',s._authenticate(bad,443)[1])

class BridgeIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.clients=[]
        self.s=BridgeServer(str(Path(self.tmp.name)/'config.json'))
        self.s.apply_config({'allow_private':True,'users':[{'name':'test','password':'pw','max_devices':1}]})
        async def echo(r,w):
            try:
                while data:=await r.read(65536): w.write(data); await w.drain()
            finally: w.close()
        self.echo=await asyncio.start_server(echo,'127.0.0.1',0)
        self.target_port=self.echo.sockets[0].getsockname()[1]
        self.listener=await asyncio.start_server(functools.partial(self.s._handle,443),'127.0.0.1',0)
        self.port=self.listener.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        for c in self.clients: await c.stop_async()
        self.listener.close(); self.echo.close()
        await self.listener.wait_closed(); await self.echo.wait_closed()
        for u in self.s.users.values(): u.close_all()
        await asyncio.sleep(.03)
        self.tmp.cleanup()

    def client(self,device='device1',mux=True):
        c=BridgeClient('127.0.0.1',self.port,'test','pw',use_tls=False,device_id=device,
                       known_hosts_path=str(Path(self.tmp.name)/'pins.json'),connect_timeout=1)
        c.use_mux=mux; self.clients.append(c); return c

    async def test_plain_tcp_echo(self):
        self.s.users['test'].max_devices = 0
        stream=await self.client(mux=False)._open_stream(host='127.0.0.1',port=self.target_port)
        await stream.write(b'audit-data')
        self.assertEqual(await asyncio.wait_for(stream.read(),2),b'audit-data'); stream.close()

    async def test_real_tls_pinned_tcp_echo(self):
        cert=str(Path(self.tmp.name)/'cert.pem'); key=str(Path(self.tmp.name)/'key.pem')
        generate_cert(cert,key)
        ctx,_=build_ssl_context(cert,key)
        listener=await asyncio.start_server(functools.partial(self.s._handle,443),'127.0.0.1',0,ssl=ctx)
        try:
            c=self.client();c.port=listener.sockets[0].getsockname()[1];c.use_tls=True
            stream=await c._open_stream(host='127.0.0.1',port=self.target_port)
            await stream.write(b'encrypted-echo')
            self.assertEqual(await asyncio.wait_for(stream.read(),2),b'encrypted-echo')
            stream.close();self.assertTrue(Path(c.known_hosts_path).is_file())
        finally:
            await c.stop_async()
            listener.close();await asyncio.wait_for(listener.wait_closed(),3)

    async def test_http_connect_challenges_before_credentials(self):
        from unittest.mock import AsyncMock
        self.s._open_target = AsyncMock(side_effect=AssertionError('unauthenticated forwarding'))
        r,w=await asyncio.open_connection('127.0.0.1',self.port)
        try:
            w.write(f'CONNECT 127.0.0.1:{self.target_port} HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
            await w.drain()
            head=await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),2)
            self.assertIn(b'407 Proxy Authentication Required',head)
            self.assertIn(b'Basic realm="Tapik Bridge", charset="UTF-8"',head)
            self.s._open_target.assert_not_awaited()
        finally:
            w.close(); await w.wait_closed()

    async def test_http_connect_authenticated_echo(self):
        self.s.users['test'].max_devices=0
        r,w=await asyncio.open_connection('127.0.0.1',self.port)
        auth=base64.b64encode(b'test:pw').decode()
        w.write(f'CONNECT 127.0.0.1:{self.target_port} HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n'.encode());await w.drain()
        head=await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),2)
        self.assertIn(b'200 Connection Established',head)
        w.write(b'http-echo');await w.drain()
        self.assertEqual(await asyncio.wait_for(r.readexactly(9),2),b'http-echo');w.close();await w.wait_closed()

    async def test_socks_authenticated_echo(self):
        listener=await asyncio.start_server(functools.partial(self.s._handle_proxy,443),'127.0.0.1',0)
        r,w=await asyncio.open_connection('127.0.0.1',listener.sockets[0].getsockname()[1])
        try:
            w.write(b'\x05\x01\x02');await w.drain();self.assertEqual(await asyncio.wait_for(r.readexactly(2),2),b'\x05\x02')
            w.write(b'\x01\x04test\x02pw');await w.drain();self.assertEqual(await asyncio.wait_for(r.readexactly(2),2),b'\x01\x00')
            w.write(b'\x05\x01\x00'+p.encode_address('127.0.0.1',self.target_port));await w.drain()
            self.assertEqual((await asyncio.wait_for(r.readexactly(10),2))[:2],b'\x05\x00')
            w.write(b'socks-echo');await w.drain()
            self.assertEqual(await asyncio.wait_for(r.readexactly(10),2),b'socks-echo')
        finally:
            w.close();await w.wait_closed();listener.close();await listener.wait_closed()

    async def test_usage_tracks_tcp_both_directions(self):
        stream=await self.client()._open_stream(host='127.0.0.1',port=self.target_port)
        await stream.write(b'1234567890')
        self.assertEqual(await asyncio.wait_for(stream.read(),2),b'1234567890')
        user=self.s.users['test'];self.assertEqual(user.used,20);self.assertEqual(user.up,10);self.assertEqual(user.down,10)
        stream.close()

    async def test_expired_user_rejected(self):
        self.s.users['test'].expires_at=time.time()-1
        with self.assertRaises(p.BridgeError) as err: await self.client()._get_session()
        self.assertEqual(err.exception.status,p.ST_EXPIRED)

    async def test_mux_tcp_echo(self):
        stream=await self.client()._open_stream(host='127.0.0.1',port=self.target_port)
        await stream.write(b'multiplexed-data')
        self.assertEqual(await asyncio.wait_for(stream.read(),2),b'multiplexed-data'); stream.close()

    async def test_mux_parallel_streams(self):
        c=self.client()
        async def one(i):
            stream=await c._open_stream(host='127.0.0.1',port=self.target_port)
            data=('stream-'+str(i)).encode(); await stream.write(data)
            self.assertEqual(await asyncio.wait_for(stream.read(),2),data); stream.close()
        await asyncio.gather(*(one(i) for i in range(10)))

    async def test_private_target_blocked(self):
        self.s.config['allow_private']=False
        with self.assertRaises(p.BridgeError) as err:
            await self.client()._open_stream(host='127.0.0.1',port=self.target_port)
        self.assertEqual(err.exception.status,p.ST_FORBIDDEN)

    async def test_disabled_user_rejected(self):
        self.s.users['test'].enabled=False
        with self.assertRaises(p.BridgeError) as err: await self.client()._get_session()
        self.assertEqual(err.exception.status,p.ST_DISABLED)

    async def test_quota_rejected(self):
        user=self.s.users['test']; user.quota=user.used=1
        with self.assertRaises(p.BridgeError) as err: await self.client()._get_session()
        self.assertEqual(err.exception.status,p.ST_QUOTA)

    async def test_device_limit_mux(self):
        await self.client('first')._get_session()
        with self.assertRaises(p.BridgeError) as err: await self.client('second')._get_session()
        self.assertEqual(err.exception.status,p.ST_TOO_MANY_DEVICES)

    async def test_device_limit_legacy_cannot_bypass(self):
        await self.client('first')._get_session()
        with self.assertRaises(p.BridgeError):
            stream=await self.client('second',mux=False)._open_stream(host='127.0.0.1',port=self.target_port)
            stream.close()

    async def test_vless_complete_handshake(self):
        from tapik_bridge.inbounds import user_uuid, vless_address
        data=b'\x00'+user_uuid('test','pw').bytes+b'\x00\x01'+vless_address('127.0.0.1',self.target_port)+b'vless-echo'
        r,w=await asyncio.open_connection('127.0.0.1',self.port)
        try:
            w.write(data);await w.drain()
            self.assertEqual(await asyncio.wait_for(r.readexactly(12),2),b'\x00\x00vless-echo')
        finally: w.close();await w.wait_closed()

    async def test_vless_fragmented_handshake(self):
        from tapik_bridge.inbounds import user_uuid, vless_address
        data=b'\x00'+user_uuid('test','pw').bytes+b'\x00\x01'+vless_address('127.0.0.1',self.target_port)+b'vless-echo'
        r,w=await asyncio.open_connection('127.0.0.1',self.port)
        try:
            w.write(data[:1]);await w.drain();await asyncio.sleep(.05)
            w.write(data[1:]);await w.drain()
            try: result=await asyncio.wait_for(r.readexactly(12),.5)
            except asyncio.TimeoutError: result=b''
            self.assertEqual(result,b'\x00\x00vless-echo','fragmented VLESS header was misclassified as HTTP')
        finally: w.close();await w.wait_closed()

    async def test_udp_echo(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self,t): self.t=t
            def datagram_received(self,data,addr): self.t.sendto(data,addr)
        transport,_=await asyncio.get_running_loop().create_datagram_endpoint(Echo,local_addr=('127.0.0.1',0))
        try:
            stream=await self.client()._open_stream(udp=True)
            await stream.write_message(p.encode_address('127.0.0.1',transport.get_extra_info('sockname')[1])+b'udp-test')
            data=await asyncio.wait_for(stream.read_message(),2)
            _,_,off=p.decode_address(data); self.assertEqual(data[off:],b'udp-test'); stream.close()
        finally: transport.close()

if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    summary={'run':result.testsRun,'failures':[(t.id(),trace) for t,trace in result.failures],
             'errors':[(t.id(),trace) for t,trace in result.errors], 'skipped':result.skipped}
    # Test execution never writes generated results into the repository.
    sys.exit(not result.wasSuccessful())
