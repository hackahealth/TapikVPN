import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tapik_bridge.windows_network import FirewallPolicy, ProxyState, ps_literal
from tapik_bridge import vpnserver
from tapik_bridge.update_paths import archive_path
from test_regressions import app, ns


class FirewallRecoveryTests(unittest.TestCase):
    def test_bad_recovery_json_does_not_crash_or_get_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'state.json'
            path.write_text('[]')
            policy = FirewallPolicy(lambda c:self.fail('must not change firewall'), str(path))
            with self.assertRaises(RuntimeError): policy.capture()
            self.assertEqual(path.read_text(),'[]')

    def test_idle_restore_does_not_change_any_policy(self):
        calls = []
        with tempfile.TemporaryDirectory() as d:
            policy = FirewallPolicy(lambda c:calls.append(c), str(Path(d)/'state.json'))
            policy.restore()
        self.assertEqual(calls, [])

    def test_policy_is_saved_before_changes_and_recovers_after_restart(self):
        initial = {'Profiles':[{'Name':'Private','Inbound':'Allow','Outbound':'Block','Enabled':'False'}], 'AllowRules':['Existing-app']}
        commands = []
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d)/'state.json')
            def run(cmd):
                text = cmd[-1]; commands.append(text)
                if 'Disable-NetFirewallRule' in text or 'Set-NetFirewallProfile' in text:
                    self.assertTrue(os.path.isfile(path))
                return SimpleNamespace(returncode=0, stdout=json.dumps(initial) if 'ConvertTo-Json' in text else '', stderr='')
            policy = FirewallPolicy(run, path)
            policy.lock()
            recovered = FirewallPolicy(run, path)
            recovered.restore()
            self.assertFalse(os.path.exists(path))
        self.assertTrue(any("-DefaultInboundAction 'Allow' -DefaultOutboundAction 'Block'" in c for c in commands))
        self.assertTrue(any('Enable-NetFirewallRule' in c for c in commands))
        self.assertTrue(any("-Enabled 'False'" in c for c in commands))

    def test_failed_restore_retains_recovery_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'state.json'
            path.write_text(json.dumps({'Profiles':[{'Name':'Private','Inbound':'Block','Outbound':'Block'}]}))
            policy = FirewallPolicy(lambda c:SimpleNamespace(returncode=1, stderr='denied', stdout=''), str(path))
            with self.assertRaises(RuntimeError): policy.restore()
            self.assertTrue(path.exists())

    def test_powershell_literals_do_not_interpolate(self):
        self.assertEqual(ps_literal("psk'$HOME`"), "'psk''$HOME`'")

    def test_antileak_rules_recovered_after_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d)/'antileak.json')
            calls = []
            def run(cmd):
                calls.append(cmd[-1]);return SimpleNamespace(returncode=0, stdout='', stderr='')
            with patch.dict(ns, run_hidden=run, is_admin=lambda:True):
                leak = ns['LeakProtectionManager'](lambda *a:None, path)
                leak.enable_protection()
                recovered = ns['LeakProtectionManager'](lambda *a:None, path)
                self.assertTrue(recovered.active)
                recovered.disable_protection()
            self.assertFalse(os.path.exists(path))
            self.assertIn('Remove-NetFirewallRule', calls[-1])

    def test_proxy_restored_after_restart(self):
        import ctypes
        import sys
        registry = {'ProxyEnable':(1,4),'ProxyServer':('old.example:8080',1)}
        class Key:
            def __enter__(self):return self
            def __exit__(self,*args):pass
        def query(key,name):
            if name not in registry:raise FileNotFoundError(name)
            return registry[name]
        def write(key,name,reserved,kind,value):registry[name]=(value,kind)
        winreg = SimpleNamespace(HKEY_CURRENT_USER=1,KEY_READ=1,KEY_SET_VALUE=2,REG_DWORD=4,REG_SZ=1,
                                 OpenKey=lambda *a:Key(),QueryValueEx=query,SetValueEx=write,
                                 DeleteValue=lambda key,name:registry.pop(name))
        with tempfile.TemporaryDirectory() as d, patch.dict(sys.modules,winreg=winreg), \
             patch.object(ctypes,'windll',SimpleNamespace(Wininet=SimpleNamespace(InternetSetOptionW=lambda *a:None)),create=True):
            path = str(Path(d)/'proxy.json')
            proxy = ProxyState(path);proxy.set(True,'127.0.0.1:10808')
            self.assertEqual(registry['ProxyServer'][0],'127.0.0.1:10808')
            ProxyState(path).set(False)
            self.assertEqual(registry,{'ProxyEnable':(1,4),'ProxyServer':('old.example:8080',1)})
            self.assertFalse(os.path.exists(path))


class DNSPolicyTests(unittest.TestCase):
    def test_restoration_attempts_antileak_even_if_firewall_restore_fails(self):
        obj = app()
        obj.active_proxy_mode = None
        calls = []
        def fail(): raise RuntimeError('test firewall denied')
        obj.ks_manager = SimpleNamespace(disable=fail)
        obj.leak_manager = SimpleNamespace(disable_protection=lambda:calls.append('antileak-restored'))
        self.assertFalse(obj._restore_network())
        self.assertEqual(calls,['antileak-restored'])

    def test_invalid_settings_preserved_before_first_save(self):
        obj = app()
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'settings.json'
            path.write_text('[]')
            settings = obj.load_json(str(path), {'kill_switch':False})
            obj.save_json(str(path),settings)
            backups = list(Path(d).glob('settings.json.invalid-*'))
            self.assertEqual(len(backups),1)
            self.assertEqual(backups[0].read_text(),'[]')
            self.assertEqual(json.loads(path.read_text()),{'kill_switch':False})

    def test_full_bridge_uses_fakeip_with_remote_name_resolution(self):
        obj = app({'route_mode':'full', 'bypass_updates':False})
        obj.active_protocol = 'Tapik Bridge'
        config = ns['build_singbox_config_from_outbound']({'type':'socks','tag':'proxy','server':'127.0.0.1','server_port':10808})
        result = obj._apply_route_policy(config, ipv6_ok=False)
        self.assertTrue(obj.fakeip_used)
        self.assertTrue(any(s.get('type')=='fakeip' for s in result['dns']['servers']))
        self.assertIn({'query_type':['A'], 'server':'full-fakeip', 'rewrite_ttl':1}, result['dns']['rules'])
        self.assertIn({'port':53, 'action':'hijack-dns'}, result['route']['rules'])
        self.assertFalse(any(s.get('tag')=='local' and s['type']=='udp' for s in result['dns']['servers']))

    def test_selected_services_keeps_isp_dns_for_unselected_sites(self):
        obj = app({'route_mode':'services','services':['ai']})
        obj.active_protocol = 'Tapik Bridge'
        config = ns['build_singbox_config_from_outbound']({'type':'socks','tag':'proxy','server':'127.0.0.1','server_port':10808})
        with patch.dict(ns, physical_dns_servers=lambda:['192.0.2.53'],physical_has_ipv6=lambda:False):
            result = obj._apply_route_policy(config)
        self.assertEqual(result['route']['final'], 'direct')
        self.assertEqual(result['dns']['final'], 'direct-dns')
        fake_rule = next(r for r in result['dns']['rules'] if r.get('server')=='fakeip')
        self.assertIn('openai.com', fake_rule['domain_suffix'])
        self.assertNotIn('example.org', fake_rule['domain_suffix'])

    def test_antileak_targets_physical_aliases_not_lan_interface_type(self):
        commands = []
        def run(cmd):
            commands.append(cmd[-1]); return SimpleNamespace(returncode=0, stdout='', stderr='')
        with patch.dict(ns, run_hidden=run, is_admin=lambda:True):
            ns['LeakProtectionManager'](lambda *a:None).enable_protection()
        script = ' '.join(commands)
        self.assertIn('Get-NetAdapter -Physical', script)
        self.assertNotIn('-InterfaceType Wireless,Lan', script)
        self.assertNotIn('Set-DnsClientServerAddress', script)
        self.assertNotIn('Set-NetIPInterface', script)


class ArchivePathTests(unittest.TestCase):
    def test_windows_protected_aliases(self):
        for name in ['settings.json','./settings.json','SETTINGS.JSON','folder/../settings.json','settings.json.','settings.json ',r'.\SETTINGS.JSON']:
            with self.subTest(name=name):
                self.assertIsNone(archive_path(name, ['settings.json']))

    def test_server_protected_aliases(self):
        for name in ['TapikBridge/./bridge_server.json','./TapikBridge/BRIDGE_SERVER.JSON','TapikBridge/bridge_data/secret.json']:
            self.assertIsNone(archive_path(name,['bridge_server.json'],['bridge_data/'],'TapikBridge/'))


class IpsecTests(unittest.IsolatedAsyncioTestCase):
    async def test_l2tp_not_started_when_ipsec_load_fails(self):
        manager = vpnserver.VpnServers(SimpleNamespace())
        cfg = vpnserver.settings({'vpn_servers':{'l2tp':{'enabled':True,'psk':'test'}}})
        with tempfile.TemporaryDirectory() as d, patch.object(vpnserver,'load_ipsec', side_effect=RuntimeError('test unavailable')):
            await manager._accel(cfg,d,{'l2tp'})
        self.assertIsNone(manager.accel)
        self.assertIn('IPsec is not ready',manager.errors['l2tp'])

    async def test_ipsec_loaded_before_l2tp_process(self):
        manager = vpnserver.VpnServers(SimpleNamespace(users={}))
        cfg = vpnserver.settings({'vpn_servers':{'l2tp':{'enabled':True,'psk':'test'}}})
        events = []
        class Process:
            def __init__(self,*a,**kw): pass
            def start(self): events.append('l2tp-start')
        def load(*a): events.append('ipsec-load');return '/usr/sbin/swanctl'
        with tempfile.TemporaryDirectory() as d, patch.object(vpnserver,'load_ipsec',side_effect=load), \
             patch.object(vpnserver,'ensure_accel',return_value=('/usr/sbin/accel-pppd','')), \
             patch.object(vpnserver,'ManagedProcess',Process):
            await manager._accel(cfg,d,{'l2tp'})
        self.assertEqual(events,['ipsec-load','l2tp-start'])

    async def test_psk_is_quoted_and_not_accepted_empty(self):
        cfg = vpnserver.settings({'vpn_servers':{'l2tp':{'psk':'a"b\\c'}}})
        self.assertIn('secret = "a\\"b\\\\c"',vpnserver.swanctl_conf(cfg))
        cfg['l2tp']['psk']=''
        with self.assertRaises(ValueError): vpnserver.swanctl_conf(cfg)


if __name__ == '__main__':
    unittest.main()
