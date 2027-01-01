"""Local config/key lifecycle and peer readiness tests. No helper process/network."""
import datetime as dt
import ipaddress
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch,Mock
from tapik_bridge import admin, wireguard
from tapik_bridge.server import User

class PeerLifecycle(unittest.TestCase):
    def test_delete_drops_key_and_recreated_name_gets_fresh_pair(self):
        state={"server":{},"peers":{}}
        subnet=ipaddress.ip_network("10.77.0.0/24")
        with patch.object(wireguard,"generate_keypair",side_effect=[("server-key","server-pub"),("a1","p1"),("b1","p2"),("a2","p3")]):
            self.assertTrue(wireguard.ensure_peers(state,["alice","bob"],subnet))
            bob=dict(state["peers"]["bob"])
            self.assertTrue(wireguard.ensure_peers(state,["bob"],subnet))
            self.assertNotIn("alice",state["peers"])
            self.assertEqual(state["peers"]["bob"],bob)
            self.assertTrue(wireguard.ensure_peers(state,["alice","bob"],subnet))
            self.assertEqual(state["peers"]["alice"]["private_key"],"a2")
            self.assertEqual(state["peers"]["bob"],bob)
            self.assertFalse(wireguard.ensure_peers(state,["alice","bob"],subnet))

    def test_runtime_profiles_withheld_until_process_and_current_peer_are_ready(self):
        alice=User("alice"); alice.update({"name":"alice","password":"fixture"})
        instance=wireguard.WireGuardInbound(SimpleNamespace(users={"alice":alice}))
        instance.settings=wireguard.settings({"wireguard":{"enabled":True}})
        instance.state={"server":{"public_key":"server"},"peers":{"alice":{"private_key":"fixture","public_key":"public","address":"10.77.0.2"}}}
        instance.process=SimpleNamespace(process=None,last_line="")
        instance.config={"endpoints":[{"peers":[{"public_key":"public","allowed_ips":["10.77.0.2/32"]}]}]}
        self.assertIsNone(instance.client_info("alice"))
        instance.process.process=SimpleNamespace(returncode=None)
        self.assertIsNotNone(instance.client_info("alice"))
        self.assertEqual(instance.status()["ready_peers"],["alice"])
        self.assertNotIn("fixture",repr(instance.status()))
        alice.require_named_egress=True
        self.assertIsNone(instance.client_info("alice"))
        self.assertEqual(instance.status()["ready_peers"],[])
        alice.require_named_egress=False
        instance.config["endpoints"][0]["peers"]=[]
        self.assertIsNone(instance.client_info("alice"))

class LocalWait(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root=Path(temporary.name); self.path=root/"config.json"
        self.data=root/"data"; self.data.mkdir()
        self.cfg={"data_dir":"data","wireguard":{"enabled":True,"endpoint":"bridge.example.com"},
                  "users":[{"name":"alice","password":"fixture","enabled":True}]}
        self.write_config()
        self.info={"server":{"public_key":"server"},"peers":{"alice":{"private_key":"fixture","address":"10.77.0.2"}}}
    def write_config(self):
        self.path.write_text(json.dumps(self.cfg))
    def publish(self,ready=True):
        (self.data/"wireguard.json").write_text(json.dumps(self.info))
        (self.data/"live.json").write_text(json.dumps({"time":time.time(),"wireguard":{"running":ready,"ready_peers":["alice"] if ready else []}}))

    def test_wait_for_new_peer_and_local_cli_output(self):
        with patch.object(admin.time,"sleep",side_effect=lambda duration:self.publish()):
            info,wg=admin.wireguard_profile_info(str(self.path),"alice",wait=1)
        self.assertEqual(info["address"],"10.77.0.2")
        # Actual CLI output with explicit non-resolving endpoint, no helper or provider.
        from io import StringIO
        with patch("sys.stdout",new_callable=StringIO) as out:
            admin.main(["--config",str(self.path),"wg-conf","alice","--wait","1","--host","bridge.example.com"])
        self.assertIn("Endpoint = bridge.example.com:",out.getvalue())
        self.assertIn("[Interface]",out.getvalue())

    def test_stale_or_revoked_policy_never_wait_exports(self):
        self.publish()
        self.cfg["users"][0]["require_named_egress"]=True
        self.write_config()
        with self.assertRaises(SystemExit): admin.wireguard_profile_info(str(self.path),"alice",wait=1)
        self.cfg["users"][0].pop("require_named_egress")
        self.cfg["users"][0]["expires"]="2000-01-01";self.write_config()
        with self.assertRaises(SystemExit): admin.wireguard_profile_info(str(self.path),"alice",wait=1)
        self.cfg["users"][0].pop("expires");self.cfg["users"][0]["enabled"]=False;self.write_config()
        with self.assertRaises(SystemExit): admin.wireguard_profile_info(str(self.path),"alice",wait=1)
        self.cfg["users"][0]["enabled"]=True;self.write_config()
        self.publish(ready=False)
        with patch.object(admin,"time",SimpleNamespace(monotonic=Mock(side_effect=[0,2]),time=time.time,sleep=time.sleep)):
            with self.assertRaisesRegex(SystemExit,"not ready"):
                admin.wireguard_profile_info(str(self.path),"alice",wait=1)

    def test_revocation_during_wait_stops_even_if_peer_arrives(self):
        def revoke(_):
            self.cfg["users"][0]["enabled"]=False
            self.write_config()
            self.publish()
        with patch.object(admin.time,"sleep",side_effect=revoke):
            with self.assertRaisesRegex(SystemExit,"current policy"):
                admin.wireguard_profile_info(str(self.path),"alice",wait=1)
