"""Phase 5: WireGuard hardening (safe MTU/keepalive defaults, wg-prepare); same cases as WgPrepTest.kt."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tapik_bridge import wireguard, wgprep  # noqa: E402

CONF = """[Interface]
PrivateKey = cHJpdmF0ZQ==
Address = 10.0.0.2/32
DNS = 1.1.1.1, 1.1.1.1, dns.example
MTU = 1500

[Peer]
PublicKey = cHVibGlj
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.com:51820"""

EXPECTED = ("[Interface]\nPrivateKey = cHJpdmF0ZQ==\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n\n"
            "[Peer]\nPublicKey = cHVibGlj\nAllowedIPs = 0.0.0.0/0\n# Endpoint = vpn.example.com:51820\n"
            "Endpoint = 203.0.113.7:51820\nPersistentKeepalive = 25")


class WgPrepTest(unittest.TestCase):
    def test_fixes_mtu_keepalive_dns_and_endpoint(self):
        text, notes = wgprep.prepare(CONF, resolve=lambda name: ["203.0.113.7"])
        self.assertEqual(text, EXPECTED)
        self.assertIn("MTU 1500 -> 1280", notes)
        self.assertIn("Endpoint vpn.example.com -> 203.0.113.7 (DoH)", notes)

    def test_good_config_is_unchanged(self):
        good = ("[Interface]\nPrivateKey = a\nAddress = 10.0.0.2/32\nMTU = 1380\n\n[Peer]\nPublicKey = b\n"
                "Endpoint = 198.51.100.1:51820\nPersistentKeepalive = 25\n")
        text, notes = wgprep.prepare(good, resolve=lambda name: self.fail("not called"))
        self.assertEqual(text, good)
        self.assertEqual(notes, [])

    def test_missing_values_added_and_forced_mtu_wins(self):
        text, _ = wgprep.prepare("[Interface]\nPrivateKey = a\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = b\n"
                                 "Endpoint = 198.51.100.1:51820", mtu=1300)
        self.assertEqual(text, "[Interface]\nPrivateKey = a\nAddress = 10.0.0.2/32\nMTU = 1300\n[Peer]\nPublicKey = b\n"
                               "Endpoint = 198.51.100.1:51820\nPersistentKeepalive = 25")

    def test_resolver_failure_keeps_name(self):
        def fail(name):
            raise OSError("blocked")
        text, notes = wgprep.prepare(CONF, resolve=fail)
        self.assertIn("Endpoint = vpn.example.com:51820", text)
        self.assertTrue(any(n.startswith("Endpoint vpn.example.com: not resolved") for n in notes))

    def test_result_still_parses_for_sing_box(self):
        from tapik_bridge.links import parse_wireguard_conf
        text, _ = wgprep.prepare(CONF.replace("cHJpdmF0ZQ==", "eA=="), resolve=lambda n: ["203.0.113.7"])
        ep = parse_wireguard_conf(text)
        self.assertEqual(ep["mtu"], 1280)
        self.assertEqual(ep["peers"][0]["address"], "203.0.113.7")
        self.assertEqual(ep["peers"][0]["persistent_keepalive_interval"], 25)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = os.path.join(d, "in.conf"), os.path.join(d, "out.conf")
            with open(src, "w") as f:
                f.write(CONF)
            self.assertEqual(wgprep.main([src, "-o", dst, "--mtu", "1340"]), 0)
            with open(dst) as f:
                out = f.read()
            self.assertIn("MTU = 1340", out)
            self.assertIn("Endpoint = vpn.example.com:51820", out)     # no --resolve: name kept


class WireGuardDefaultsTest(unittest.TestCase):
    def test_new_install_gets_safe_defaults(self):
        s = wireguard.settings({})
        self.assertEqual((s["mtu"], s["keepalive"]), (1280, 25))

    def test_existing_install_keeps_its_mtu_until_opt_in(self):
        old = {"wireguard": {"enabled": True, "port": 51820}}
        self.assertEqual(wireguard.settings(old)["mtu"], 1408)
        self.assertEqual(wireguard.settings({"wireguard": {"enabled": True, "mtu": 1408}})["mtu"], 1408)
        self.assertEqual(wireguard.safe_defaults(old), ["mtu", "keepalive"])
        self.assertEqual(wireguard.settings(old)["mtu"], 1280)
        self.assertEqual(wireguard.safe_defaults(old), [])

    def test_conf_and_mikrotik_use_keepalive(self):
        from tapik_bridge import vpnserver
        info = {"port": 51820, "public_key": "P", "private_key": "K", "address": "10.77.0.2", "dns": "1.1.1.1",
                "mtu": 1280, "keepalive": 0}
        conf = wireguard.client_conf(info, "203.0.113.5", "u")
        self.assertIn("MTU = 1280", conf)
        self.assertNotIn("PersistentKeepalive", conf)
        info["keepalive"] = 30
        self.assertIn("PersistentKeepalive = 30", wireguard.client_conf(info, "203.0.113.5", "u"))
        script = vpnserver.mikrotik_script("wireguard", vpnserver.settings({}), "u", "pw", "203.0.113.5", wg_info=info)
        self.assertIn("persistent-keepalive=30s", script)
        self.assertIn("mtu=1280", script)

    def test_admin_safe_defaults_command(self):
        from tapik_bridge import admin
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bridge_server.json")
            with open(path, "w") as f:
                json.dump({"users": [], "wireguard": {"enabled": True, "mtu": 1408}}, f)
            admin.main(["--config", path, "wireguard-safe-defaults"])
            with open(path) as f:
                self.assertEqual(json.load(f)["wireguard"]["mtu"], 1280)


if __name__ == "__main__":
    unittest.main()
