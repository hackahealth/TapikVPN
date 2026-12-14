import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tapik_bridge import vpnserver as v  # noqa: E402
from tapik_bridge.routing import normalize_service_entry  # noqa: E402


class VpnServerTests(unittest.TestCase):
    def test_settings_defaults_and_bad_subnet(self):
        s = v.settings({"vpn_servers": {"openvpn": {"enabled": True, "subnet": "garbage"}, "ppp_subnet": "::1/128"}})
        self.assertTrue(s["openvpn"]["enabled"])
        self.assertEqual(s["openvpn"]["subnet"], "10.78.0.0/24")
        self.assertEqual(s["ppp_subnet"], "10.79.0.0/24")
        self.assertFalse(s["sstp"]["enabled"])
        self.assertFalse(v.any_enabled({}))

    def test_pki_and_ovpn_files(self):
        with tempfile.TemporaryDirectory() as d:
            v.ensure_pki(d)
            for name in ("ca.crt", "server.crt", "server.key", "tls-crypt.key"):
                self.assertTrue(os.path.getsize(os.path.join(d, name)) > 0)
            s = v.settings({"vpn_servers": {"openvpn": {"enabled": True}, "endpoint": "bridge.example"}})
            conf = v.openvpn_server_conf(s, d)
            self.assertIn("auth-user-pass-verify", conf)
            self.assertIn("tls-crypt", conf)
            client = v.openvpn_client_conf(s, d, "", "ali")
            self.assertIn("remote bridge.example 1194", client)
            self.assertIn("<ca>", client)

    def test_auth_script(self):
        with tempfile.TemporaryDirectory() as d:
            users = os.path.join(d, "users.json")
            with open(users, "w") as f:
                json.dump({"ali": {"salt": "ab", "hash": v.hash_password("pw 1", "ab")}}, f)
            script = os.path.join(d, "auth.py")
            with open(script, "w") as f:
                f.write(v.AUTH_SCRIPT % {"users": users})

            def run(user, password):
                env = dict(os.environ, username=user, password=password)
                return subprocess.run([sys.executable, script], env=env).returncode
            self.assertEqual(run("ali", "pw 1"), 0)
            self.assertEqual(run("ali", "bad"), 1)
            self.assertEqual(run("bob", "pw 1"), 1)

    def test_accel_and_secrets(self):
        s = v.settings({"vpn_servers": {"sstp": {"enabled": True, "port": 8443}, "pptp": {"enabled": True}}})
        conf = v.accel_conf(s, "/x")
        self.assertIn("sstp", conf)
        self.assertIn("pptp", conf)
        self.assertNotIn("\nl2tp\n", conf)
        self.assertIn("gw-ip-address=10.79.0.1", conf)
        self.assertEqual(v.chap_secrets({"a": "p w"}), 'a * "p w" *\n')

    def test_mikrotik_scripts(self):
        s = v.settings({"vpn_servers": {"sstp": {"enabled": True}, "l2tp": {"enabled": True, "psk": "k"},
                                        "pptp": {"enabled": True}, "openvpn": {"enabled": True, "tls_crypt": False},
                                        "endpoint": "h.example"}})
        self.assertIn("/interface sstp-client add", v.mikrotik_script("sstp", s, "ali", 'p"$', ""))
        self.assertIn('password="p\\"\\$"', v.mikrotik_script("sstp", s, "ali", 'p"$', ""))
        self.assertIn("ipsec-secret=\"k\"", v.mikrotik_script("l2tp", s, "ali", "p", ""))
        self.assertIn("pptp-client", v.mikrotik_script("pptp", s, "ali", "p", ""))
        self.assertIn("ovpn-client", v.mikrotik_script("ovpn", s, "ali", "p", ""))
        wg = {"private_key": "PK", "public_key": "PUB", "port": 51820, "address": "10.77.0.2", "mtu": 1408}
        text = v.mikrotik_script("wireguard", s, "ali", "p", "", wg_info=wg)
        self.assertIn("endpoint-address=h.example", text)
        self.assertIn("/routing rule add src-address=192.168.88.0/24", text)
        with self.assertRaises(ValueError):
            v.mikrotik_script("wireguard", s, "ali", "p", "")
        s["openvpn"]["tls_crypt"] = True
        with self.assertRaises(ValueError):
            v.mikrotik_script("ovpn", s, "ali", "p", "")

    def test_windows_and_platform_support(self):
        s = v.settings({"vpn_servers": {"openvpn": {"enabled": True}}})
        win = v.openvpn_server_conf(s, "C:\\data\\vpn server", windows=True)
        self.assertIn('auth-user-pass-verify "C:/data/vpn server/auth.bat" via-env', win)
        self.assertIn("dev tun\n", win)
        lin = v.openvpn_server_conf(s, "/d", windows=False)
        self.assertIn("dev tapik-ovpn", lin)
        self.assertEqual(v.platform_support("openvpn", windows=True), "")
        self.assertIn("Windows", v.platform_support("sstp", windows=True))
        rules = v.firewall_rules(v.settings({"vpn_servers": {"pptp": {"enabled": True}, "l2tp": {"enabled": True}}}),
                                 {"pptp", "l2tp"})
        self.assertIn(("tcp", 1723, "PPTP"), rules)
        self.assertIn(("udp", 500, "L2TP IKE"), rules)

    def test_export(self):
        cfg = {"users": [{"name": "ali", "password": "pw"}],
               "vpn_servers": {"sstp": {"enabled": True}, "endpoint": "h.example"}}
        with tempfile.TemporaryDirectory() as d:
            self.assertIn("sstp-client", v.export(cfg, d, "ali", "mikrotik-sstp"))
            with self.assertRaises(ValueError):
                v.export(cfg, d, "ali", "ovpn")
            with self.assertRaises(ValueError):
                v.export(cfg, d, "bob", "ovpn")

    def test_service_entries(self):
        self.assertEqual(normalize_service_entry("https://X.com/a"), "x.com")
        self.assertIsNone(normalize_service_entry("my site"))


if __name__ == "__main__":
    unittest.main()
