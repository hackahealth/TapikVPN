"""Smart DNS administration through the actual configuration file and CLI."""
import contextlib
import io
import json
import os
import tempfile
import unittest

from tapik_bridge import admin, smartdns_config


class SmartDNSAdminTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "bridge.json")
        self.initial = {"dns_mode": "doh", "doh_servers": ["9.9.9.9"],
                        "users": [{"name": "fixture", "password": "TEST_SECRET"}],
                        "route_rules": [{"domains": ["example.org"], "upstream": "direct"}],
                        "custom": {"future": True}}
        admin.save(self.path, self.initial)

    def cli(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(admin.main(["--config", self.path, "smart-dns", *args]), 0)
        return output.getvalue()

    def test_cli_set_show_disable_preserves_config(self):
        self.assertIn("disabled", self.cli("show"))
        out = self.cli("set", "--domain", "Example.Org.", "--server", "8.8.8.8",
                       "--transport", "udp", "--provider-approved")
        self.assertIn("no", out.lower())
        self.assertNotIn("TEST_SECRET", out)
        expected = {"domains": ["example.org"], "servers": ["8.8.8.8"], "transport": "udp", "default_mode": "off"}
        self.assertEqual(admin.load(self.path), {**self.initial, "smart_dns": expected})
        out = self.cli("show")
        self.assertIn("example.org", out)
        self.assertIn("8.8.8.8", out)
        self.assertIn("UDP/53", out)
        self.assertNotIn("TEST_SECRET", out)
        self.assertIn("disabled", self.cli("disable"))
        self.assertEqual(admin.load(self.path), {**self.initial, "smart_dns": None})

    def test_invalid_never_rewrites_file(self):
        with open(self.path, "rb") as f:
            original = f.read()
        for domain, server, approved in (("example.org", "127.0.0.1", True),
                                          ("*", "8.8.8.8", True),
                                          ("example.org", "8.8.8.8", False)):
            with self.subTest(domain=domain, ip=server, approved=approved), self.assertRaises(ValueError):
                smartdns_config.save_policy(self.path, [domain], [server], approved=approved)
            with open(self.path, "rb") as f:
                self.assertEqual(f.read(), original)
        with self.assertRaises(ValueError):
            smartdns_config.save_policy(self.path, ["example.org"], ["8.8.8.8"],
                                        approved=True, transport="https")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.cli("set", "--domain", "example.org", "--server", "8.8.8.8")
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), original)

    def test_legacy_default_tcp(self):
        admin.save(self.path, {**self.initial, "smart_dns": {"domains": ["example.org"], "servers": ["8.8.8.8"]}})
        self.assertIn("TCP/53", self.cli("show"))
        self.assertEqual(smartdns_config.current_policy(self.path)["transport"], "tcp")

    def test_disable_invalid_policy(self):
        admin.save(self.path, {**self.initial, "smart_dns": {"domains": [], "servers": []}})
        with self.assertRaises(ValueError):
            smartdns_config.current_policy(self.path)
        self.cli("disable")
        self.assertEqual(admin.load(self.path), {**self.initial, "smart_dns": None})


if __name__ == "__main__":
    unittest.main()
