import json
import tempfile
import unittest
from pathlib import Path
from copy import deepcopy

from tapik_bridge import service_routing_setup as s
from tapik_bridge import admin


def fixture():
    return {
        "users": [{"name": "alice", "enabled": True, "smart_dns_client_choice": True}],
        "upstreams": [{"name": "office", "type": "socks5", "server": "127.0.0.1",
                       "port": 15200, "udp": False}],
        "egress_policy": {"enabled": True, "approved_routes": ["direct", "office"],
                          "users": {"alice": {"allowed": ["direct", "office"], "default": "direct"}}},
        "smart_dns": {"domains": ["example.org"], "servers": ["8.8.8.8"], "transport": "tcp",
                      "provider": "shecan", "default_mode": "off"},
        "upstream_fallback": "block",
    }


class ServiceEditorTest(unittest.TestCase):
    def test_parser_and_choices(self):
        cfg = fixture()
        groups = s.groups_from_text("ai | AI | example.org\nmail | Mail | example.net")
        cfg = s.configure_groups(cfg, groups)
        self.assertIn("smartdns", s.route_choices(cfg, "alice", groups[0]))
        self.assertNotIn("smartdns", s.route_choices(cfg, "alice", groups[1]))
        self.assertNotIn("smartdns", s.route_choices(cfg, "alice"))
        cfg = s.configure_account(cfg, "alice", {"ai": ["smartdns"], "mail": ["office"]}, ["block"])
        with self.assertRaises(ValueError):
            s.configure_account(cfg, "alice", {"mail": ["smartdns"]}, ["block"])
        with self.assertRaises(ValueError):
            s.configure_account(cfg, "alice", {"ai": ["unknown"]}, ["block"])
        with self.assertRaises(ValueError):
            s.configure_groups(cfg, s.groups_from_text("ai | AI | example.org\nmail | Mail | sub.example.org"))
        self.assertNotIn("service_routing", fixture())

    def test_save_lease_and_revoke(self):
        cfg = fixture()
        candidate = s.configure_groups(cfg, s.groups_from_text("ai | AI | example.org"))
        candidate = s.configure_account(candidate, "alice", {"ai": ["smartdns", "office"]}, ["direct"])
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "bridge.json")
            Path(path).write_text(json.dumps(cfg))
            s.save(path, None, candidate["service_routing"])
            saved = admin.load(path)
            self.assertEqual(saved["upstreams"], cfg["upstreams"])
            with self.assertRaises(ValueError):
                s.save(path, None, {"enabled": False})
            # Removing the named egress grant in the same save revokes dependent choices.
            saved["egress_policy"]["users"]["alice"]["allowed"] = ["direct"]
            admin.save(path, saved)
            self.assertNotIn("alice", admin.load(path)["service_routing"]["users"])

    def test_smartdns_revocation_and_deleted_grant(self):
        cfg = s.configure_groups(fixture(), s.groups_from_text("ai | AI | example.org"))
        cfg = s.configure_account(cfg, "alice", {"ai": ["smartdns"]}, ["direct"])
        other = deepcopy(cfg)
        other["smart_dns"] = None
        s.reconcile_revocations(other)
        self.assertEqual(other["service_routing"]["users"], {})
        cfg["egress_policy"]["users"].pop("alice")
        s.reconcile_revocations(cfg)
        self.assertEqual(cfg["service_routing"]["users"], {})
