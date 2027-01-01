"""Prevent stale account-specific Linux GUI choices from becoming another account's choices."""
import unittest

from tapik_bridge.linux_gui import account_selection_reset


class AccountSelectionReset(unittest.TestCase):
    def test_explicit_scoped_settings_require_complete_reset(self):
        expected = {"service_routing": None, "egress_route": None,
                    "smart_dns_mode": "inherit", "service_udp": False}
        for profile in ({"egress_route": "office"}, {"smart_dns_mode": "on"},
                        {"smart_dns_mode": "off"}, {"service_routing": {"default": "block"}},
                        {"service_udp": True}):
            with self.subTest(profile=profile):
                original = dict(profile)
                self.assertEqual(account_selection_reset(profile), expected)
                self.assertEqual(profile, original)

    def test_default_and_unrelated_fields_need_no_reset(self):
        for profile in ({}, {"egress_route": None, "service_routing": None,
                             "smart_dns_mode": "inherit", "service_udp": False},
                        {"custom": ["example.org"], "mode": "services"}):
            self.assertEqual(account_selection_reset(profile), {})
