"""Static entrypoint/l10n checks, separate from runtime/device acceptance."""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

APP=Path(__file__).resolve().parents[1]/"android/app/src/main"
SRC=(APP/"java/com/tapik/vpn/MainActivity.kt").read_text()

class AccountUxTest(unittest.TestCase):
    def test_prominent_button_before_live_numbers_and_no_auto_connect(self):
        layout=(APP/"res/layout/activity_main.xml").read_text()
        self.assertLess(layout.index('android:id="@+id/bridge_account_button"'),layout.index('android:id="@+id/stat_down"'))
        self.assertIn("setOnClickListener { openBridgeAccount() }",SRC)
        entry=SRC.split("private fun openBridgeAccount()",1)[1].split("private fun catalogFailure",1)[0]
        self.assertIn('saved.transport != "tapik" || !saved.tls',entry)
        self.assertIn("showCatalog(actual.copy(), snapshot, false)",entry)
        self.assertNotIn("requestConnection",entry)
        self.assertNotIn("startVpn",entry)

    def test_user_visible_failure_does_not_dump_raw_errors(self):
        load=SRC.split("private fun loadCatalog(",1)[1].split("private fun formatAmount",1)[0]
        self.assertIn("catalogFailure((error as? BridgeException)?.status)",load)
        self.assertNotIn("error.message",load)
        self.assertIn('servicePolicy = null, serviceUdp = false',load)
        self.assertIn('selectedAtRequest != selectedId',load)
        self.assertIn('pendingVpnRequest != null',load)

    def test_choice_checks_remain_revision_bound_and_no_unavailable_choice(self):
        self.assertIn("selectedAtOpen != selectedId || identity(current) != identity(saved)",SRC)
        self.assertIn("!BridgeServicePolicy.allowed(selected, catalog)",SRC)
        self.assertIn("BridgeAccountCatalog.routeUnavailable(snapshot, it)",SRC)
        self.assertIn("!BridgeServiceUdp.permitted(selected, capability)",SRC)
        self.assertIn("bridge_readonly_snapshot",SRC)

    def test_snapshot_published_only_after_existing_authenticated_ack(self):
        client=(APP/"java/com/tapik/vpn/BridgeClient.kt").read_text()
        svc=(APP/"java/com/tapik/vpn/TapikVpnService.kt").read_text()
        self.assertIn('validateSmartDnsAck(accountInfo)\n                publishAccountCatalog(accountInfo)',client)
        self.assertIn('validateSmartDnsAck(info)\n                accountInfo = info\n                publishAccountCatalog(info)',client)
        monitor=svc.split("private fun monitor(client:",1)[1].split("private fun stopVpn",1)[0]
        self.assertIn("client.accountCatalog?.let",monitor)
        self.assertNotIn("client.ping()",monitor)

    def test_locale_keys_and_unsupported_standalone_smartdns(self):
        # The two operator-declared Shecan labels are part of the same strict
        # account UX contract; reject missing, duplicate or untranslated keys.
        expected = {
            "bridge_account_tls_only",
            "bridge_error_disabled",
            "bridge_error_expired",
            "bridge_error_quota",
            "bridge_error_devices",
            "bridge_retry",
            "bridge_refresh",
            "bridge_snapshot_time",
            "bridge_used_quota",
            "bridge_expiry_date",
            "bridge_provider_openvpn",
            "bridge_provider_tor",
            "bridge_provider_direct",
            "bridge_provider_socks",
            "bridge_service_dns",
            "bridge_smartdns_scope",
            "bridge_active_selection",
            "bridge_saved_selection",
            "bridge_readonly_snapshot",
            "bridge_service_section",
            "bridge_single_section",
            "bridge_unavailable_section",
            "bridge_configure_policy",
            "bridge_policy_changed",
            "bridge_choose_available",
            "bridge_shecan_choice",
            "bridge_shecan_configured_unverified",
        }
        self.assertEqual(len(expected), 27)
        locales = {}
        for locale in ("values", "values-fa"):
            nodes = ET.parse(APP/"res"/locale/"bridge_account_ux.xml").findall("string")
            names = [node.attrib["name"] for node in nodes]
            self.assertEqual(len(names), len(set(names)), f"duplicate keys in {locale}")
            self.assertEqual(set(names), expected, f"resource contract in {locale}")
            values = {node.attrib["name"]: node.text for node in nodes}
            for key, value in values.items():
                self.assertTrue(value and value.strip(), f"empty {locale}/{key}")
            locales[locale] = values
        self.assertEqual(set(locales["values"]), set(locales["values-fa"]))
        for key in expected:
            self.assertEqual(
                sorted(re.findall(r"%\d+\$[sdf]", locales["values"][key])),
                sorted(re.findall(r"%\d+\$[sdf]", locales["values-fa"][key])),
                f"format placeholders for {key}",
            )
