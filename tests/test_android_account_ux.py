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
        for locale in ("values","values-fa"):
            values={s.attrib["name"]:s.text for s in ET.parse(APP/"res"/locale/"bridge_account_ux.xml").findall("string")}
            self.assertTrue(values["bridge_snapshot_time"])
            self.assertTrue(values["bridge_service_dns"])
            self.assertTrue(values["bridge_smartdns_scope"])
            self.assertEqual(len(values),25)
