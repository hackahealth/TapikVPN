"""Static Android integration contract checks; Kotlin policy has separate JVM tests."""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "android/app/src/main"
PKG = APP / "java/com/tapik/vpn"


class AndroidBridgeRouteChoiceTest(unittest.TestCase):
    def setUp(self):
        self.main = (PKG / "MainActivity.kt").read_text()
        self.profile = (PKG / "Profile.kt").read_text()
        self.service = (PKG / "TapikVpnService.kt").read_text()
        self.policy = (PKG / "BridgeRouteChoice.kt").read_text()
        self.chooser = self.main.split("private fun chooseSavedRoute()", 1)[1].split("private fun consentIdentity", 1)[0]

    def test_visible_distinct_bridge_routes_and_direct_not_operational(self):
        expected = ("route_bridge_dns_default", "route_bridge_dns_off", "route_bridge_dns_on",
                    "route_dns_direct_label", "route_dns_direct_unavailable", "route_dns_choice_notice")
        for folder in ("values", "values-fa"):
            strings = {n.attrib["name"]: n.text for n in ET.parse(APP / "res" / folder / "strings.xml").iter("string")}
            self.assertTrue(all(name in strings for name in expected))
        self.assertIn('listOf(BridgeSmartDnsChoice.INHERIT, "off", "on")', self.policy)
        self.assertIn('transport == "tapik" && tls', self.policy)
        self.assertIn("which == choices.size", self.chooser)
        unavailable = self.chooser.split("if (which == choices.size)", 1)[1].split("} else {", 1)[0]
        self.assertIn("route_dns_direct_unavailable", unavailable)
        self.assertNotIn("selectRoute", unavailable)
        self.assertNotIn("startVpn(", self.chooser)
        self.assertNotIn("requestConnection(", self.chooser)
        self.assertIn("setPositiveButton(R.string.route_select)", self.chooser)

    def test_selection_marker_does_not_modify_profile_editor(self):
        selection = self.profile.split("fun selectRoute(", 1)[1].split("fun setSelected(", 1)[0]
        self.assertIn("BridgeRouteChoice.marker(revision(saved), mode, egress, policy, namedUdp)", selection)
        self.assertIn("BridgeRouteChoice.encode(marker)", selection)
        self.assertIn("editor.commit()", selection)
        self.assertNotIn('putString("list"', selection)
        self.assertNotIn("saved.smartDnsMode =", selection)
        self.assertIn("ProfileStore.selectRoute(this, saved, proposed.mode)", self.chooser)
        self.assertIn("identity(saved) != identity(proposed.saved)", self.chooser)

    def test_permission_claim_rechecks_effective_mode_and_revision(self):
        request = self.main.split("private fun requestConnection(", 1)[1].split("private fun finishVpnPermission", 1)[0]
        confirm = self.main.split("private fun finishVpnPermission", 1)[1].split("private fun startVpn", 1)[0]
        self.assertIn("BridgeRouteChoice.consent(identity(saved), it.smartDnsMode, it.egressRoute, it.servicePolicy, it.serviceUdp)", request)
        self.assertIn("currentProfile()?.let(::consentIdentity) != approved", request)
        self.assertIn("attempt.copy(smartDnsMode = effective.smartDnsMode, egressRoute = effective.egressRoute, servicePolicy = effective.servicePolicy, serviceUdp = effective.serviceUdp)", request)
        self.assertIn("claim(currentProfile()?.let(::consentIdentity)", confirm)
        self.assertIn("approved == null", request)

    def test_service_rechecks_persisted_mode_before_explicit_or_always_on_start(self):
        startup = self.service.split("override fun onStartCommand", 1)[1].split("private fun connect(", 1)[0]
        self.assertIn("ProfileStore.effectiveProfile(this, it)", startup)
        self.assertIn("if (explicit == null) effective", startup)
        self.assertIn("explicit.copy(fragment = it.fragment) == it", startup)
        self.assertIn("R.string.route_selection_changed", startup)
        self.assertIn("return START_NOT_STICKY", startup)
        self.assertNotIn("?: saved", startup)
        self.assertIn("profile.transport, profile.smartDnsMode", self.service)
        # The authenticated session gate exists in the original Bridge code and must remain.
        client = (PKG / "BridgeClient.kt").read_text()
        self.assertIn("BridgeSmartDnsChoice.acknowledged", client)
        self.assertIn("BridgeSmartDnsChoice.permitsLegacyFallback", client)

    def test_operator_declared_shecan_label_is_account_ui_only(self):
        catalog = (PKG / "BridgeAccountCatalog.kt").read_text()
        client = (PKG / "BridgeClient.kt").read_text()
        self.assertIn('catalog != null && catalog.bridgeDefault && catalog.smartDns', catalog)
        self.assertIn('obj.optJSONObject("smart_dns")?.opt("provider") == "shecan"', catalog)
        self.assertIn('profile.transport == "tapik" && profile.tls && info != null', client)
        self.assertIn('Triple("on", null, getString(if (snapshot.configuredShecan)', self.main)
        for folder in ("values", "values-fa"):
            strings = {n.attrib["name"]: n.text for n in ET.parse(APP / "res" / folder / "bridge_account_ux.xml").iter("string")}
            self.assertIn("bridge_shecan_choice", strings)
            self.assertIn("bridge_shecan_configured_unverified", strings)

    def test_manual_profile_card_returns_to_saved_policy(self):
        self.assertIn("ProfileStore.selectRoute(this@MainActivity, profile, null)", self.main)
        self.assertIn("val effective = ProfileStore.effectiveProfile(this, saved)", self.main)
        self.assertIn("if (effective == null) getString(R.string.route_selection_changed)", self.main)


if __name__ == "__main__":
    unittest.main()
