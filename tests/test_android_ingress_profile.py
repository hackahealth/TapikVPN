"""Source-contract tests for explicit Android verified ingress; device acceptance is separate."""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "android/app/src/main"
PKG = APP / "java/com/tapik/vpn"

class AndroidIngressProfileTest(unittest.TestCase):
    def setUp(self):
        self.profile=(PKG/"Profile.kt").read_text()
        self.main=(PKG/"MainActivity.kt").read_text()
        self.client=(PKG/"BridgeClient.kt").read_text()
        self.service=(PKG/"TapikVpnService.kt").read_text()
        self.policy=(PKG/"BridgeIngressChoice.kt").read_text()

    def test_profile_revision_and_validation(self):
        for name in ("ingressMode","ingressHost","ingressPath","ingressAuthorized"):
            self.assertIn(f'.put("{name}", {name})',self.profile)
        self.assertIn('BridgeIngressChoice.storedMode(o.has("ingressMode"), o.opt("ingressMode"))',self.profile)
        self.assertIn('BridgeIngressChoice.storedAuthorized(o.opt("ingressAuthorized"))',self.profile)
        self.assertIn("SavedRouteChoice.selection(profile.id, profile.toJson().toString())",self.profile)
        self.assertIn("BridgeIngressChoice.validationError(saved.ingressSpec()) != null",self.profile)

    def test_actual_tls_peer_dial_and_http_host(self):
        for text in ("ingress?.dialHost ?: profile.server","ingress?.port ?: profile.port",
                     "InetAddress.getAllByName(dialHost)","BridgeIngressChoice.vettedAddress(answers)",
                     "raw.connect(InetSocketAddress(resolve(), dialPort)","!protected && (verifiedIngress || serviceSelected || profile.egressRoute != null)"):
            self.assertIn(text,self.client)
        tls=self.client.split("private fun startTls(",1)[1].split("private fun checkPin",1)[0]
        self.assertIn("val verifiedPeer = ingress?.tlsHost",tls)
        self.assertIn("context.init(null, null, null)",tls)
        self.assertIn('endpointIdentificationAlgorithm = "HTTPS"',tls)
        self.assertIn("verify(verifiedPeer, ssl.session)",tls)
        self.assertIn("else {\n            checkPin",tls)
        ws=self.client.split("private fun openWebSocket(",1)[1].split("private fun startTls(",1)[0]
        self.assertIn("ingress?.hostHeader",ws)
        self.assertIn("wsPath != path || !auth",ws)
        self.assertLess(ws.index("val socket = openSocket()"),ws.index("BridgeProtocol.makeToken(profile.username, profile.password)"))
        self.assertIn("BridgeIngressChoice.acceptedUpgrade",ws)

    def test_no_auto_or_legacy_ingress_fallback(self):
        auto=self.main.split("private fun autoConnect()",1)[1].split("private fun runDoctor()",1)[0]
        self.assertIn("currentProfile()?.ingressMode",auto)
        self.assertIn("val autoProfiles = profiles.filter { it.ingressMode == BridgeIngressChoice.LEGACY }",auto)
        self.assertIn("AutoProtocol.rank(autoProfiles, report)",auto)
        self.assertIn("verifiedIngress || !BridgeSmartDnsChoice.permitsLegacyFallback",self.client)
        self.assertIn('!headers.containsKey("location")',self.policy)
        self.assertIn("if (ingress != null || profile.egressRoute != null || profile.servicePolicy != null) bridge = client",self.service)
        self.assertIn("profile.smartDnsMode, profile.ingressMode",self.service)
        self.assertIn("ProfileStore.effectiveProfile(this, it)",self.service)

    def test_localized_editor_fields_and_authorization(self):
        ids={e.attrib.get("{http://schemas.android.com/apk/res/android}id") for e in ET.parse(APP/"res/layout/dialog_profile.xml").iter()}
        for name in ("ingress_mode","ingress_host","ingress_path","ingress_authorized","ingress_note"):
            self.assertIn("@+id/"+name,ids)
        refs=set(re.findall(r"R\.string\.(ingress_\w+)",self.main+self.service))
        for folder in ("values","values-fa"):
            keys={n.attrib["name"] for n in ET.parse(APP/"res"/folder/"strings.xml").iter("string")}
            self.assertTrue(refs <= keys)
        self.assertIn("ingressAuthorized.isChecked = false",self.main)
        self.assertIn("field.addTextChangedListener(ingressWatcher)",self.main)
        self.assertIn("BridgeIngressChoice.validationError(ingressSpec)",self.main)
        self.assertIn("profile.ingressAuthorized = ingressSpec.authorized",self.main)
        self.assertIn("ingressLabel(route.ingressMode)",self.main)

    def test_pt_candidates_not_operational(self):
        self.assertIn("val modes = listOf(LEGACY, DIRECT, CDN, WORKER)",self.policy)
        self.assertNotIn("const val OBFS4",self.policy)
        self.assertIn('spec.transport == "tapik" && spec.tls',self.policy)

if __name__ == "__main__":
    unittest.main()
