"""Check Android entrypoint wiring and manifest constraints; actual OS UI remains a field gate."""
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[1]/"android/app/src/main"
APP=ROOT/"java/com/tapik/vpn"
ANDROID="{http://schemas.android.com/apk/res/android}"

class QuickControlsTests(unittest.TestCase):
    def test_tile_only_system_binding_and_private_service(self):
        services=ET.parse(ROOT/"AndroidManifest.xml").findall("./application/service")
        tile=next(s for s in services if s.get(ANDROID+"name")==".VpnTileService")
        vpn=next(s for s in services if s.get(ANDROID+"name")==".TapikVpnService")
        self.assertEqual(tile.get(ANDROID+"permission"),"android.permission.BIND_QUICK_SETTINGS_TILE")
        self.assertEqual(tile.get(ANDROID+"exported"),"true")
        self.assertEqual(vpn.get(ANDROID+"exported"),"false")
        self.assertEqual(vpn.get(ANDROID+"permission"),"android.permission.BIND_VPN_SERVICE")

    def test_tile_never_connects_or_reads_credentials(self):
        tile=(APP/"VpnTileService.kt").read_text()
        for forbidden in ["ProfileStore","EXTRA_PROFILE","ACTION_CONNECT","VpnService.prepare","startForegroundService"]:
            self.assertNotIn(forbidden,tile)
        self.assertIn("QuickControlGate.afterUnlock(requested, VpnState.quickControls.current())",tile)
        self.assertIn("unlockAndRun(act)",tile)
        self.assertIn("startActivityAndCollapse(pending)",tile)
        self.assertIn("QuickVpnControls.disconnect",tile)

    def test_disconnect_pending_intent_binds_identity_and_service_rejects_stale(self):
        controls=(APP/"QuickVpnControls.kt").read_text()
        service=(APP/"TapikVpnService.kt").read_text()
        self.assertIn('tapik-control://disconnect/$generation',controls)
        self.assertIn("PendingIntent.FLAG_IMMUTABLE",controls)
        self.assertIn("VpnState.quickControls.claim(requested)",service)
        self.assertIn("requested == controlGeneration",service)
        self.assertIn("VpnState.quickControls.retire(closingGeneration)",service)
        self.assertIn("notificationDisconnect(this, it, noCreate = true)?.cancel()",service)
        self.assertIn("ProfileStore.effectiveProfile(this, it)",service)
        self.assertIn("explicit.copy(fragment = it.fragment) == it",service)

    def test_manual_add_and_existing_connection_consent_remain(self):
        main=(APP/"MainActivity.kt").read_text()
        self.assertIn("requestAddTileService",main)
        self.assertIn("if (Build.VERSION.SDK_INT >= 33)",main)
        self.assertIn("SavedRouteChoice.Attempt(approved)",main)
        self.assertIn("VpnService.prepare(this)",main)
        self.assertIn("QuickVpnControls.disconnect(this, generation)",main)
        for locale in ("values","values-fa"):
            strings=ET.parse(ROOT/"res"/locale/"quick_controls.xml").findall("string")
            self.assertEqual(len(strings),6)
            self.assertTrue(all(s.text for s in strings))
