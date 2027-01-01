"""Source-contract tests for the Android target diagnostics UI and CI smoke.

They intentionally do not claim Android rendering or runtime acceptance.
"""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "android/app/src/main"
PKG = APP / "java/com/tapik/vpn"
ANDROID = "{http://schemas.android.com/apk/res/android}"


class AndroidTargetUiTest(unittest.TestCase):
    def setUp(self):
        self.activity = (PKG / "TargetDiagnosticsActivity.kt").read_text(encoding="utf-8")
        self.main = (PKG / "MainActivity.kt").read_text(encoding="utf-8")
        self.workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")

    def test_private_activity_and_menu_are_connected(self):
        manifest = ET.parse(APP / "AndroidManifest.xml")
        activity = next(n for n in manifest.iter("activity")
                        if n.attrib[ANDROID+"name"] == ".TargetDiagnosticsActivity")
        self.assertEqual(activity.attrib[ANDROID+"exported"], "false")
        menu = ET.parse(APP / "res/menu/main.xml")
        self.assertTrue(any(n.attrib.get(ANDROID+"id") == "@+id/menu_target_diag"
                            for n in menu.iter("item")))
        self.assertIn("R.id.menu_target_diag -> startActivity(Intent(this, TargetDiagnosticsActivity::class.java))", self.main)

    def test_all_activity_resources_are_localized_and_ids_defined(self):
        keys = {}
        for folder in ("values", "values-fa"):
            xml = ET.parse(APP / "res" / folder / "strings.xml")
            keys[folder] = {n.attrib["name"] for n in xml.iter("string")}
        requested = set(re.findall(r"R\.string\.(target_diag_\w+)", self.activity))
        self.assertGreater(len(requested), 30)
        self.assertTrue(requested <= keys["values"])
        self.assertTrue(requested <= keys["values-fa"])
        self.assertEqual({k for k in keys["values"] if k.startswith("target_diag_")},
                         {k for k in keys["values-fa"] if k.startswith("target_diag_")})
        ids = {n.attrib["name"] for n in ET.parse(APP / "res/values/target_diag_ids.xml").iter("item")}
        self.assertEqual(ids, set(re.findall(r"R\.id\.(target_diag_\w+)", self.activity)))

    def test_offline_preview_and_explicit_probe_are_separate(self):
        prepare = self.activity.split("private fun prepare()", 1)[1].split("private fun vpnBusy()", 1)[0]
        self.assertIn("TargetDiagnostics.preview(ready)", prepare)
        self.assertNotIn("TargetDiagnostics.run(", prepare)
        consent = self.activity.split("private fun authorize()", 1)[1].split("private fun setBusy", 1)[0]
        self.assertIn("setPositiveButton(android.R.string.ok)", consent)
        self.assertIn("input() == ready && request == ready", consent)
        self.assertIn("startProbe(ready)", consent)
        worker = self.activity.split("private fun startProbe", 1)[1].split("private fun cancelProbe", 1)[0]
        self.assertEqual(self.activity.count("TargetDiagnostics.run("), 1)
        self.assertIn("consent = true, seconds = 15", worker)
        self.assertIn("!TargetProbeLease.acquire()", worker)
        self.assertIn("event.get() || vpnBusy()", worker)
        self.assertIn("finally { TargetProbeLease.release() }", worker)

    def test_network_changes_and_credentials_not_accessed(self):
        for forbidden in ("ProfileStore", "TapikVpnService", "BridgeClient", "VpnState.log",
                          "System.out", "android.util.Log", "getSharedPreferences", "request.host",
                          "ready.host", "request.port", "ready.port", "e.message"):
            self.assertNotIn(forbidden, self.activity)
        self.assertIn("override fun onStop()", self.activity)
        self.assertIn("cancelProbe()", self.activity.split("override fun onStop()", 1)[1].split("override fun onDestroy()", 1)[0])
        self.assertIn("stop?.set(true)", self.activity.split("override fun onDestroy()", 1)[1])
        self.assertIn("isSaveEnabled = false", self.activity)

    def test_legacy_doctor_auto_and_vpn_start_share_lease(self):
        auto = self.main.split("private fun autoConnect()", 1)[1].split("private fun runDoctor()", 1)[0]
        doctor = self.main.split("private fun runDoctor()", 1)[1].split("private fun render()", 1)[0]
        start = self.main.split("private fun startVpn(profile: Profile)", 1)[1].split("private fun currentProfile()", 1)[0]
        for body in (auto, doctor):
            self.assertIn("!TargetProbeLease.acquire()", body)
            self.assertIn("finally { TargetProbeLease.release() }", body)
        self.assertLess(start.index("TargetProbeLease.active()"), start.index("ContextCompat.startForegroundService"))

    def test_emulator_script_is_tracked_single_command_and_declines_consent(self):
        script = (ROOT / "android/scripts/check-target-diagnostics.py").read_text(encoding="utf-8")
        compile(script, "check-target-diagnostics.py", "exec")
        self.assertIn("python3 android/scripts/check-target-diagnostics.py --screenshot", self.workflow)
        self.assertIn("android:id/button2", script)
        self.assertNotIn("android:id/button1", script)
        self.assertIn("fixture.example", script)
        self.assertIn("No network activity", script)
        self.assertIn("decline_consent()", script)
        self.assertNotIn("http://", script)
        self.assertNotIn("https://", script)


if __name__ == "__main__":
    unittest.main()
