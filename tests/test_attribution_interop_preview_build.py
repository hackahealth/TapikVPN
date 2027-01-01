"""Offline fixture tests for the preview-only builder (no Android key or SDK needed)."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import build_attribution_interop_preview as preview


class PreviewVerifierTests(unittest.TestCase):
    def report(self, cert=preview.CERT):
        return (f"Signer #1 certificate SHA-256 digest: {cert}\n"
                "Verified using v1 scheme (JAR signing): true\n"
                "Verified using v2 scheme (APK Signature Scheme v2): true\n"
                "Verified using v3 scheme (APK Signature Scheme v3): true\n")

    def test_release_identity_and_all_required_schemes(self):
        preview.verify_certificate(self.report())
        for result in [self.report("e"*64), self.report()+"Signer #2 certificate SHA-256 digest: "+preview.CERT,
                       self.report().replace("Verified using v1 scheme (JAR signing): true",""),
                       self.report().replace("v2): true","v2): false"),
                       self.report().replace("v3): true","v3): false")]:
            with self.assertRaises(ValueError):
                preview.verify_certificate(result)

    def test_exact_app_id_candidate_version_and_code(self):
        report="package: name='com.tapik.vpn' versionCode='17' versionName='1.0.7' platformBuildVersionName='15'"
        preview.verify_version(report)
        for changed in (report.replace("17","16"),report.replace("1.0.7","1.0.3"),report.replace("com.tapik.vpn","com.other.vpn")):
            with self.assertRaises(ValueError):
                preview.verify_version(changed)

    def test_all_zip_packages_real_source_members_and_reproducibility(self):
        # The same ZIP constructor as the approved runner, but no candidate APK.
        # Output lives in the temp dir; source and public downloads are unmodified.
        with tempfile.TemporaryDirectory() as root:
            out=Path(root)
            files=preview.zip_artifacts(out)
            self.assertEqual(set(files),{"server","windows","linux","chrome","ios-source"})
            with zipfile.ZipFile(out/files["chrome"]["name"]) as z:
                self.assertIn("account-inspection.mjs",z.namelist())
                self.assertIn("companion-contract.mjs",z.namelist())
                self.assertIn("service-policy.mjs",z.namelist())
            for k,prefix in (("server","TapikBridge/"),("windows",""),("linux","TapikVPN-linux/")):
                with zipfile.ZipFile(out/files[k]["name"]) as z:
                    for name in ("route_access.py","openvpn_egress.py","gui_route_access.py","service_routing.py","service_routing_setup.py","gui_service_routing.py","smartdns_setup.py","gui_smartdns_setup.py","client_service_routing.py","windows_service_dialog.py","linux_gui_control.py","linux_client.py","gui_quick_setup.py","quick_setup.py","gui_provider_intake.py","openvpn_profile.py","subscription_intake.py","chrome_service_policy.py"):
                        self.assertIn(prefix+"tapik_bridge/"+name,z.namelist())
                    self.assertNotIn(prefix+"bridge_server.json",z.namelist())
            with zipfile.ZipFile(out/files["ios-source"]["name"]) as z:
                self.assertIn("ios/README.md",z.namelist())
                self.assertEqual(z.read("LICENSE"),(preview.ROOT/"LICENSE").read_bytes())
            self.assertFalse((out/"latest.json").exists())

    def test_missing_new_import_or_html_script_contract_rejected(self):
        import io
        for kind in ("js","html"):
            stream=io.BytesIO()
            with zipfile.ZipFile(stream,"w") as z:
                z.writestr("manifest.json",json.dumps({"background":{"service_worker":"background.mjs"},
                    "action":{"default_popup":"popup.html"},"options_page":"popup.html"}))
                z.writestr("background.mjs",'import "./missing.mjs"' if kind=="js" else "")
                z.writestr("popup.html",'<script src="missing.mjs"></script>' if kind=="html" else "")
                for notice in ("LICENSE","THIRD_PARTY.md"):
                    z.writestr(notice,(preview.ROOT/notice).read_bytes())
                for required in ("account-inspection.mjs","companion-contract.mjs","service-policy.mjs"):
                    z.writestr(required,"")
            with zipfile.ZipFile(stream) as z:
                with self.assertRaises(AssertionError):
                    preview.verify_chrome_archive(z)

    def test_requires_immutable_parent_and_only_request_change(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            request=root/preview.REQUEST
            request.parent.mkdir()
            valid={"source":preview.SOURCE,"candidate":preview.VERSION,"android_version_code":17,
                   "approved_for":"manual-test-artifact-only","packaging_sha":"b"*40}
            request.write_text(json.dumps(valid))
            (root/"downloads").mkdir()
            (root/"downloads/latest.json").write_bytes(b"unchanged")
            def git(*args):
                return {("rev-list","--parents","-n","1","HEAD"):"c"*40+" "+"b"*40,
                        ("rev-list","--parents","-n","1","b"*40):"b"*40+" "+preview.SOURCE,
                        ("rev-parse","HEAD^"):"b"*40,("rev-parse","HEAD^^"):preview.SOURCE,
                        ("diff","--name-only",preview.SOURCE,"b"*40):"\n".join(sorted(preview.PACKAGE_FILES)),
                        ("diff","--name-only","b"*40,"HEAD"):preview.REQUEST,("rev-parse","HEAD"):"c"*40}[args]
            with patch.object(preview,"ROOT",root),patch.object(preview,"git",side_effect=git),patch.object(preview.subprocess,"check_output",return_value=b"unchanged"):
                self.assertEqual(preview.validate_request()["request_sha"],"c"*40)
                request.write_text(json.dumps(dict(valid,packaging_sha="d"*40)))
                with self.assertRaisesRegex(ValueError,"parent"):
                    preview.validate_request()
