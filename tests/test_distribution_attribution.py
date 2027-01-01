"""Artifact-level attribution checks; every fixture writes only a temp directory."""
import hashlib
import io
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import zipfile

from tools import build_release as release


class AttributionTest(unittest.TestCase):
    def test_original_notices_are_identical_in_source_and_android_assets(self):
        release.verify_attribution_sources()
        self.assertIn(b"Copyright (c) 2026 yaghoob tayyebi",(release.ROOT/"LICENSE").read_bytes())
        for name in release.NOTICES:
            expected=(release.ROOT/name).read_bytes()
            self.assertEqual((release.ROOT/"chrome-extension"/name).read_bytes(),expected)
            self.assertEqual((release.ROOT/release.ANDROID_NOTICE_DIRECTORY/name).read_bytes(),expected)
        self.assertIn("FilterNet",(release.ROOT/"THIRD_PARTY.md").read_text())
        self.assertIn("Project Nayuki",(release.ROOT/"THIRD_PARTY.md").read_text())

    def test_normal_release_zip_entrypoint_and_immutable_previous_artifact(self):
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp)
            old={"name":"old.apk","version":"1.0.0","sha256":"a"*64,"size":1}
            (out/"latest.json").write_text(json.dumps({"version":"1.0.0","files":{"android":old}}))
            with patch.object(release,"DOWNLOADS",out):
                release.main([])
                versions=release.versions()
                for platform,filename,prefix in (
                    ("server",f"TapikBridge-server-{versions['server']}.zip","TapikBridge/"),
                    ("windows",f"TapikVPN-windows-{versions['windows']}.zip",""),
                    ("linux",f"TapikVPN-linux-{versions['linux']}.zip","TapikVPN-linux/"),
                    ("chrome",f"TapikVPN-chrome-{versions['chrome']}.zip","")):
                    with zipfile.ZipFile(out/filename) as archive:
                        names=archive.namelist()
                        self.assertEqual(len(names),len(set(names)))
                        for name in release.NOTICES:
                            self.assertEqual(archive.read(prefix+name),(release.ROOT/name).read_bytes(),platform)
                        self.assertIn(prefix+("DISTRIBUTION_ATTRIBUTION.md" if platform=="chrome" else "docs/DISTRIBUTION_ATTRIBUTION.md"),names)
                        if platform=="chrome":
                            self.assertIn("companion-contract.mjs",names)
                            self.assertIn("account-inspection.mjs",names)
                            self.assertIn("service-policy.mjs",names)
                def snapshot():
                    return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.is_file()}
                baseline=snapshot()
                release.main([])
                self.assertEqual(snapshot(),baseline)
                chrome=out/f"TapikVPN-chrome-{versions['chrome']}.zip"
                chrome.write_bytes(b"historic immutable fixture")
                before=snapshot()
                with self.assertRaisesRegex(SystemExit,"refusing to overwrite existing version"):
                    release.main([])
                self.assertEqual(snapshot(),before)

    def test_desktop_source_archive_contains_install_entrypoints_and_operator_guides(self):
        # Use the same members/write_zip functions as normal release, without
        # writing the repository or publishing any metadata.
        required = {
            "server": ("bridge_server.bat", "setup_windows.ps1", "requirements.txt",
                       "bin/README.md", "docs/bridge-quick-start.md", "docs/bridge-connection-options.md",
                       "docs/openvpn-profile-intake.md", "docs/BRIDGE-ACCOUNT-REVIEW-20270102.md"),
            "windows": ("run.bat", "vpn_client.py", "setup_windows.ps1", "requirements.txt",
                        "docs/windows-bridge-account.md", "docs/windows-service-routing.md"),
            "linux": ("install_linux.sh", "tapik_linux.py", "tapik_linux_gui.py",
                      "deploy/tapik-linux-gui.desktop", "deploy/tapik-linux.service", "docs/linux-gui.md"),
        }
        for platform, files, prefix in (("server", release.SERVER, "TapikBridge/"),
                                        ("windows", release.WINDOWS, ""),
                                        ("linux", release.LINUX, "TapikVPN-linux/")):
            with self.subTest(platform=platform):
                out = io.BytesIO()
                release.write_zip(out, release.members(files + release.package_files(), prefix))
                with zipfile.ZipFile(out) as archive:
                    self.assertIsNone(archive.testzip())
                    for name in (*required[platform], "docs/feature-acceptance-jan02.md"):
                        self.assertEqual(archive.read(prefix+name), (release.ROOT/name).read_bytes())
                    names = set(archive.namelist())
                    for name in ("bridge_server.json", "profiles.json", "settings.json", ".tapik_python"):
                        self.assertNotIn(prefix+name, names)
                    if platform == "linux":
                        for name in ("install_linux.sh", "tapik_linux.py", "tapik_linux_gui.py"):
                            self.assertTrue(archive.getinfo(prefix+name).external_attr >> 16 & 0o111)

    def test_new_apk_notice_check_accepts_exact_asset_bytes_only(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"app.apk"
            with zipfile.ZipFile(path,"w") as ar:
                ar.writestr("AndroidManifest.xml","synthetic fixture")
                for name in release.NOTICES:
                    ar.writestr("assets/notices/"+name,(release.ROOT/name).read_bytes())
            release.verify_android_attribution(path)
            with zipfile.ZipFile(path,"w") as ar:
                ar.writestr("AndroidManifest.xml","synthetic fixture")
                ar.writestr("assets/notices/LICENSE","incorrect copyright")
            with self.assertRaisesRegex(SystemExit,"divergent attribution"):
                release.verify_android_attribution(path)

    def test_divergent_source_copy_rejected_before_packaging(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in release.NOTICES:
                data=(release.ROOT/name).read_bytes()
                (root/name).write_bytes(data)
                for sub in ("chrome-extension",release.ANDROID_NOTICE_DIRECTORY):
                    target=root/sub/name
                    target.parent.mkdir(parents=True,exist_ok=True)
                    target.write_bytes(data)
            with patch.object(release,"ROOT",root):
                release.verify_attribution_sources()
                (root/"chrome-extension/LICENSE").write_text("different")
                with self.assertRaisesRegex(SystemExit,"divergent attribution"):
                    release.verify_attribution_sources()
