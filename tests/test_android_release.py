"""Android-only release packaging must preserve all published ZIP bytes."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools import build_release


class AndroidOnlyReleaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        self.patcher = patch.object(build_release, "DOWNLOADS", self.downloads)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.versions = {"android":"1.0.2","windows":"1.0.2","server":"1.0.2","linux":"1.0.2","chrome":"1.0.0"}
        self.names = {"android":"TapikVPN-android-1.0.0.apk","windows":"TapikVPN-windows-1.0.2.zip",
                      "server":"TapikBridge-server-1.0.2.zip","linux":"TapikVPN-linux-1.0.2.zip",
                      "chrome":"TapikVPN-chrome-1.0.0.zip"}
        for platform,name in self.names.items():
            with zipfile.ZipFile(self.downloads/name,"w") as archive:
                archive.writestr("AndroidManifest.xml" if platform == "android" else "README.md",
                                 f"synthetic old {platform} bytes")
        old_files = {platform:build_release.entry(self.downloads/name,
                     "1.0.0" if platform=="android" else "1.0.2")
                     for platform,name in self.names.items() if platform!="chrome"}
        self.latest = self.downloads/"latest.json"
        self.latest.write_text(json.dumps({"version":"1.0.2","notes":"old notes","files":old_files}))
        self.sums = self.downloads/"SHA256SUMS.txt"
        self.sums.write_text("".join(f"{hashlib.sha256((self.downloads/name).read_bytes()).hexdigest()}  {name}\n"
                                    for name in self.names.values()))
        self.apk = self.root/"new.apk"
        self.make_apk(self.apk,"synthetic new bytes")

    @staticmethod
    def make_apk(path, payload):
        with zipfile.ZipFile(path,"w") as archive:
            archive.writestr("AndroidManifest.xml",payload)
            for name in build_release.NOTICES:
                archive.writestr("assets/notices/"+name,(build_release.ROOT/name).read_bytes())

    def snapshot(self):
        return {f.name:f.read_bytes() for f in self.downloads.iterdir() if f.is_file()}

    def invoke(self):
        with patch.object(build_release,"versions",return_value=self.versions), \
             patch.object(build_release,"write_zip",side_effect=AssertionError("ZIP rebuild forbidden")), \
             patch.object(build_release,"package_files",side_effect=AssertionError("ZIP file collection forbidden")):
            build_release.main(["--android-only","--apk",str(self.apk),"--notes","new Android release"])

    def test_preserves_every_prior_platform_and_updates_only_android_metadata(self):
        original = self.snapshot()
        old = json.loads(original["latest.json"])
        self.invoke()
        result = self.snapshot()
        for name in self.names.values():
            self.assertEqual(result[name],original[name],name)
        updated = json.loads(result["latest.json"])
        self.assertEqual(updated["version"],"1.0.2")
        self.assertEqual(updated["notes"],"new Android release")
        for platform in ("windows","server","linux"):
            self.assertEqual(updated["files"][platform],old["files"][platform])
        android = updated["files"]["android"]
        self.assertEqual(android["name"],"TapikVPN-android-1.0.2.apk")
        self.assertEqual(android["size"],len(self.apk.read_bytes()))
        self.assertEqual(android["sha256"],hashlib.sha256(self.apk.read_bytes()).hexdigest())
        checksums = build_release._read_sums(self.sums)
        self.assertNotIn(self.names["android"],checksums)
        for name,digest in checksums.items():
            self.assertEqual(hashlib.sha256(result[name]).hexdigest(),digest)
        self.assertEqual(set(result)-set(original),{"TapikVPN-android-1.0.2.apk"})

    def test_idempotent_same_bytes_but_refuses_immutable_version_rewrite(self):
        self.invoke()
        original=self.snapshot()
        self.invoke()
        self.assertEqual(self.snapshot(),original)
        self.make_apk(self.apk,"different bytes")
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual(self.snapshot(),original)

    def test_corrupt_prior_archive_fails_before_any_output(self):
        for platform in ("windows","server","linux","android","chrome"):
            path=self.downloads/self.names[platform]
            original=path.read_bytes()
            path.write_bytes(original+b"corruption")
            changed=self.snapshot()
            with self.subTest(platform=platform), self.assertRaises(SystemExit):
                self.invoke()
            self.assertEqual(self.snapshot(),changed)
            path.write_bytes(original)

    def test_source_drift_and_invalid_apk_fail_without_changes(self):
        original=self.snapshot()
        self.versions["server"]="1.0.3"
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual(self.snapshot(),original)
        self.versions["server"]="1.0.2"
        self.apk.write_text("not an APK")
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual(self.snapshot(),original)

    def test_existing_target_conflict_fails_before_metadata(self):
        target=self.downloads/"TapikVPN-android-1.0.2.apk"
        self.make_apk(target,"conflicting existing target")
        original=self.snapshot()
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual(self.snapshot(),original)

    def test_new_apk_missing_original_notice_refused_without_any_changes(self):
        original=self.snapshot()
        with zipfile.ZipFile(self.apk,"w") as archive:
            archive.writestr("AndroidManifest.xml","fixture")
            archive.writestr("assets/notices/LICENSE","renamed copyright")
        with self.assertRaisesRegex(SystemExit,"attribution notice"):
            self.invoke()
        self.assertEqual(self.snapshot(),original)

    def test_requires_apk(self):
        original=self.snapshot()
        with patch.object(build_release,"versions",side_effect=AssertionError("must reject before reading versions")), self.assertRaises(SystemExit):
            build_release.main(["--android-only"])
        self.assertEqual(self.snapshot(),original)

    def test_downgrade_refused(self):
        original=self.snapshot()
        self.versions["android"]="0.9.0"
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual(self.snapshot(),original)
