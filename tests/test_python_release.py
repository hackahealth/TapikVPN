"""Release fixtures for preserving published binaries while building Python packages."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools import build_release


class PythonOnlyReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        self.source = self.root / "new-source.txt"
        self.source.write_text("new version source fixture")
        self.patcher = patch.object(build_release, "DOWNLOADS", self.downloads)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.versions = {"android":"1.0.3","windows":"1.0.3","server":"1.0.3","linux":"1.0.3","chrome":"1.0.0"}
        names = {"android":"TapikVPN-android-1.0.2.apk","windows":"TapikVPN-windows-1.0.2.zip",
                 "server":"TapikBridge-server-1.0.2.zip","linux":"TapikVPN-linux-1.0.2.zip",
                 "chrome":"TapikVPN-chrome-1.0.0.zip"}
        for platform,name in names.items():
            with zipfile.ZipFile(self.downloads/name,"w") as archive:
                archive.writestr("README.md", f"old {platform} immutable")
        (self.downloads/"TapikVPN-windows-1.0.1.zip").write_bytes(b"historical archive not listed")
        files = {platform:build_release.entry(self.downloads/name,"1.0.2")
                 for platform,name in names.items() if platform!="chrome"}
        self.latest=self.downloads/"latest.json"
        self.latest.write_text(json.dumps({"version":"1.0.2","notes":"old","files":files}))
        self.sums=self.downloads/"SHA256SUMS.txt"
        self.sums.write_text("".join(f"{hashlib.sha256((self.downloads/name).read_bytes()).hexdigest()}  {name}\n"
                                    for name in names.values()))
        self.names=names

    def snapshot(self):
        return {p.name:p.read_bytes() for p in self.downloads.iterdir() if p.is_file()}

    def run_build(self):
        with patch.object(build_release, "versions", return_value=self.versions), \
             patch.object(build_release, "package_files", return_value=[]), \
             patch.object(build_release, "members", side_effect=lambda files, prefix="": [(prefix+"source.txt", self.source)]):
            build_release.main(["--python-only","--notes","candidate; Android pending"])

    def test_python_packages_only_and_android_remains_prior(self):
        old=self.snapshot()
        self.run_build()
        new=self.snapshot()
        expected={"TapikBridge-server-1.0.3.zip","TapikVPN-windows-1.0.3.zip","TapikVPN-linux-1.0.3.zip"}
        self.assertEqual(set(new)-set(old),expected)
        for name in old:
            if name not in ("latest.json","SHA256SUMS.txt"):
                self.assertEqual(old[name],new[name],name)
        manifest=json.loads(new["latest.json"])
        self.assertEqual(manifest["version"],"1.0.3")
        self.assertEqual(manifest["files"]["android"],json.loads(old["latest.json"])["files"]["android"])
        for platform in ("windows","server","linux"):
            e=manifest["files"][platform]
            self.assertIn(e["name"],expected)
            self.assertEqual(e["version"],"1.0.3")
            self.assertEqual(e["size"],len(new[e["name"]]))
            self.assertEqual(e["sha256"],hashlib.sha256(new[e["name"]]).hexdigest())
            with zipfile.ZipFile(self.downloads/e["name"]) as archive:
                self.assertEqual(len(archive.namelist()),1)
                self.assertTrue(archive.namelist()[0].endswith("source.txt"))
        for name,digest in build_release._read_sums(self.sums).items():
            self.assertEqual(hashlib.sha256(new[name]).hexdigest(),digest)

    def test_idempotent_rebuild_does_not_replace_version(self):
        self.run_build()
        old=self.snapshot()
        self.run_build()
        self.assertEqual(old,self.snapshot())
        self.source.write_text("changed same-version source")
        with self.assertRaises(SystemExit):
            self.run_build()
        self.assertEqual(old,self.snapshot())

    def test_corrupt_prior_archive_stops_all_writes(self):
        for name in self.names.values():
            path=self.downloads/name
            original=path.read_bytes()
            path.write_bytes(original+b"corrupt")
            old=self.snapshot()
            with self.subTest(name=name), self.assertRaises(SystemExit):
                self.run_build()
            self.assertEqual(old,self.snapshot())
            path.write_bytes(original)

    def test_refuses_downgrade_and_invalid_apk_argument(self):
        old=self.snapshot()
        self.versions["server"]="1.0.1"
        with self.assertRaises(SystemExit):
            self.run_build()
        self.assertEqual(old,self.snapshot())
        with self.assertRaises(SystemExit):
            build_release.main(["--python-only","--apk","invalid.apk"])
        self.assertEqual(old,self.snapshot())

    def test_existing_conflicting_new_zip_stops_before_promotion(self):
        (self.downloads/"TapikVPN-windows-1.0.3.zip").write_bytes(b"conflicting new version")
        old=self.snapshot()
        with self.assertRaises(SystemExit):
            self.run_build()
        self.assertEqual(old,self.snapshot())
