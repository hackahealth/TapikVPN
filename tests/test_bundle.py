"""Offline deterministic distribution bundle fixtures; no OTA or package mutation."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from tools import build_bundle


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.downloads = self.root / "downloads"
        self.out = self.root / "output"
        self.downloads.mkdir()
        self.out.mkdir()
        self.names = {
            "server": "TapikBridge-server-1.0.2.zip",
            "windows": "TapikVPN-windows-1.0.2.zip",
            "linux": "TapikVPN-linux-1.0.1.zip",
            "android": "TapikVPN-android-1.0.2.apk",
            "chrome": "TapikVPN-chrome-1.0.0.zip",
        }
        self.versions = {"server":"1.0.2", "windows":"1.0.2", "linux":"1.0.1",
                         "android":"1.0.2", "chrome":"1.0.0"}
        self.archive("server", "TapikBridge/tapik_bridge/__init__.py", '__version__ = "1.0.2"\n')
        self.archive("windows", "vpn_client.py", 'CLIENT_VERSION = "1.0.2"\n')
        self.archive("linux", "TapikVPN-linux/tapik_bridge/linux_client.py", 'CLIENT_VERSION = "1.0.1"\n')
        self.archive("android", "AndroidManifest.xml", "synthetic binary manifest only")
        self.archive("chrome", "manifest.json", '{"version":"1.0.0"}')
        self.publish()
        (self.downloads/"RELEASE-NOTES-fa.md").write_text("یادداشت انتشار آزمایشی", encoding="utf-8")

    def archive(self, platform, member, content, extra=()):
        with zipfile.ZipFile(self.downloads/self.names[platform], "w") as archive:
            archive.writestr(member, content)
            for name, data in extra:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    archive.writestr(name, data)

    def publish(self, top="1.0.2"):
        self.entries = {}
        for kind,name in self.names.items():
            data=(self.downloads/name).read_bytes()
            self.entries[kind]={"name":name,"version":self.versions[kind],"size":len(data),
                                "sha256":hashlib.sha256(data).hexdigest()}
        self.manifest={"version":top,"notes":"fixture preview, no provider acceptance",
                       "files":{k:v for k,v in self.entries.items() if k!="chrome"}}
        self.write_manifest()
        self.sums="".join(f"{e['sha256']}  {e['name']}\n" for e in self.entries.values())
        (self.downloads/"SHA256SUMS.txt").write_text(self.sums)

    def write_manifest(self):
        (self.downloads/"latest.json").write_text(json.dumps(self.manifest))

    def snapshot(self):
        return {p.name:p.read_bytes() for p in self.downloads.iterdir() if p.is_file()}

    def assert_refused(self, expected=None):
        original=self.snapshot()
        with self.assertRaisesRegex(build_bundle.BundleError, expected or ".*"):
            build_bundle.build_bundle(self.downloads,self.out)
        self.assertEqual(list(self.out.iterdir()),[])
        self.assertEqual(self.snapshot(),original)

    def test_deterministic_bundle_original_bytes_and_metadata(self):
        before=self.snapshot()
        target=build_bundle.build_bundle(self.downloads,self.out)
        first=target.read_bytes()
        second_out=self.root/"second"
        second_out.mkdir()
        second=build_bundle.build_bundle(self.downloads,second_out)
        self.assertEqual(first,second.read_bytes())
        stamp=target.stat().st_mtime_ns
        self.assertEqual(build_bundle.build_bundle(self.downloads,self.out),target)
        self.assertEqual(stamp,target.stat().st_mtime_ns)
        self.assertEqual(before,self.snapshot())
        with zipfile.ZipFile(target) as z:
            self.assertIsNone(z.testzip())
            for name in self.names.values():
                self.assertEqual(z.read(name),before[name])
            for name in ("latest.json","SHA256SUMS.txt","RELEASE-NOTES-fa.md"):
                self.assertEqual(z.read(name),before[name])
            meta=json.loads(z.read("bundle-manifest.json"))
            self.assertEqual(meta["schema"],1)
            self.assertEqual(meta["bundle_version"],"1.0.2")
            entries={e["platform"]:e for e in meta["artifacts"]}
            self.assertEqual(entries["chrome"],{"platform":"chrome",**self.entries["chrome"]})
            for line in z.read("BUNDLE-SHA256SUMS.txt").decode().splitlines():
                digest,name=line.split("  ",1)
                self.assertEqual(hashlib.sha256(z.read(name)).hexdigest(),digest)
            self.assertIn(b"an OTA update artifact",z.read("README-BUNDLE.md"))
            self.assertTrue(all(info.date_time==build_bundle.STAMP for info in z.infolist()))

    def test_changed_same_version_bundle_never_overwritten(self):
        target=build_bundle.build_bundle(self.downloads,self.out)
        prior=target.read_bytes()
        (self.downloads/"RELEASE-NOTES-fa.md").write_text("changed notes")
        with self.assertRaisesRegex(build_bundle.BundleError,"nonidentical"):
            build_bundle.build_bundle(self.downloads,self.out)
        self.assertEqual(target.read_bytes(),prior)
        self.assertEqual(list(self.out.iterdir()),[target])

    def test_corrupt_or_missing_archive(self):
        p=self.downloads/self.names["server"]
        p.write_bytes(p.read_bytes()+b"bad")
        self.assert_refused("size/hash mismatch")
        p.unlink()
        self.assert_refused("missing or unsafe release file")

    def test_manifest_wrong_filename_size_or_version(self):
        entry=self.manifest["files"]["windows"]
        standard=dict(entry)
        entry["name"]="../outside.zip"
        self.write_manifest()
        self.assert_refused("unsafe filename")
        entry.update(standard);entry["size"]=True
        self.write_manifest()
        self.assert_refused("invalid published artifact size")
        entry.update(standard);entry["version"]="01.0.2"
        self.write_manifest()
        self.assert_refused("invalid release version")

    def test_wrong_top_version_and_missing_platform(self):
        self.manifest["version"]="1.0.3"
        self.write_manifest()
        self.assert_refused("newest OTA platform")
        self.manifest["version"]="1.0.2"
        self.manifest["files"].pop("android")
        self.write_manifest()
        self.assert_refused("missing platform")

    def test_duplicate_json_and_checksum_rows(self):
        (self.downloads/"latest.json").write_text('{"version":"1.0.2","version":"1.0.2"}')
        self.assert_refused("invalid JSON")
        self.write_manifest()
        checksum=self.downloads/"SHA256SUMS.txt"
        checksum.write_text(self.sums+self.sums.splitlines()[0]+"\n")
        self.assert_refused("duplicate checksum")
        checksum.write_text(self.sums+"0"*64+"  ../evil.zip\n")
        self.assert_refused("malformed")

    def test_chrome_must_be_listed_and_embedded_version_match(self):
        sums=self.downloads/"SHA256SUMS.txt"
        sums.write_text("\n".join(l for l in self.sums.splitlines() if "chrome" not in l)+"\n")
        self.assert_refused("one exact Chrome")
        self.archive("chrome","manifest.json",'{"version":"1.0.1"}')
        self.publish()
        self.assert_refused("embedded version mismatch")
        self.archive("chrome","manifest.json",'{"version":"1.0.0"}')
        self.publish()
        p=self.downloads/self.names["chrome"]
        p.write_bytes(p.read_bytes()+b"bad")
        self.assert_refused("Chrome checksum mismatch")

    def test_python_embedded_version_and_bad_android_manifest(self):
        self.archive("linux","TapikVPN-linux/tapik_bridge/linux_client.py",'CLIENT_VERSION = "1.0.3"')
        self.publish()
        self.assert_refused("embedded version mismatch")
        self.archive("linux","TapikVPN-linux/tapik_bridge/linux_client.py",'CLIENT_VERSION = "1.0.1"')
        self.archive("android","wrong.xml","missing manifest")
        self.publish()
        self.assert_refused("missing embedded metadata")

    def test_unsafe_and_duplicate_nested_members(self):
        self.archive("windows","vpn_client.py",'CLIENT_VERSION = "1.0.2"',extra=[("../evil","bad")])
        self.publish()
        self.assert_refused("unsafe path")
        self.archive("windows","vpn_client.py",'CLIENT_VERSION = "1.0.2"',extra=[("vpn_client.py","duplicate")])
        self.publish()
        self.assert_refused("duplicate nested member")

    def test_artifact_changes_after_preverification_are_rejected(self):
        original_write=build_bundle._write_artifact
        def changed(archive,path,record):
            if record["platform"]=="server":
                path.write_bytes(path.read_bytes()+b"change")
            return original_write(archive,path,record)
        with patch.object(build_bundle,"_write_artifact",side_effect=changed):
            with self.assertRaisesRegex(build_bundle.BundleError,"changed during build"):
                build_bundle.build_bundle(self.downloads,self.out)
        self.assertEqual(list(self.out.iterdir()),[])

    def test_optional_notes_absent_and_output_symlink_refused(self):
        (self.downloads/"RELEASE-NOTES-fa.md").unlink()
        target=build_bundle.build_bundle(self.downloads,self.out)
        with zipfile.ZipFile(target) as archive:
            self.assertNotIn("RELEASE-NOTES-fa.md",archive.namelist())
            self.assertIn(b"fixture preview",archive.read("README-BUNDLE.md"))
        target.unlink()
        elsewhere=self.root/"other.zip"
        elsewhere.write_bytes(b"do not change")
        target.symlink_to(elsewhere)
        with self.assertRaisesRegex(build_bundle.BundleError,"unsafe bundle destination"):
            build_bundle.build_bundle(self.downloads,self.out)
        self.assertEqual(elsewhere.read_bytes(),b"do not change")
