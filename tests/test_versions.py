"""Release metadata stays consistent: latest.json, the published files, the source versions and README."""
import hashlib
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOWNLOADS = ROOT / "downloads"


def _read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def _source_versions():
    gradle = _read("android/app/build.gradle.kts")
    return {
        "server": re.search(r'__version__\s*=\s*"([^"]+)"', _read("tapik_bridge/__init__.py")).group(1),
        "windows": re.search(r'CLIENT_VERSION\s*=\s*"([^"]+)"', _read("vpn_client.py")).group(1),
        "android": re.search(r'versionName\s*=\s*"([^"]+)"', gradle).group(1),
        "linux": re.search(r'CLIENT_VERSION\s*=\s*"([^"]+)"', _read("tapik_bridge/linux_client.py")).group(1),
    }


class ReleaseMetadataTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.latest = json.loads(_read("downloads/latest.json"))
        cls.files = cls.latest["files"]
        cls.sums = {}
        for line in _read("downloads/SHA256SUMS.txt").splitlines():
            if line.strip():
                digest, name = line.split(None, 1)
                cls.sums[name.strip().lstrip("*")] = digest

    def test_published_files_match_manifest(self):
        for platform, entry in self.files.items():
            with self.subTest(platform=platform):
                path = DOWNLOADS / entry["name"]
                self.assertTrue(path.is_file(), f"{entry['name']} is listed in latest.json but missing")
                data = path.read_bytes()
                self.assertEqual(len(data), entry["size"], "size in latest.json")
                digest = hashlib.sha256(data).hexdigest()
                self.assertEqual(digest, entry["sha256"], "sha256 in latest.json")
                self.assertEqual(self.sums.get(entry["name"]), digest, "SHA256SUMS.txt")
                self.assertIn(entry["version"], entry["name"], "file name carries its version")

    def test_source_versions_match_manifest(self):
        for platform, version in _source_versions().items():
            with self.subTest(platform=platform):
                self.assertEqual(self.files[platform]["version"], version)

    def test_version_scoped_android_release_notes_match_manifest(self):
        """The signed APK build may consume only notes for that source version."""
        path = ROOT / "downloads/android-release-notes.json"
        notes = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(set(notes), {"version", "notes"})
        self.assertEqual(notes["version"], _source_versions()["android"])
        self.assertEqual(notes["version"], self.files["android"]["version"])
        self.assertIsInstance(notes["notes"], str)
        self.assertTrue(notes["notes"].strip())
        if self.latest["version"] == notes["version"]:
            self.assertEqual(self.latest["notes"], notes["notes"])

    def test_manifest_version_is_newest_file(self):
        def key(v):
            return tuple(int(p) for p in v.split("."))
        newest = max((e["version"] for e in self.files.values()), key=key)
        self.assertEqual(self.latest["version"], newest)

    def test_chrome_versions_agree(self):
        manifest = json.loads(_read("chrome-extension/manifest.json"))["version"]
        package = json.loads(_read("chrome-extension/package.json"))["version"]
        self.assertEqual(manifest, package)
        chrome = DOWNLOADS / f"TapikVPN-chrome-{manifest}.zip"
        self.assertTrue(chrome.is_file())
        self.assertEqual(self.sums.get(chrome.name), hashlib.sha256(chrome.read_bytes()).hexdigest())
        self.assertIn(f"TapikVPN-chrome-{manifest}.zip", _read("README.md"))

    def test_readme_matches_release(self):
        readme = _read("README.md")
        self.assertIn(f"badge/version-{self.latest['version']}-", readme)
        for entry in self.files.values():
            self.assertIn(f"downloads/{entry['name']}", readme)


class SharedDataTest(unittest.TestCase):
    def test_android_doctor_targets_match_python(self):
        """The phone's doctor reads a copy of the Python doctor's targets; they must not drift."""
        self.assertEqual(json.loads(_read("android/app/src/main/assets/diagnose_targets.json")),
                         json.loads(_read("tapik_bridge/diagnose/targets.json")))

    def test_iran_direct_seed_is_the_same_everywhere(self):
        """Android asset and Chrome module carry the same bundled Iran-direct list as Python."""
        import re
        seed = json.loads(_read("tapik_bridge/ir_routing_seed.json"))
        self.assertEqual(json.loads(_read("android/app/src/main/assets/ir_routing_seed.json")), seed)
        mjs = _read("chrome-extension/ir-routing.mjs")
        domains = json.loads(re.search(r"IR_DOMAINS = (\[.*?\]);", mjs).group(1))
        cidrs = json.loads(re.search(r"IR_CIDRS = (\[.*?\]);", mjs).group(1))
        self.assertEqual((domains, cidrs), (seed["domains"], seed["cidrs"]))


if __name__ == "__main__":
    unittest.main()
