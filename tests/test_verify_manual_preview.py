"""Memory-only synthetic preview fixtures; no signing, downloads, or publication."""
import hashlib
import io
import json
import unittest
import warnings
import zipfile

from tools import verify_manual_preview as verifier


def zip_bytes(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for key, value in entries:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                archive.writestr(key, value)
    return out.getvalue()


class PreviewTest(unittest.TestCase):
    def setUp(self):
        self.expected = dict(version="1.0.7", source="a"*40, packaging="b"*40,
                             request="c"*40, android_code=17, android_signer="d"*64)
        self.components = {}
        for kind, (prefix, extension, member, field) in verifier.FILES.items():
            name = f"{prefix}-1.0.7.{extension}"
            content = ('{"version":"1.0.7"}' if field == "chrome"
                       else f'{field} = "1.0.7"\n' if field else "synthetic fixture")
            self.components[kind] = [name, zip_bytes([(member, content)])]
        self.other = []

    def bundle(self, mutate=lambda meta, ota: None):
        entries = {kind: {"name": name, "version": "1.0.7",
                          "sha256": verifier.digest(raw), "size": len(raw)}
                   for kind, (name, raw) in self.components.items()}
        meta = {"source": self.expected["source"], "packaging_source": self.expected["packaging"],
                "request_commit": self.expected["request"], "candidate": "1.0.7",
                "android_version_code": 17, "android_signer_sha256": self.expected["android_signer"],
                "channel": "manual-preview-not-public-update", "files": entries,
                "feature_support": {}}
        ota = {"version": "1.0.7", "notes": "PREVIEW; not public updater channel.",
               "files": {k: dict(entries[k]) for k in verifier.OTA_KINDS}}
        checks = "".join(f"{e['sha256']}  {e['name']}\n" for e in entries.values())
        mutate(meta, ota)
        metadata = [("bundle-manifest.json", json.dumps(meta)),
                    ("preview-updater-manifest.json", json.dumps(ota)), ("SHA256SUMS.txt", checks),
                    ("PREVIEW.txt", "AUTHORIZED TEST CANDIDATE ONLY. No production deployment or auto-update publication.")]
        return zip_bytes([*self.components.values(), *metadata, *self.other])

    def verify(self, raw, **overrides):
        args = {**self.expected, "sha256": hashlib.sha256(raw).hexdigest(), **overrides}
        return verifier.verify(io.BytesIO(raw), **args)

    def test_good_preview_integrity_is_not_release_clearance(self):
        result = self.verify(self.bundle())
        self.assertEqual(result["verified_components"], 6)
        self.assertFalse(result["android_cryptographic_signature_verified"])
        self.assertFalse(result["public_release_cleared"])

    def test_wrong_outer_hash(self):
        with self.assertRaisesRegex(verifier.VerificationError, "outer preview ZIP digest"):
            self.verify(self.bundle(), sha256="0"*64)

    def test_wrong_approval(self):
        with self.assertRaisesRegex(verifier.VerificationError, "approved metadata"):
            self.verify(self.bundle(), request="e"*40)

    def test_mismatched_updater_metadata(self):
        with self.assertRaisesRegex(verifier.VerificationError, "manifests disagree"):
            self.verify(self.bundle(lambda _, ota: ota["files"]["android"].update(size=123)))

    def test_unexpected_public_latest(self):
        self.other.append(("latest.json", "{}"))
        with self.assertRaisesRegex(verifier.VerificationError, "unexpected preview file"):
            self.verify(self.bundle())

    def test_duplicate_outer_metadata(self):
        self.other.append(("bundle-manifest.json", "{}"))
        with self.assertRaisesRegex(verifier.VerificationError, "duplicate archive member"):
            self.verify(self.bundle())

    def test_modified_declared_hash(self):
        def change(meta, ota):
            meta["files"]["server"]["sha256"] = "1"*64
            ota["files"]["server"]["sha256"] = "1"*64
        with self.assertRaisesRegex(verifier.VerificationError, "checksum records disagree"):
            self.verify(self.bundle(change))

    def test_wrong_embedded_version(self):
        self.components["windows"][1] = zip_bytes([("vpn_client.py", 'CLIENT_VERSION = "1.0.2"')])
        with self.assertRaisesRegex(verifier.VerificationError, "embedded Python version mismatch"):
            self.verify(self.bundle())

    def test_nested_traversal(self):
        self.components["windows"][1] = zip_bytes([("vpn_client.py", 'CLIENT_VERSION = "1.0.7"'),
                                                   ("../outside", "bad")])
        with self.assertRaisesRegex(verifier.VerificationError, "unsafe archive member"):
            self.verify(self.bundle())

    def test_ios_installable_artifact_rejected(self):
        self.components["ios-source"][1] = zip_bytes([("ios/README.md", "source"),
                                                      ("ios/My.app/Info.plist", "bad")])
        with self.assertRaisesRegex(verifier.VerificationError, "installable artifact"):
            self.verify(self.bundle())

    def test_forged_version_code_boolean(self):
        with self.assertRaisesRegex(verifier.VerificationError, "approved metadata"):
            self.verify(self.bundle(lambda meta, _: meta.update(android_version_code=True)))

    def test_invalid_zip_even_with_matching_digest(self):
        with self.assertRaisesRegex(verifier.VerificationError, "invalid ZIP archive"):
            self.verify(b"not a zip")


if __name__ == "__main__":
    unittest.main()
