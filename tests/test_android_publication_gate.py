"""Pure synthetic release-gate cases; no signing keys or real APKs."""
import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tools.check_android_publication import check, GateError, NOTICE

SHA = "a"*40
CERT = "b"*64


class AndroidPublicationGateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.apk = Path(self.temp.name)/"test.apk"
        self.notice = b'{"components":[]}'
        self.write_apk()
        self.approval = {
            "schema_version": 1, "source_sha": SHA,
            "approved_for_public_release": True, "source_binary_correspondence_verified": True,
            "license_review_approved": True, "source_recipient_delivery_verified": True,
            "approval_id": "synthetic-test-only",
            "apk_sha256": hashlib.sha256(self.apk.read_bytes()).hexdigest(),
            "source_bundle_sha256": "c"*64,
            "source_bundle_url": "https://example.invalid/source.zip",
            "notice_manifest_sha256": hashlib.sha256(self.notice).hexdigest(),
            "signer_cert_sha256": CERT,
        }
        self.good = SimpleNamespace(returncode=0, stdout=(
            "Verified using v1 scheme (JAR signing): true\n"
            "Verified using v2 scheme (APK Signature Scheme v2): true\n"
            "Verified using v3 scheme (APK Signature Scheme v3): true\n"
            f"Signer #1 certificate SHA-256 digest: {CERT}\n"
        ))

    def write_apk(self, notice=True):
        with zipfile.ZipFile(self.apk,"w") as z:
            z.writestr("AndroidManifest.xml", b"fixture")
            z.writestr("classes.dex", b"fixture")
            if notice:
                z.writestr(NOTICE,self.notice)

    def verify(self):
        return check(self.apk,SHA,Path("apksigner"),self.approval,SHA)

    def test_complete_synthetic_approval(self):
        with patch("tools.check_android_publication.subprocess.run",return_value=self.good):
            self.verify()

    def test_each_approval_flag_mandatory_and_boolean(self):
        for field in ("approved_for_public_release","license_review_approved",
                      "source_binary_correspondence_verified","source_recipient_delivery_verified"):
            for value in (False, "true", 1, None):
                with self.subTest(field=field,value=value):
                    self.approval[field]=value
                    with self.assertRaises(GateError): self.verify()
            self.approval[field]=True

    def test_apk_source_mismatch(self):
        self.approval["source_sha"]="d"*40
        with self.assertRaisesRegex(GateError,"source"): self.verify()
        self.approval["source_sha"]=SHA
        with self.apk.open("ab") as f: f.write(b"tamper")
        with self.assertRaisesRegex(GateError,"APK differs"): self.verify()

    def test_missing_notice_despite_matching_apk_hash(self):
        self.write_apk(False)
        self.approval["apk_sha256"]=hashlib.sha256(self.apk.read_bytes()).hexdigest()
        with self.assertRaisesRegex(GateError,"notice manifest"): self.verify()

    def test_notice_hash_mismatch(self):
        self.approval["notice_manifest_sha256"]="f"*64
        with self.assertRaisesRegex(GateError,"notice manifest mismatch"): self.verify()

    def test_signer_and_scheme_mismatch(self):
        for result in (SimpleNamespace(returncode=1,stdout=""),
                       SimpleNamespace(returncode=0,stdout=self.good.stdout.replace(CERT,"d"*64)),
                       SimpleNamespace(returncode=0,stdout=self.good.stdout.replace("v3 scheme","missing scheme"))):
            with patch("tools.check_android_publication.subprocess.run",return_value=result):
                with self.assertRaises(GateError): self.verify()

    def test_insecure_source_location(self):
        for url in ("http://example.invalid/a.zip","https://user:pw@example.invalid/a.zip",
                    "https://example.invalid/a.zip?token=1"):
            self.approval["source_bundle_url"]=url
            with self.assertRaisesRegex(GateError,"source bundle location"): self.verify()


if __name__ == "__main__":
    unittest.main()
