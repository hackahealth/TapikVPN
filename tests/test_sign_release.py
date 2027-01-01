"""Offline signing utility: fixture keys only, temporary local files."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tapik_bridge import sign_release as signer, signed_update as su


class OfflineSigningTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        self.key = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
        self.key_path = self.root / "fixture.pem"
        self.key_path.write_bytes(self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.key_path.chmod(0o600)
        self.public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.data = b"fixture artifact contents"
        (self.artifacts / "server.zip").write_bytes(self.data)
        self.manifest = {"version": "2.0.0", "notes": "یادداشت آزمایشی",
                         "files": {"server": {"name": "server.zip", "version": "2.0.0",
                                              "size": len(self.data), "sha256": hashlib.sha256(self.data).hexdigest()}}}
        self.meta = self.root / "latest.json"
        self.meta.write_text(json.dumps(self.manifest), encoding="utf-8")
        self.now = 1760000000

    def build(self):
        return signer.build_envelope(self.meta, self.artifacts, self.key_path, 12,
                                     self.now - 1, self.now + 3600, self.now)

    def test_deterministic_compatible_envelope(self):
        first = self.build()
        second = self.build()
        self.assertEqual(first, second)
        payload = su.verify_envelope(first, (self.public, 12), self.now)
        self.assertEqual(payload["files"]["server"]["component"], "server")
        self.assertEqual(payload["notes"], self.manifest["notes"])
        self.assertEqual(payload["files"]["server"]["sha256"], hashlib.sha256(self.data).hexdigest())

    def test_hash_and_size_mismatch(self):
        path = self.artifacts / "server.zip"
        path.write_bytes(b"x" * len(self.data))
        with self.assertRaises(su.TrustError):
            self.build()
        path.write_bytes(self.data + b"!")
        with self.assertRaises(su.TrustError):
            self.build()

    def test_path_and_component_rejected_before_signing(self):
        self.manifest["files"]["server"]["name"] = "../server.zip"
        self.meta.write_text(json.dumps(self.manifest))
        with self.assertRaises(su.TrustError):
            self.build()
        self.manifest["files"] = {"unexpected": dict(self.manifest["files"]["server"], name="server.zip")}
        self.meta.write_text(json.dumps(self.manifest))
        with self.assertRaises(su.TrustError):
            self.build()

    @unittest.skipUnless(os.name == "posix", "POSIX permission check")
    def test_private_key_permissions_and_location(self):
        self.key_path.chmod(0o644)
        with self.assertRaises(su.TrustError):
            self.build()
        self.key_path.chmod(0o600)
        inside = self.artifacts / "fixture.pem"
        self.key_path.rename(inside)
        self.key_path = inside
        with self.assertRaises(su.TrustError):
            self.build()

    def test_atomic_no_overwrite(self):
        output = self.root / "latest.signed.json"
        signer.write_output(output, self.build())
        saved = output.read_bytes()
        with self.assertRaises(FileExistsError):
            signer.write_output(output, b"replace")
        self.assertEqual(output.read_bytes(), saved)
        self.assertFalse(list(self.root.glob(".tsls-*")))
        with self.assertRaises(su.TrustError):
            signer.write_output(signer.REPOSITORY_ROOT / "latest.signed.json", b"bad")

    def test_cli_creates_local_metadata_and_refuses_overwrite(self):
        now = int(time.time())
        output = self.root / "latest.signed.json"
        cmd = [sys.executable, "-m", "tapik_bridge.sign_release", "--manifest", str(self.meta),
               "--artifacts", str(self.artifacts), "--private-key", str(self.key_path),
               "--sequence", "12", "--issued-at", str(now - 2), "--expires-at", str(now + 3600),
               "--output", str(output)]
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(output.is_file())
        self.assertEqual(su.verify_envelope(output.read_bytes(), (self.public, 12), now)["sequence"], 12)
        saved = output.read_bytes()
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(output.read_bytes(), saved)
        self.assertNotIn(str(self.key_path), result.stderr)


if __name__ == "__main__":
    unittest.main()
