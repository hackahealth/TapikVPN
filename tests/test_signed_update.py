import base64
import copy
import hashlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tapik_bridge import github_update as gu, selfupdate, signed_update as su, trust_state


def b64(raw):
    return base64.b64encode(raw).decode()


class FakeResponse:
    def __init__(self, data):
        self.body = io.BytesIO(data)
        self.length = len(data)
        self.status = 200
        self._tapik_conn = SimpleNamespace(sock=SimpleNamespace(settimeout=lambda _: None), close=lambda: None)

    def read(self, n):
        return self.body.read(n)

    read1 = read

    def close(self):
        pass

    def getheader(self, name):
        return str(self.length)


class SignedUpdateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.now = 1700000000
        self.pub = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.trust = (self.pub, 5)
        self.path = self.dir / "trust.json"
        self.path.write_text(json.dumps({"public_key": b64(self.pub), "minimum_sequence": 5}))
        env = patch.dict(os.environ, {"TAPIK_UPDATE_TRUST_FILE": str(self.path)})
        env.start()
        self.addCleanup(env.stop)
        trust_state.initialize(su.load_trust())
        clock = patch("tapik_bridge.signed_update.time.time", return_value=self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.body = b"deterministic artifact"
        self.payload = {"schema": 1, "product": "TapikVPN", "channel": "stable", "sequence": 6,
                        "issued_at": self.now - 1, "expires_at": self.now + 60, "version": "2.0.0", "notes": "",
                        "files": {"server": {"component": "server", "version": "2.0.0", "name": "server.zip",
                                             "sha256": hashlib.sha256(self.body).hexdigest(), "size": len(self.body)}}}

    def envelope(self, payload=None, raw=None):
        raw = raw if raw is not None else json.dumps(payload or self.payload).encode()
        return json.dumps({"payload": b64(raw), "signature": b64(self.key.sign(raw))}).encode()

    def fetch(self, envelope=None):
        with patch.object(gu, "_request", return_value=(FakeResponse(envelope or self.envelope()), None, "https://example.invalid/")) as req:
            manifest = gu.fetch_latest(mirrors=["https://example.invalid/"], state_path=str(self.dir / "state"))
            self.assertIn("latest.signed.json", req.call_args.args[0])
            return manifest

    def test_discovery_and_download_entry_point(self):
        manifest = self.fetch()
        entry = gu.newer(manifest, "1.0.1", "server")
        self.assertIsNone(gu.newer(manifest, "2.0.0", "server"))
        self.assertIsNone(gu.newer(manifest, "3.0.0", "server"))
        with patch.object(gu, "_request", return_value=(FakeResponse(self.body), None, "https://example.invalid/server.zip")):
            result = gu.download(manifest, entry, str(self.dir / "artifacts"), mirrors=["https://example.invalid/"], state_path=str(self.dir / "state"))
        self.assertEqual(Path(result).read_bytes(), self.body)

    def test_reject_wrong_key_and_tamper(self):
        wrong = copy.deepcopy(self.trust)
        wrong = (bytes(32), wrong[1])
        with self.assertRaises(su.TrustError):
            su.verify_envelope(self.envelope(), wrong, self.now)
        envelope = json.loads(self.envelope())
        envelope["payload"] = b64(b"tamper")
        with self.assertRaises(su.TrustError):
            su.verify_envelope(json.dumps(envelope).encode(), self.trust, self.now)

    def test_schema_expiry_floor_and_duplicate_key(self):
        for field, value in [("sequence", 4), ("sequence", True), ("product", "other"), ("channel", "beta"),
                             ("expires_at", self.now), ("issued_at", self.now + 1)]:
            with self.subTest(field=field, value=value):
                p = dict(self.payload, **{field: value})
                with self.assertRaises(su.TrustError):
                    su.verify_envelope(self.envelope(p), self.trust, self.now)
        with self.assertRaises(su.TrustError):
            su.verify_envelope(self.envelope(raw=b'{"schema":1,"schema":1}'), self.trust, self.now)

    def test_bad_artifact_attributes(self):
        for field, value in [("component", "windows"), ("name", "../bad.zip"), ("name", "C:bad.zip"), ("size", True),
                             ("size", -1), ("sha256", "f" * 63), ("version", "02.0.0"), ("version", "2.0.1")]:
            with self.subTest(field=field, value=value):
                p = copy.deepcopy(self.payload)
                p["files"]["server"][field] = value
                with self.assertRaises(su.TrustError):
                    su.verify_envelope(self.envelope(p), self.trust, self.now)

    def test_no_fallback_and_mutation_rejected(self):
        with patch.object(gu, "_request", return_value=(FakeResponse(json.dumps(self.payload).encode()), None, "")) as req:
            with self.assertRaises(gu.UpdateError):
                gu.fetch_latest(mirrors=["https://example.invalid/"], state_path=str(self.dir / "state"))
            self.assertTrue(all("latest.signed.json" in call.args[0] for call in req.call_args_list))
        manifest = self.fetch()
        entry = dict(manifest["files"]["server"], name="changed.zip")
        with self.assertRaises(gu.UpdateError):
            gu.download(manifest, entry, str(self.dir))
        manifest["files"]["server"]["size"] += 1
        with self.assertRaises(gu.UpdateError):
            gu.newer(manifest, "1.0.1", "server")

    def test_signed_size_and_rollback_fail_before_install(self):
        p = copy.deepcopy(self.payload)
        p["files"]["server"]["size"] -= 1
        manifest = self.fetch(self.envelope(p))
        with patch.object(gu, "_request", side_effect=lambda *a, **kw: (FakeResponse(self.body), None, "")):
            with self.assertRaises(gu.UpdateError):
                gu.download(manifest, manifest["files"]["server"], str(self.dir / "artifacts"),
                            mirrors=["https://example.invalid/"], state_path=str(self.dir / "state"))
        p = copy.deepcopy(self.payload)
        p["files"]["server"]["version"] = "1.0.0"
        p["sequence"] += 1
        manifest = self.fetch(self.envelope(p))
        with self.assertRaises(selfupdate.SelfUpdateError):
            selfupdate.install(manifest, manifest["files"]["server"], str(self.dir))
        self.assertFalse((self.dir / "self_update.lock").exists())

    def test_bad_config_fails_closed(self):
        self.path.unlink()
        with patch.object(gu, "_request") as req:
            with self.assertRaises(gu.UpdateError):
                gu.fetch_latest()
            req.assert_not_called()


if __name__ == "__main__":
    unittest.main()
