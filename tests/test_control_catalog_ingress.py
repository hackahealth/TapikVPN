import base64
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

from tapik_bridge.emergency_cache import CatalogCache, STATE_FILE, fingerprint
from tapik_bridge.emergency_pool import CatalogError, DOMAIN, MAX_ENVELOPE
from tapik_bridge.control_catalog_ingress import enroll, import_catalog, preview, read_key, status

NOW = 1700000000


@unittest.skipUnless(os.name == "posix", "POSIX secure cache only")
class CatalogIngressTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.directory = Path(t.name)
        self.cache_dir = self.directory / "cache"
        self.key_file = self.directory / "key.pub"
        self.file = self.directory / "catalog.json"
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        self.key_file.write_bytes(self.public.public_bytes(serialization.Encoding.Raw,
                                                          serialization.PublicFormat.Raw))
        self.cache = CatalogCache.enroll(self.cache_dir, read_key(self.key_file), now=NOW)

    def envelope(self, sequence, *, now=NOW, key=None, extra=None):
        body = {
            "version": 1, "sequence": sequence, "issued_at": now - 1, "expires_at": now + 300,
            "entries": [
                {"id": "owned-id", "trust": "owned", "expires_at": now + 300},
                {"id": "revoked-secret-id", "trust": "public", "expires_at": now + 300},
                {"id": "expired-id", "trust": "managed", "expires_at": now},
            ], "revoked": ["revoked-secret-id"],
        }
        if extra:
            body.update(extra)
        raw = json.dumps(body, sort_keys=True).encode()
        signed = (key or self.key).sign(DOMAIN + raw)
        return json.dumps({"payload": base64.b64encode(raw).decode(),
                           "signature": base64.b64encode(signed).decode()}).encode()

    def test_preview_is_read_only_and_exact_import(self):
        original = (self.cache_dir / STATE_FILE).read_bytes()
        raw = self.envelope(1)
        self.file.write_bytes(raw)
        p = preview(self.cache, self.file, now=NOW)
        self.assertEqual(p["status"], "verified_preview_only")
        self.assertEqual(p["envelope_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(p["unexpired_nonrevoked_count_by_class"], {"owned": 1, "public": 0, "managed": 0})
        self.assertEqual(p["revoked_count"], 1)
        self.assertFalse(p["connects"])
        self.assertNotIn("revoked-secret-id", json.dumps(p))
        self.assertEqual((self.cache_dir / STATE_FILE).read_bytes(), original)
        self.file.write_bytes(raw+b" ")
        with self.assertRaises(CatalogError):
            import_catalog(self.cache, self.file, now=NOW, confirm_sha256=p["envelope_sha256"])
        self.assertEqual((self.cache_dir / STATE_FILE).read_bytes(), original)
        self.file.write_bytes(raw)
        result = import_catalog(self.cache, self.file, now=NOW, confirm_sha256=p["envelope_sha256"])
        self.assertEqual(result["status"], "metadata_cached_only")
        self.assertEqual(status(CatalogCache(self.cache_dir,self.public),now=NOW)["sequence"],1)

    def test_stale_preview_and_revoked_entries(self):
        self.file.write_bytes(self.envelope(1))
        p = preview(self.cache, self.file, now=NOW)
        self.cache.accept(self.envelope(2), now=NOW)
        with self.assertRaises(CatalogError):
            import_catalog(self.cache,self.file,now=NOW,confirm_sha256=p["envelope_sha256"])
        with self.assertRaises(CatalogError):
            preview(self.cache,self.file,now=NOW)
        self.assertEqual(self.cache.load(now=NOW).sequence,2)

    def test_wrong_signature_pin_expired_instructions_no_write(self):
        original = (self.cache_dir / STATE_FILE).read_bytes()
        for envelope in (self.envelope(1,key=Ed25519PrivateKey.generate()), self.envelope(1,now=NOW-400),
                         self.envelope(1,extra={"config": "secret-token", "instructions": "untrusted"})):
            self.file.write_bytes(envelope)
            with self.assertRaises(CatalogError):
                preview(self.cache,self.file,now=NOW)
        self.file.write_bytes(self.envelope(1))
        wrong=CatalogCache(self.cache_dir,Ed25519PrivateKey.generate().public_key())
        with self.assertRaises(CatalogError):
            preview(wrong,self.file,now=NOW)
        self.assertEqual((self.cache_dir / STATE_FILE).read_bytes(), original)

    def test_regular_bounded_file_and_no_key_auto_enrollment(self):
        self.file.write_bytes(b"x" * (MAX_ENVELOPE+1))
        with self.assertRaises(CatalogError):
            preview(self.cache,self.file,now=NOW)
        self.file.unlink()
        self.file.symlink_to(self.key_file)
        with self.assertRaises(CatalogError):
            preview(self.cache,self.file,now=NOW)
        self.file.unlink()
        os.mkfifo(self.file)
        with self.assertRaises(CatalogError):
            preview(self.cache,self.file,now=NOW)
        other = self.directory / "new-cache"
        with self.assertRaises(CatalogError):
            enroll(other,self.public,now=NOW,confirm_pin="0"*64)
        self.assertFalse(other.exists())
        enroll(other,self.public,now=NOW,confirm_pin=fingerprint(self.public))
        with self.assertRaises(CatalogError):
            enroll(other,self.public,now=NOW,confirm_pin=fingerprint(self.public))

    def test_actual_cli_preview_import_status(self):
        now = int(time.time())
        other=self.directory/"cli-cache"
        self.file.write_bytes(self.envelope(4,now=now))
        base = [sys.executable,"-m","tapik_bridge.control_catalog_ingress",
                "--cache",str(other),"--key",str(self.key_file)]
        def cli(*args, success=True):
            r=subprocess.run(base+list(args),capture_output=True,text=True,timeout=10)
            if success:
                self.assertEqual(r.returncode,0,r.stderr)
                return json.loads(r.stdout)
            self.assertEqual(r.returncode,2)
            return r
        cli("enroll","--confirm-pin",fingerprint(self.public))
        p=cli("preview","--file",str(self.file))
        cli("status",success=False)
        cli("import","--file",str(self.file),"--confirm-sha256","0"*64,success=False)
        result=cli("import","--file",str(self.file),"--confirm-sha256",p["envelope_sha256"])
        self.assertEqual(result["status"],"metadata_cached_only")
        self.assertEqual(cli("status")["sequence"],4)
