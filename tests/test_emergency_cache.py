import base64
import concurrent.futures
import json
import os
import pathlib
import multiprocessing
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from tapik_bridge.emergency_pool import CatalogError, DOMAIN, eligible_ids
from tapik_bridge.emergency_cache import CatalogCache, STATE_FILE, LOCK_FILE

NOW = 1700000000

def _process_accept(directory, key_bytes, envelope, now):
    cache = CatalogCache(directory, Ed25519PublicKey.from_public_bytes(key_bytes))
    try:
        return cache.accept(envelope, now=now).sequence
    except CatalogError:
        return None


@unittest.skipUnless(os.name == "posix", "POSIX secure cache")
class CacheTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name) / "cache"
        self.key = Ed25519PrivateKey.generate()
        self.cache = CatalogCache.enroll(self.root, self.key.public_key(), now=NOW)

    def envelope(self, sequence, *, issued=NOW, expires=NOW+10, label="mine"):
        body = {"version":1,"sequence":sequence,"issued_at":issued,
                "expires_at":expires,"entries":[{"id":label,"trust":"owned","expires_at":expires}],"revoked":[]}
        data = json.dumps(body).encode()
        return json.dumps({"payload":base64.b64encode(data).decode(),
                           "signature":base64.b64encode(self.key.sign(DOMAIN+data)).decode()}).encode()

    def test_restart_permissions_and_local_policy(self):
        self.cache.accept(self.envelope(1), now=NOW)
        self.assertEqual(self.root.stat().st_mode & 0o777,0o700)
        for name in (STATE_FILE,LOCK_FILE):
            self.assertEqual((self.root/name).stat().st_mode & 0o777,0o600)
        loaded = CatalogCache(self.root,self.key.public_key()).load(now=NOW+1)
        self.assertEqual(loaded.sequence,1)
        self.assertEqual(eligible_ids(loaded, now=NOW+1, enabled=False,
                                     allowed_ids=frozenset({"mine"}),local_trust={"mine":"owned"}),())
        self.assertEqual(eligible_ids(loaded, now=NOW+1, enabled=True,
                                     allowed_ids=frozenset(),local_trust={"mine":"owned"}),())

    def test_unenrolled_metadata_and_no_reenrollment(self):
        with self.assertRaises(CatalogError):
            self.cache.load(now=NOW)
        with self.assertRaises(CatalogError):
            CatalogCache.enroll(self.root,self.key.public_key(),now=NOW)

    def test_rollback_conflict_and_refresh(self):
        original = self.envelope(2)
        self.cache.accept(original,now=NOW)
        restarted=CatalogCache(self.root,self.key.public_key())
        for envelope in (self.envelope(1),self.envelope(2,label="changed")):
            with self.assertRaises(CatalogError):
                restarted.accept(envelope,now=NOW+1)
        self.assertEqual(restarted.accept(original,now=NOW+1).sequence,2)
        self.assertEqual(restarted.accept(self.envelope(3),now=NOW+2).sequence,3)

    def test_invalid_pin(self):
        self.cache.accept(self.envelope(2),now=NOW)
        wrong=CatalogCache(self.root,Ed25519PrivateKey.generate().public_key())
        with self.assertRaises(CatalogError):
            wrong.load(now=NOW)
        with self.assertRaises(CatalogError):
            wrong.accept(self.envelope(3),now=NOW)
        self.assertEqual(self.cache.load(now=NOW).sequence,2)

    def test_expired_cache_no_reset_newer_valid(self):
        self.cache.accept(self.envelope(2),now=NOW)
        with self.assertRaises(CatalogError):
            self.cache.load(now=NOW+10)
        with self.assertRaises(CatalogError):
            self.cache.accept(self.envelope(1,issued=NOW+10,expires=NOW+20),now=NOW+10)
        self.assertEqual(self.cache.accept(self.envelope(3,issued=NOW+10,expires=NOW+20),now=NOW+10).sequence,3)

    def test_corrupt_state_fails_closed(self):
        self.cache.accept(self.envelope(2),now=NOW)
        state=self.root/STATE_FILE
        state.write_bytes(b"{")
        with self.assertRaises(CatalogError):
            self.cache.load(now=NOW)
        with self.assertRaises(CatalogError):
            self.cache.accept(self.envelope(3),now=NOW)
        self.assertEqual(state.read_bytes(),b"{")

    def test_corrupt_sequence_fails_closed(self):
        self.cache.accept(self.envelope(2),now=NOW)
        state=self.root/STATE_FILE
        d=json.loads(state.read_bytes())
        d["sequence"]=1
        state.write_text(json.dumps(d))
        with self.assertRaises(CatalogError):
            self.cache.accept(self.envelope(1),now=NOW)

    def test_removed_state_fails_closed(self):
        (self.root/STATE_FILE).unlink()
        with self.assertRaises(CatalogError):
            self.cache.accept(self.envelope(1),now=NOW)
        self.assertFalse((self.root/STATE_FILE).exists())

    def test_wrong_permissions_and_symlink(self):
        self.cache.accept(self.envelope(2),now=NOW)
        state=self.root/STATE_FILE
        state.chmod(0o644)
        with self.assertRaises(CatalogError):
            self.cache.load(now=NOW)
        state.chmod(0o600)
        replacement=self.root/"original"
        state.rename(replacement)
        state.symlink_to(replacement)
        with self.assertRaises(CatalogError):
            self.cache.load(now=NOW)
        with self.assertRaises(CatalogError):
            self.cache.accept(self.envelope(3),now=NOW)
        self.assertTrue(state.is_symlink())

    def test_bad_download_and_failed_replace_preserve_state(self):
        self.cache.accept(self.envelope(2),now=NOW)
        with self.assertRaises(CatalogError):
            self.cache.accept(b"bad",now=NOW)
        with patch("tapik_bridge.emergency_cache.os.replace",side_effect=OSError("synthetic fault")):
            with self.assertRaises(CatalogError):
                self.cache.accept(self.envelope(3),now=NOW)
        self.assertEqual(self.cache.load(now=NOW).sequence,2)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),sorted([STATE_FILE,LOCK_FILE]))

    def test_time_rollback(self):
        self.cache.accept(self.envelope(2),now=NOW+2)
        with self.assertRaises(CatalogError):
            self.cache.load(now=NOW+1)
        with self.assertRaises(CatalogError):
            self.cache.accept(self.envelope(3),now=NOW+1)

    def test_concurrent_updates(self):
        self.cache.accept(self.envelope(1),now=NOW)
        barrier=threading.Barrier(2)
        def run(payload):
            cache=CatalogCache(self.root,self.key.public_key())
            barrier.wait(timeout=10)
            try:
                return cache.accept(payload,now=NOW+1).sequence
            except CatalogError:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            a=executor.submit(run,self.envelope(2))
            b=executor.submit(run,self.envelope(3))
            results=[a.result(timeout=10),b.result(timeout=10)]
        self.assertIn(3,results)
        self.assertEqual(self.cache.load(now=NOW+2).sequence,3)
        with self.assertRaises(CatalogError):
            self.cache.accept(self.envelope(2),now=NOW+2)

    def test_concurrent_process_updates(self):
        self.cache.accept(self.envelope(1),now=NOW)
        key_bytes=self.key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        context=multiprocessing.get_context("fork")
        with concurrent.futures.ProcessPoolExecutor(max_workers=2,mp_context=context) as executor:
            a=executor.submit(_process_accept,self.root,key_bytes,self.envelope(2),NOW+1)
            b=executor.submit(_process_accept,self.root,key_bytes,self.envelope(3),NOW+1)
            results=[a.result(timeout=10),b.result(timeout=10)]
        self.assertIn(3,results)
        self.assertEqual(self.cache.load(now=NOW+2).sequence,3)
