"""Durable metadata acceptance: deterministic fixtures, restarts, competing processes."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tapik_bridge import github_update as gu, signed_update as su, trust_state as journal

NOW = 1760000000
CHILD = """
import base64, os, sys
from unittest.mock import patch
from tapik_bridge import signed_update as su, trust_state as journal
with patch.object(su.time, 'time', return_value=1760000000):
    try:
        journal.accept_discovery(base64.b64decode(sys.argv[1]), su.load_trust())
    except su.TrustError:
        sys.exit(3)
"""


def b64(data):
    return base64.b64encode(data).decode("ascii")


class DurableTrustTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.trust_file = self.root / "policy.json"
        self.policy = {"public_key": b64(self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)), "minimum_sequence": 5}
        self.trust_file.write_text(json.dumps(self.policy))
        self.state_file = self.root / "policy.json.state.sqlite3"
        env = patch.dict(os.environ, {"TAPIK_UPDATE_TRUST_FILE": str(self.trust_file)})
        env.start()
        self.addCleanup(env.stop)
        clock = patch.object(su.time, "time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        self.trust = su.load_trust()
        self.payload = {"schema": 1, "product": "TapikVPN", "channel": "stable", "sequence": 5,
                        "issued_at": NOW - 1, "expires_at": NOW + 3600, "version": "2.0.0", "notes": "",
                        "files": {"server": {"component": "server", "name": "server.zip", "version": "2.0.0",
                                             "size": 5, "sha256": hashlib.sha256(b"abcde").hexdigest()}}}

    def envelope(self, sequence, notes="", key=None):
        payload = dict(self.payload, sequence=sequence, notes=notes)
        raw = json.dumps(payload).encode()
        return json.dumps({"payload": b64(raw), "signature": b64((key or self.key).sign(raw))}).encode()

    def child(self, envelope):
        return subprocess.Popen([sys.executable, "-c", CHILD, b64(envelope)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def accepted(self):
        with sqlite3.connect(self.state_file) as db:
            return db.execute("SELECT sequence,payload_hash FROM trust").fetchone()

    def test_missing_before_network_and_explicit_bootstrap(self):
        with patch.object(gu, "_request") as request:
            with self.assertRaises(gu.UpdateError):
                gu.fetch_latest()
            request.assert_not_called()
        self.assertFalse(self.state_file.exists())
        journal.initialize(self.trust)
        self.assertEqual(self.accepted(), (4, None))
        with self.assertRaises(su.TrustError):
            journal.initialize(self.trust)
        self.assertEqual(self.accepted(), (4, None))
        self.assertEqual(journal.accept_discovery(self.envelope(5), self.trust)["sequence"], 5)

    def test_restart_and_identical_retry(self):
        journal.initialize(self.trust)
        raw = self.envelope(8)
        self.assertEqual(journal.accept_discovery(raw, self.trust)["sequence"], 8)
        for data, code in [(self.envelope(7), 3), (raw, 0), (self.envelope(8, "equivocation"), 3)]:
            with self.subTest(code=code):
                process = self.child(data)
                _, err = process.communicate(timeout=10)
                self.assertEqual(process.returncode, code, err)
        self.assertEqual(journal.verify_current(raw, self.trust)["sequence"], 8)
        self.assertEqual(self.accepted()[0], 8)

    def test_two_competing_processes_never_reduce_floor(self):
        journal.initialize(self.trust)
        low = self.child(self.envelope(10))
        high = self.child(self.envelope(11))
        for process in (low, high):
            _, error = process.communicate(timeout=15)
            self.assertIn(process.returncode, (0, 3), error)
        self.assertEqual(high.returncode, 0)
        self.assertEqual(self.accepted()[0], 11)
        with self.assertRaises(su.TrustError):
            journal.accept_discovery(self.envelope(10), self.trust)

    def test_same_sequence_competing_payloads_one_wins(self):
        journal.initialize(self.trust)
        a = self.child(self.envelope(12, "a"))
        b = self.child(self.envelope(12, "b"))
        for process in (a, b):
            process.communicate(timeout=15)
        self.assertEqual(sorted([a.returncode, b.returncode]), [0, 3])
        self.assertEqual(self.accepted()[0], 12)

    def test_unaccepted_selection_and_stale_artifact(self):
        journal.initialize(self.trust)
        raw = self.envelope(8)
        manifest = su.verify_envelope(raw, self.trust)
        manifest["_signed_envelope"] = raw
        with self.assertRaises(gu.UpdateError):
            gu.newer(manifest, "1.0.0", "server")
        journal.accept_discovery(raw, self.trust)
        self.assertIsNotNone(gu.newer(manifest, "1.0.0", "server"))
        journal.accept_discovery(self.envelope(9), self.trust)
        with patch.object(gu, "_request") as request:
            with self.assertRaises(gu.UpdateError):
                gu.download(manifest, manifest["files"]["server"], str(self.root))
            request.assert_not_called()
        self.assertEqual(self.accepted()[0], 9)

    def test_corrupt_and_deleted_state_rejected_without_recreation(self):
        journal.initialize(self.trust)
        journal.accept_discovery(self.envelope(7), self.trust)
        self.state_file.write_bytes(b"corrupt")
        before = self.state_file.read_bytes()
        with self.assertRaises(su.TrustError):
            journal.accept_discovery(self.envelope(8), self.trust)
        self.assertEqual(self.state_file.read_bytes(), before)
        with self.assertRaises(su.TrustError):
            journal.initialize(self.trust)
        self.state_file.unlink()
        with self.assertRaises(su.TrustError):
            journal.accept_discovery(self.envelope(9), self.trust)
        self.assertFalse(self.state_file.exists())

    def test_invalid_signature_and_semantic_corruption_do_not_advance(self):
        journal.initialize(self.trust)
        journal.accept_discovery(self.envelope(7), self.trust)
        wrong = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
        with self.assertRaises(su.TrustError):
            journal.accept_discovery(self.envelope(10, key=wrong), self.trust)
        self.assertEqual(self.accepted()[0], 7)
        with sqlite3.connect(self.state_file) as db:
            db.execute("UPDATE trust SET payload_hash=NULL")
        with self.assertRaises(su.TrustError):
            journal.accept_discovery(self.envelope(8), self.trust)
        self.assertEqual(self.accepted(), (7, None))

    def test_changed_key_cannot_reuse_or_reset_journal(self):
        journal.initialize(self.trust)
        journal.accept_discovery(self.envelope(7), self.trust)
        other = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
        policy = dict(self.policy, public_key=b64(other.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)))
        self.trust_file.write_text(json.dumps(policy))
        new_trust = su.load_trust()
        with self.assertRaises(su.TrustError):
            journal.accept_discovery(self.envelope(8, key=other), new_trust)
        with self.assertRaises(su.TrustError):
            journal.initialize(new_trust)
        self.assertEqual(self.accepted()[0], 7)

    def test_locked_journal_fails_without_state_mutation(self):
        journal.initialize(self.trust)
        with sqlite3.connect(self.state_file) as db:
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(su.TrustError):
                with journal._transaction(self.trust, timeout=0.02):
                    self.fail("should never enter locked transaction")
            db.rollback()
        self.assertEqual(self.accepted(), (4, None))

    @unittest.skipUnless(os.name == "posix", "POSIX permission check")
    def test_unprotected_state_rejected(self):
        journal.initialize(self.trust)
        self.state_file.chmod(0o644)
        with self.assertRaises(su.TrustError):
            journal.require_ready(self.trust)
        self.assertEqual(self.accepted(), (4, None))


if __name__ == "__main__":
    unittest.main()
