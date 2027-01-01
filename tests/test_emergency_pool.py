import base64
import copy
import json
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tapik_bridge.emergency_pool import DOMAIN, CatalogError, verify_catalog, eligible_ids

NOW = 1700000000

class EmergencyPoolTest(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.body = {"version": 1, "sequence": 2, "issued_at": NOW-10, "expires_at": NOW+100,
                     "entries": [{"id": "mine", "trust": "owned", "expires_at": NOW+60},
                                 {"id": "outside", "trust": "public", "expires_at": NOW+60},
                                 {"id": "revoked", "trust": "managed", "expires_at": NOW+60}],
                     "revoked": ["revoked"]}

    def signed(self, body=None, raw=None):
        payload = raw if raw is not None else json.dumps(self.body if body is None else body).encode()
        return json.dumps({"payload": base64.b64encode(payload).decode(),
                           "signature": base64.b64encode(self.key.sign(DOMAIN+payload)).decode()}).encode()

    def verify(self, envelope=None, **kwargs):
        args = {"now": NOW, "last_sequence": 0}
        args.update(kwargs)
        return verify_catalog(self.signed() if envelope is None else envelope, self.key.public_key(), **args)

    def select(self, **kwargs):
        args = {"now": NOW, "enabled": True, "allowed_ids": frozenset({"mine","outside","revoked"}),
                "local_trust": {"mine":"owned","outside":"public","revoked":"managed"}}
        args.update(kwargs)
        return eligible_ids(self.verify(), **args)

    def test_default_public_deny(self):
        self.assertEqual(self.select(), ("mine",))

    def test_explicit_public_opt_in(self):
        self.assertEqual(self.select(allow_public=True), ("mine","outside"))
        self.assertEqual(self.select(allow_public="true"), ("mine",))
        self.assertEqual(self.select(allow_public=True, allowed_ids=frozenset({"mine"})), ("mine",))

    def test_disabled_and_expired(self):
        self.assertEqual(self.select(enabled=False), ())
        self.assertEqual(self.select(enabled=1), ())
        self.assertEqual(self.select(now=NOW+60), ())
        self.assertEqual(self.select(now=NOW+100), ())
        self.assertEqual(self.select(now=NOW-11), ())

    def test_local_trust_and_revocation(self):
        self.assertEqual(self.select(local_trust={}), ())
        self.assertEqual(self.select(local_trust={"mine":"managed"}), ())
        self.assertEqual(self.select(revoked_ids=frozenset({"mine"})), ())

    def test_real_signature_and_pinned_key(self):
        self.assertEqual(self.verify().sequence, 2)
        with self.assertRaises(CatalogError):
            verify_catalog(self.signed(), Ed25519PrivateKey.generate().public_key(), now=NOW,last_sequence=0)

    def test_tampering(self):
        envelope = json.loads(self.signed())
        self.body["sequence"] = 3
        envelope["payload"] = base64.b64encode(json.dumps(self.body).encode()).decode()
        with self.assertRaises(CatalogError):
            self.verify(json.dumps(envelope).encode())

    def test_sequence_rollback_conflict_reload(self):
        digest = self.verify().digest
        self.assertEqual(self.verify(last_sequence=2,last_digest=digest).digest,digest)
        for kwargs in ({"last_sequence":3},{"last_sequence":2},{"last_sequence":2,"last_digest":"bad"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(CatalogError):
                self.verify(**kwargs)

    def test_expiry_and_future_and_too_long(self):
        for changes in ({"expires_at":NOW},{"issued_at":NOW+1},{"expires_at":NOW+86400}):
            with self.subTest(changes=changes), self.assertRaises(CatalogError):
                self.verify(self.signed({**self.body, **changes}))

    def test_disallows_extra_fields_and_wrong_types(self):
        for changes in ({"url":"https://example.invalid"},{"sequence":True},{"version":2},
                        {"entries":[{"id":"x","trust":"unknown","expires_at":NOW+1}]},
                        {"entries":[{"id":"x","trust":"owned","expires_at":NOW+1,"config":"secret"}]}):
            with self.subTest(changes=changes), self.assertRaises(CatalogError):
                self.verify(self.signed({**self.body, **changes}))

    def test_duplicate_json_keys(self):
        raw = json.dumps(self.body).replace('"version": 1','"version": 1,"version": 1').encode()
        with self.assertRaises(CatalogError):
            self.verify(self.signed(raw=raw))

    def test_duplicate_ids(self):
        self.body["entries"].append(copy.deepcopy(self.body["entries"][0]))
        with self.assertRaises(CatalogError):
            self.verify()

    def test_invalid_envelope(self):
        for raw in (b"{}", b"\xff", b"x"*131073, b'{"payload":"!!!","signature":"x"}'):
            with self.subTest(raw=raw[:20]), self.assertRaises(CatalogError):
                self.verify(raw)

if __name__ == "__main__":
    unittest.main()
