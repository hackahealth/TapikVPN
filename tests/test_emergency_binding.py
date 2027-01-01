"""Local profile-binding policy with real signed, durable cache fixtures and no network."""
import base64
import concurrent.futures
import copy
import json
import os
import pathlib
import tempfile
import threading
import unittest
from dataclasses import replace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tapik_bridge import emergency_binding
from tapik_bridge.emergency_binding import ProfileBindingPolicy, CONSENT_SECONDS
from tapik_bridge.emergency_cache import CatalogCache, STATE_FILE
from tapik_bridge.emergency_pool import CatalogError, DOMAIN

NOW = 1700000000
TOR = "123e4567-e89b-42d3-a456-426614174000"
WG = "123e4567-e89b-42d3-a456-426614174001"
NOT_SAVED = "123e4567-e89b-42d3-a456-426614174002"


@unittest.skipUnless(os.name == "posix", "POSIX independently enrolled cache")
class ProfileBindingTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = pathlib.Path(tmp.name) / "catalog"
        self.key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.cache = CatalogCache.enroll(self.path, self.key.public_key(), now=NOW)
        self.cache.accept(self.envelope(), now=NOW)
        self.tick = 100.0
        self.policy = ProfileBindingPolicy(self.cache, monotonic=lambda: self.tick)
        self.profiles = {
            TOR: {"id": TOR, "name": "secret name endpoint.example.invalid", "protocol": "Tor Network",
                  "use_tun": True, "tor_bridges": ["synthetic credential secret"]},
            WG: {"id": WG, "name": "WireGuard saved", "protocol": "WireGuard",
                 "wg_conf": "[Interface]\nPrivateKey = fixture-do-not-display\n[Peer]\nEndpoint = fixture.invalid:1"},
        }

    def envelope(self, sequence=1, revoked=(), local_trust="owned", expire=NOW + 100):
        body = {"version": 1, "sequence": sequence, "issued_at": NOW, "expires_at": expire,
                "entries": [
                    {"id": "mine", "trust": local_trust, "expires_at": expire},
                    {"id": "managed", "trust": "managed", "expires_at": expire},
                    {"id": "public-id", "trust": "public", "expires_at": expire},
                ], "revoked": list(revoked)}
        raw = json.dumps(body).encode()
        return json.dumps({"payload": base64.b64encode(raw).decode(),
                           "signature": base64.b64encode(self.key.sign(DOMAIN + raw)).decode()}).encode()

    def bind(self, catalog_id="mine", profile_id=TOR, **overrides):
        args = dict(local_trust="owned", operator_approved=True, enabled=True, allow_public=False,
                    revoked_ids=frozenset(), now=NOW)
        args.update(overrides)
        return self.policy.approve_binding(catalog_id, profile_id, self.profiles, **args)

    def preview(self, catalog_id="mine", profile_id=TOR, **overrides):
        args = dict(enabled=True, allow_public=False, revoked_ids=frozenset(), now=NOW)
        args.update(overrides)
        return self.policy.preview(catalog_id, profile_id, self.profiles, **args)

    def authorize(self, preview, catalog_id="mine", profile_id=TOR, **overrides):
        args = dict(confirmed=True, enabled=True, allow_public=False, revoked_ids=frozenset(), now=NOW+1)
        args.update(overrides)
        return self.policy.authorize_once(preview, catalog_id, profile_id, self.profiles, **args)

    def test_explicit_operator_binding_then_one_fresh_user_consent(self):
        before = copy.deepcopy(self.profiles)
        for approved in (False, 1, "yes"):
            with self.assertRaises(CatalogError):
                self.bind(operator_approved=approved)
        with self.assertRaises(CatalogError):
            self.preview()
        self.bind()
        preview = self.preview()
        self.assertEqual(preview.catalog_id, "mine")
        self.assertEqual(preview.profile_id, TOR)
        self.assertEqual(preview.protocol, "Tor TUN")
        self.assertEqual(preview.catalog_sequence, 1)
        self.assertEqual(preview.expires_at, NOW + CONSENT_SECONDS)
        result = self.authorize(preview)
        self.assertEqual(result.profile_id, TOR)
        self.assertEqual(result.catalog_id, "mine")
        self.assertNotIn("secret", repr(preview) + repr(result))
        self.assertNotIn("fixture.invalid", repr(preview) + repr(result))
        self.assertEqual(self.profiles, before)
        with self.assertRaises(CatalogError):
            self.authorize(preview)

    def test_declined_forged_cancelled_and_previous_dialogs_consumed(self):
        self.bind()
        for confirmed in (False, 1, "yes"):
            preview = self.preview()
            with self.assertRaises(CatalogError):
                self.authorize(preview, confirmed=confirmed)
            with self.assertRaises(CatalogError):
                self.authorize(preview)
        preview = self.preview()
        with self.assertRaises(CatalogError):
            self.authorize(replace(preview))  # copy is not the actual dialog instance
        with self.assertRaises(CatalogError):
            self.authorize(preview)
        preview = self.preview()
        self.policy.cancel()
        with self.assertRaises(CatalogError):
            self.authorize(preview)
        first = self.preview()
        second = self.preview()
        with self.assertRaises(CatalogError):
            self.authorize(first)
        with self.assertRaises(CatalogError):
            self.authorize(second)

    def test_exact_catalog_and_saved_identity_selection_no_substitution(self):
        self.bind()
        self.bind("managed", WG, local_trust="managed")
        for catalog_id, profile_id in (("mine", WG), ("unknown", TOR), ("managed", TOR), ("mine", NOT_SAVED)):
            with self.subTest(catalog_id=catalog_id, profile_id=profile_id), self.assertRaises(CatalogError):
                self.preview(catalog_id, profile_id)
        preview = self.preview()
        with self.assertRaises(CatalogError):
            self.authorize(preview, "managed", WG)
        with self.assertRaises(CatalogError):
            self.authorize(preview)

    def test_exact_revision_edits_and_deletion_require_fresh_operator_approval(self):
        self.bind("managed", WG, local_trust="managed")
        preview = self.preview("managed", WG)
        self.profiles[WG]["wg_conf"] += "\n# changed private field"
        with self.assertRaises(CatalogError) as err:
            self.authorize(preview, "managed", WG)
        self.assertNotIn("fixture", str(err.exception))
        with self.assertRaises(CatalogError):
            self.preview("managed", WG)
        self.bind("managed", WG, local_trust="managed", now=NOW+1)
        preview = self.preview("managed", WG, now=NOW+1)
        self.assertEqual(self.authorize(preview, "managed", WG, now=NOW+2).protocol, "WireGuard")
        preview = self.preview("managed", WG, now=NOW+2)
        del self.profiles[WG]
        with self.assertRaises(CatalogError):
            self.authorize(preview, "managed", WG, now=NOW+3)

    def test_reject_unbound_alias_and_unsupported_profiles(self):
        with self.assertRaises(CatalogError):
            self.bind(profile_id="name-or-index")
        with self.assertRaises(CatalogError):
            self.bind(profile_id=NOT_SAVED)
        self.profiles[NOT_SAVED] = copy.deepcopy(self.profiles[TOR])
        with self.assertRaises(CatalogError):
            self.bind()
        del self.profiles[NOT_SAVED]
        self.profiles[TOR]["use_tun"] = False
        with self.assertRaises(CatalogError):
            self.bind()
        self.profiles[TOR]["protocol"] = "Other"
        with self.assertRaises(CatalogError):
            self.bind()
        self.profiles[TOR]["protocol"] = "Tor Network"
        self.profiles[TOR]["use_tun"] = True
        self.bind()
        with self.assertRaises(CatalogError):
            self.bind("managed", TOR, local_trust="managed")

    def test_local_and_public_trust_authorizations(self):
        with self.assertRaises(CatalogError):
            self.bind(local_trust="managed")
        with self.assertRaises(CatalogError):
            self.bind("public-id", WG, local_trust="public")
        self.bind("public-id", WG, local_trust="public", allow_public=True)
        with self.assertRaises(CatalogError):
            self.preview("public-id", WG)
        preview = self.preview("public-id", WG, allow_public=True)
        with self.assertRaises(CatalogError):
            self.authorize(preview, "public-id", WG, allow_public=False)
        preview = self.preview("public-id", WG, allow_public=True)
        self.assertEqual(self.authorize(preview, "public-id", WG, allow_public=True).trust, "public")

    def test_revocation_catalog_change_and_current_signature_rechecked(self):
        self.bind()
        preview = self.preview()
        # New signed metadata without a revocation still invalidates old preview.
        self.cache.accept(self.envelope(sequence=2), now=NOW+1)
        with self.assertRaises(CatalogError):
            self.authorize(preview, now=NOW+1)
        preview = self.preview(now=NOW+1)
        with self.assertRaises(CatalogError):
            self.authorize(preview, revoked_ids=frozenset({"mine"}), now=NOW+2)
        preview = self.preview(now=NOW+2)
        self.cache.accept(self.envelope(sequence=3, revoked=("mine",)), now=NOW+3)
        with self.assertRaises(CatalogError):
            self.authorize(preview, now=NOW+3)
        with self.assertRaises(CatalogError):
            self.preview(now=NOW+4)

    def test_changed_catalog_trust_and_corrupt_current_state(self):
        self.bind()
        self.cache.accept(self.envelope(sequence=2, local_trust="managed"), now=NOW+1)
        with self.assertRaises(CatalogError):
            self.preview(now=NOW+1)
        self.bind(local_trust="managed", now=NOW+1)
        preview = self.preview(now=NOW+1)
        state = self.path / STATE_FILE
        record = json.loads(state.read_bytes())
        record["envelope"] = base64.b64encode(b"invalid signed state").decode()
        state.write_text(json.dumps(record))
        with self.assertRaises(CatalogError):
            self.authorize(preview, now=NOW+2)

    def test_bounded_consent_wall_monotonic_and_entry_expiry(self):
        self.bind()
        preview = self.preview()
        self.tick += CONSENT_SECONDS
        with self.assertRaises(CatalogError):
            self.authorize(preview, now=NOW+1)
        preview = self.preview()
        with self.assertRaises(CatalogError):
            self.authorize(preview, now=NOW-1)
        preview = self.preview()
        with self.assertRaises(CatalogError):
            self.authorize(preview, now=NOW+CONSENT_SECONDS)
        self.cache.accept(self.envelope(sequence=2, expire=NOW+5), now=NOW+1)
        preview = self.preview(now=NOW+1)
        self.assertEqual(preview.expires_at, NOW+5)
        with self.assertRaises(CatalogError):
            self.authorize(preview, now=NOW+5)

    def test_cache_refresh_during_profile_snapshot_and_waiting_consent(self):
        self.bind()
        preview = self.preview()
        original = emergency_binding._snapshot

        def changed(*args):
            result = original(*args)
            self.cache.accept(self.envelope(sequence=2, revoked=("mine",)), now=NOW+1)
            return result

        with patch.object(emergency_binding, "_snapshot", side_effect=changed):
            with self.assertRaises(CatalogError):
                self.authorize(preview)
        self.cache.accept(self.envelope(sequence=3, expire=NOW+5), now=NOW+2)
        preview = self.preview(now=NOW+2)
        actual_load = self.cache.load

        def slow_load(*, now):
            result = actual_load(now=now)
            self.tick += 3
            return result

        # Even if the supplied wall clock was captured before the wait, the
        # elapsed monotonic duration must not extend the signed expiry/consent.
        with patch.object(self.cache, "load", side_effect=slow_load):
            with self.assertRaises(CatalogError):
                self.authorize(preview, now=NOW+3)

    def test_explicit_disable_removal_and_restart_lose_approval(self):
        with self.assertRaises(CatalogError):
            self.bind(enabled=False)
        self.bind()
        preview = self.preview()
        with self.assertRaises(CatalogError):
            self.authorize(preview, enabled=False)
        with self.assertRaises(CatalogError):
            self.preview(revoked_ids=None)
        with self.assertRaises(CatalogError):
            self.policy.remove_binding("mine", operator_approved=False)
        preview = self.preview()
        restarted = ProfileBindingPolicy(CatalogCache(self.path, self.key.public_key()))
        with self.assertRaises(CatalogError):
            restarted.preview("mine", TOR, self.profiles, enabled=True, allow_public=False,
                              revoked_ids=frozenset(), now=NOW+1)
        self.policy.remove_binding("mine", operator_approved=True)
        with self.assertRaises(CatalogError):
            self.authorize(preview)
        with self.assertRaises(CatalogError):
            self.preview()

    def test_competing_confirmation_can_only_return_one_decision(self):
        self.bind()
        preview = self.preview()
        barrier = threading.Barrier(2)

        def attempt():
            barrier.wait(timeout=3)
            try:
                return self.authorize(preview)
            except CatalogError:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            a, b = pool.submit(attempt), pool.submit(attempt)
            decisions = [a.result(timeout=5), b.result(timeout=5)]
        self.assertEqual(sum(decision is not None for decision in decisions), 1)


if __name__ == "__main__":
    unittest.main()
