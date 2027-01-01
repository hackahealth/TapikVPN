"""NRPT ownership/recovery simulation. No native add/remove cmdlets execute."""
import json
import os
import tempfile
import types
import unittest
from dataclasses import replace
from pathlib import Path

from tapik_bridge.windows_direct_smartdns import DIRECT_PROFILE, profile_settings
from tapik_bridge.windows_nrpt_smartdns import (
    NrptDenied, NrptSnapshot, NrptPlan, LocalRule, EffectiveRule, FixtureNrptTransaction,
    plan_for_profile, preflight, read_windows_nrpt, activate_native)


def profile(transport="udp"):
    return {"protocol": DIRECT_PROFILE, "direct_smart_dns": profile_settings(
        ["example.org", "foo.example.net"], ["8.8.8.8", "9.9.9.9"], transport, True, True)}


def empty():
    return NrptSnapshot((), (), "Disable", "DisableDA")


class FakeBackend:
    fixture_only = True
    def __init__(self):
        self.local = []
        self.effective = []
        self.failure_after_add = False
        self.fail_remove = False
        self.snapshots = 0
        self.adds = []
        self.removes = []
    def snapshot(self):
        self.snapshots += 1
        return NrptSnapshot(tuple(self.local), tuple(self.effective), "Disable", "DisableDA")
    def add(self, plan):
        self.adds.append(plan)
        self.local.append(LocalRule("{11111111-1111-1111-1111-111111111111}", plan.marker,
                                    plan.marker, plan.namespaces, plan.servers))
        self.effective.append(EffectiveRule(plan.namespaces, plan.servers))
        if self.failure_after_add:
            raise RuntimeError("fixture add interrupted after mutation")
    def remove(self, name):
        self.removes.append(name)
        if self.fail_remove:
            raise OSError("fixture remove failed")
        rule = next(r for r in self.local if r.name == name)
        self.local.remove(rule)
        self.effective.remove(EffectiveRule(rule.namespaces, rule.servers))


class PlanTests(unittest.TestCase):
    def test_explicit_root_and_suffix_and_no_tcp_override(self):
        p = plan_for_profile(profile())
        self.assertEqual(set(p.namespaces), {"example.org", ".example.org", "foo.example.net", ".foo.example.net"})
        self.assertEqual(p.servers, ("8.8.8.8", "9.9.9.9"))
        self.assertNotEqual(plan_for_profile(profile()).token, p.token)
        with self.assertRaises(NrptDenied):
            plan_for_profile(profile("tcp"))

    def test_unknown_active_or_foreign_policy_refuses(self):
        p = plan_for_profile(profile())
        for snapshot, clear in ((empty(), False), (empty(), None), (None, True),
                                (replace(empty(), fallback="FallbackPrivate"), True),
                                (replace(empty(), direct_access="EnableAlways"), True),
                                (replace(empty(), effective=(EffectiveRule(("foreign.org",), ("9.9.9.9",)),)), True),
                                (replace(empty(), local=(LocalRule("foreign", "", "", ("foreign.org",), ("8.8.8.8",)),)), True)):
            with self.assertRaises(NrptDenied):
                preflight(p, snapshot, network_clear=clear)
        preflight(p, empty(), network_clear=True)
        for plan in (replace(p, namespaces=(".",)), replace(p, namespaces=("example.org",)),
                     replace(p, servers=("127.0.0.1",)), replace(p, token="not-valid")):
            with self.assertRaises(NrptDenied):
                preflight(plan, empty(), network_clear=True)

    def test_readonly_powershell_shape(self):
        expected = {"local": [], "effective": [], "fallback": "Disable", "direct_access": "DisableDA"}
        seen = []
        def run(cmd):
            seen.append(cmd)
            return types.SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(expected))
        self.assertEqual(read_windows_nrpt(run), empty())
        script = seen[0][-1]
        self.assertIn("Get-DnsClientNrptRule", script)
        self.assertIn("Get-DnsClientNrptPolicy -Effective", script)
        self.assertNotIn("Add-DnsClient", script)
        self.assertNotIn("Remove-DnsClient", script)
        for change in ({"fallback": None}, {"local": None}, {"effective": [{"namespaces": []}]}):
            with self.assertRaises(NrptDenied):
                read_windows_nrpt(lambda cmd: types.SimpleNamespace(returncode=0, stderr="",
                                                                   stdout=json.dumps({**expected, **change})))
        with self.assertRaises(NrptDenied):
            read_windows_nrpt(lambda cmd: types.SimpleNamespace(returncode=1, stderr="failure", stdout=""))

    def test_native_activation_has_no_backend(self):
        with self.assertRaises(NrptDenied):
            activate_native(plan_for_profile(profile()), network_clear=True)
        with self.assertRaises(NrptDenied):
            FixtureNrptTransaction(object(), "unused.json")


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.journal = Path(self.tmp.name) / "journal.json"
        self.backend = FakeBackend()
        self.tx = FixtureNrptTransaction(self.backend, self.journal)
        self.plan = plan_for_profile(profile())

    def test_start_disconnect_and_idempotent_recovery(self):
        self.tx.exercise_activation(self.plan, network_clear=True)
        self.assertTrue(self.journal.exists())
        self.assertEqual(self.backend.adds, [self.plan])
        self.assertEqual(len(self.backend.local), 1)
        with self.assertRaises(NrptDenied):
            self.tx.exercise_activation(self.plan, network_clear=True)
        self.assertTrue(self.tx.recover())
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.backend.local, [])
        self.assertEqual(self.backend.effective, [])
        self.assertFalse(self.tx.recover())

    def test_partial_add_rolls_back_only_owned_rule(self):
        self.backend.failure_after_add = True
        with self.assertRaises(RuntimeError):
            self.tx.exercise_activation(self.plan, network_clear=True)
        self.assertEqual(len(self.backend.removes), 1)
        self.assertEqual(self.backend.local, [])
        self.assertFalse(self.journal.exists())

    def test_unconfirmed_remove_keeps_journal_then_recovery_succeeds(self):
        self.backend.failure_after_add = True
        self.backend.fail_remove = True
        with self.assertRaises(OSError):
            self.tx.exercise_activation(self.plan, network_clear=True)
        self.assertTrue(self.journal.exists())
        self.backend.fail_remove = False
        self.assertTrue(FixtureNrptTransaction(self.backend, self.journal).recover())
        self.assertFalse(self.journal.exists())

    def test_crash_after_mutation_recovers_identity_not_foreign(self):
        # Simulate process death after journal fsync and native fixture add.
        self.tx._save(self.plan)
        self.backend.add(self.plan)
        foreign = LocalRule("{22222222-2222-2222-2222-222222222222}", "other tool", "not ours",
                            ("other.org",), ("8.8.8.8",))
        self.backend.local.append(foreign)
        self.backend.effective.append(EffectiveRule(foreign.namespaces, foreign.servers))
        self.assertTrue(FixtureNrptTransaction(self.backend, self.journal).recover())
        self.assertEqual(self.backend.local, [foreign])
        self.assertEqual(self.backend.removes, ["{11111111-1111-1111-1111-111111111111}"])

    def test_tampered_rule_or_marker_never_removed(self):
        self.tx.exercise_activation(self.plan, network_clear=True)
        old = self.backend.local[0]
        for change in ({"comment": "other"}, {"servers": ("1.1.1.1",)}, {"name": "not-guid"},
                       {"namespaces": (".other.org",)}):
            self.backend.local[0] = replace(old, **change)
            with self.assertRaises(NrptDenied):
                self.tx.recover()
            self.assertEqual(self.backend.removes, [])
            self.assertTrue(self.journal.exists())
        self.backend.local[0] = old
        self.assertTrue(self.tx.recover())

    def test_duplicate_or_effective_leftover_preserves_journal(self):
        self.tx.exercise_activation(self.plan, network_clear=True)
        owned = self.backend.local[0]
        self.backend.local.append(replace(owned, name="{22222222-2222-2222-2222-222222222222}"))
        with self.assertRaises(NrptDenied):
            self.tx.recover()
        self.assertEqual(self.backend.removes, [])
        self.backend.local.pop()
        self.backend.local.clear()  # simulate missing local rule, still-effective namespace
        with self.assertRaises(NrptDenied):
            self.tx.recover()
        self.assertTrue(self.journal.exists())

    def test_invalid_recovery_journal_never_removes_anything(self):
        self.journal.write_text('{"token":"not-valid"}')
        with self.assertRaises(NrptDenied):
            self.tx.recover()
        self.assertEqual(self.backend.removes, [])
        self.assertTrue(self.journal.exists())
