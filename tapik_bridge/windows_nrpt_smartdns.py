"""Scoped Windows NRPT preview and lab-only transactional ownership controller.

No production add/remove backend is included. Native activation is deliberately
blocked until Windows DNS timeout/fallback and independent crash recovery are
verified. The real PowerShell backend below is strictly read-only.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path

from .smartdns import _domain, _public
from .windows_direct_smartdns import profile_config


class NrptDenied(ValueError):
    pass


_TOKEN = re.compile(r"[a-f0-9]{32}\Z")
_GUID = re.compile(r"\{[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}\Z")
_PREFIX = "Tapik SmartDNS lease "


@dataclass(frozen=True)
class NrptPlan:
    token: str
    namespaces: tuple[str, ...]
    servers: tuple[str, ...]

    @property
    def marker(self):
        return _PREFIX + self.token


@dataclass(frozen=True)
class LocalRule:
    name: str
    display: str
    comment: str
    namespaces: tuple[str, ...]
    servers: tuple[str, ...]


@dataclass(frozen=True)
class EffectiveRule:
    namespaces: tuple[str, ...]
    servers: tuple[str, ...]


@dataclass(frozen=True)
class NrptSnapshot:
    local: tuple[LocalRule, ...]
    effective: tuple[EffectiveRule, ...]
    fallback: str
    direct_access: str


def plan_for_profile(profile) -> NrptPlan:
    """Exact root and suffix pairs; no wildcard, catch-all or default resolver changes."""
    adapter = profile_config(profile)
    resolver = adapter._resolver
    if resolver.transport != "udp":
        raise NrptDenied("NRPT cannot promise a TCP-only resolver; use separately approved UDP DNS")
    domains = sorted(set(resolver.domains))
    namespaces = tuple(sorted({form for d in domains for form in (d, "." + d)}))
    return NrptPlan(uuid.uuid4().hex, namespaces, tuple(sorted(set(resolver.servers))))


def _validate_plan(plan):
    if not isinstance(plan, NrptPlan) or not isinstance(plan.token, str) or not _TOKEN.fullmatch(plan.token):
        raise NrptDenied("Invalid recovery ownership marker")
    try:
        domains = {_domain(n.removeprefix(".")) for n in plan.namespaces}
        if not domains or len(domains) > 128:
            raise ValueError("empty namespace or excessive scope")
        expected = tuple(sorted({form for d in domains for form in (d, "." + d)}))
        if plan.namespaces != expected or not 1 <= len(plan.servers) <= 4:
            raise ValueError("invalid namespace or resolver scope")
        if tuple(sorted(set(plan.servers))) != plan.servers or not all(
                isinstance(server, str) and _public(server) for server in plan.servers):
            raise ValueError("invalid resolver IP")
    except (AttributeError, TypeError, ValueError):
        raise NrptDenied("Invalid recovery namespace or resolver scope") from None


_READ_ONLY_PS = r"""
$ErrorActionPreference = 'Stop'
$local = @(Get-DnsClientNrptRule | ForEach-Object {
    [pscustomobject]@{
        name = [string]$_.Name
        display = [string]$_.DisplayName
        comment = [string]$_.Comment
        namespaces = @($_.Namespace | ForEach-Object { [string]$_ })
        servers = @($_.NameServers | ForEach-Object { [string]$_ })
    }
})
$effective = @(Get-DnsClientNrptPolicy -Effective | ForEach-Object {
    [pscustomobject]@{
        namespaces = @($_.Namespace | ForEach-Object { [string]$_ })
        servers = @($_.NameServers | ForEach-Object { [string]$_ })
    }
})
$global = Get-DnsClientNrptGlobal
[pscustomobject]@{
    local = $local
    effective = $effective
    fallback = [string]$global.SecureNameQueryFallback
    direct_access = [string]$global.EnableDAForAllNetworks
} | ConvertTo-Json -Depth 6 -Compress
"""


def read_windows_nrpt(run=None) -> NrptSnapshot:
    """Read local/effective policy only. Any unknown or malformed state is denied."""
    if run is None:
        if os.name != "nt":
            raise NrptDenied("Windows NRPT native state unavailable")
        run = lambda cmd: subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                                         timeout=6, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    def strings(value):
        if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
            raise ValueError("invalid array")
        return tuple(sorted(value))
    try:
        result = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _READ_ONLY_PS])
        if result.returncode != 0 or result.stderr.strip():
            raise ValueError("read failed")
        data = json.loads(result.stdout)
        if not isinstance(data, dict) or set(data) != {"local", "effective", "fallback", "direct_access"}:
            raise ValueError("invalid shape")
        if not isinstance(data["local"], list) or not isinstance(data["effective"], list):
            raise ValueError("invalid rules")
        local = []
        for rule in data["local"]:
            if (not isinstance(rule, dict) or set(rule) != {"name", "display", "comment", "namespaces", "servers"}
                    or any(not isinstance(rule[key], str) for key in ("name", "display", "comment"))):
                raise ValueError("invalid local rule")
            local.append(LocalRule(rule["name"], rule["display"], rule["comment"],
                                   strings(rule["namespaces"]), strings(rule["servers"])))
        effective = []
        for rule in data["effective"]:
            if not isinstance(rule, dict) or set(rule) != {"namespaces", "servers"}:
                raise ValueError("invalid effective rule")
            effective.append(EffectiveRule(strings(rule["namespaces"]), strings(rule["servers"])))
        if not isinstance(data["fallback"], str) or not isinstance(data["direct_access"], str):
            raise ValueError("unknown global policy")
        return NrptSnapshot(tuple(local), tuple(effective), data["fallback"], data["direct_access"])
    except Exception:
        raise NrptDenied("Cannot establish local/effective Windows NRPT state") from None


def preflight(plan: NrptPlan, snapshot: NrptSnapshot, *, network_clear: bool):
    _validate_plan(plan)
    if network_clear is not True or not isinstance(snapshot, NrptSnapshot):
        raise NrptDenied("Unknown or protected network state")
    # Conservatively refuse even unrelated foreign/enterprise entries. No GPO
    # merge, overwrite, global fallback or DirectAccess modification is allowed.
    if snapshot.local or snapshot.effective:
        raise NrptDenied("Existing local or effective NRPT policy; review manually")
    if snapshot.fallback != "Disable" or snapshot.direct_access not in ("Disable", "DisableDA"):
        raise NrptDenied("Global fallback or DirectAccess setting is not an approved disabled state")


def activate_native(*args, **kwargs):
    """Native mutation is intentionally unavailable in this package."""
    raise NrptDenied("Native NRPT activation requires Windows acceptance and independent crash recovery")


class FixtureNrptTransaction:
    """Exercise transaction/recovery using an explicit mock-only backend.

    The backend contract: fixture_only=True, snapshot(), add(plan), remove(name).
    It must never be wired to native OS mutation. The journal is written before
    mutation so a simulated interrupted add can be recovered without guessing.
    """

    def __init__(self, backend, journal):
        if getattr(backend, "fixture_only", None) is not True:
            raise NrptDenied("Only an isolated fixture mutation backend is supported")
        self.backend = backend
        self.journal = Path(journal)

    def _save(self, plan):
        data = {"version": 1, "token": plan.token, "namespaces": list(plan.namespaces), "servers": list(plan.servers)}
        try:
            fd = os.open(self.journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError:
            raise NrptDenied("Recovery journal already exists or cannot be created") from None
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())

    def _load(self):
        try:
            with self.journal.open(encoding="utf-8") as f:
                data = json.load(f)
            if set(data) != {"version", "token", "namespaces", "servers"} or type(data["version"]) is not int or data["version"] != 1:
                raise ValueError("invalid journal")
            if not isinstance(data["namespaces"], list) or not isinstance(data["servers"], list):
                raise ValueError("invalid journal arrays")
            plan = NrptPlan(data["token"], tuple(data["namespaces"]), tuple(data["servers"]))
            _validate_plan(plan)
            return plan
        except (OSError, ValueError, TypeError):
            raise NrptDenied("Recovery journal invalid; no rules removed") from None

    @staticmethod
    def _owned(snapshot, plan):
        matches = [r for r in snapshot.local if r.display == plan.marker or r.comment == plan.marker]
        if not matches:
            return None
        if len(matches) != 1:
            raise NrptDenied("Ambiguous recovery ownership; no rule removed")
        rule = matches[0]
        if (rule.display != plan.marker or rule.comment != plan.marker or not _GUID.fullmatch(rule.name)
                or rule.namespaces != plan.namespaces or rule.servers != plan.servers):
            raise NrptDenied("Owned rule changed or unverifiable; no rule removed")
        return rule

    @staticmethod
    def _effective_pairs(snapshot):
        return [(n, r.servers) for r in snapshot.effective for n in r.namespaces]

    def exercise_activation(self, plan, *, network_clear):
        preflight(plan, self.backend.snapshot(), network_clear=network_clear)
        self._save(plan)
        try:
            # Detect concurrent foreign policy before mutation.
            preflight(plan, self.backend.snapshot(), network_clear=network_clear)
            self.backend.add(plan)
            observed = self.backend.snapshot()
            if (self._owned(observed, plan) is None or len(observed.local) != 1
                    or sorted(self._effective_pairs(observed)) != [(n, plan.servers) for n in plan.namespaces]
                    or observed.fallback != "Disable" or observed.direct_access not in ("Disable", "DisableDA")):
                raise NrptDenied("Effective NRPT verification failed")
        except Exception:
            # Preserve journal if rollback is uncertain. Never remove a rule by
            # namespace alone, display-name wildcard, or guessed ownership.
            self.recover()
            raise

    def recover(self):
        if not self.journal.exists():
            return False
        plan = self._load()
        before = self.backend.snapshot()
        owned = self._owned(before, plan)
        if owned is not None:
            # A real adapter would have to compare-and-remove atomically; mock
            # owns all fixture operations. Recheck after removal.
            self.backend.remove(owned.name)
        after = self.backend.snapshot()
        if self._owned(after, plan) is not None or any(
                n in plan.namespaces for n, _ in self._effective_pairs(after)):
            raise NrptDenied("Recovery still uncertain; journal preserved")
        self.journal.unlink()
        return True
