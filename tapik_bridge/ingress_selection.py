"""Explicit, pre-authenticated multi-ingress selection contract (no network adapter).

Legacy BridgeClient profiles do not use this module. A future adapter must keep
the exact verified socket for application authorization and cannot send any
Bridge credentials until grant_channel succeeds.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import secrets
from dataclasses import asdict, dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .emergency_pool import Catalog, eligible_ids

DOMAIN = b"TAPIKVPN:bridge-ingress-identity:v1\x00"
KINDS = frozenset({"direct-wss", "owned-cdn-wss", "worker-wss", "pt-candidate"})
ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
PATH = re.compile(r"/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?)?\Z")
MAX_ENDPOINTS = 8
MAX_ATTEMPT_SECONDS = 15
CANCEL_GRACE = 1.0


class IngressDenied(ValueError):
    """No application credential or route is authorized."""


class ProbeUnavailable(Exception):
    """Trusted adapter reports network unavailability, with confirmed cleanup."""
    def __init__(self, *, closed=False):
        self.closed = closed is True
        super().__init__("ingress unavailable")


def _host(value):
    if type(value) is not str or not value or len(value) > 253:
        raise IngressDenied("invalid endpoint host")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if "." not in value or value.split(".")[-1].isdigit() or not all(LABEL.fullmatch(label) for label in value.split(".")):
            raise IngressDenied("noncanonical endpoint host")
        return value
    if str(address) != value or "%" in value:
        raise IngressDenied("noncanonical endpoint address")
    return value


def _sha(value):
    if type(value) is not str or not HEX.fullmatch(value):
        raise IngressDenied("invalid fingerprint")
    return value


def _identifier(value):
    if type(value) is not str or not ID.fullmatch(value):
        raise IngressDenied("invalid profile identifier")
    return value


def _time(value):
    if type(value) is not int or not 0 <= value <= 2**63-1:
        raise IngressDenied("invalid trusted time")
    return value


def bridge_fingerprint(key):
    if not isinstance(key, Ed25519PublicKey):
        raise IngressDenied("missing Bridge identity key")
    return hashlib.sha256(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()


@dataclass(frozen=True)
class Endpoint:
    id: str
    kind: str
    bridge_identity: str
    dial_host: str
    port: int
    tls_name: str
    http_host: str
    path: str
    cert_sha256: str
    trust: str
    expires_at: int

    def validate(self, identity):
        _identifier(self.id)
        if type(self.kind) is not str or self.kind not in KINDS or self.trust not in ("owned", "managed"):
            raise IngressDenied("unsupported or untrusted ingress class")
        if _sha(self.bridge_identity) != identity:
            raise IngressDenied("endpoint bound to different Bridge identity")
        for host in (self.dial_host, self.tls_name, self.http_host):
            _host(host)
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise IngressDenied("invalid endpoint port")
        if type(self.path) is not str or len(self.path) > 256 or not PATH.fullmatch(self.path) or any(part in (".", "..") for part in self.path.split("/")):
            raise IngressDenied("invalid WebSocket path")
        # CDN and Worker endpoints must have domain identities, not a public
        # address supplied as a substitute for verified host identity.
        if self.kind in ("owned-cdn-wss", "worker-wss"):
            for host in (self.tls_name, self.http_host):
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    if "." not in host:
                        raise IngressDenied("edge route requires DNS hostname")
                else:
                    raise IngressDenied("edge route requires DNS hostname")
        _sha(self.cert_sha256)
        _time(self.expires_at)


@dataclass(frozen=True)
class Plan:
    enabled: bool
    bridge_identity: str
    endpoints: tuple[Endpoint, ...]
    order: tuple[str, ...]
    catalog_required: bool = False

    def validate(self, key):
        identity = bridge_fingerprint(key)
        if self.enabled is not True or _sha(self.bridge_identity) != identity:
            raise IngressDenied("ingress disabled or Bridge identity differs")
        if type(self.catalog_required) is not bool or type(self.endpoints) is not tuple or type(self.order) is not tuple or not 1 <= len(self.endpoints) <= MAX_ENDPOINTS or not 1 <= len(self.order) <= MAX_ENDPOINTS:
            raise IngressDenied("invalid explicit endpoint list/order")
        if any(type(e) is not Endpoint for e in self.endpoints):
            raise IngressDenied("invalid saved endpoint")
        for endpoint in self.endpoints:
            endpoint.validate(identity)
        ids = [e.id for e in self.endpoints]
        ordered = tuple(_identifier(id) for id in self.order)
        if len(set(ids)) != len(ids) or len(set(ordered)) != len(ordered) or any(id not in ids for id in ordered):
            raise IngressDenied("duplicate or unknown endpoint selection")

    def revision(self):
        data = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("ascii")
        return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Authorization:
    """Fresh local authorization snapshot; catalog must already be verified."""
    profile_revision: str
    now: int
    revoked_ids: frozenset[str] = frozenset()
    catalog: Catalog | None = None


@dataclass(frozen=True)
class Evidence:
    endpoint_id: str
    dial_host: str
    port: int
    tls_name: str
    http_host: str
    path: str
    certificate_der: bytes
    ca_verified: bool
    bridge_signature: bytes
    closed: bool


def proof_message(endpoint, challenge, *, stage):
    """Versioned challenge payload for an operator-owned Bridge identity key."""
    if stage not in ("probe", "channel") or type(challenge) is not bytes or len(challenge) != 32:
        raise IngressDenied("invalid identity proof challenge")
    binding = json.dumps(asdict(endpoint), sort_keys=True, separators=(",", ":")).encode("ascii")
    return DOMAIN + stage.encode("ascii") + b"\x00" + challenge + binding


def _verify_evidence(endpoint, evidence, key, challenge, *, stage):
    if type(evidence) is not Evidence or evidence.ca_verified is not True:
        raise IngressDenied("TLS CA/hostname verification absent")
    if (evidence.endpoint_id, evidence.dial_host, evidence.port, evidence.tls_name, evidence.http_host, evidence.path) != (
            endpoint.id, endpoint.dial_host, endpoint.port, endpoint.tls_name, endpoint.http_host, endpoint.path):
        raise IngressDenied("observed endpoint differs from authorization")
    if type(evidence.certificate_der) is not bytes or not 1 <= len(evidence.certificate_der) <= 65536 or hashlib.sha256(evidence.certificate_der).hexdigest() != endpoint.cert_sha256:
        raise IngressDenied("endpoint certificate pin mismatch")
    if evidence.closed is not (stage == "probe"):
        raise IngressDenied("unexpected preflight/channel cleanup state")
    if type(evidence.bridge_signature) is not bytes or len(evidence.bridge_signature) != 64:
        raise IngressDenied("Bridge identity proof absent")
    try:
        key.verify(evidence.bridge_signature, proof_message(endpoint, challenge, stage=stage))
    except InvalidSignature as exc:
        raise IngressDenied("Bridge identity proof mismatch") from exc


def _consume(task):
    try:
        task.exception()
    except asyncio.CancelledError:
        pass


async def _bounded_probe(probe, endpoint, challenge, seconds):
    # Trusted adapter must be pre-auth only, close its probe socket before
    # returning, and close on cancellation before acknowledging it.
    task = asyncio.create_task(probe(endpoint, challenge, seconds))
    try:
        done, _ = await asyncio.wait({task}, timeout=seconds)
    except BaseException:
        task.cancel()
        task.add_done_callback(_consume)
        raise
    if done:
        return task.result()
    task.cancel()
    done, _ = await asyncio.wait({task}, timeout=CANCEL_GRACE)
    if done and task.cancelled():
        raise ProbeUnavailable(closed=True)
    if not done:
        task.add_done_callback(_consume)
    else:
        _consume(task)
    raise IngressDenied("probe cleanup not confirmed; fallback forbidden")


class IngressSelector:
    """One authorization attempt; a granted/blocked selector cannot be reused.

    The caller supplies a fresh local snapshot for each authorization step,
    a trusted adapter and the explicitly confirmed plan revision. No credentials,
    network discovery, TLS implementation, or route activation is done here.
    """

    def __init__(self, plan: Plan, confirmed_revision: str, bridge_key: Ed25519PublicKey):
        plan.validate(bridge_key)
        if _sha(confirmed_revision) != plan.revision():
            raise IngressDenied("fresh consent for exact endpoint profile required")
        self.plan = plan
        self._key = bridge_key
        self._revision = confirmed_revision
        self._by_id = {e.id: e for e in plan.endpoints}
        self._state = "idle"
        self._selected = None
        self._challenge = None

    @property
    def state(self):
        return self._state

    @property
    def selected(self):
        return self._selected

    def _eligible(self, endpoint, snapshot):
        auth = snapshot()
        if type(auth) is not Authorization or type(auth.profile_revision) is not str or auth.profile_revision != self._revision:
            raise IngressDenied("endpoint profile changed; fresh consent required")
        now = _time(auth.now)
        if type(auth.revoked_ids) is not frozenset or any(_identifier(item) != item for item in auth.revoked_ids) or endpoint.id in auth.revoked_ids or now >= endpoint.expires_at:
            raise IngressDenied("endpoint expired or revoked")
        if self.plan.catalog_required and auth.catalog is None:
            raise IngressDenied("required verified catalog unavailable")
        if auth.catalog is not None:
            if type(auth.catalog) is not Catalog or endpoint.id not in eligible_ids(
                    auth.catalog, now=now, enabled=True, allowed_ids=frozenset({endpoint.id}),
                    local_trust={endpoint.id:endpoint.trust}, revoked_ids=auth.revoked_ids):
                raise IngressDenied("endpoint not authorized by current verified catalog")

    async def select(self, probe, snapshot, *, timeout=5, supported_kinds=frozenset()):
        if self._state != "idle":
            raise IngressDenied("selector already used; no automatic switching")
        self._state = "probing"
        try:
            if type(timeout) not in (int, float) or not 0 < timeout <= MAX_ATTEMPT_SECONDS:
                raise IngressDenied("invalid preflight budget")
            if type(supported_kinds) is not frozenset or not supported_kinds <= KINDS:
                raise IngressDenied("invalid adapter capability")
            for id in self.plan.order:
                endpoint = self._by_id[id]
                self._eligible(endpoint, snapshot)
                if endpoint.kind not in supported_kinds or endpoint.kind == "pt-candidate":
                    # PT is only a saved candidate in this phase, not an
                    # implemented connection adapter. Do not silently skip it.
                    raise IngressDenied("selected ingress adapter unavailable")
                challenge = secrets.token_bytes(32)
                try:
                    evidence = await _bounded_probe(probe, endpoint, challenge, timeout)
                except ProbeUnavailable as failure:
                    if failure.closed:
                        continue
                    raise IngressDenied("probe cleanup unconfirmed; fallback forbidden") from failure
                _verify_evidence(endpoint, evidence, self._key, challenge, stage="probe")
                self._eligible(endpoint, snapshot)
                self._selected = endpoint
                self._state = "selected"
                return endpoint
            raise IngressDenied("all explicitly selected endpoints unavailable")
        except BaseException:
            self._state = "blocked"
            raise

    def begin_channel(self, snapshot):
        """Challenge for the selected endpoint's actual new, credential-free TLS socket."""
        if self._state != "selected":
            raise IngressDenied("no selected ingress or channel already attempted")
        self._state = "channel-pending"
        try:
            self._eligible(self._selected, snapshot)
            self._challenge = secrets.token_bytes(32)
            return self._selected, self._challenge
        except BaseException:
            self._state = "blocked"
            raise

    def grant_channel(self, evidence, snapshot):
        """One grant, bound to the selected live socket proof, before any credential."""
        if self._state != "channel-pending":
            raise IngressDenied("no pending channel or grant already used")
        self._state = "blocked"
        self._eligible(self._selected, snapshot)
        _verify_evidence(self._selected, evidence, self._key, self._challenge, stage="channel")
        self._challenge = None
        self._state = "credentials-allowed"
        return self._selected
