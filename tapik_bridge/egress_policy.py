"""Opt-in named egress authorization for the Bridge.

No sockets, credentials, provisioning, discovery or external services are managed here.
An eventual server adapter must authenticate the client first and retain destination,
quota, device, accounting and routing-rule checks. See docs/egress-policy.md.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

DIRECT = "direct"
BLOCK = "block"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


class EgressDenied(ValueError):
    """A safe-to-report denial; never contains an endpoint or credentials."""


def _name(value):
    if not isinstance(value, str) or not _NAME.fullmatch(value) or value == BLOCK:
        raise EgressDenied("invalid egress name")
    return value


@dataclass(frozen=True)
class EgressGrant:
    allowed: frozenset[str]
    default: str


class EgressPolicy:
    """Immutable snapshot of explicit administrative grants.

    registered_names must come from the operator-owned runtime registry, never the
    client's request. Presence in the registry alone does not grant user access.
    """

    def __init__(self, config: Mapping, registered_names):
        if not isinstance(config, Mapping) or set(config) != {"users"}:
            raise EgressDenied("invalid egress policy")
        registered = frozenset(_name(n) for n in registered_names)
        users = config["users"]
        if not isinstance(users, Mapping):
            raise EgressDenied("invalid egress users")
        grants = {}
        for user, item in users.items():
            if not isinstance(user, str) or not user or len(user) > 255:
                raise EgressDenied("invalid user grant")
            if not isinstance(item, Mapping) or set(item) != {"allowed", "default"}:
                raise EgressDenied("invalid egress grant")
            allowed_list = item["allowed"]
            if not isinstance(allowed_list, list) or not allowed_list:
                raise EgressDenied("no approved egress")
            allowed = frozenset(_name(n) for n in allowed_list)
            if len(allowed_list) != len(allowed) or not allowed <= (registered | {DIRECT}):
                raise EgressDenied("unknown or duplicate egress")
            default = _name(item["default"])
            if default not in allowed:
                raise EgressDenied("default egress not approved")
            grants[user] = EgressGrant(allowed, default)
        self.grants = MappingProxyType(grants)

    def select(self, authenticated_user, *, requested=None, forced_route=None,
               available_names=()):
        """Return one approved name or fail closed.

        forced_route is a matching server-side rule (including block), not a
        client-supplied hint or the router's unmatched default. available_names
        comes from the live approved registry. The caller must not turn denial
        or an unavailable upstream into direct access.
        """
        if forced_route == BLOCK:
            raise EgressDenied("destination blocked by routing policy")
        if not isinstance(authenticated_user, str):
            raise EgressDenied("authenticated user required")
        grant = self.grants.get(authenticated_user)
        if grant is None:
            raise EgressDenied("no egress grant")
        if requested is not None:
            requested = _name(requested)
            if requested not in grant.allowed:
                raise EgressDenied("requested egress not approved")
        if forced_route is not None:
            forced_route = _name(forced_route)
            if requested is not None and requested != forced_route:
                raise EgressDenied("requested egress conflicts with routing rule")
        selected = forced_route if forced_route is not None else (
            requested if requested is not None else grant.default)
        if selected not in grant.allowed:
            raise EgressDenied("egress not approved")
        if selected != DIRECT and selected not in available_names:
            raise EgressDenied("approved egress unavailable")
        return selected

    async def open_tcp(self, authenticated_user, *, requested=None, forced_route=None,
                       available_names=(), open_direct, open_registered):
        """Call exactly one authorized, destination-bound TCP connector.

        Both callbacks must be created server-side *after* destination checks.
        open_registered(name) must resolve the name from the approved runtime,
        never use arbitrary request addresses. It must raise if removed/down.
        No retries or fallback are performed. UDP is intentionally unsupported.
        """
        name = self.select(authenticated_user, requested=requested,
                           forced_route=forced_route, available_names=available_names)
        if name == DIRECT:
            return await open_direct()
        return await open_registered(name)
