"""Bounded native-messaging session lifecycle; deliberately not an installed host.

The operator-owned runtime must supply a private profile factory and a verified
local CONNECT listener in the same event loop. Browser frames cannot supply
profiles, credentials, endpoints, registration data or forwarding instructions.
"""
import asyncio
from dataclasses import dataclass
import struct
import time

from .chrome_dns_companion_contract import (
    MAX_FRAME, MAX_LEASE_SECONDS, HostSessionEvidence, _origin, _safe_ack, decode_request,
    respond,
)


@dataclass(frozen=True)
class OperatorPolicy:
    enabled: bool
    allowed_origin: str
    mode: str
    port: int
    profile_ref: str  # local opaque identifier, never transported

    def __post_init__(self):
        _origin(self.allowed_origin)
        if (type(self.enabled) is not bool or self.mode not in ("on", "off")
                or type(self.port) is not int or not 1024 <= self.port <= 65535
                or type(self.profile_ref) is not str or not 1 <= len(self.profile_ref) <= 64
                or not self.profile_ref.isascii() or not self.profile_ref.isalnum()):
            raise ValueError("invalid operator policy")


class BridgeSession:
    """Attests live native BridgeClient MUX and operator-owned local listener.

    Listener is an independent trusted runtime object implementing
    evidence() -> (port, loopback_only, authenticated), stop()/wait_closed().
    It must enforce ephemeral authentication and drain all accepted streams.
    This module does not provide that listener or enable Chrome routing.
    """
    def __init__(self, client, mux, listener, mode):
        self.client = client
        self.mux = mux
        self.listener = listener
        self.mode = mode

    def evidence(self, expires_at):
        # A reconnect changes the actual MUX identity and invalidates this lease.
        if (self.client._mux is not self.mux or not self.client.connected
                or not self.client.use_tls or not self.client.use_mux
                or self.client.smart_dns_mode != self.mode):
            return None
        port, loopback, authenticated = self.listener.evidence()
        info = self.client.account_info
        ack = info.get("smart_dns") if type(info) is dict else None
        # Existing server can supply default_mode after a newer policy; only
        # expose finite fields, reject malformed/effective disagreement.
        if type(ack) is dict and set(ack) <= {
                "version", "mode", "client_choice", "configured",
                "effective_mode", "default_mode"}:
            ack = {k:v for k,v in ack.items() if k != "default_mode"}
        if _safe_ack(ack, self.mode) is None or loopback is not True or authenticated is not True:
            return None
        return HostSessionEvidence(port, 1, expires_at, True, True,
                                   loopback, authenticated, ack)

    async def close(self):
        # Stop accepting before any await; also close BridgeClient if draining fails.
        try:
            self.listener.stop()
            await asyncio.wait_for(self.listener.wait_closed(), 2)
        finally:
            await asyncio.wait_for(self.client.stop_async(), 2)


async def _read_frame(reader):
    header = await reader.readexactly(4)
    size, = struct.unpack("=I", header)
    if not 1 <= size <= MAX_FRAME:
        raise ValueError("invalid frame length")
    return header + await reader.readexactly(size)


async def run_native_host(reader, writer, *, caller_origin, policy, start_session,
                          lease_seconds=MAX_LEASE_SECONDS):
    """Drive one installed native channel; always stop on disconnect or expiry.

    start_session(policy) is trusted operator wiring, never derived from browser
    data. It must clean up partial startup on cancellation. No default factory
    is provided. Only the existing inspect action is allowed. An exact reply
    remains candidate_only, not authority to activate the extension.
    """
    if (type(policy) is not OperatorPolicy or type(lease_seconds) is not int
            or not 1 <= lease_seconds <= MAX_LEASE_SECONDS):
        raise ValueError("invalid policy")
    session = None
    deadline = time.monotonic() + lease_seconds
    expires_at = int(time.time()) + lease_seconds

    async def bounded(awaitable):
        return await asyncio.wait_for(awaitable, max(0, deadline - time.monotonic()))

    try:
        if _origin(caller_origin) != _origin(policy.allowed_origin):
            return
        while True:
            frame = await bounded(_read_frame(reader))
            request = decode_request(frame, caller_origin=caller_origin,
                                     allowed_origin=policy.allowed_origin)
            evidence = None
            if (policy.enabled and request["mode"] == policy.mode
                    and request["port"] == policy.port):
                if session is None:
                    session = await bounded(start_session(policy))
                    if type(session) is not BridgeSession:
                        return
                evidence = session.evidence(expires_at)
            reply = respond(frame, caller_origin=caller_origin,
                            allowed_origin=policy.allowed_origin,
                            now=int(time.time()), evidence=evidence)
            writer.write(reply)
            await bounded(writer.drain())
            if session is not None and evidence is None:
                return
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, ValueError,
            PermissionError):
        return
    finally:
        try:
            if type(session) is BridgeSession:
                await session.close()
        finally:
            writer.close()
