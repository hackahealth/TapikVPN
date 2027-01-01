"""Offline native-messaging companion contract; no host registration or runtime.

The future signed/installed native host must receive Chrome's caller origin via
the native launcher (not request JSON), match the independently configured
allowed extension, and source evidence from its own live authenticated session
and bound local HTTP CONNECT listener. No credentials enter this contract.
"""
from dataclasses import dataclass
import json
import re
import struct

MAX_FRAME = 4096
_ORIGIN = re.compile(r"chrome-extension://[a-p]{32}/?")
_NONCE = re.compile(r"[0-9a-f]{32}")
_MODES = ("on", "off")
MAX_LEASE_SECONDS = 30


def _fields(value, keys):
    return type(value) is dict and value.keys() == set(keys)


def _pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError("duplicate field")
        value[key] = item
    return value


def _origin(value):
    if type(value) is not str or not _ORIGIN.fullmatch(value):
        raise ValueError("invalid native messaging origin")
    return value.rstrip("/")


def _request(value):
    if (not _fields(value, ("version", "action", "request_id", "mode", "port"))
            or type(value["version"]) is not int or value["version"] != 1
            or value["action"] != "inspect_smart_dns"
            or type(value["request_id"]) is not str or not _NONCE.fullmatch(value["request_id"])
            or type(value["mode"]) is not str or value["mode"] not in _MODES
            or type(value["port"]) is not int or not 1024 <= value["port"] <= 65535):
        raise ValueError("invalid native request")
    return value


def encode_frame(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if not 1 <= len(raw) <= MAX_FRAME:
        raise ValueError("invalid native frame size")
    return struct.pack("=I", len(raw)) + raw


def decode_request(frame, *, caller_origin, allowed_origin):
    # allowed_origin is trusted installation configuration, never a message value.
    if _origin(caller_origin) != _origin(allowed_origin):
        raise PermissionError("native sender not allowed")
    if type(frame) is not bytes or not 4 < len(frame) <= MAX_FRAME + 4:
        raise ValueError("invalid native frame")
    count, = struct.unpack("=I", frame[:4])
    if count != len(frame) - 4:
        raise ValueError("invalid native frame length")
    try:
        value = json.loads(frame[4:].decode("utf-8"), object_pairs_hook=_pairs)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValueError("invalid native JSON") from exc
    return _request(value)


@dataclass(frozen=True)
class HostSessionEvidence:
    """Produced only by future trusted local host internals, not deserialized
    from a browser request. A candidate response is NOT itself routing authority.
    """
    port: int
    generation: int
    expires_at: int
    active: bool
    tls_mux_authenticated: bool
    loopback_only: bool
    local_connect_authenticated: bool
    ack: dict


def _safe_ack(ack, mode):
    mandatory = {"version", "mode", "client_choice", "configured"}
    if (type(ack) is not dict or not mandatory <= set(ack) or set(ack) - (mandatory | {"effective_mode"})
            or type(ack["version"]) is not int or ack["version"] != 1
            or type(ack["mode"]) is not str or ack["mode"] != mode or ack["client_choice"] is not True
            or type(ack["configured"]) is not bool or (mode == "on" and not ack["configured"])):
        return None
    if "effective_mode" in ack and (type(ack["effective_mode"]) is not str or ack["effective_mode"] != mode):
        return None
    return {"version": 1, "mode": mode, "client_choice": True,
            "configured": ack["configured"], "effective_mode": mode}


def respond(frame, *, caller_origin, allowed_origin, now, evidence=None):
    request = decode_request(frame, caller_origin=caller_origin, allowed_origin=allowed_origin)
    if type(now) is not int or not 0 <= now < 2**53 - 1:
        raise ValueError("invalid trusted time")
    result = {"version": 1, "request_id": request["request_id"], "status": "unavailable"}
    if (type(evidence) is not HostSessionEvidence or evidence.active is not True
            or evidence.tls_mux_authenticated is not True or evidence.loopback_only is not True
            or evidence.local_connect_authenticated is not True
            or type(evidence.port) is not int or evidence.port != request["port"]
            or type(evidence.generation) is not int or not 1 <= evidence.generation < 2**53
            or type(evidence.expires_at) is not int or not now < evidence.expires_at <= now + MAX_LEASE_SECONDS
            or evidence.expires_at >= 2**53):
        return encode_frame(result)
    ack = _safe_ack(evidence.ack, request["mode"])
    if ack is None:
        return encode_frame(result)
    result.update({
        # Must NOT be used directly to activate the extension (future transport
        # identity/liveness/revalidation gates must be implemented too).
        "status": "candidate_only",
        "listener": {"host": "127.0.0.1", "port": evidence.port, "kind": "http-connect-authenticated"},
        "generation": evidence.generation, "expires_at": evidence.expires_at, "ack": ack,
    })
    return encode_frame(result)
