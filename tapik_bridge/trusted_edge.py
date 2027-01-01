"""Optional operator-authenticated HTTP/WebSocket edge admission.

Native Bridge user HMAC is a separate layer. Forwarded addresses never replace
the observed socket peer unless this strict edge gate passes. Secrets are
referenced by environment name, never persisted or sent to fallback servers.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import re
from dataclasses import dataclass, field

from .egress_policy import EgressDenied
from .tor_resolve import public_tor_address

AUTH_HEADER = "x-tapik-edge-auth"
_ENV = re.compile(r"[A-Z][A-Z0-9_]{3,63}\Z")
_SECRET = re.compile(r"[A-Za-z0-9_-]{43,128}\Z")
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_PATH = re.compile(r"/[A-Za-z0-9/_.~-]{0,191}\Z")
_HEADER = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


class TrustedEdgeConfigError(ValueError):
    pass


class TrustedEdgeDenied(ValueError):
    pass


def _invalid():
    return TrustedEdgeConfigError("Invalid trusted-edge configuration or unavailable secret reference")


def _denied():
    return TrustedEdgeDenied("Trusted-edge admission refused")


def _secret_digest(env_name, environ):
    value=environ.get(env_name)
    if not isinstance(value,str) or not _SECRET.fullmatch(value):
        raise _invalid()
    return hashlib.sha256(value.encode("ascii")).digest()


def _authority(value):
    if not isinstance(value,str) or not value.isascii() or len(value)>259:
        raise _invalid()
    host, sep, port=value.lower().partition(":")
    labels=host.split(".")
    if len(labels)<2 or not all(_HOST_LABEL.fullmatch(label) for label in labels):
        raise _invalid()
    if sep and (not port.isascii() or not port.isdigit() or str(int(port))!=port or not 1<=int(port)<=65535):
        raise _invalid()
    return host + (":"+port if sep else "")


def _port(value):
    try:
        if isinstance(value,bool):
            raise ValueError
        n=int(value)
        if not 1<=n<=65535 or str(n)!=str(value):
            raise ValueError
        return n
    except (TypeError, ValueError, OverflowError):
        raise _invalid() from None


def _network(value):
    if not isinstance(value,str):
        raise _invalid()
    try:
        net=ipaddress.ip_network(value,strict=True)
    except ValueError:
        raise _invalid() from None
    if (net.prefixlen < (8 if net.version==4 else 16)
            or net.network_address.is_multicast or net.network_address.is_unspecified
            or (net.version==6 and net.network_address.ipv4_mapped is not None)):
        raise _invalid()
    return net


def _peer(value):
    try:
        addr=ipaddress.ip_address(value)
        if getattr(addr,"scope_id",None):
            raise ValueError
        return addr.ipv4_mapped if getattr(addr,"ipv4_mapped",None) else addr
    except (TypeError,ValueError):
        raise _denied() from None


def _client_ip(value):
    if not isinstance(value,str) or value!=value.strip() or "," in value or "%" in value:
        raise _denied()
    try:
        return str(public_tor_address(ipaddress.ip_address(value)))
    except (EgressDenied,TypeError,ValueError):
        raise _denied() from None


def _strict_head(raw):
    head, sep, extra=raw.partition(b"\r\n\r\n")
    if not sep or len(head)>16384 or b"\x00" in head:
        raise _denied()
    lines=head.split(b"\r\n")
    try:
        parts=lines[0].decode("ascii").split(" ")
    except UnicodeError:
        raise _denied() from None
    headers={}
    for line in lines[1:]:
        name, sep, value=line.partition(b":")
        if not sep or not _HEADER.fullmatch(name) or any(c<32 and c!=9 or c==127 for c in value):
            raise _denied()
        key=name.decode("ascii").lower()
        if key in headers:
            raise _denied()
        headers[key]=value.decode("latin1").strip(" \t")
    return parts,headers,extra


@dataclass(frozen=True)
class TrustedEdgePolicy:
    ports: frozenset
    peers: tuple
    host: str
    path: str
    secret_env: str
    allow_loopback_http: bool
    client_ip_mode: str
    secret_digest: bytes = field(repr=False)

    @classmethod
    def from_config(cls, cfg, environ=None):
        item=cfg.get("trusted_edge")
        if item is None or (isinstance(item,dict) and set(item)=={"enabled"} and item["enabled"] is False):
            return None
        required={"enabled","ports","peer_cidrs","host","path","secret_env","allow_loopback_http"}
        if not isinstance(item,dict) or not required<=set(item) or set(item)-required-{"client_ip_mode"} or item["enabled"] is not True:
            raise _invalid()
        ports=item["ports"]
        if not isinstance(ports,list) or not ports or any(type(p) is not int for p in ports):
            raise _invalid()
        parsed=frozenset(_port(p) for p in ports)
        if len(parsed)!=len(ports):
            raise _invalid()
        try:
            main=set()
            if cfg.get("port"):
                main.add(_port(cfg["port"]))
            for user in cfg.get("users",[]):
                user_ports=user.get("ports",user.get("port"))
                if isinstance(user_ports,int):
                    user_ports=[user_ports]
                main.update(_port(p) for p in (user_ports or []))
            proxies={_port(p) for p in cfg.get("proxy_ports") or []}
        except (TypeError,AttributeError):
            raise _invalid() from None
        if not parsed<=main or parsed & proxies:
            raise _invalid()
        values=item["peer_cidrs"]
        if not isinstance(values,list) or not 1<=len(values)<=128:
            raise _invalid()
        peers=tuple(_network(v) for v in values)
        if len(set(peers))!=len(peers):
            raise _invalid()
        host=_authority(item["host"])
        path=item["path"]
        if (not isinstance(path,str) or not _PATH.fullmatch(path) or "//" in path
                or any(p in (".","..") for p in path.split("/"))
                or (cfg.get("path") and path!=cfg["path"])):
            raise _invalid()
        env_name=item["secret_env"]
        if not isinstance(env_name,str) or not _ENV.fullmatch(env_name):
            raise _invalid()
        plain=item["allow_loopback_http"]
        if type(plain) is not bool:
            raise _invalid()
        if plain and (cfg.get("listen") not in ("127.0.0.1","::1")
                or any(str(net) not in ("127.0.0.1/32","::1/128") for net in peers)):
            raise _invalid()
        mode=item.get("client_ip_mode","peer")
        if mode not in ("peer","forwarded"):
            raise _invalid()
        digest=_secret_digest(env_name,os.environ if environ is None else environ)
        return cls(parsed,peers,host,path,env_name,plain,mode,digest)

    def admits_peer(self, peer, *, transport_tls):
        addr=_peer(peer)
        if not any(addr.version==net.version and addr in net for net in self.peers):
            raise _denied()
        if not transport_tls and not (self.allow_loopback_http and addr.is_loopback):
            raise _denied()

    def admit(self, raw, peer, *, transport_tls, environ=None):
        """Return only the authenticated client address; no user auth implied."""
        self.admits_peer(peer,transport_tls=transport_tls)
        parts,headers,_=_strict_head(raw)
        if parts!=["GET",self.path,"HTTP/1.1"] or headers.get("host","").lower()!=self.host:
            raise _denied()
        secret=headers.get(AUTH_HEADER,"")
        try:
            # A changed/missing live environment value denies until valid config reload.
            live=_secret_digest(self.secret_env,os.environ if environ is None else environ)
        except TrustedEdgeConfigError:
            raise _denied() from None
        if not _SECRET.fullmatch(secret):
            raise _denied()
        submitted=hashlib.sha256(secret.encode("ascii")).digest()
        if not hmac.compare_digest(live,self.secret_digest) or not hmac.compare_digest(submitted,self.secret_digest):
            raise _denied()
        if (headers.get("upgrade","").lower()!="websocket"
                or "upgrade" not in {v.strip().lower() for v in headers.get("connection","").split(",")}
                or headers.get("sec-websocket-version")!="13"
                or "transfer-encoding" in headers or headers.get("content-length","0")!="0"):
            raise _denied()
        try:
            key=base64.b64decode(headers.get("sec-websocket-key",""),validate=True)
        except (ValueError,TypeError):
            raise _denied() from None
        if len(key)!=16:
            raise _denied()
        if self.client_ip_mode=="peer":
            # Worker/platform may synthesize or append CF metadata. It is not
            # reliable original-client identity unless the operator explicitly
            # establishes the forwarded-header contract.
            return str(_peer(peer))
        values=[_client_ip(headers[key]) for key in ("cf-connecting-ip","x-forwarded-for") if key in headers]
        if not values or len(set(values))!=1:
            raise _denied()
        return values[0]
