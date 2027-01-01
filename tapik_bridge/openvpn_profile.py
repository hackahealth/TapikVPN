"""Offline, fail-closed intake for self-contained operator-owned OpenVPN profiles.

A staged profile is not a running VPN. This module does not launch OpenVPN,
connect to a provider, resolve DNS, write routes, or modify the host firewall.
"""
from dataclasses import dataclass, field
import argparse
import ipaddress
import hashlib
import hmac
import json
import os
import re
import shlex
import stat

MAX_BYTES = 256 * 1024
MAX_LINES = 4096
MAX_LINE = 8192
_PROFILE_ID = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "auth-user-pass"}
_PROTOCOLS = {"udp", "udp4", "udp6", "tcp-client", "tcp4-client", "tcp6-client"}
_FLAGS = {"client", "nobind", "persist-key", "persist-tun", "auth-nocache"}
_CIPHERS = {"AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305"}
_MAX_BLOCKS = 6


class ProfileError(ValueError):
    """Safe to display: generated errors never include profile text or material."""


@dataclass(frozen=True)
class PreparedProfile:
    remote_count: int
    transports: tuple
    authentication: str
    _canonical: bytes = field(repr=False, compare=False)

    def review_token(self):
        """In-memory fingerprint of reviewed canonical content; never log/display it."""
        return hashlib.sha256(self._canonical).hexdigest()

    def summary(self):
        return {"status": "prepared-not-connected",
                "remote_count": self.remote_count,
                "transports": list(self.transports),
                "authentication": self.authentication,
                "inline_ca": True,
                "activation": "operator-isolated-openvpn-sidecar-required"}


def _require(flag, reason):
    if not flag:
        raise ProfileError(reason)


def _int(token, minimum, maximum):
    _require(re.fullmatch(r"[0-9]{1,6}", token), "invalid numeric option")
    value = int(token)
    _require(minimum <= value <= maximum, "numeric option is out of bounds")
    return value


def _host(token):
    try:
        addr = ipaddress.ip_address(token)
    except ValueError:
        labels = token.split(".")
        _require(_HOST.fullmatch(token) and len(labels) >= 2 and
                 all(1 <= len(s) <= 63 and s[0].isalnum() and s[-1].isalnum()
                     and re.fullmatch(r"[A-Za-z0-9-]+", s) for s in labels)
                 and not token.lower().endswith((".local", ".localhost", ".internal")),
                 "remote must be a DNS hostname or public numeric address")
    else:
        _require(addr.is_global and not addr.is_multicast and not addr.is_reserved
                 and not getattr(addr, "scope_id", None) and not getattr(addr, "ipv4_mapped", None)
                 and not getattr(addr, "sixtofour", None) and not getattr(addr, "teredo", None),
                 "remote must be a public numeric address")
    return token


def _block(kind, lines):
    _require(lines and len(lines) <= 2048, "missing or oversized inline block")
    _require(all("<" not in line and ">" not in line for line in lines),
             "nested inline blocks are not supported")
    if kind == "auth-user-pass":
        _require(len(lines) == 2 and all(0 < len(line) <= 512 and line == line.strip()
                                      and all(c.isprintable() for c in line) for line in lines),
                 "inline authentication must contain exactly two nonempty credential lines")
        return
    # Syntax-only PEM envelope checks. Cryptographic authenticity is the isolated
    # runtime's responsibility; no untrusted object is passed to a crypto parser.
    significant = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
    labels = ({"CERTIFICATE"} if kind in ("ca", "cert") else
              {"PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"} if kind == "key" else
              {"OpenVPN Static key V1"})
    _require(bool(significant), "empty inline key material")
    current = None
    body = 0
    count = 0
    for line in significant:
        if current is None:
            m = re.fullmatch(r"-----BEGIN ([A-Za-z0-9 ]+)-----", line)
            _require(m is not None and m.group(1) in labels, "unsupported inline material envelope")
            current = m.group(1)
            body = 0
        elif line == "-----END " + current + "-----":
            _require(body > 0, "empty inline material body")
            current = None
            count += 1
        else:
            _require(re.fullmatch(r"[A-Za-z0-9+/=]{1,512}", line) is not None,
                     "unsupported inline material content")
            body += len(line)
    _require(current is None and count >= 1 and (kind == "ca" or count == 1),
             "incomplete inline material envelope")


def parse_profile(data):
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_BYTES:
        raise ProfileError("profile must be a nonempty file no larger than 256 KiB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        raise ProfileError("profile must be valid UTF-8") from None
    _require(all(c == "\r" or c == "\n" or c == "\t" or c.isprintable() for c in text),
             "control characters are not supported")
    lines = text.splitlines()
    _require(len(lines) <= MAX_LINES and all(len(line) <= MAX_LINE for line in lines),
             "profile has too many or oversized lines")
    options = {}
    blocks = {}
    canonical = []
    remotes = []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("<"):
            m = re.fullmatch(r"<([a-z-]+)>", line)
            _require(m is not None and m.group(1) in _BLOCKS, "unsupported inline block")
            kind = m.group(1)
            _require(kind not in blocks and len(blocks) < _MAX_BLOCKS, "duplicate or excessive inline blocks")
            body = []
            while i < len(lines) and lines[i].strip() != "</" + kind + ">":
                body.append(lines[i])
                i += 1
            _require(i < len(lines), "unterminated inline block")
            i += 1
            _block(kind, body)
            blocks[kind] = body
            canonical.extend(["<" + kind + ">", *body, "</" + kind + ">"])
            continue
        try:
            parts = shlex.split(line, comments=True, posix=True)
        except ValueError:
            raise ProfileError("invalid option syntax") from None
        if not parts:
            continue
        name, args = parts[0], parts[1:]
        _require(name == "remote" or name not in options, "duplicate option")
        if name in _FLAGS:
            _require(not args, "flag does not accept arguments")
        elif name == "dev":
            _require(args == ["tun"], "only tun client profiles are accepted")
        elif name == "proto":
            _require(len(args) == 1 and args[0] in _PROTOCOLS, "unsupported client transport")
        elif name == "remote":
            _require(len(args) in (2, 3) and len(remotes) < 8, "remote needs a host and explicit port")
            _host(args[0])
            _int(args[1], 1, 65535)
            if len(args) == 3:
                _require(args[2] in _PROTOCOLS, "unsupported client transport")
            remotes.append(args)
        elif name == "remote-cert-tls":
            _require(args == ["server"], "server TLS identity verification is required")
        elif name == "verify-x509-name":
            _require(len(args) == 2 and re.fullmatch(r"[A-Za-z0-9_.-]{1,253}", args[0])
                     and args[1] in ("name", "name-prefix"), "unsupported server name verification")
        elif name in ("data-ciphers", "data-ciphers-fallback", "cipher"):
            _require(len(args) == 1 and all(token in _CIPHERS for token in args[0].split(":"))
                     and len(args[0].split(":")) <= 4 and (name == "data-ciphers" or ":" not in args[0]),
                     "only approved AEAD cipher options are accepted")
        elif name == "auth":
            _require(len(args) == 1 and args[0] in ("SHA256", "SHA384", "SHA512"),
                     "unsupported authentication digest")
        elif name == "tls-version-min":
            _require(len(args) == 1 and args[0] in ("1.2", "1.3"), "TLS minimum must be 1.2 or 1.3")
        elif name == "auth-user-pass":
            _require(not args, "external credential files are not accepted")
        elif name == "key-direction":
            _require(args == ["1"], "only client key direction is accepted")
        elif name == "verb":
            _require(len(args) == 1, "invalid verbosity")
            _int(args[0], 0, 3)
        elif name == "resolv-retry":
            _require(len(args) == 1, "invalid resolver retry")
            if args[0] != "infinite":
                _int(args[0], 1, 600)
        elif name in ("connect-timeout", "server-poll-timeout"):
            _require(len(args) == 1, "invalid timeout")
            _int(args[0], 1, 120)
        else:
            # No generic pass-through: rejects script/exec hooks, plugins, paths,
            # environment, management, redirects, routes, DNS and logging options.
            raise ProfileError("unsupported option; self-contained approved client options only")
        options[name] = args
        canonical.append(" ".join(parts))
    _require("client" in options and options.get("dev") == ["tun"] and bool(remotes),
             "client, dev tun and at least one remote are required")
    _require(options.get("remote-cert-tls") == ["server"] and "ca" in blocks,
             "server TLS authentication and inline CA are required")
    _require(("cert" in blocks) == ("key" in blocks), "inline certificate and private key must be paired")
    _require(not ("auth-user-pass" in options and "auth-user-pass" in blocks), "duplicate authentication declaration")
    _require(not ("tls-auth" in blocks and "tls-crypt" in blocks), "choose one static TLS key type")
    _require(("tls-auth" in blocks) == ("key-direction" in options),
             "inline tls-auth requires explicit client key direction")
    auth = []
    if "cert" in blocks:
        auth.append("certificate")
    if "auth-user-pass" in blocks:
        auth.append("inline-login")
    elif "auth-user-pass" in options:
        auth.append("interactive-login")
    _require(bool(auth), "client certificate or login declaration required")
    if "tls-version-min" not in options:
        canonical.append("tls-version-min 1.2")
    if "auth-nocache" not in options:
        canonical.append("auth-nocache")
    base_proto = options.get("proto", ["udp"])[0]
    protocols = tuple(sorted({remote[2] if len(remote) == 3 else base_proto for remote in remotes}))
    return PreparedProfile(len(remotes), protocols, "+".join(auth), ("\n".join(canonical) + "\n").encode("utf-8"))


def read_profile(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise ProfileError("select a regular profile file, not a link or device")
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ProfileError("select a regular profile file")
            return parse_profile(handle.read(MAX_BYTES + 1))
    except OSError:
        raise ProfileError("profile file could not be read") from None


def stage_profile(path, directory, profile_id, *, approved=False, expected_sha256=None):
    """Store a validated *pending* profile, never overwrite or launch it.

    POSIX only: ordinary Windows mode bits cannot establish a private ACL.
    This is intentionally not an installer or an activation command.
    """
    _require(approved is True, "confirm ownership and isolated activation requirement")
    _require(isinstance(profile_id, str) and _PROFILE_ID.fullmatch(profile_id)
             and profile_id not in {"direct", "block", "default", "auto"}, "invalid profile ID")
    _require(os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"),
             "private staging is currently POSIX only; use preview on Windows")
    prepared = read_profile(path)
    if expected_sha256 is not None:
        _require(isinstance(expected_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
                 and hmac.compare_digest(prepared.review_token(), expected_sha256),
                 "profile differs from reviewed content; preview again")
    name = profile_id + ".ovpn.pending"
    try:
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st = os.fstat(dir_fd)
            _require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
                     "pending directory must be owner-private (0700)")
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=dir_fd)
            try:
                with os.fdopen(fd, "wb") as target:
                    os.fchmod(target.fileno(), 0o600)
                    target.write(prepared._canonical)
                    target.flush()
                    os.fsync(target.fileno())
            except BaseException:
                os.unlink(name, dir_fd=dir_fd)
                raise
        finally:
            os.close(dir_fd)
    except FileExistsError:
        raise ProfileError("pending profile ID already exists; nothing overwritten") from None
    except OSError:
        raise ProfileError("private staging failed") from None
    return prepared.summary() | {"profile_id": profile_id, "status": "staged-not-connected"}



def preview_prepared_binding(directory, profile_id, port, *, activated_and_verified=False):
    """Handoff to the existing local SOCKS5 adapter after operator attestation.

    Revalidate the pending profile's owner, permissions, and canonical content.
    We cannot attest that a real external runtime uses the profile; that is
    explicitly the administrator's confirmation, never a health claim.
    """
    _require(activated_and_verified is True,
             "confirm this profile is active in an isolated sidecar and tunnel-down TCP/DNS tests passed")
    _require(isinstance(profile_id, str) and _PROFILE_ID.fullmatch(profile_id)
             and profile_id not in {"direct", "block", "default", "auto"}, "invalid profile ID")
    _require(os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"),
             "private pending profile validation is currently POSIX only")
    from .openvpn_egress import build_openvpn_egress
    try:
        route = build_openvpn_egress(profile_id, port, isolated=True)
    except ValueError:
        raise ProfileError("invalid sidecar route ID or port") from None
    try:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st = os.fstat(dir_fd)
            _require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
                     "pending directory must be owner-private (0700)")
            fd = os.open(profile_id + ".ovpn.pending", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=dir_fd)
            with os.fdopen(fd, "rb") as handle:
                st = os.fstat(handle.fileno())
                _require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
                         stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1,
                         "pending profile must be owner-private (0600) and a single regular file")
                material = handle.read(MAX_BYTES + 1)
        finally:
            os.close(dir_fd)
    except OSError:
        raise ProfileError("private pending profile could not be read") from None
    prepared = parse_profile(material)
    _require(prepared._canonical == material, "pending profile was changed; review and stage under a new ID")
    return {"status": "binding-preview-not-probed", "profile_id": profile_id,
            "verification": "operator-attested-isolated-runtime-not-bridge-tested",
            "route": route}

def main(argv=None):
    parser = argparse.ArgumentParser(description="Review an operator-owned self-contained OpenVPN client profile. No connection or host changes.")
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("preview")
    p.add_argument("profile")
    p = sub.add_parser("stage")
    p.add_argument("profile")
    p.add_argument("--directory", required=True, help="private operator-owned pending directory")
    p.add_argument("--id", required=True)
    p.add_argument("--approved", action="store_true")
    p = sub.add_parser("bind-preview")
    p.add_argument("--directory", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--port", required=True, type=int)
    p.add_argument("--activated-and-verified", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.action == "preview":
            result = read_profile(args.profile).summary()
        elif args.action == "stage":
            result = stage_profile(args.profile, args.directory, args.id, approved=args.approved)
        else:
            result = preview_prepared_binding(args.directory, args.id, args.port,
                                              activated_and_verified=args.activated_and_verified)
    except ProfileError as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
