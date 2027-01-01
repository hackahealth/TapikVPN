"""User-invoked single-site reachability check; no route, DNS or VPN settings are changed.

Original TapikVPN implementation inspired by the Site Check workflow in FilterNet v3.1.0
(https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad). No upstream code copied.
Uses the existing TapikVPN Net transport; unlike the general doctor's aggregate verdict,
each stage records observed evidence from one connection and does not infer filtering.
"""

import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

from .probes import Net

MAX_ADDRESSES = 16
MAX_STATUS_LINE = 512
STAGES = ("dns", "tcp", "tls", "http")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [^\r\n]*)?\r\n")
# Separate process, not a thread: the OS resolver may block past a socket timeout.
# A killed resolver is never allowed to create a later connection.
_RESOLVER_CODE = """
import json, socket, sys
try:
    rows = socket.getaddrinfo(sys.argv[1], None, type=socket.SOCK_STREAM)
except socket.gaierror:
    sys.exit(2)
ips = list(dict.fromkeys(row[4][0] for row in rows))
print(json.dumps(ips[:17]))
"""


def parse_target(value):
    if not isinstance(value, str) or not value or len(value) > 512 or any(c.isspace() or ord(c) < 33 for c in value):
        raise ValueError("invalid site target")
    try:
        parsed = urllib.parse.urlsplit(value if "://" in value else "https://" + value)
        scheme, host, port = parsed.scheme, parsed.hostname, parsed.port
        if (scheme not in ("http", "https") or not host or parsed.username is not None
                or parsed.password is not None or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment or "?" in value or "#" in value
                or "%" in parsed.netloc or "\\" in value or ":" in parsed.netloc):
            raise ValueError("unsupported target")
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
        if len(host) > 253 or "." not in host or any(not _LABEL.fullmatch(s) for s in host.split(".")):
            raise ValueError("invalid hostname")
        if host.split(".")[-1].isdigit() or host.endswith((".localhost", ".local", ".internal", ".home.arpa")):
            raise ValueError("non-public hostname")
    except (UnicodeError, ValueError):
        raise ValueError("use only a public domain or HTTP(S) origin without credentials, path, query, or port") from None
    return scheme, host, 443 if scheme == "https" else 80


def resolve_system(host, timeout):
    if getattr(sys, "frozen", False):
        raise RuntimeError("bounded resolver unavailable in frozen build")
    result = subprocess.run([sys.executable, "-I", "-c", _RESOLVER_CODE, host],
                            capture_output=True, timeout=timeout, check=False)
    if result.returncode == 2:
        raise socket.gaierror("resolution failed")
    if result.returncode != 0:
        raise RuntimeError("resolver unavailable")
    return json.loads(result.stdout)


def _public_addresses(values):
    if not isinstance(values, (tuple, list)) or len(values) > MAX_ADDRESSES:
        raise ValueError("address limit")
    unique = []
    for value in values:
        if not isinstance(value, str) or "%" in value:
            raise ValueError("invalid address")
        ip = ipaddress.ip_address(value)
        # Do not contact loopback, link-local, private or special-use addresses.
        # Also deny mapped and transition forms, which can conceal a local IPv4 destination.
        if (not ip.is_global or ip.is_multicast or ip.is_reserved or
                (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo))):
            raise PermissionError("non-public address")
        canonical = str(ip)
        if canonical not in unique:
            unique.append(canonical)
    return unique


def _error_code(exc):
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "timeout"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "certificate_verification_failed"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, socket.gaierror):
        return "resolver_error"
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(exc, ConnectionResetError):
        return "connection_reset"
    if isinstance(exc, PermissionError):
        return "non_public_address"
    if isinstance(exc, ValueError):
        return "invalid_or_excessive_result"
    if isinstance(exc, EOFError):
        return "incomplete_response"
    if isinstance(exc, OSError):
        return "network_or_local_error"
    return "local_probe_error"


def _status_line(sock, remaining):
    """Read only the bounded status line, no headers, redirects, or response body."""
    line = bytearray()
    while len(line) < MAX_STATUS_LINE:
        sock.settimeout(remaining())
        chunk = sock.recv(1)
        if not chunk:
            raise EOFError("incomplete status")
        line.extend(chunk)
        if line.endswith(b"\n"):
            match = _STATUS.fullmatch(line)
            if not match:
                raise ValueError("invalid status")
            code = int(match.group(1))
            if code < 200:     # interim response is not evidence of the final HTTP status
                return None
            return code
    raise ValueError("oversized status")


def run_sitecheck(target, timeout=15.0, *, net=None, resolver=resolve_system,
                  tls_context=None, cancelled=lambda: False):
    """Return a share-safe report. One system DNS resolution, one public address and one socket.

    Timeout is a total budget (1–20 seconds). A cancel request is honored between stages;
    blocking OS calls are bounded by the remaining budget. KeyboardInterrupt is handled.
    The report intentionally never includes the hostname, IP, exception text, response
    bytes/headers, or credentials. No status implies an ISP caused the result.
    """
    scheme, host, port = parse_target(target)
    if (type(timeout) not in (int, float) or not 1 <= timeout <= 20):
        raise ValueError("timeout must be between 1 and 20 seconds")
    net = net if net is not None else Net()
    report = {"schema": 1, "kind": "site_check", "redacted": True,
              "scheme": scheme, "port": port, "address_count": 0, "attempted_address_count": 0,
              "address_family": None, "http_status": None,
              "result": "inconclusive", "cause": "not_determined",
              "stages": {name: {"status": "not_run", "ms": None, "evidence": None} for name in STAGES}}
    if scheme == "http":
        report["stages"]["tls"]["status"] = "not_applicable"
    deadline = time.monotonic() + timeout
    stage, started = "dns", time.monotonic()
    sock = None

    def remaining():
        if cancelled():
            raise KeyboardInterrupt
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    def mark(status, evidence):
        report["stages"][stage].update(status=status, evidence=evidence,
                                      ms=round((time.monotonic() - started) * 1000, 2))

    try:
        addresses = _public_addresses(resolver(host, min(remaining(), 5.0)))
        remaining()
        if not addresses:
            mark("failed", "no_address")
            return report
        report["address_count"] = len(addresses)
        mark("passed", "public_address_returned")
        stage, started = "tcp", time.monotonic()
        address = addresses[0]
        budget = remaining()
        report["address_family"] = ipaddress.ip_address(address).version
        report["attempted_address_count"] = 1
        sock = net.tcp(address, port, min(budget, 5.0))
        remaining()
        mark("passed", "connection_established")
        if scheme == "https":
            stage, started = "tls", time.monotonic()
            context = tls_context if tls_context is not None else ssl.create_default_context()
            # Never silently retry with unverified TLS, even if a caller injects a context.
            if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
                raise ValueError("TLS verification required")
            sock.settimeout(min(remaining(), 5.0))
            sock = context.wrap_socket(sock, server_hostname=host)
            remaining()
            mark("passed", "certificate_and_hostname_verified")
        stage, started = "http", time.monotonic()
        sock.settimeout(min(remaining(), 5.0))
        sock.sendall(("HEAD / HTTP/1.1\r\nHost: " + host +
                      "\r\nUser-Agent: TapikVPN-sitecheck\r\nConnection: close\r\n\r\n").encode("ascii"))
        code = _status_line(sock, remaining)
        remaining()
        if code is None:
            mark("failed", "interim_response_only")
            return report
        report["http_status"] = code
        mark("passed", "status_line_received")
        report["result"] = ("redirect_not_followed" if 300 <= code < 400 else
                            "http_error_response" if code >= 400 else "http_response")
    except KeyboardInterrupt:
        mark("cancelled", "cancelled")
        report["result"] = "cancelled"
    except Exception as exc:
        mark("failed", _error_code(exc))
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return report


def sitecheck_exit_code(report):
    """Response at any final HTTP status is transport evidence, not resource availability."""
    if report["result"] == "cancelled":
        return 130
    return 0 if report["http_status"] is not None else 1
