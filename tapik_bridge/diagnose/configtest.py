"""Read-only endpoint check for one explicit, user-authorized Tapik profile.

It never authenticates, starts/configures a tunnel, imports links, scans a network,
changes system routes, applies configuration, or retains endpoint/credential data.
"""
from dataclasses import dataclass
import ipaddress
import re
import ssl
import time

from .sitecheck import Net, _error_code, _public_addresses, parse_target, resolve_system
from .sitehistory import _read, HistoryError

MAX_PROFILE_BYTES = 128 * 1024
MAX_PROFILES = 100
MAX_ATTEMPTS = 3
_UNSUPPORTED = ("proxy_link", "tor_bridges", "wg_conf", "ovpn_path", "singbox_path")
_PROTOCOLS = {"Tapik Bridge": "tapik_bridge", "SOCKS5": "socks5", "HTTP Proxy": "http_proxy"}
_WINDOWS_FIELDS = {"name", "protocol", "server", "port", "username", "password", "psk", "use_tun",
                   "bridge_domain", "bridge_path", "bridge_sni", "bridge_tls", "bridge_transport",
                   "bridge_fragment", *_UNSUPPORTED}
_LINUX_FIELDS = {"server", "port", "username", "password", "tls", "domain", "sni", "path", "mode",
                 "services", "custom", "allow_lan", "block_quic", "singbox", "direct_dns",
                 "tls_fragment", "iran_direct"}


class ConfigTestError(ValueError):
    """Fixed messages only. No raw input or underlying exception strings."""


@dataclass(repr=False, frozen=True)
class Endpoint:
    """Ephemeral sanitized host/port; repr intentionally excludes all fields."""
    host: str
    port: int
    tls: bool
    tls_name: str
    source: str
    profile_index: int | None = None


def _host(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ConfigTestError("invalid endpoint host")
    try:
        if "%" in value or any(c.isspace() or ord(c) < 33 for c in value):
            raise ValueError
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            if any(c in value for c in (":", "/", "@", "?", "#", "\\")):
                raise ValueError
            return parse_target(value)[1]
        return _public_addresses([str(ip)])[0]
    except (ValueError, PermissionError):
        raise ConfigTestError("only public bare hostnames or public IP literals are supported") from None


def _port(value):
    if type(value) is str and re.fullmatch(r"[0-9]{1,5}", value):
        value = int(value)
    if type(value) is not int or not 1 <= value <= 65535:
        raise ConfigTestError("invalid endpoint port")
    return value


def direct_endpoint(host, port, tls=False, sni=None):
    if type(tls) is not bool or (sni is not None and not tls):
        raise ConfigTestError("TLS name requires verified TLS mode")
    name = _host(host)
    return Endpoint(name, _port(port), tls, _host(sni) if sni is not None else name, "explicit")


def profile_endpoint(path, index=None):
    """Read a single selected existing Windows/Linux profile, not a feed or config link.

    A known raw username/password/PSK may be present in the existing file. It is
    never returned or used. Credential-bearing URIs, external config paths and
    unsupported protocol representations are deliberately not accepted.
    """
    try:
        data = _read(path, MAX_PROFILE_BYTES)
    except HistoryError:
        raise ConfigTestError("invalid or unavailable profile JSON") from None
    if type(data) is list:
        if not 1 <= len(data) <= MAX_PROFILES or type(index) is not int or not 1 <= index <= len(data):
            raise ConfigTestError("select exactly one profile by its 1-based index")
        profile = data[index - 1]
        if type(profile) is not dict or not set(profile) <= _WINDOWS_FIELDS:
            raise ConfigTestError("invalid or unsupported selected profile fields")
        protocol = profile.get("protocol")
        if type(protocol) is not str or protocol not in _PROTOCOLS:
            raise ConfigTestError("selected protocol has no supported TCP endpoint representation")
        tls = profile.get("bridge_tls", True) if protocol == "Tapik Bridge" else False
        tls_name = profile.get("bridge_domain") or profile.get("bridge_sni") or None
    elif type(data) is dict:
        if index is not None:
            raise ConfigTestError("single Linux profile does not take a profile index")
        # Linux's existing profile.json defines one Tapik Bridge without protocol.
        profile = data
        if not set(profile) <= _LINUX_FIELDS or not {"server", "port", "tls"} <= profile.keys():
            raise ConfigTestError("unsupported single profile format")
        protocol = "Tapik Bridge"
        tls = profile["tls"]
        tls_name = profile.get("domain") or profile.get("sni") or None
    else:
        raise ConfigTestError("invalid selected profile format")
    if any(profile.get(key) not in (None, "") for key in (*_UNSUPPORTED, "singbox")):
        raise ConfigTestError("links, external paths and embedded configs are unsupported")
    if type(tls) is not bool:
        raise ConfigTestError("invalid TLS mode")
    host, port = _host(profile.get("server")), _port(profile.get("port"))
    # When TLS is disabled, do not use a name from the inactive profile setting.
    tls_name = _host(tls_name) if tls and tls_name is not None else host
    return Endpoint(host, port, tls, tls_name, _PROTOCOLS[protocol], index)


def _blank(tls):
    return {"tcp": {"status": "not_run", "ms": None, "evidence": None},
            "tls": {"status": "not_run" if tls else "not_applicable", "ms": None, "evidence": None}}


def run_configtest(endpoint, *, consent=False, attempts=2, timeout=15, net=None,
                   resolver=resolve_system, tls_context=None, cancelled=lambda: False):
    if type(attempts) is not int or not 1 <= attempts <= MAX_ATTEMPTS:
        raise ConfigTestError("attempts must be between 1 and 3")
    if type(timeout) not in (float, int) or not 1 <= timeout <= 20:
        raise ConfigTestError("timeout must be between 1 and 20 seconds")
    if type(consent) is not bool or not isinstance(endpoint, Endpoint):
        raise ConfigTestError("invalid endpoint request")
    if (endpoint.source not in ("explicit", *_PROTOCOLS.values())
            or (endpoint.profile_index is not None and
                (type(endpoint.profile_index) is not int or not 1 <= endpoint.profile_index <= MAX_PROFILES))
            or type(endpoint.tls) is not bool or endpoint.host != _host(endpoint.host)
            or endpoint.tls_name != _host(endpoint.tls_name) or endpoint.port != _port(endpoint.port)):
        raise ConfigTestError("invalid sanitized endpoint")
    report = {"schema": 1, "kind": "config_test", "redacted": True, "source": endpoint.source,
              "profile_index": endpoint.profile_index, "tls_requested": endpoint.tls,
              "result": "preview_only", "cause": "not_determined", "attempts_requested": attempts,
              "dns": {"status": "not_run", "ms": None, "evidence": None},
              "attempts": [_blank(endpoint.tls) for _ in range(attempts)],
              "tcp_attempts_completed": 0, "tcp_attempt_failure_pct": None,
              "successful_tcp_latency_ms": None, "packet_loss": "not_measured",
              "authenticated_tunnel": "not_measured", "application_quality": "not_measured"}
    if not consent:
        return report
    net = net if net is not None else Net()
    deadline = time.monotonic() + timeout
    started = time.monotonic()
    stage = report["dns"]
    sock = None

    def remaining():
        if cancelled():
            raise KeyboardInterrupt
        value = deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError
        return value

    def mark(status, evidence):
        stage.update(status=status, evidence=evidence, ms=round((time.monotonic() - started) * 1000, 2))

    try:
        remaining()
        try:
            literal = ipaddress.ip_address(endpoint.host)
        except ValueError:
            literal = None
        if literal is not None:
            addresses = _public_addresses([str(literal)])
            stage.update(status="not_applicable", evidence="literal_public_address")
        else:
            addresses = _public_addresses(resolver(endpoint.host, min(5.0, remaining())))
            remaining()
            if not addresses:
                mark("failed", "no_address")
                report["result"] = "inconclusive"
                return report
            mark("passed", "public_address_returned")

        report["result"] = "observations_complete"
        for attempt in report["attempts"]:
            stage, started = attempt["tcp"], time.monotonic()
            try:
                budget = remaining()
            except TimeoutError:
                report["result"] = "time_budget_exhausted"
                break
            try:
                sock = net.tcp(addresses[0], endpoint.port, min(4.0, budget))
                remaining()
                mark("passed", "connection_established")
                if endpoint.tls:
                    stage, started = attempt["tls"], time.monotonic()
                    context = tls_context if tls_context is not None else ssl.create_default_context()
                    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
                        raise ConfigTestError("verified TLS required")
                    sock.settimeout(min(4.0, remaining()))
                    sock = context.wrap_socket(sock, server_hostname=endpoint.tls_name)
                    remaining()
                    mark("passed", "certificate_and_hostname_verified")
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                mark("failed", _error_code(exc))
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = None
    except KeyboardInterrupt:
        mark("cancelled", "cancelled")
        report["result"] = "cancelled"
    except Exception as exc:
        mark("failed", _error_code(exc))
        report["result"] = "inconclusive"
    finally:
        # Only completed TCP observations count; this is not packet-loss data.
        complete = [x["tcp"] for x in report["attempts"] if x["tcp"]["status"] in ("passed", "failed")]
        latencies = [x["ms"] for x in complete if x["status"] == "passed"]
        report["tcp_attempts_completed"] = len(complete)
        if complete:
            report["tcp_attempt_failure_pct"] = round(100 * (len(complete) - len(latencies)) / len(complete), 2)
        if latencies:
            report["successful_tcp_latency_ms"] = {"min": min(latencies), "max": max(latencies),
                                                  "mean": round(sum(latencies) / len(latencies), 2)}
    return report


def config_exit_code(report):
    if report["result"] == "cancelled":
        return 130
    if report["result"] == "preview_only":
        return 0
    if any(a["tcp"]["status"] == "passed" and a["tls"]["status"] in ("passed", "not_applicable")
           for a in report["attempts"]):
        return 0
    return 1
