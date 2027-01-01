"""TapikVPN bridge client: local SOCKS5 port -> remote bridge server.

Used by vpn_client.py (protocol "Tapik Bridge"), or standalone for development:

    python -m tapik_bridge.client --server 203.0.113.10 --port 8443 --user ali --password "..."
    curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me

Certificate checking:
  * with --domain (SNI) the certificate must be valid for that domain (CA-signed,
    e.g. Let's Encrypt or a CDN);
  * without it, the server's self-signed certificate is trusted on first use and
    pinned in bridge_known_hosts.json; a later change is refused. --sni then only sets
    the name sent in the TLS handshake (the pinned certificate is still checked).

All traffic shares one long-lived connection (mux.py) when the server supports it; older
servers get one connection per stream.
"""

import argparse
import base64
import hashlib
import asyncio
import email.utils
import ipaddress
import json
import os
import ssl
import struct
import sys
import threading
import time
import zipfile

from .protocol import (
    AUTH_COOKIE, CMD_CONNECT, CMD_MUX, CMD_PING, CMD_UDP, CMD_UPDATE, ST_BAD_REQUEST, ST_OK, STATUS_TEXT, USER_AGENT,
    BridgeError, TCPStream, WSStream,
    close_writer, decode_address, encode_address, fingerprint, make_token, parse_http_head, read_http_head, read_socks_address,
    relay, update_state, ws_accept,
)
from .mux import MuxSession
from .egress_policy import EgressDenied, _name as egress_name
from .tor_resolve import canonical_tor_hostname
from .client_service_routing import normalize_policy, validate_ack, validate_udp_ack

KNOWN_HOSTS_FILE = "bridge_known_hosts.json"
DEFAULT_LOCAL_PORT = 10808
RACE_STEP = 3.0      # seconds before another parallel connection attempt to the bridge
RACE_ATTEMPTS = 3

_known_hosts_lock = threading.Lock()


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def load_device_id(path):
    """A random id for this installation, kept in a file (the bridge counts devices with it)."""
    try:
        with open(path, "r", encoding="ascii") as f:
            value = f.read().strip()
        if 8 <= len(value) <= 64:
            return value
    except OSError:
        pass
    value = os.urandom(8).hex()
    try:
        with open(path, "w", encoding="ascii") as f:
            f.write(value)
    except OSError:
        pass
    return value


def human_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.2f} TB"


async def _finish_writer_close(writer):
    """Finish bounded TLS shutdown before a short-lived client event loop exits."""
    if writer is None:
        return
    close_writer(writer)
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
    except asyncio.CancelledError:
        try:
            writer.transport.abort()
        except Exception:
            pass
        raise
    except Exception:
        # Broken/slow peers must not leave an SSL transport alive indefinitely.
        try:
            writer.transport.abort()
        except Exception:
            pass
        await asyncio.sleep(0)


async def _finish_ws_close(ws):
    ws.close()
    await _finish_writer_close(getattr(ws, "writer", None))


def _close_late_connection(task):
    if not task.cancelled() and task.exception() is None:
        close_writer(task.result()[1])


class BridgeClient:
    _egress_route = None
    _service_routing = None
    _service_udp = False

    @property
    def egress_route(self):
        return self._egress_route

    def __init__(self, server, port, username, password, use_tls=True, domain="", path="/",
                 connect_host=None, listen_host="127.0.0.1", listen_port=DEFAULT_LOCAL_PORT,
                 known_hosts_path=KNOWN_HOSTS_FILE, connect_timeout=15, log=print,
                 client_platform="cli", client_version="", sni="", use_mux=True,
                 device_id="", device_name="", block_quic=True, tls_fragment="", smart_dns_mode="inherit",
                 egress_route=None, service_routing=None, service_udp=False):
        self.server = server.strip().strip("[]")
        self.port = int(port)
        self.username = username
        self.password = password
        self.use_tls = use_tls
        self.domain = (domain or "").strip()
        self.sni = (sni or "").strip()
        self.use_mux = use_mux
        if smart_dns_mode not in ("inherit", "on", "off"):
            raise ValueError("Smart DNS mode must be inherit, on or off")
        if smart_dns_mode != "inherit" and (not use_mux or not use_tls):
            raise ValueError("Smart DNS selection requires TLS and Tapik multiplexed transport")
        self.smart_dns_mode = smart_dns_mode
        if egress_route is not None:
            egress_name(egress_route)
            if not use_tls or not use_mux or smart_dns_mode != "inherit":
                raise ValueError("Named egress requires TLS/MUX and no explicit Smart DNS choice")
            if listen_host not in ("127.0.0.1", "::1"):
                raise ValueError("Named egress SOCKS listener must be loopback-only")
        self._egress_route = egress_route
        if service_routing is not None:
            if (not use_tls or not use_mux or egress_route is not None or smart_dns_mode != "inherit"
                    or listen_host not in ("127.0.0.1", "::1")):
                raise ValueError("Service routing requires exclusive TLS/MUX and local SOCKS")
            self._service_routing = normalize_policy(service_routing)
        else:
            self._service_routing = None
        if type(service_udp) is not bool:
            raise ValueError("Invalid service UDP selection")
        if service_udp and (self._service_routing is None or "direct" not in
                (*self._service_routing["groups"].values(),self._service_routing["default"])):
            raise ValueError("Service UDP requires an explicit direct service route")
        self._service_udp=service_udp
        self.device_id = device_id
        self.device_name = device_name
        self.block_quic = block_quic
        # Experimental: send the ClientHello to the Bridge split (tlsfragment.MODES); "" = normal.
        self.tls_fragment = (tls_fragment or "").strip()
        if self.tls_fragment:
            from .tlsfragment import MODES
            if self.tls_fragment not in MODES:
                raise ValueError(f"TLS fragment mode must be one of {', '.join(MODES)}")
        self._mux = None
        self._mux_lock = None
        self._mux_failed_at = 0.0
        self._mux_count = 0
        self._mux_tasks = []
        self.path = (path or "/").strip() or "/"
        if not self.path.startswith("/"):
            self.path = "/" + self.path
        self.connect_host = (connect_host or self.server).strip("[]")
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.known_hosts_path = known_hosts_path
        self.connect_timeout = connect_timeout
        self.log = log
        self.client_platform = client_platform
        self.client_version = client_version
        self.bytes_up = 0
        self.bytes_down = 0
        self.account_info = {}
        self.peer_cert_der = None
        self.update_header = {}
        self._loop = None
        self._thread = None
        self._socks_server = None
        self._tasks = set()
        make_token(username, password)  # validates the username length

    # ---------------------------------------------------------- TLS
    @property
    def server_has_ipv6(self):
        """False when the bridge reported that it has no IPv6 (older servers: assume it has)."""
        return self.account_info.get("ipv6", True) is not False

    @property
    def negotiated_egress(self):
        """The live acknowledged MUX selection, not a previous PING capability."""
        session = self._mux
        if self.egress_route is None or session is None or session.closed:
            return None
        transport = getattr(session, "egress_transport", None)
        if transport not in ("tcp-ip-only", "tcp-ip-tor-domain"):
            return None
        return {"route": self.egress_route, "transport": transport}

    @property
    def service_routing(self):
        return normalize_policy(self._service_routing) if self._service_routing is not None else None

    @property
    def negotiated_service_routing(self):
        session = self._mux
        if self._service_routing is None or session is None or session.closed:
            return None
        ack = getattr(session, 'service_routing_ack', None)
        if ack != self._service_routing:
            return None
        return normalize_policy(ack)

    @property
    def negotiated_service_udp(self):
        return bool(self._service_udp and self.negotiated_service_routing is not None
                    and getattr(self._mux,"service_udp_ack",False) is True)

    def _validate_service_routing(self, info):
        if self._service_routing is not None:
            try:
                policy=validate_ack(info,self._service_routing)
                if self._service_udp:
                    validate_udp_ack(info,policy)
                return policy
            except ValueError as e:
                raise BridgeError(str(e)) from None
        return None

    @property
    def rtt_ms(self):
        """Round trip to the bridge (keepalive), ms; None before the first answer."""
        mux = self._mux
        if mux is None or mux.closed or mux.rtt is None:
            return None
        return int(mux.rtt * 1000)

    @property
    def connected(self):
        return self._mux is not None and not self._mux.closed

    def _hello(self):
        hello = {"client": self.client_platform, "version": self.client_version}
        if self.device_id:
            hello["device"] = self.device_id
        if self.device_name:
            hello["name"] = self.device_name
        if self.smart_dns_mode != "inherit":
            hello["smart_dns_mode"] = self.smart_dns_mode
        if self.egress_route is not None:
            hello["egress_route"] = self.egress_route
        if self._service_routing is not None:
            hello["service_routing"] = self.service_routing
            if self._service_udp:
                hello["service_udp_version"] = 1
        return json.dumps(hello).encode("utf-8")

    def _validate_smart_dns_choice(self, info):
        if self.smart_dns_mode == "inherit":
            return
        dns = info.get("smart_dns") if isinstance(info, dict) else None
        if (not isinstance(dns, dict) or dns.get("version") != 1
                or dns.get("mode") != self.smart_dns_mode or dns.get("client_choice") is not True
                or (self.smart_dns_mode == "on" and dns.get("configured") is not True)):
            raise BridgeError("Bridge Smart DNS selection unavailable, not permitted or unsupported")

    def _validate_egress_choice(self, info):
        if self.egress_route is None:
            return
        ack = info.get("egress") if isinstance(info, dict) else None
        if (not isinstance(ack, dict) or type(ack.get("version")) is not int
                or ack["version"] != 1 or ack.get("accepted") is not True
                or ack.get("route") != self.egress_route
                or ack.get("transport") not in ("tcp-ip-only", "tcp-ip-tor-domain")):
            raise BridgeError("Bridge named egress unavailable, not permitted or unsupported")
        return ack["transport"]

    def _validate_egress_target(self, udp, host, port):
        if self.egress_route is None:
            return False
        if (udp or not isinstance(host, str) or "%" in host or type(port) is not int
                or not 1 <= port <= 65535 or port in (53, 853)):
            raise BridgeError("Unsupported named egress destination")
        if is_ip(host):
            return False
        if port not in (80, 443):
            raise BridgeError("Named Tor domains are limited to HTTP(S) TCP ports")
        try:
            canonical_tor_hostname(host)
        except EgressDenied:
            raise BridgeError("Unsupported named egress hostname") from None
        # Never resolve here: the server's negotiated MUX capability determines
        # whether this domain may be resolved through its approved Tor runtime.
        return True

    @property
    def _host_key(self):
        return f"{self.server}:{self.port}"

    def _check_fingerprint(self, der_cert):
        fp = fingerprint(der_cert)
        with _known_hosts_lock:
            known = {}
            if os.path.exists(self.known_hosts_path):
                try:
                    with open(self.known_hosts_path, "r", encoding="utf-8") as f:
                        known = json.load(f)
                except (OSError, ValueError):
                    known = {}
            saved = known.get(self._host_key)
            if saved is None:
                known[self._host_key] = fp
                with open(self.known_hosts_path, "w", encoding="utf-8") as f:
                    json.dump(known, f, indent=2)
                self.log(f"[Bridge] First connection to {self._host_key}; pinned certificate:\n         {fp}")
                self.log("[Bridge] Compare it with the fingerprint printed when the bridge server starts.")
            elif saved != fp:
                raise BridgeError(
                    f"certificate of {self._host_key} has changed (possible interception).\n"
                    f"  pinned:   {saved}\n  received: {fp}\n"
                    f"If you replaced the server certificate yourself, delete this entry from {self.known_hosts_path}."
                )

    def _ssl_context(self):
        if self.domain:
            ctx = ssl.create_default_context()
        else:
            # Self-signed server certificate: validated by the pinned fingerprint in _check_fingerprint().
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx

    # ---------------------------------------------------------- bridge connection
    def _dial(self, kwargs):
        if self.tls_fragment and kwargs.get("ssl"):
            from .tlsfragment import open_connection
            return open_connection(self.connect_host, self.port, kwargs["ssl"], kwargs.get("server_hostname"),
                                   self.tls_fragment)
        return asyncio.open_connection(self.connect_host, self.port, **kwargs)

    async def _connect_raced(self, kwargs):
        """TCP (+TLS) to the bridge. A lost SYN on a filtered or busy network would otherwise stall
        everything for the whole timeout: a new attempt starts every RACE_STEP seconds while the
        earlier ones keep going, and the first one to finish wins."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.connect_timeout
        attempts = []
        last_error = None
        try:
            while True:
                if len(attempts) < RACE_ATTEMPTS:
                    attempts.append(asyncio.ensure_future(self._dial(kwargs)))
                pending = [a for a in attempts if not a.done()]
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError()
                wait = remaining if len(attempts) >= RACE_ATTEMPTS else min(RACE_STEP, remaining)
                if pending:
                    await asyncio.wait(pending, timeout=wait, return_when=asyncio.FIRST_COMPLETED)
                for attempt in attempts:
                    if attempt.done() and not attempt.cancelled():
                        if attempt.exception() is None:
                            attempts.remove(attempt)
                            return attempt.result()
                        last_error = attempt.exception()
                if all(a.done() for a in attempts) and len(attempts) >= RACE_ATTEMPTS:
                    raise last_error or asyncio.TimeoutError()
                if all(a.done() for a in attempts) and isinstance(last_error, ssl.SSLError):
                    raise last_error
        finally:
            # The returned connection was removed from the list; drop every other one.
            for attempt in attempts:
                if not attempt.done():
                    attempt.cancel()
                    attempt.add_done_callback(_close_late_connection)
                elif not attempt.cancelled() and attempt.exception() is None:
                    close_writer(attempt.result()[1])

    async def _open_ws(self):
        kwargs = {}
        if self.use_tls:
            kwargs["ssl"] = self._ssl_context()
            sni = self.domain or self.sni or ("" if is_ip(self.server) else self.server)
            kwargs["server_hostname"] = sni or None
        try:
            reader, writer = await self._connect_raced(kwargs)
        except asyncio.TimeoutError:
            hint = "; server unreachable, port blocked, or the server runs without TLS" if self.use_tls else ""
            raise BridgeError(f"timed out connecting to bridge {self.server}:{self.port}{hint}")
        except ssl.SSLCertVerificationError as error:
            raise BridgeError(f"certificate is not valid for {self.domain}: {error.verify_message}. "
                              "Leave the Domain field empty for a self-signed server.")
        except ssl.SSLError as error:
            raise BridgeError(f"TLS handshake failed ({error.reason}); does the server use TLS on this port?")
        except OSError as error:
            raise BridgeError(f"cannot connect to bridge {self.server}:{self.port}: {error}")
        try:
            if self.use_tls:
                self.peer_cert_der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                if not self.domain:
                    self._check_fingerprint(self.peer_cert_der)
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            host = self.domain or self.sni or self.server
            if (self.use_tls and self.port != 443) or (not self.use_tls and self.port != 80):
                host = f"[{host}]:{self.port}" if ":" in host else f"{host}:{self.port}"
            request = (
                f"GET {self.path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                f"Cookie: {AUTH_COOKIE}={make_token(self.username, self.password)}\r\n\r\n"
            )
            writer.write(request.encode("ascii"))
            await writer.drain()
            raw = await asyncio.wait_for(read_http_head(reader), self.connect_timeout)
            if raw is None:
                raise BridgeError("bridge closed the connection (TLS on/off setting may not match the server)")
            parts, headers, extra = parse_http_head(raw)
            if len(parts) < 2 or parts[1] != "101":
                raise BridgeError(self._rejection_text(parts, headers))
            if headers.get("sec-websocket-accept") != ws_accept(key):
                raise BridgeError("invalid WebSocket answer (a proxy or CDN may be interfering)")
            return WSStream(reader, writer, is_client=True, initial=extra)
        except asyncio.TimeoutError:
            await _finish_writer_close(writer)
            raise BridgeError("bridge did not answer (TLS on/off setting may not match the server)")
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as error:
            await _finish_writer_close(writer)
            raise BridgeError(f"connection to bridge lost: {error}")
        except BaseException:
            await _finish_writer_close(writer)
            raise

    def _rejection_text(self, parts, headers):
        code = " ".join(parts[1:]) if len(parts) > 1 else "invalid answer"
        text = f"server refused the login ({code}): wrong username/password, port not allowed for this user, or wrong path"
        date = headers.get("date")
        if date:
            try:
                skew = time.time() - email.utils.parsedate_to_datetime(date).timestamp()
                if abs(skew) > 120:
                    text += f". Your clock differs from the server by {int(skew)} s; fix the system time"
            except (TypeError, ValueError):
                pass
        return text

    async def _open_bridge(self, cmd, host=None, port=None, payload=b""):
        if (self.egress_route is not None or self._service_routing is not None) and cmd in (CMD_CONNECT, CMD_UDP):
            raise BridgeError("Named egress requires an acknowledged multiplexed session")
        ws = await self._open_ws()
        try:
            request = bytes([cmd]) + (encode_address(host, port) if cmd == CMD_CONNECT else payload)
            await ws.write_message(request)
            reply = await asyncio.wait_for(ws.read_message(), self.connect_timeout + 5)
            if not reply:
                raise BridgeError("bridge closed the connection")
            status = reply[0]
            if cmd in (CMD_PING, CMD_UPDATE) and len(reply) > 1:
                try:
                    info = json.loads(reply[1:].decode("utf-8"))
                except ValueError:
                    info = {}
                if cmd == CMD_PING:
                    self.account_info = info
                    self._validate_smart_dns_choice(info)
                    self._validate_egress_choice(info)
                    self._validate_service_routing(info)
                else:
                    self.update_header = info
            if status != ST_OK:
                raise BridgeError(STATUS_TEXT.get(status, f"error {status}"), status)
            return ws
        except asyncio.TimeoutError:
            await _finish_ws_close(ws)
            raise BridgeError("bridge did not answer the request")
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as error:
            await _finish_ws_close(ws)
            raise BridgeError(f"connection to bridge lost: {error}")
        except BaseException:
            await _finish_ws_close(ws)
            raise

    # ---------------------------------------------------------- multiplexed session
    async def _get_session(self):
        """The shared connection to the bridge (opened on first use, reopened after a loss).
        None when the server is too old for multiplexing."""
        if not self.use_mux:
            return None
        if self._mux_lock is None:
            self._mux_lock = asyncio.Lock()
        async with self._mux_lock:
            if self._mux is not None and not self._mux.closed:
                return self._mux
            if not self.use_mux:
                return None
            if time.monotonic() - self._mux_failed_at < 2:
                raise BridgeError("bridge unreachable (retrying)")
            hello = self._hello()
            try:
                ws = await self._open_ws()
            except BridgeError:
                self._mux_failed_at = time.monotonic()
                raise
            try:
                await ws.write_message(bytes([CMD_MUX]) + hello)
                reply = await asyncio.wait_for(ws.read_message(), self.connect_timeout + 5)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError) as error:
                await _finish_ws_close(ws)
                self._mux_failed_at = time.monotonic()
                raise BridgeError(f"bridge did not answer: {error or 'timeout'}")
            except BaseException:
                await _finish_ws_close(ws)
                raise
            if not reply:
                await _finish_ws_close(ws)
                self._mux_failed_at = time.monotonic()
                raise BridgeError("bridge closed the connection")
            status = reply[0]
            if status == ST_BAD_REQUEST and len(reply) == 1:
                await _finish_ws_close(ws)
                if self._service_routing is not None:
                    raise BridgeError("Service routing requires a compatible multiplexed server")
                if self.egress_route is not None:
                    raise BridgeError("Bridge named egress requires a compatible multiplexed server")
                if self.smart_dns_mode != "inherit":
                    raise BridgeError("Bridge Smart DNS selection requires a compatible multiplexed server")
                self.use_mux = False
                self.log("[Bridge] Server is older than 0.3.0: one connection per stream (update the bridge server).")
                return None
            info = {}
            if len(reply) > 1:
                try:
                    info = json.loads(reply[1:].decode("utf-8"))
                    if isinstance(info, dict):
                        self.account_info = info
                except ValueError:
                    pass
            try:
                self._validate_smart_dns_choice(info)
                egress_transport = self._validate_egress_choice(info)
                service_ack = self._validate_service_routing(info)
            except BaseException:
                await _finish_ws_close(ws)
                raise
            if status != ST_OK:
                await _finish_ws_close(ws)
                raise BridgeError(STATUS_TEXT.get(status, f"error {status}"), status)
            session = MuxSession(ws, is_client=True)
            session.egress_transport = egress_transport
            session.service_routing_ack = service_ack
            session.service_udp_ack = self._service_udp
            self._mux_tasks = [t for t in self._mux_tasks if not t.done()] + [
                asyncio.ensure_future(session.run()),
                asyncio.ensure_future(session.keepalive(
                    on_dead=lambda: self.log("[Bridge] No answer from the bridge for 45 s; reconnecting..."))),
            ]
            self._mux = session
            self._mux_count += 1
            if self._mux_count > 1:
                self.log("[Bridge] Reconnected to the bridge.")
            return session

    async def _open_stream(self, udp=False, host=None, port=None):
        """A TCP stream (or UDP association) through the bridge: a mux stream when possible."""
        if self._service_routing is not None:
            if ((udp and not self._service_udp) or type(port) is not int or not 1 <= port <= 65535 or port in (53, 853) or not isinstance(host, str)):
                raise BridgeError("Service routing requires enabled named TCP/UDP application destinations")
            if is_ip(host):
                raise BridgeError("Service routing requires original destination hostname")
            else:
                try:
                    host = canonical_tor_hostname(host)
                except EgressDenied:
                    raise BridgeError("Unsupported service routing hostname") from None
        domain_target = self._validate_egress_target(udp, host, port)
        for attempt in range(2):
            session = await self._get_session()
            if session is None:
                if self._service_routing is not None:
                    raise BridgeError("Service routing requires an acknowledged MUX session")
                if self.egress_route is not None:
                    raise BridgeError("Named egress requires an acknowledged multiplexed session")
                if self.smart_dns_mode != "inherit":
                    raise BridgeError("Smart DNS selection requires a negotiated multiplexed session")
                return await self._open_bridge(CMD_UDP if udp else CMD_CONNECT, host, port)
            if self._service_routing is not None and self.negotiated_service_routing is None:
                raise BridgeError("Service routing session not acknowledged")
            if udp and self._service_routing is not None and not self.negotiated_service_udp:
                raise BridgeError("Service UDP session not acknowledged")
            if domain_target and getattr(session, "egress_transport", None) != "tcp-ip-tor-domain":
                raise BridgeError("Named Tor domain resolution is not acknowledged by this session")
            try:
                return await session.open_stream(udp, b"" if udp and self._service_routing is None else encode_address(host, port),
                                                 self.connect_timeout + 5)
            except ConnectionError:
                if attempt:
                    raise BridgeError("connection to bridge lost")
        raise BridgeError("connection to bridge lost")

    async def ping(self):
        if self.smart_dns_mode != "inherit" or self.egress_route is not None or self._service_routing is not None:
            self.account_info = {}  # do not accept stale capability from an earlier bridge reply
        ws = await self._open_bridge(CMD_PING, payload=self._hello())
        await _finish_ws_close(ws)
        self._validate_smart_dns_choice(self.account_info)
        self._validate_egress_choice(self.account_info)
        self._validate_service_routing(self.account_info)
        return self.account_info

    def available_update(self):
        """(latest_version, mandatory, notes) if the bridge offers a newer client for this platform, else None."""
        state = update_state(self.account_info.get("updates"), self.client_platform, self.client_version)
        if not state:
            return None
        notes = ((self.account_info.get("updates") or {}).get(self.client_platform) or {}).get("notes", "")
        return state[0], state[1], notes

    async def download_update_async(self, dest_dir, progress=None):
        """Download this platform's published client from the bridge; verifies size and SHA-256."""
        self.update_header = {}
        ws = await self._open_bridge(CMD_UPDATE, payload=self.client_platform.encode("utf-8"))
        header = self.update_header
        size, expected = int(header.get("size") or 0), str(header.get("sha256") or "").lower()
        name = os.path.basename(header.get("filename") or f"update-{self.client_platform}")
        os.makedirs(dest_dir, exist_ok=True)
        path = os.path.join(dest_dir, name)
        digest = hashlib.sha256()
        received = 0
        try:
            with open(path + ".part", "wb") as f:
                while True:
                    chunk = await asyncio.wait_for(ws.read_message(), 60)
                    if chunk is None:
                        break
                    f.write(chunk)
                    digest.update(chunk)
                    received += len(chunk)
                    if progress:
                        progress(received, size)
        finally:
            ws.close()
        if received != size or digest.hexdigest() != expected:
            os.remove(path + ".part")
            raise BridgeError(f"update download incomplete or corrupted ({received}/{size} bytes)")
        os.replace(path + ".part", path)
        return path, header

    def download_update(self, dest_dir, progress=None):
        return asyncio.run(self.download_update_async(dest_dir, progress))

    def test(self):
        """Check reachability, credentials and account state. Raises BridgeError."""
        return asyncio.run(self.ping())

    def describe_account(self):
        info = self.account_info or {}
        parts = [f"used {human_bytes(info.get('used_bytes', 0))}"]
        if info.get("quota_bytes"):
            parts[0] += f" of {human_bytes(info['quota_bytes'])}"
        if info.get("expires"):
            parts.append(f"expires {info['expires']}")
        up, down = info.get("upload_mbps"), info.get("download_mbps")
        if up or down:
            parts.append(f"speed limit ↑{up or '∞'} / ↓{down or '∞'} Mbps")
        if self.smart_dns_mode != "inherit":
            parts.append(f"Bridge Smart DNS selection: {self.smart_dns_mode} (direct named TCP only)")
        if self.egress_route is not None:
            ack = info.get("egress") or {}
            mode = ("numeric TCP and approved Tor domains on TCP 80/443"
                    if ack.get("transport") == "tcp-ip-tor-domain" else "numeric TCP only")
            parts.append(f"Named egress: {self.egress_route} ({mode})")
        return ", ".join(parts)

    # ---------------------------------------------------------- local SOCKS5
    async def _handle_socks(self, reader, writer):
        bridge = None
        try:
            ver, nmethods = await reader.readexactly(2)
            await reader.readexactly(nmethods)
            if ver != 5:
                return
            writer.write(b"\x05\x00")
            await writer.drain()
            _, cmd, _ = await reader.readexactly(3)
            try:
                host, port = await read_socks_address(reader)
            except BridgeError:
                writer.write(b"\x05\x08\x00\x01" + b"\x00" * 6)
                await writer.drain()
                return
            if cmd == 3:
                if self._service_udp:
                    from .desktop_service_udp import local_udp_associate
                    await local_udp_associate(self, reader, writer, host, port)
                else:
                    await self._socks_udp(reader, writer)
                return
            if cmd != 1:  # BIND is not supported
                writer.write(b"\x05\x07\x00\x01" + b"\x00" * 6)
                await writer.drain()
                return
            try:
                bridge = await self._open_stream(False, host, port)
            except BridgeError as error:
                if error.status is None or error.status >= 5:
                    self.log(f"[Bridge] {host}:{port}: {error}")
                code = {2: 2, 3: 4}.get(error.status, 1)
                writer.write(bytes([5, code, 0, 1]) + b"\x00" * 6)
                await writer.drain()
                return
            writer.write(b"\x05\x00\x00\x01" + b"\x00" * 4 + struct.pack("!H", 0))
            await writer.drain()
            local = TCPStream(reader, writer)

            async def up(n):
                self.bytes_up += n

            async def down(n):
                self.bytes_down += n

            await relay(local, bridge, up, down)
        except (asyncio.IncompleteReadError, OSError, ssl.SSLError, BridgeError, ConnectionError):
            pass
        finally:
            if bridge is not None:
                bridge.close()
            close_writer(writer)

    async def _socks_udp(self, reader, writer):
        """SOCKS5 UDP ASSOCIATE carried over one bridge WebSocket (one message per datagram)."""
        loop = asyncio.get_running_loop()
        try:
            bridge = await self._open_stream(True)
        except BridgeError as error:
            self.log(f"[Bridge] UDP: {error}")
            writer.write(b"\x05\x01\x00\x01" + b"\x00" * 6)
            await writer.drain()
            return
        outgoing = asyncio.Queue(maxsize=512)
        client_addr = [None]
        client = self

        class LocalUDP(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                # RSV(2) FRAG(1) + ADDRESS + DATA; fragmented datagrams are not supported
                if len(data) < 4 or data[2] != 0:
                    return
                if client.block_quic:
                    try:
                        _, port, _ = decode_address(data, 3)
                    except BridgeError:
                        return
                    if port == 443:
                        return  # QUIC: browsers fall back to TCP, much less overhead through the tunnel
                client_addr[0] = addr
                try:
                    outgoing.put_nowait(data[3:])
                    client.bytes_up += len(data) - 3
                except asyncio.QueueFull:
                    pass

        transport = None
        tasks = []
        try:
            local_ip = writer.get_extra_info("sockname")[0]
            transport, _ = await loop.create_datagram_endpoint(LocalUDP, local_addr=(local_ip, 0))
            bound = transport.get_extra_info("sockname")
            writer.write(b"\x05\x00\x00" + encode_address(bound[0], bound[1]))
            await writer.drain()

            async def uplink():
                while True:
                    await bridge.write_message(await outgoing.get())

            async def downlink():
                while True:
                    message = await bridge.read_message()
                    if message is None:
                        return
                    if client_addr[0]:
                        self.bytes_down += len(message)
                        transport.sendto(b"\x00\x00\x00" + message, client_addr[0])

            async def control():
                while await reader.read(1024):
                    pass

            tasks = [asyncio.ensure_future(t()) for t in (uplink, downlink, control)]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, BridgeError, asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if transport:
                transport.close()
            bridge.close()

    async def _socks_entry(self, reader, writer):
        task = asyncio.current_task()
        self._tasks.add(task)
        try:
            await self._handle_socks(reader, writer)
        finally:
            self._tasks.discard(task)

    async def start_async(self):
        explicit = self.egress_route is not None or self._service_routing is not None
        if explicit and await self._get_session() is None:
            raise BridgeError("Named egress requires an acknowledged multiplexed session")
        try:
            self._socks_server = await asyncio.start_server(self._socks_entry, self.listen_host, self.listen_port)
        except BaseException:
            if explicit and self._mux is not None:
                self._mux.close()
            raise
        self.listen_port = self._socks_server.sockets[0].getsockname()[1]
        # Open the shared bridge connection now, before the TUN comes up and before the first app
        # request: apps then never wait for the bridge handshake.
        if not explicit:
            self._mux_tasks.append(asyncio.ensure_future(self._warm_up()))
        return self.listen_port

    async def _warm_up(self):
        try:
            await self._get_session()
        except (BridgeError, OSError):
            pass

    def wait_ready(self, timeout=8.0):
        """Wait (from another thread) until the shared bridge connection is open; True when it is."""
        loop = self._loop
        if loop is None or not self.use_mux:
            return False
        future = asyncio.run_coroutine_threadsafe(self._ready_check(), loop)
        try:
            return future.result(timeout)
        except Exception:
            future.cancel()
            return False

    async def _ready_check(self):
        try:
            return await self._get_session() is not None
        except BridgeError:
            return False

    async def stop_async(self):
        if self._socks_server:
            self._socks_server.close()
        # Python 3.12 Server.wait_closed waits for active client transports.
        # Close MUX and cancel accepted handler tasks before awaiting it.
        if self._mux is not None:
            self._mux.close()
        for task in self._mux_tasks:
            task.cancel()
        await asyncio.gather(*self._mux_tasks, return_exceptions=True)
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._socks_server:
            await self._socks_server.wait_closed()
        if self._mux is not None:
            await _finish_ws_close(self._mux.ws)

    # ---------------------------------------------------------- background thread (GUI)
    def start(self):
        """Start the local SOCKS5 listener in a background thread; returns the local port."""
        if self._thread:
            raise RuntimeError("bridge client already started")
        ready = threading.Event()
        result = {}

        def run():
            loop = asyncio.new_event_loop()
            self._loop = loop
            asyncio.set_event_loop(loop)
            try:
                result["port"] = loop.run_until_complete(self.start_async())
            except Exception as error:
                result["error"] = error
                ready.set()
                loop.close()
                return
            ready.set()
            try:
                loop.run_forever()
            finally:
                loop.run_until_complete(self.stop_async())
                loop.close()

        self._thread = threading.Thread(target=run, name="tapik-bridge-client", daemon=True)
        self._thread.start()
        ready.wait()
        if "error" in result:
            self._thread = None
            raise BridgeError(f"cannot open local SOCKS5 port {self.listen_host}:{self.listen_port}: {result['error']}")
        return result["port"]

    def stop(self):
        loop, thread = self._loop, self._thread
        if loop and thread and thread.is_alive():
            loop.call_soon_threadsafe(loop.stop)
            thread.join(timeout=5)
        self._thread = None
        self._loop = None


# Paths a Windows update may never touch: user data, credentials, external runtimes.
PROTECTED_PREFIXES = ("profiles.json", "settings.json", "bridge_known_hosts.json", "bridge_server.json",
                      "network_recovery.json", "proxy_recovery.json", "antileak_recovery.json",
                      "bridge_data/", "bin/", "tor_data/", ".git/")


def apply_windows_update(zip_path, app_dir):
    """Extract a published Windows client zip over the application folder; returns the files written."""
    from .update_paths import archive_path
    written = []
    app_dir = os.path.abspath(app_dir)
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            name = archive_path(info.filename,
                                protected_names=[n for n in PROTECTED_PREFIXES if not n.endswith('/')],
                                protected_dirs=[n for n in PROTECTED_PREFIXES if n.endswith('/')])
            if info.is_dir() or name is None or not name.lower().endswith((".py", ".bat", ".ps1", ".txt", ".md", ".json", ".ico", ".png", "license")):
                continue
            target = os.path.abspath(os.path.join(app_dir, *name.split("/")))
            if not target.startswith(app_dir + os.sep):
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target + ".new", "wb") as dst:
                dst.write(src.read())
            os.replace(target + ".new", target)
            written.append(name)
    return written


def main(argv=None):
    parser = argparse.ArgumentParser(description="TapikVPN bridge client (local SOCKS5 -> bridge server)")
    parser.add_argument("--server", required=True, help="bridge server IP or domain")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", help="or env TAPIK_BRIDGE_PASSWORD")
    parser.add_argument("--domain", default="", help="TLS SNI / Host with a CA-signed certificate (CDN, Let's Encrypt)")
    parser.add_argument("--sni", default="", help="name sent in the TLS handshake (self-signed server, still pinned)")
    parser.add_argument("--path", default="/")
    parser.add_argument("--no-tls", action="store_true", help="server config has \"tls\": false")
    parser.add_argument("--tls-fragment", default="", help="experimental: split the ClientHello (split_2b, "
                        "split_5b, split_midsni, rec_split_2, rec_split_5), as suggested by the doctor")
    parser.add_argument("--smart-dns", choices=["inherit", "on", "off"], default="inherit",
                        help="per-session Smart DNS choice, only if the bridge administrator permits it")
    parser.add_argument("--egress-route", default=None,
                        help="operator-approved named egress (TLS/MUX; numeric TCP, optional approved Tor domains)")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=DEFAULT_LOCAL_PORT)
    parser.add_argument("--known-hosts", default=KNOWN_HOSTS_FILE)
    parser.add_argument("--chrome-account-status", action="store_true",
                        help="Linux: expose read-only account snapshot to a manually registered Chrome native host (requires --domain, localhost)")
    parser.add_argument("--chrome-service-policy", choices=["edit","apply"],
                        help="Linux Chrome companion: explicitly stage account choices, or reconnect with staged policy (no fallback)")
    args = parser.parse_args(argv)
    if args.chrome_service_policy:
        args.chrome_account_status = True
        if args.egress_route is not None or args.smart_dns != "inherit":
            parser.error("--chrome-service-policy cannot be combined with a named egress or Smart DNS override")
    if args.chrome_account_status and (not sys.platform.startswith("linux") or args.no_tls or not args.domain
            or args.listen_host != "127.0.0.1" or not 1024 <= args.listen_port <= 65535):
        parser.error("--chrome-account-status requires Linux, CA-verified --domain and an IPv4 loopback port >= 1024")

    password = args.password or os.environ.get("TAPIK_BRIDGE_PASSWORD")
    if not password:
        import getpass
        password = getpass.getpass("Bridge password: ")

    client = BridgeClient(args.server, args.port, args.user, password, use_tls=not args.no_tls,
                          domain=args.domain, sni=args.sni, path=args.path, listen_host=args.listen_host,
                          listen_port=args.listen_port, known_hosts_path=args.known_hosts,
                          tls_fragment=args.tls_fragment, smart_dns_mode=args.smart_dns,
                          egress_route=args.egress_route)

    async def runner():
        if args.chrome_service_policy:
            from .chrome_service_policy import read_for_reconnect, blocked_editor_policy
            # Initial discovery opens no listener. Both subsequent PING and MUX
            # must acknowledge precisely this policy before accepting traffic.
            choose = read_for_reconnect if args.chrome_service_policy == "apply" else blocked_editor_policy
            client._service_routing = await choose(client)
        await client.ping()
        print(f"[Bridge] Logged in to {args.server}:{args.port} ({client.describe_account()})")
        port = await client.start_async()
        print(f"[Bridge] Local SOCKS5 proxy on {args.listen_host}:{port} (Ctrl+C to stop)")
        account_server = editor_server = None
        try:
            if args.chrome_account_status:
                from .chrome_account_status import start_status
                account_server = await start_status(client)
            if args.chrome_service_policy:
                from .chrome_service_policy import start_editor
                editor_server = await start_editor(client)
            await asyncio.Event().wait()
        finally:
            if editor_server is not None:
                editor_server.close(); await editor_server.wait_closed()
            if account_server is not None:
                account_server.close()
                await account_server.wait_closed()
            await client.stop_async()

    try:
        asyncio.run(runner())
    except (BridgeError, OSError, ValueError, TimeoutError) as error:
        print(f"[Bridge] ERROR: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
