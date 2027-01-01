"""TapikVPN Linux client: Tapik Bridge -> local SOCKS5 -> sing-box TUN, with a fail-closed kill switch.

    sudo tapik-linux init                 # writes /etc/tapikvpn/profile.json (0600)
    sudo tapik-linux connect              # foreground (systemd runs this)
    sudo tapik-linux status | leaktest | disconnect

Zero-leak design (see docs/linux-client.md for what is and is not guaranteed):
  * nftables lock goes up BEFORE the tunnel and stays up if the tunnel dies (only `disconnect` lifts it);
  * the system resolver is pointed at the tunnel, plain DNS (53/853) outside the tunnel is dropped;
  * selected names (AI by default) get FakeIP answers and are resolved by the bridge, never locally;
  * IPv6 is refused unless the bridge has IPv6, QUIC is refused, nothing falls back to DIRECT.
"""

import argparse
import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass
import time

from . import linux_network as ln
from . import netclean
from .binaries import ensure_singbox
from .client import BridgeClient, human_bytes
from .protocol import BridgeError, fingerprint
from .routing import DEFAULT_SERVICES, SERVICE_GROUPS

CLIENT_VERSION = "1.0.2"
CONFIG_DIR = os.environ.get("TAPIK_CONFIG_DIR", "/etc/tapikvpn")
STATE_DIR = os.environ.get("TAPIK_STATE_DIR", "/var/lib/tapikvpn")
PROFILE_PATH = os.path.join(CONFIG_DIR, "profile.json")
STATE_PATH = os.path.join(STATE_DIR, "state.json")
APP_DIR = os.environ.get("TAPIK_APP_DIR", "/opt/tapikvpn")
LOCAL_PORT = 10808

PROFILE_TEMPLATE = {
    "server": "", "port": 8443, "username": "", "password": "",
    "tls": True, "domain": "", "sni": "", "path": "/",
    "mode": "services", "services": ["ai"], "custom": [],
    "allow_lan": False, "block_quic": True, "singbox": "", "direct_dns": "system", "tls_fragment": "",
    "iran_direct": False, "smart_dns_mode": "inherit", "egress_route": None, "service_routing": None, "service_udp":False,
}


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def smart_dns_mode(prof):
    choice = prof.get("smart_dns_mode", "inherit")
    if not isinstance(choice, str) or choice not in ("inherit", "on", "off"):
        raise SystemExit("smart_dns_mode must be inherit, on or off")
    if choice != "inherit" and prof.get("tls") is not True:
        raise SystemExit("Explicit Smart DNS selection requires Tapik TLS and MUX")
    return choice


def named_route(prof):
    """An explicit route never degrades to default, including invalid profile values."""
    from .egress_policy import _name
    route = prof.get("egress_route")
    if route is not None:
        try:
            _name(route)
        except ValueError:
            raise SystemExit("Invalid named Bridge route") from None
        if prof.get("tls") is not True or smart_dns_mode(prof) != "inherit":
            raise SystemExit("Named routes require TLS/MUX and cannot be combined with Smart DNS overrides")
    return route


@dataclass(frozen=True)
class LinuxAccount:
    balance: str
    state: str
    choices: tuple
    service_catalog: object


def service_policy(prof):
    value = prof.get("service_routing")
    udp=prof.get("service_udp",False)
    if type(udp) is not bool or (udp and value is None):
        raise SystemExit("Named service UDP requires an explicit service policy.")
    if value is None:
        return None
    if prof.get("tls") is not True or smart_dns_mode(prof) != "inherit" or named_route(prof) is not None:
        raise SystemExit("Per-service routing requires TLS/MUX, without a single-route or Smart DNS override.")
    from .client_service_routing import normalize_policy
    try:
        policy=normalize_policy(value)
        if udp and "direct" not in (*policy["groups"].values(),policy["default"]):
            raise ValueError("Named direct UDP requires a direct route")
        return policy
    except ValueError:
        raise SystemExit("Invalid per-service policy; choose authorized routes and an explicit default.") from None


def discover_account(prof):
    """Read account grants with authenticated PING only. Do not open a MUX or alter network state."""
    from .client_route_catalog import account
    if prof.get("tls") is not True:
        raise BridgeError("Account discovery requires TLS")
    # A restricted user must still be able to discover routes with no default grant,
    # or after the previously saved route has been revoked.
    discovery = dict(prof, egress_route=None, smart_dns_mode="inherit", service_routing=None,service_udp=False)
    ips = held_session(prof["server"]).get("bridge_ips") or resolve_bridge_ips(prof["server"])
    client = _trusted_account_client(discovery, ips)
    async def refresh():
        try:
            info = await client.ping()
            card = account(info)
            return LinuxAccount(card.balance, card.state, card.choices, card.service_routing)
        finally:
            await client.stop_async()
    return asyncio.run(refresh())


def _trusted_account_client(prof, ips):
    # Use the existing installation identity, not a fresh temporary ID on every
    # refresh (that would consume an account's device slots). A user without
    # access to the service ID gets one persistent, private desktop identity.
    try:
        with open(os.path.join(STATE_DIR, "device_id"), encoding="ascii") as f:
            device = f.read(65).strip()
        if not 8 <= len(device) <= 64:
            raise ValueError
    except (OSError, ValueError):
        import secrets
        from pathlib import Path
        directory = Path.home() / ".local" / "state" / "tapikvpn"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = directory.lstat()
        import stat
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
            raise BridgeError("The private desktop state directory is not secure")
        path = directory / "device_id"
        try:
            fd = os.open(path, os.O_EXCL | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "r", encoding="ascii") as f:
                dst = os.fstat(f.fileno())
                if not stat.S_ISREG(dst.st_mode) or dst.st_uid != os.geteuid() or dst.st_mode & 0o077:
                    raise BridgeError("Desktop device ID permissions are invalid")
                device = f.read(64).strip()
                if len(device) != 32 or any(c not in "0123456789abcdef" for c in device):
                    raise BridgeError("Desktop device ID is invalid")
        else:
            device = secrets.token_hex(16)
            with os.fdopen(fd, "w", encoding="ascii") as f:
                f.write(device)
    client = _bridge_client(prof, ips, device_id=device)
    if not client.domain:
        # A read-only account refresh must not implicitly trust a new self-signed Bridge.
        # A service pin or a CA-verified certificate domain is required before sending credentials.
        try:
            with open(client.known_hosts_path, encoding="utf-8") as source:
                pinned = json.load(source)
            if not isinstance(pinned, dict) or not isinstance(pinned.get(client._host_key), str):
                raise ValueError
            expected = pinned[client._host_key]
            def verify(der):
                if fingerprint(der) != expected:
                    raise BridgeError("Bridge certificate does not match the saved pin")
            client._check_fingerprint = verify
        except (OSError, ValueError):
            raise BridgeError("Verify the Bridge certificate first, or use its trusted TLS certificate domain") from None

    return client


def open_named_proxy(prof):
    """Explicit app proxy only; never start TUN, alter DNS or interfere with service rules."""
    if not named_route(prof) and service_policy(prof) is None:
        raise BridgeError("Choose and save an authorized named Bridge route first")
    if ln.load_state(STATE_PATH):
        raise BridgeError("A managed session or lock exists. Do not change it from the proxy UI")
    ips = resolve_bridge_ips(prof["server"])
    client = _trusted_account_client(prof, ips)
    try:
        client.test()  # includes TLS, account, exact route and acknowledgement checks
        update = client.available_update()
        if update and update[1]:
            raise BridgeError("The Bridge requires a client update")
        client.start()  # exact route must also be acknowledged on MUX before loopback bind
    except BaseException:
        client.stop()
        raise
    return client


def load_profile(path=PROFILE_PATH):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as error:
        raise SystemExit(f"cannot read profile {path}: {error}. Run `tapik-linux init`.")
    except ValueError as error:
        raise SystemExit(f"profile {path} is not valid JSON: {error}")
    # Adopt the Linux profile checks from Behno-VPN 8697f6d (MIT); align with our GUI.
    if not isinstance(data, dict):
        raise SystemExit("profile must be a JSON object")
    prof = dict(PROFILE_TEMPLATE, **data)
    if type(prof["port"]) is not int or not 1 <= prof["port"] <= 65535:
        raise SystemExit("port must be an integer between 1 and 65535")
    prof["password"] = os.environ.get("TAPIK_BRIDGE_PASSWORD") or prof["password"]
    if not prof["server"] or not prof["username"] or not prof["password"]:
        raise SystemExit("profile needs server, username and password (or env TAPIK_BRIDGE_PASSWORD)")
    smart_dns_mode(prof)
    named_route(prof)
    service_policy(prof)
    if prof["mode"] not in ln.MODES:
        raise SystemExit(f"mode must be one of {ln.MODES}")
    unknown = [s for s in prof["services"] if s not in SERVICE_GROUPS]
    if unknown:
        raise SystemExit(f"unknown services {unknown}; choose from {sorted(SERVICE_GROUPS)}")
    return prof


def resolve_bridge_ips(server, doh=None):
    """Bridge addresses. A sinkhole/private answer from the system resolver (DNS poisoning) is replaced
    by bare-IP DoH; `doh(name) -> [ip]` is injectable for tests."""
    from .dohresolve import bogus
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(server, None, proto=socket.IPPROTO_TCP)})
    except OSError as error:
        ips, failure = [], error
    else:
        failure = None
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in server else socket.AF_INET, server)
        return ips                                           # an IP address: nothing to poison
    except OSError:
        pass
    if ips and not any(bogus(ip) for ip in ips):
        return ips
    if doh is None:
        from .wgprep import doh_resolver
        doh = doh_resolver()
    try:
        good = [ip for ip in doh(server) if not bogus(ip)]
    except Exception as error:
        good, failure = [], failure or error
    if good:
        if ips:
            log(f"[DNS] The system resolver gave {', '.join(ips)} for {server} (poisoned); using DoH: {', '.join(good)}")
        return sorted(set(good))
    raise SystemExit(f"cannot resolve bridge {server}: {failure or 'only poisoned answers'}")


def held_session(server):
    """State of a failed session whose kill switch is still up, for the same bridge; else {}.

    While locked, DNS outside the tunnel is dropped and the resolver may still point at the dead tunnel, so a
    reconnect takes the bridge address and the normal DNS servers from here instead of opening the lock."""
    state = ln.load_state(STATE_PATH)
    return state if state.get("server") == server and state.get("bridge_ips") and ln.nft_present() else {}


def domestic_list(prof, refresh=True):
    """The opt-in Iran-direct list when the profile turns it on (full mode only), else None."""
    if not prof.get("iran_direct") or prof["mode"] != "full":
        return None
    from . import regions
    data = regions.load(os.path.join(STATE_DIR, "regions"), refresh=refresh, log=log)
    log(f"[Iran direct] On: domestic sites go direct, everything else through the tunnel ({regions.summary(data)}). "
        "Your ISP sees and may log the domestic traffic.")
    return data


def plan(prof, socks_port, bridge_ips, bridge_ipv6, direct_dns=None, domestic=None):
    """(sing-box config, final nft ruleset, lock ruleset) for a profile. No system change."""
    services = prof["services"]
    config = ln.build_singbox_config(
        socks_port, bridge_ips, prof["mode"], services, prof["custom"], ipv6_ok=bridge_ipv6,
        direct_dns=direct_dns, block_quic=prof["block_quic"],
        direct_doh="1.1.1.1" if str(prof.get("direct_dns", "system")).lower() == "doh" else None,
        domestic=domestic)
    kw = dict(bridge_ips=bridge_ips, bridge_port=prof["port"], allow_lan=prof["allow_lan"],
              services=services, custom=prof["custom"])
    final = ln.build_nft_ruleset(mode=prof["mode"], domestic=bool(domestic), **kw)
    lock = ln.build_nft_ruleset(mode=prof["mode"], lock=True, **kw)
    return config, final, lock


def require_root():
    if os.geteuid() != 0:
        raise SystemExit("tapik-linux needs root (nftables, TUN, DNS): run it with sudo")


def wait_for_interface(name, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(f"/sys/class/net/{name}"):
            return True
        time.sleep(0.2)
    return False


def pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        with open(f"/proc/{int(pid)}/stat", "r", encoding="ascii", errors="replace") as f:
            return f.read().rsplit(")", 1)[-1].split()[0] not in ("Z", "X")   # a zombie is not running
    except FileNotFoundError:
        return True        # no /proc: trust the signal check above
    except (OSError, ValueError, TypeError, IndexError):
        return False


def cleanup(state_path=STATE_PATH, state_dir=STATE_DIR, keep_lock=False):
    """Undo everything this client changed (also after a crash)."""
    state = ln.load_state(state_path)
    for key in ("singbox_pid",):
        pid = state.get(key)
        if pid and pid_alive(pid):
            try:
                os.kill(int(pid), signal.SIGTERM)
                for _ in range(30):
                    if not pid_alive(pid):
                        break
                    time.sleep(0.1)
                else:
                    os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass
    if not keep_lock:
        try:
            ln.DnsGuard(state_dir).restore()
        except (ln.NetworkError, OSError) as error:
            log(f"[DNS] restore failed: {error}")
        try:
            ln.nft_remove()
        except ln.NetworkError:
            pass
        try:
            os.unlink(state_path)
        except OSError:
            pass


def _bridge_client(prof, bridge_ips, *, device_id=None):
    return BridgeClient(
        prof["server"], int(prof["port"]), prof["username"], prof["password"], use_tls=prof["tls"], domain=prof["domain"],
        sni=prof["sni"], path=prof["path"], connect_host=bridge_ips[0], listen_port=LOCAL_PORT,
        known_hosts_path=os.path.join(STATE_DIR, "bridge_known_hosts.json"), log=log,
        client_platform="linux", client_version=CLIENT_VERSION,
        device_id=ln_device_id() if device_id is None else device_id, device_name=socket.gethostname()[:60], block_quic=prof["block_quic"],
        tls_fragment=prof.get("tls_fragment", ""), smart_dns_mode=smart_dns_mode(prof), egress_route=named_route(prof), service_routing=service_policy(prof),service_udp=prof.get("service_udp",False))


def preflight_smart_dns(prof, bridge_ips=None):
    """For explicit choice, require authenticated TLS/MUX before changing network state.

    A disposable client performs the same ping and MUX acknowledgement as the
    eventual tunnel; no local listener, TUN or firewall/DNS changes occur.
    Reconnecting later performs negotiation again through BridgeClient.
    """
    choice = smart_dns_mode(prof)
    if choice == "inherit" and named_route(prof) is None:
        return bridge_ips
    if bridge_ips is None:
        held = held_session(prof["server"])
        bridge_ips = held.get("bridge_ips") or resolve_bridge_ips(prof["server"])
    probe = _bridge_client(prof, bridge_ips)

    async def verify():
        try:
            await probe.ping()
            update = probe.available_update()
            if update and update[1]:
                raise BridgeError(f"Bridge requires client update to {update[0]}; connection refused")
            if await probe._get_session() is None:
                raise BridgeError("Explicit route selection requires an acknowledged Tapik MUX session")
        finally:
            await probe.stop_async()

    asyncio.run(verify())
    log("[Bridge] Route selection acknowledged by the Bridge (TLS/MUX).")
    return bridge_ips


def connect(prof, singbox=None, *, preflight_ips=None):
    if named_route(prof) is not None or service_policy(prof) is not None:
        raise BridgeError("Named and per-service routes are TCP app proxies only. Use tapik-linux proxy; no TUN changes made.")
    choice = smart_dns_mode(prof)
    server, port = prof["server"], int(prof["port"])
    held = held_session(server)
    if held:
        log("[Lock] The kill switch of the failed session stays up while reconnecting.")
    bridge_ips = preflight_ips or held.get("bridge_ips") or resolve_bridge_ips(server)
    if choice != "inherit" and preflight_ips is None:
        preflight_smart_dns(prof, bridge_ips)
    client = _bridge_client(prof, bridge_ips)
    singbox = singbox or prof["singbox"] or ensure_singbox(APP_DIR)
    if not singbox:
        raise SystemExit("sing-box not found; install sing-box 1.12.x or put it in " + os.path.join(APP_DIR, "bin"))
    direct_dns = ln.physical_dns_servers() or held.get("direct_dns")   # read BEFORE the resolver is changed
    direct_ip = held.get("direct_ip") if held else direct_public_ip()
    log(f"[Bridge] Logging in to {server}:{port} as {prof['username']} ...")
    try:
        client.test()
        log(f"[Bridge] Account: {client.describe_account()}")
        update = client.available_update()
        if update and update[1]:
            raise SystemExit(f"Bridge requires client update to {update[0]}; connection refused")
        bridge_ipv6 = bool(client.server_has_ipv6)
        config, final, lock = plan(prof, LOCAL_PORT, bridge_ips, bridge_ipv6, direct_dns or None,
                                   domestic_list(prof))
        require_root()
        os.makedirs(STATE_DIR, exist_ok=True)
        cfg_fd, cfg_path = tempfile.mkstemp(prefix="tapik-singbox-", suffix=".json", dir=STATE_DIR, text=True)
        with os.fdopen(cfg_fd, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        check = subprocess.run([singbox, "check", "-c", cfg_path], capture_output=True, text=True)
        if check.returncode != 0:
            raise SystemExit("sing-box rejected the generated config: " + (check.stderr or check.stdout).strip())
        ln.nft_check(final)
        state = {"server": server, "mode": prof["mode"], "bridge_ips": bridge_ips, "bridge_port": port,
                 "allow_lan": bool(prof["allow_lan"]), "config": cfg_path, "services": prof["services"],
                 "direct_dns": direct_dns, "direct_ip": direct_ip, "smart_dns_mode": choice, "egress_route": named_route(prof)}
        ln.save_state(STATE_PATH, state)                # before the lock: a failure from here on needs it
        # 1) lock first: nothing leaves outside the bridge while the tunnel is coming up
        ln.nft_apply(lock)
        log("[Lock] Kill switch is up (everything except the bridge is blocked until the tunnel is ready).")
        try:
            client.start()
        except BridgeError:
            client.listen_port = 0
            client.start()
        if not client.wait_ready(timeout=client.connect_timeout + 2):
            raise SystemExit("Bridge did not answer; staying locked. Run `tapik-linux disconnect` to lift the lock.")
        proc = subprocess.Popen([singbox, "run", "-c", cfg_path], stdout=sys.stdout, stderr=sys.stderr)
        ln.save_state(STATE_PATH, dict(state, singbox_pid=proc.pid, pid=os.getpid(), started=time.time()))
        if not wait_for_interface(ln.TUN_NAME) or proc.poll() is not None:
            raise SystemExit("sing-box did not create the tunnel; staying locked (see the log above)")
        method = ln.DnsGuard(STATE_DIR).apply()
        log(f"[DNS] System resolver now uses the tunnel ({method}); plain DNS outside it is dropped.")
        ln.nft_apply(final)
        log(f"[Lock] Active policy: {prof['mode']}"
            + (f" ({ln.group_titles(prof['services'])}" + (f" + {len(prof['custom'])} custom" if prof['custom'] else "") + ")"
               if prof["mode"] == "services" else " (all traffic)"))
        if not bridge_ipv6:
            log("[IPv6] The bridge has no IPv6: IPv6 is refused locally (apps fall back to IPv4).")
        return client, proc, final, lock
    except BaseException:
        try:
            client.stop()
        except Exception:
            pass
        raise


def direct_public_ip():
    """Address the internet sees without the tunnel (best effort, 4 s); used by the leak test."""
    try:
        import urllib.request
        with urllib.request.urlopen("https://api.ipify.org", timeout=4) as r:
            return r.read().decode("ascii", "replace").strip()[:64]
    except Exception:
        return ""


def ln_device_id():
    path = os.path.join(STATE_DIR, "device_id")
    from .client import load_device_id
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
    except OSError:
        pass
    return load_device_id(path)


def _safe_run(cmd):
    try:
        return ln.run(cmd)
    except ln.NetworkError as error:
        return subprocess.CompletedProcess(cmd, 127, "", str(error))


CLEAN_BACKUP = os.path.join(STATE_DIR, "clean_backup.json")


def clean(include_foreign=False, dry_run=False, before_connect=False):
    """Find leftovers of earlier sessions (stale rules/routes/interfaces); remove Tapik's own, report the rest."""
    found = netclean.collect_linux(_safe_run, ln.load_state(STATE_PATH), pid_alive)
    if before_connect:
        # A fail-closed lock stays until connect() replaces it atomically: never open it here.
        found = [f for f in found if f["id"] != "tapik_nft"]
    done, _ = netclean.apply(found, _safe_run, include_foreign, dry_run, CLEAN_BACKUP, log)
    for line in netclean.report(found, done, dry_run=dry_run):
        if not (before_connect and line.startswith("[Clean] Items made")):
            log(line)
    if before_connect and any(not f["ours"] for f in found):
        log("[Clean] Leftovers of other programs may break the tunnel: `tapik-linux clean --all` "
            "(`tapik-linux clean --undo` puts them back).")
    return found, done


def run_connected(prof, singbox=None):
    if named_route(prof) is not None or service_policy(prof) is not None:
        log("Named and per-service routes are TCP app proxies only. Use tapik-linux proxy; no TUN changes made.")
        return 2
    choice = smart_dns_mode(prof)
    require_root()
    state = ln.load_state(STATE_PATH)
    if state and pid_alive(state.get("pid")) and state.get("pid") != os.getpid():
        raise SystemExit("already connected (pid %s); use `tapik-linux disconnect`" % state["pid"])
    preflight_ips = None
    if choice != "inherit":
        try:
            preflight_ips = preflight_smart_dns(prof)
        except (BridgeError, SystemExit, OSError, ValueError) as error:
            log(f"[ERROR] Route selection preflight failed: {error}")
            # Never clean, open or replace an existing fail-closed lock on a
            # denied or unsupported explicit Smart DNS request.
            return 2
    try:
        clean(before_connect=True)
    except (OSError, ValueError) as error:
        log(f"[Clean] skipped: {error}")
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    client = proc = None
    failed = False
    try:
        client, proc, final, lock = connect(prof, singbox, preflight_ips=preflight_ips)
        log("[Connected] Tunnel is up. Run `tapik-linux leaktest` to verify.")
        while not stop["flag"]:
            if proc.poll() is not None:
                # Fail closed: sing-box died, so selected traffic would otherwise go direct.
                ln.nft_apply(lock)
                log(f"[ALERT] sing-box exited ({proc.returncode}). Everything except the bridge is blocked; "
                    "reconnect or run `tapik-linux disconnect`.")
                failed = True
                break
            time.sleep(0.5)
    except SystemExit as error:
        log(f"[ERROR] {error}")
        failed = True
    except (BridgeError, ln.NetworkError) as error:
        log(f"[ERROR] {error}")
        log("[Doctor] To find the cause: `tapik-linux disconnect`, then `tapik-linux doctor`.")
        failed = True
    finally:
        if client:
            log(f"[Traffic] up {human_bytes(client.bytes_up)}, down {human_bytes(client.bytes_down)}")
            client.stop()
        # A failed session keeps the lock and the tunnel resolver (fail-closed); a clean stop restores everything.
        cleanup(keep_lock=failed)
    return 2 if failed else 0


def service_stopped(result):
    """systemd's ExecStopPost, which runs after every end of the service, crashes included.

    An asked-for stop (also one that had to be forced: "timeout") restores the network. After a failure the full
    lock is applied, because the client may have died without doing it, and stays until the service reconnects."""
    if result in ("", "success", "timeout"):
        cleanup()
        return 0
    state = ln.load_state(STATE_PATH)
    if state.get("bridge_ips") and ln.nft_present():
        ln.nft_apply(ln.build_nft_ruleset(state["bridge_ips"], state["bridge_port"], lock=True,
                                          allow_lan=state.get("allow_lan", False)))
        log(f"[Lock] The client failed ({result}): everything except the bridge stays blocked until it reconnects. "
            "To open the internet: systemctl stop tapik-linux, then tapik-linux disconnect.")
    return 0


# --------------------------------------------------------------------------- leak test

def _result(ok, name, detail=""):
    log(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail else ""))
    return ok


def _in_fakeip(addr):
    import ipaddress
    ip = ipaddress.ip_address(addr)
    return ip in ipaddress.ip_network(ln.FAKEIP_V4) or ip in ipaddress.ip_network(ln.FAKEIP_V6)


def _dns_query_raw(name, server, qtype=1, timeout=3.0):
    """One UDP DNS query sent straight to `server`; list of A answers, None on timeout."""
    import random
    import struct
    qid = random.randint(0, 65535)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    packet = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(packet, (server, 53))
        data, _ = s.recvfrom(2048)
    except OSError:
        return None
    finally:
        s.close()
    answers = []
    i = 12 + len(q) + 4
    for _ in range(struct.unpack(">H", data[6:8])[0]):
        while i < len(data) and data[i] != 0 and not data[i] & 0xC0:
            i += data[i] + 1
        i += 2 if data[i] & 0xC0 else 1
        rtype, _c, _t, rdlen = struct.unpack(">HHIH", data[i:i + 10])
        i += 10
        if rtype == 1 and rdlen == 4:
            answers.append(socket.inet_ntoa(data[i:i + 4]))
        i += rdlen
    return answers


def leaktest(prof):
    state = ln.load_state(STATE_PATH)
    ok = []
    ok.append(_result(bool(state) and pid_alive(state.get("pid")), "client process running"))
    ok.append(_result(bool(state) and pid_alive(state.get("singbox_pid")), "sing-box running"))
    ok.append(_result(os.path.exists(f"/sys/class/net/{ln.TUN_NAME}"), f"tunnel interface {ln.TUN_NAME} exists"))
    ok.append(_result(ln.nft_present(), f"kill switch table inet {ln.NFT_TABLE} installed"))
    ok.append(_result(ln.DnsGuard.points_to_tunnel(), "system resolver points at the tunnel"))
    ai = "claude.ai"
    try:
        addrs = {i[4][0] for i in socket.getaddrinfo(ai, 443)}
        ok.append(_result(bool(addrs) and all(_in_fakeip(a) for a in addrs), f"{ai} resolves to FakeIP (bridge resolves it)", ", ".join(sorted(addrs))))
    except OSError as error:
        ok.append(_result(False, f"{ai} resolves", str(error)))
    for resolver in ("8.8.8.8", "1.1.1.1"):
        answers = _dns_query_raw(ai, resolver)
        ok.append(_result(answers is not None and answers != [] and all(_in_fakeip(a) for a in answers),
                          f"app sending its own DNS to {resolver} is answered by the tunnel", str(answers)))
    if prof["mode"] == "services":
        other = _dns_query_raw("example.com", "9.9.9.9")
        ok.append(_result(other is None or not any(_in_fakeip(a) for a in other),
                          "non-selected names are not routed through the bridge (services mode)", str(other)))
    v6 = False
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.settimeout(4)
        try:
            s.connect(("2606:4700:4700::1111", 443))
            v6 = True
        except OSError:
            pass
        finally:
            s.close()
    except OSError:
        pass   # no IPv6 stack at all
    bridge_v6 = any(":" in ip for ip in state.get("bridge_ips", []))
    ok.append(_result(not v6 or bridge_v6, "IPv6 does not reach the internet outside the bridge"))
    try:
        import urllib.request
        with urllib.request.urlopen("https://ipwho.is/", timeout=10) as r:
            info = json.load(r)
        exit_ip = info.get("ip", "")
        ok.append(_result(exit_ip not in ("", None) and exit_ip != state.get("direct_ip"),
                          "exit address reported by ipwho.is (should be the bridge's)", f"{exit_ip} {info.get('country', '')}"))
    except Exception as error:
        ok.append(_result(False, "exit address check", str(error)))
    log("RESULT: " + ("all checks passed" if all(ok) else f"{ok.count(False)} check(s) FAILED"))
    log("Not covered here: ECH/DoH inside an app's own TLS, WebRTC in browsers (see docs/linux-client.md).")
    return 0 if all(ok) else 1


# --------------------------------------------------------------------------- doctor

def doctor(args):
    """Diagnostics; the Bridge comes from --bridge or else from the profile (no password needed).
    While connected the kill switch only lets the tunnel out, so probes measure the tunnel path."""
    from .diagnose.__main__ import main_with, parse_bridge
    bridge = parse_bridge(args.bridge, args.sni)
    if bridge is None:
        try:
            with open(args.profile, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("server"):
                bridge = (str(data["server"]), int(data.get("port") or 443),
                          args.sni or data.get("sni") or data.get("domain") or None)
        except (OSError, ValueError, TypeError):
            pass
    if ln.nft_present() and not args.json:
        log("Connected with the kill switch on: results describe the tunnel path, not the raw ISP path.")
    return main_with(args, bridge)


# --------------------------------------------------------------------------- CLI

def main(argv=None):
    p = argparse.ArgumentParser(prog="tapik-linux", description="TapikVPN Linux client (zero-leak)")
    p.add_argument("--profile", default=PROFILE_PATH)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="write a profile template")
    c = sub.add_parser("connect", help="connect in the foreground")
    c.add_argument("--mode", choices=ln.MODES)
    c.add_argument("--services", help="comma list: " + ",".join(SERVICE_GROUPS))
    c.add_argument("--singbox")
    c.add_argument("--smart-dns", choices=["inherit", "on", "off"], help="one-session Bridge Smart DNS selection; requires operator grant and TLS/MUX")
    proxy = sub.add_parser("proxy", help="start a named Bridge route as a loopback TCP SOCKS proxy only")
    proxy.add_argument("--egress-route", help="granted route ID; otherwise use saved profile selection")
    proxy.add_argument("--service-default", help="explicit default route ID or block (per-service app proxy)")
    proxy.add_argument("--service-udp", action="store_true", help="explicit opt-in for authorized named direct UDP; Block QUIC setting still applies")
    proxy.add_argument("--service-group", action="append", default=[], metavar="GROUP=ROUTE",
                       help="select route for an advertised service group (repeat for each group)")
    sub.add_parser("account", help="show authorized Bridge routes, balance and validity via TLS; no tunnel/privilege required")
    d = sub.add_parser("dry-run", help="print the generated config and ruleset, change nothing")
    d.add_argument("--print", action="store_true")
    sub.add_parser("disconnect", help="stop, lift the kill switch, restore DNS (also recovers after a crash)")
    sub.add_parser("service-stopped", help="used by the systemd service: restore the network, or keep the lock "
                                           "after a failure")
    sub.add_parser("status")
    sub.add_parser("leaktest")
    cl = sub.add_parser("clean", help="remove leftovers of earlier VPN sessions (stale rules, routes, interfaces)")
    cl.add_argument("--all", action="store_true", help="also remove leftovers of other programs (wg-quick, old VPNs)")
    cl.add_argument("--dry-run", action="store_true", help="only list what would be removed")
    cl.add_argument("--undo", action="store_true", help="put back what the last clean removed")
    doc = sub.add_parser("doctor", help="find why the connection fails (DNS, DPI, ports, QUIC, MTU, Bridge)")
    from .diagnose.__main__ import add_arguments as doctor_arguments
    doctor_arguments(doc)
    args = p.parse_args(argv)

    if args.cmd == "doctor":
        return doctor(args)

    if args.cmd == "init":
        # Relative one-file names have an empty dirname; resolve the parent first.
        os.makedirs(os.path.dirname(os.path.abspath(args.profile)), exist_ok=True)
        if os.path.exists(args.profile):
            raise SystemExit(f"{args.profile} exists; not overwritten")
        fd = os.open(args.profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(PROFILE_TEMPLATE, f, indent=2)
        print(f"wrote {args.profile} (0600); edit server, username, password")
        return 0
    if args.cmd == "disconnect":
        require_root()
        state = ln.load_state(STATE_PATH)
        pid = state.get("pid")
        if pid and pid_alive(pid) and pid != os.getpid():
            os.kill(int(pid), signal.SIGTERM)
            for _ in range(60):
                if not pid_alive(pid):
                    break
                time.sleep(0.2)
        cleanup()
        print("disconnected; kill switch removed, DNS restored")
        return 0
    if args.cmd == "service-stopped":
        require_root()
        return service_stopped(os.environ.get("SERVICE_RESULT", ""))
    if args.cmd == "clean":
        if not args.dry_run:
            require_root()
        if args.undo:
            print(f"restored {netclean.undo_last(_safe_run, CLEAN_BACKUP, log)} items")
            return 0
        state = ln.load_state(STATE_PATH)
        if state and pid_alive(state.get("pid")):
            log("A Tapik session is running: its own rules are kept.")
        found, _ = clean(args.all, args.dry_run)
        if not found:
            print("nothing to clean")
        return 0
    if args.cmd == "status":
        state = ln.load_state(STATE_PATH)
        up = bool(state) and pid_alive(state.get("pid"))
        print(json.dumps({"connected": up, "locked": ln.nft_present(), "mode": state.get("mode"),
                          "services": state.get("services"), "since": state.get("started"),
                          "smart_dns_mode": state.get("smart_dns_mode", "inherit"), "egress_route": state.get("egress_route")}))
        return 0 if up else 3
    prof = load_profile(args.profile)
    if args.cmd == "account":
        try:
            card = discover_account(prof)
        except (OSError, BridgeError, ValueError):
            print("Account refresh failed; check credentials, TLS trust and Bridge connectivity.", file=sys.stderr)
            return 2
        print(card.balance)
        print(card.state)
        for entry in card.choices:
            print(f"{entry.label} [{'selectable' if entry.enabled else 'unavailable'}]")
        if card.service_catalog is not None:
            print("Per-service route choices (local app proxy):")
            print("Named direct UDP capability:", "available for authorized opt-in" if card.service_catalog.udp_direct else "unavailable")
            from .linux_gui_control import service_policy_rows
            for group, label, routes in service_policy_rows(card.service_catalog):
                print(f"{group or 'default'} ({label}): {', '.join(routes)}")
        return 0
    if args.cmd == "proxy":
        if args.service_default is not None or args.service_group:
            try:
                if args.egress_route is not None or args.service_default is None:
                    raise ValueError
                from .client_service_routing import normalize_policy
                groups = {}
                for assignment in args.service_group:
                    group, route = assignment.split("=", 1)
                    if group in groups:
                        raise ValueError
                    groups[group] = route
                card = discover_account(prof)
                if card.service_catalog is None:
                    raise ValueError
                policy = normalize_policy({"version":1, "groups":groups, "default":args.service_default}, card.service_catalog)
                prof.update(service_routing=policy, egress_route=None, smart_dns_mode="inherit", service_udp=False)
            except (BridgeError, ValueError, OSError, SystemExit):
                print("Per-service selections refused. Refresh account and choose explicit authorized routes.",file=sys.stderr)
                return 2
        if args.egress_route is not None:
            prof["service_routing"] = None
            prof["service_udp"] = False
            prof["egress_route"] = args.egress_route
        if args.service_udp:
            try:
                card=discover_account(prof)
                if card.service_catalog is None or not card.service_catalog.udp_direct:
                    raise ValueError("Named direct UDP not advertised")
                prof["service_udp"]=True
                service_policy(prof)
            except (BridgeError,ValueError,OSError,SystemExit):
                print("Named direct UDP refused: requires fresh authorized service policy and capability.",file=sys.stderr)
                return 2
        try:
            client = open_named_proxy(prof)
        except (BridgeError, OSError, ValueError, SystemExit):
            print("Proxy refused. Check TLS trust, account grant, saved mode and active service.", file=sys.stderr)
            return 2
        try:
            scope="TCP + named direct UDP" if getattr(client,"negotiated_service_udp",False) else "TCP only"
            print(f"App proxy: SOCKS5 127.0.0.1:{client.listen_port} ({scope}; no system routing).", flush=True)
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            return 0
        finally:
            client.stop()
    if args.cmd == "leaktest":
        return leaktest(prof)
    if args.cmd == "dry-run":
        config, final, lock = plan(prof, LOCAL_PORT, resolve_bridge_ips(prof["server"]), False,
                                   ln.physical_dns_servers() or None, domestic_list(prof, refresh=False))
        print(json.dumps(config, indent=2) if args.print else "config ok")
        print(final if args.print else "ruleset ok")
        return 0
    if args.smart_dns is not None:
        prof["smart_dns_mode"] = args.smart_dns
    smart_dns_mode(prof)
    named_route(prof)
    if args.mode:
        prof["mode"] = args.mode
    if args.services:
        prof["services"] = [s.strip() for s in args.services.split(",") if s.strip()]
    return run_connected(prof, args.singbox)


if __name__ == "__main__":
    sys.exit(main())
