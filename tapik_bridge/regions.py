"""Optional "Iran direct" routing list: domestic destinations bypass the tunnel when the user turns it on.

The list is data, not code: `downloads/ir-routing.json` (built by tools/gen_ir_routes.py from RIPE NCC data and
regions/ir-domains.txt) is downloaded through the update mirrors, cached for 24 hours and checked before use;
`tapik_bridge/ir_routing_seed.json` (domains only) is used until a download succeeded. Off by default:
without the user's choice nothing here is used.
"""

import ipaddress
import json
import os
import re
import tempfile
import time

NAME = "ir-routing.json"
SEED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ir_routing_seed.json")
MAX_AGE = 24 * 3600
MAX_BYTES = 2 * 1024 * 1024
MAX_CIDRS = 20000
MAX_DOMAINS = 5000
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9-]{2,63}$")


class RegionError(ValueError):
    pass


def validate(data):
    """The list when it is well formed and safe to route by; raises RegionError otherwise."""
    if not isinstance(data, dict):
        raise RegionError("not an object")
    try:
        version = int(data.get("version", 0))
    except (TypeError, ValueError):
        raise RegionError("bad version")
    domains, cidrs = data.get("domains"), data.get("cidrs")
    if not isinstance(domains, list) or not isinstance(cidrs, list):
        raise RegionError("domains and cidrs must be lists")
    if len(domains) > MAX_DOMAINS or len(cidrs) > MAX_CIDRS:
        raise RegionError("list too large")
    clean_domains = []
    for d in domains:
        d = str(d).strip().lower().lstrip("*.").rstrip(".")
        if not _DOMAIN.match(d):
            raise RegionError(f"bad domain {d!r}")
        clean_domains.append(d)
    nets = []
    for c in cidrs:
        try:
            net = ipaddress.ip_network(str(c), strict=True)
        except ValueError:
            raise RegionError(f"bad CIDR {c!r}")
        if net.prefixlen < (8 if net.version == 4 else 16):
            raise RegionError(f"CIDR too wide {c}")
        if net.is_private or net.is_loopback or net.is_multicast or net.is_link_local or net.is_unspecified \
                or net.is_reserved:
            raise RegionError(f"private/reserved CIDR {c}")
        nets.append(net)
    return {"version": version, "updated": str(data.get("updated", "")), "domains": sorted(set(clean_domains)),
            "cidrs": [str(n) for n in nets]}


def parse(raw):
    if len(raw) > MAX_BYTES:
        raise RegionError("file too large")
    try:
        return validate(json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RegionError(f"not JSON: {error}")


def load_file(path):
    with open(path, "rb") as f:
        return parse(f.read(MAX_BYTES + 1))


def load(cache_dir, refresh=True, fetch=None, now=time.time, log=lambda m: None):
    """The list to route by: the cached download (refreshed when older than 24 h), else the bundled seed."""
    cache = os.path.join(cache_dir, NAME)
    cached = None
    try:
        cached = load_file(cache)
        age = now() - os.path.getmtime(cache)
    except (OSError, RegionError):
        age = None
    if refresh and (cached is None or age is None or age > MAX_AGE):
        try:
            raw = (fetch or download)()
            fresh = parse(raw)
            if cached is None or fresh["version"] >= cached["version"]:
                os.makedirs(cache_dir, exist_ok=True)
                fd, tmp = tempfile.mkstemp(dir=cache_dir, prefix=".ir-")
                with os.fdopen(fd, "wb") as f:
                    f.write(raw if isinstance(raw, bytes) else raw.encode())
                os.replace(tmp, cache)
                cached = fresh
            else:
                os.utime(cache)
        except Exception as error:      # offline, filtered, damaged: keep what we have
            log(f"[Iran direct] list not updated ({error}); using "
                + (f"version {cached['version']}" if cached else "the bundled list (domains only)"))
    return cached or load_file(SEED)


def download(timeout=20):
    """Raw bytes of downloads/ir-routing.json through the update mirrors (stall/resume logic of phase 9)."""
    from . import github_update as gu
    state = gu.load_state()
    last = None
    for base in gu.ordered_mirrors(None, state):
        try:
            response, _, _ = gu._request(base + NAME + f"?t={int(time.time())}", state=state,
                                         first_byte_timeout=min(timeout, gu.FIRST_BYTE_TIMEOUT))
            try:
                response._tapik_conn.sock.settimeout(timeout)
                return response.read(MAX_BYTES + 1)
            finally:
                gu._close(response)
        except Exception as error:
            last = error
    raise RegionError(f"no mirror answered: {last}")


def matches_domain(host, domains):
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def matches_ip(ip, cidrs):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(c) for c in cidrs)


def split(cidrs):
    return [c for c in cidrs if ":" not in c], [c for c in cidrs if ":" in c]


def summary(data):
    v4, v6 = split(data["cidrs"])
    return (f"version {data['version']}" + (f" ({data['updated']})" if data.get("updated") else "")
            + f": {len(data['domains'])} domains, {len(v4)} IPv4 / {len(v6)} IPv6 ranges")
