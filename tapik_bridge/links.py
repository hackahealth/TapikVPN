"""Share links and WireGuard configs -> sing-box 1.12 outbound / endpoint.

Supported: vless://, vmess://, trojan://, ss://, hysteria2:// (hy2://), tuic://, socks5:// (socks://),
http:// / https://, WireGuard .conf text ([Interface] / [Peer]) and wireguard:// (wg://) URIs.
Used by the bridge (upstream VPNs) and by the Windows client (link profiles).
"""

import base64
import configparser
import json
import urllib.parse

SCHEMES = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "socks", "socks5", "http", "https",
           "wireguard", "wg")


class LinkError(ValueError):
    pass


def _b64decode(text):
    text = text.strip().replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text)


def _first(query, *names, default=""):
    for name in names:
        values = query.get(name)
        if values and values[0] != "":
            return values[0]
    return default


def _host_port(parsed, default_port=None):
    host = parsed.hostname
    if not host:
        raise LinkError("the link has no server address")
    try:
        port = parsed.port or default_port
    except ValueError:
        raise LinkError("invalid port in the link")
    if not port:
        raise LinkError("the link has no port")
    return host, int(port)


def _tls(query, host, default_on=False):
    security = _first(query, "security", default="tls" if default_on else "none").lower()
    if security in ("", "none"):
        return None
    if security == "reality":
        tls = {"enabled": True, "server_name": _first(query, "sni", "peer", default=host),
               "reality": {"enabled": True, "public_key": _first(query, "pbk"),
                           "short_id": _first(query, "sid")},
               "utls": {"enabled": True, "fingerprint": _first(query, "fp", default="chrome")}}
        return tls
    tls = {"enabled": True, "server_name": _first(query, "sni", "peer", "host", default=host)}
    if _first(query, "allowInsecure", "insecure", "allow_insecure") in ("1", "true"):
        tls["insecure"] = True
    alpn = _first(query, "alpn")
    if alpn:
        tls["alpn"] = [a for a in urllib.parse.unquote(alpn).split(",") if a]
    fp = _first(query, "fp")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _transport(query, host_default=""):
    kind = _first(query, "type", "net", default="tcp").lower()
    if kind in ("", "tcp", "raw"):
        if _first(query, "headerType") == "http":
            return {"type": "http", "host": [_first(query, "host", default=host_default)],
                    "path": _first(query, "path", default="/")}
        return None
    if kind == "ws":
        path = urllib.parse.unquote(_first(query, "path", default="/"))
        t = {"type": "ws", "path": path}
        host = _first(query, "host")
        if host:
            t["headers"] = {"Host": host}
        if "?ed=" in path:
            base, ed = path.split("?ed=", 1)
            t["path"] = base
            try:
                t["max_early_data"] = int(ed.split("&")[0])
                t["early_data_header_name"] = "Sec-WebSocket-Protocol"
            except ValueError:
                pass
        return t
    if kind == "grpc":
        return {"type": "grpc", "service_name": _first(query, "serviceName", "path")}
    if kind in ("http", "h2"):
        t = {"type": "http", "path": _first(query, "path", default="/")}
        host = _first(query, "host")
        if host:
            t["host"] = [host]
        return t
    if kind in ("httpupgrade",):
        return {"type": "httpupgrade", "path": _first(query, "path", default="/"), "host": _first(query, "host")}
    raise LinkError(f"transport '{kind}' is not supported")


def _clean(d):
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def parse_wireguard_conf(text, tag="proxy"):
    """WireGuard .conf -> sing-box wireguard endpoint (userspace: no system routes are touched)."""
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str.lower
    try:
        parser.read_string(text)
    except configparser.Error as error:
        raise LinkError(f"invalid WireGuard config: {error}")
    if not parser.has_section("Interface") or not parser.has_section("Peer"):
        raise LinkError("a WireGuard config needs [Interface] and [Peer]")
    iface, peer = parser["Interface"], parser["Peer"]
    private_key = iface.get("privatekey", "").strip()
    addresses = [a.strip() for a in iface.get("address", "").split(",") if a.strip()]
    if not private_key or not addresses:
        raise LinkError("[Interface] needs PrivateKey and Address")
    endpoint = peer.get("endpoint", "").strip()
    if not endpoint or ":" not in endpoint:
        raise LinkError("[Peer] needs Endpoint host:port")
    host, _, port = endpoint.rpartition(":")
    host = host.strip("[]")
    addresses = [a if "/" in a else a + ("/128" if ":" in a else "/32") for a in addresses]
    allowed = [a.strip() for a in peer.get("allowedips", "0.0.0.0/0, ::/0").split(",") if a.strip()]
    p = {"address": host, "port": int(port), "public_key": peer.get("publickey", "").strip(),
         "allowed_ips": allowed or ["0.0.0.0/0", "::/0"]}
    psk = peer.get("presharedkey", "").strip()
    if psk:
        p["pre_shared_key"] = psk
    keepalive = peer.get("persistentkeepalive", "").strip()
    if keepalive.isdigit() and int(keepalive):
        p["persistent_keepalive_interval"] = int(keepalive)
    reserved = iface.get("reserved", "") or peer.get("reserved", "")
    if reserved:
        try:
            p["reserved"] = [int(x) for x in reserved.replace(" ", "").split(",")]
        except ValueError:
            pass
    if not p["public_key"]:
        raise LinkError("[Peer] needs PublicKey")
    result = {"type": "wireguard", "tag": tag, "system": False, "address": addresses,
              "private_key": private_key, "peers": [p]}
    mtu = iface.get("mtu", "").strip()
    if mtu.isdigit():
        result["mtu"] = int(mtu)
    dns = [d.strip() for d in iface.get("dns", "").split(",") if d.strip()]
    if dns:
        result["_dns"] = dns  # informational: callers decide how to resolve names
    return result


def _wireguard_uri(parsed, query, tag):
    host, port = _host_port(parsed)
    key = urllib.parse.unquote(parsed.username or "") or _first(query, "privatekey", "secretKey")
    addresses = [a for a in urllib.parse.unquote(_first(query, "address", "ip", default="")).split(",") if a]
    conf = "[Interface]\nPrivateKey = {}\nAddress = {}\n".format(key, ",".join(addresses))
    if _first(query, "mtu"):
        conf += f"MTU = {_first(query, 'mtu')}\n"
    if _first(query, "reserved"):
        conf += f"Reserved = {urllib.parse.unquote(_first(query, 'reserved'))}\n"
    conf += "[Peer]\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = 0.0.0.0/0, ::/0\n".format(
        urllib.parse.unquote(_first(query, "publickey", "publicKey")), host, port)
    if _first(query, "presharedkey", "preSharedKey"):
        conf += f"PresharedKey = {urllib.parse.unquote(_first(query, 'presharedkey', 'preSharedKey'))}\n"
    return parse_wireguard_conf(conf, tag)


def is_endpoint(outbound):
    """WireGuard goes into sing-box "endpoints", everything else into "outbounds"."""
    return outbound.get("type") == "wireguard"


def link_to_outbound(text, tag="proxy"):
    """Any supported link or WireGuard config -> sing-box outbound (or endpoint) dict."""
    raw = (text or "").strip()
    if not raw:
        raise LinkError("empty link")
    if "[Interface]" in raw or "[interface]" in raw:
        return parse_wireguard_conf(raw, tag)
    raw = raw.splitlines()[0].strip()
    scheme = raw.split("://", 1)[0].lower() if "://" in raw else ""
    if scheme not in SCHEMES:
        raise LinkError("unsupported link; use vless, vmess, trojan, ss, hysteria2, tuic, socks5, http "
                        "or a WireGuard config")
    if scheme == "vmess":
        return _vmess(raw, tag)
    parsed = urllib.parse.urlsplit(raw)
    query = urllib.parse.parse_qs(parsed.query)
    if scheme in ("wireguard", "wg"):
        return _wireguard_uri(parsed, query, tag)
    if scheme == "ss":
        return _shadowsocks(raw, tag)
    if scheme in ("socks", "socks5"):
        host, port = _host_port(parsed, 1080)
        return _clean({"type": "socks", "tag": tag, "server": host, "server_port": port, "version": "5",
                       "username": urllib.parse.unquote(parsed.username or ""),
                       "password": urllib.parse.unquote(parsed.password or "")})
    if scheme in ("http", "https"):
        host, port = _host_port(parsed, 443 if scheme == "https" else 8080)
        out = _clean({"type": "http", "tag": tag, "server": host, "server_port": port,
                      "username": urllib.parse.unquote(parsed.username or ""),
                      "password": urllib.parse.unquote(parsed.password or "")})
        if scheme == "https":
            out["tls"] = {"enabled": True, "server_name": host}
        return out
    host, port = _host_port(parsed, 443)
    secret = urllib.parse.unquote(parsed.username or "")
    if scheme == "vless":
        if not secret:
            raise LinkError("the VLESS link has no UUID")
        out = {"type": "vless", "tag": tag, "server": host, "server_port": port, "uuid": secret}
        flow = _first(query, "flow")
        if flow:
            out["flow"] = flow
        out["tls"] = _tls(query, host)
        out["transport"] = _transport(query, host)
        out["packet_encoding"] = _first(query, "packetEncoding", default="xudp")
        return _clean(out)
    if scheme == "trojan":
        if not secret:
            raise LinkError("the Trojan link has no password")
        out = {"type": "trojan", "tag": tag, "server": host, "server_port": port, "password": secret,
               "tls": _tls(query, host, default_on=True), "transport": _transport(query, host)}
        return _clean(out)
    if scheme in ("hysteria2", "hy2"):
        password = secret
        if parsed.password:
            password = f"{secret}:{urllib.parse.unquote(parsed.password)}"
        tls = {"enabled": True, "server_name": _first(query, "sni", "peer", default=host)}
        if _first(query, "insecure", "allowInsecure") in ("1", "true"):
            tls["insecure"] = True
        out = {"type": "hysteria2", "tag": tag, "server": host, "server_port": port, "password": password, "tls": tls}
        obfs = _first(query, "obfs")
        if obfs:
            out["obfs"] = {"type": obfs, "password": _first(query, "obfs-password", "obfs_password")}
        return _clean(out)
    if scheme == "tuic":
        tls = {"enabled": True, "server_name": _first(query, "sni", default=host),
               "alpn": [a for a in _first(query, "alpn", default="h3").split(",") if a]}
        if _first(query, "insecure", "allow_insecure", "allowInsecure") in ("1", "true"):
            tls["insecure"] = True
        out = {"type": "tuic", "tag": tag, "server": host, "server_port": port, "uuid": secret,
               "password": urllib.parse.unquote(parsed.password or ""),
               "congestion_control": _first(query, "congestion_control", default="bbr"), "tls": tls}
        return _clean(out)
    raise LinkError("unsupported link")


def _vmess(raw, tag):
    try:
        data = json.loads(_b64decode(raw[len("vmess://"):]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise LinkError("invalid vmess link")
    host = data.get("add") or ""
    port = int(data.get("port") or 0)
    if not host or not port:
        raise LinkError("the vmess link has no server")
    query = {"type": [data.get("net") or "tcp"], "host": [data.get("host") or ""], "path": [data.get("path") or ""],
             "security": [data.get("tls") or "none"], "sni": [data.get("sni") or ""],
             "alpn": [data.get("alpn") or ""], "fp": [data.get("fp") or ""],
             "headerType": [data.get("type") or ""], "serviceName": [data.get("path") or ""]}
    out = {"type": "vmess", "tag": tag, "server": host, "server_port": port, "uuid": data.get("id", ""),
           "security": data.get("scy") or "auto", "alter_id": int(data.get("aid") or 0),
           "tls": _tls(query, host), "transport": _transport(query, host), "packet_encoding": "xudp"}
    return _clean(out)


def _shadowsocks(raw, tag):
    body = raw[len("ss://"):].split("#", 1)[0]
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    if "@" in body:
        userinfo, server = body.rsplit("@", 1)
        userinfo = urllib.parse.unquote(userinfo)
        if ":" not in userinfo:
            userinfo = _b64decode(userinfo).decode("utf-8")
    else:
        decoded = _b64decode(body).decode("utf-8")
        userinfo, server = decoded.rsplit("@", 1)
    method, _, password = userinfo.partition(":")
    host, _, port = server.rpartition(":")
    host = host.strip("[]").rstrip("/")
    port = port.rstrip("/")
    if not method or not host or not port.isdigit():
        raise LinkError("invalid Shadowsocks link")
    out = {"type": "shadowsocks", "tag": tag, "server": host, "server_port": int(port), "method": method,
           "password": password}
    plugin = urllib.parse.parse_qs(query).get("plugin")
    if plugin:
        name, _, opts = urllib.parse.unquote(plugin[0]).partition(";")
        out["plugin"] = name.replace("simple-obfs", "obfs-local")
        out["plugin_opts"] = opts
    return out


def describe(outbound):
    kind = outbound.get("type", "?")
    if kind == "wireguard":
        peer = (outbound.get("peers") or [{}])[0]
        return f"WireGuard {peer.get('address')}:{peer.get('port')}"
    return f"{kind} {outbound.get('server', '')}:{outbound.get('server_port', '')}"
