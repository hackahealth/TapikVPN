"""DNS settings files that make a device use bare-IP encrypted DNS (roadmap phase 6.4; idea from
FilterNet's dns-config, https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad).

A bare IP has no name to block or poison, so https://1.1.1.1/dns-query keeps working where
plain DNS and DoH-by-name are filtered.

    render("mobileconfig")   iOS / macOS profile (DNS over HTTPS)
    render("android")        Android Private DNS instructions (Android only takes a DoT host name)
    render("chrome")         Chrome policy JSON (DnsOverHttpsMode secure)
    render("resolved")       systemd-resolved drop-in (DNS over TLS, IP with name for the certificate)
    render("dnscrypt")       dnscrypt-proxy.toml fragment with IP-only DoH stamps
"""

import base64
import json
import struct
import uuid

SERVERS = {
    "1.1.1.1": {"name": "Cloudflare", "tls_name": "cloudflare-dns.com", "pair": "1.0.0.1",
                "dot_host": "one.one.one.one"},
    "1.0.0.1": {"name": "Cloudflare", "tls_name": "cloudflare-dns.com", "pair": "1.1.1.1",
                "dot_host": "one.one.one.one"},
    "8.8.8.8": {"name": "Google", "tls_name": "dns.google", "pair": "8.8.4.4", "dot_host": "dns.google"},
    "8.8.4.4": {"name": "Google", "tls_name": "dns.google", "pair": "8.8.8.8", "dot_host": "dns.google"},
}
KINDS = ("mobileconfig", "android", "chrome", "resolved", "dnscrypt")


def _info(server):
    if server not in SERVERS:
        raise ValueError(f"unknown DoH server {server}; use one of {', '.join(SERVERS)}")
    return SERVERS[server]


def doh_url(server):
    return f"https://{server}/dns-query"


def _lp(data):
    return bytes([len(data)]) + data


def doh_stamp(server, props=0x07, path="/dns-query", hostname=None):
    """sdns:// stamp of a DoH server (dnscrypt.info/stamps-specifications): IP only, no name lookup."""
    host = (hostname or server).encode()
    body = (b"\x02" + struct.pack("<Q", props) + _lp(server.encode()) + b"\x00"   # no certificate hashes
            + _lp(host) + _lp(path.encode()))
    return "sdns://" + base64.urlsafe_b64encode(body).decode().rstrip("=")


def decode_stamp(stamp):
    raw = base64.urlsafe_b64decode(stamp[len("sdns://"):] + "=" * (-len(stamp) % 4))
    if raw[0] != 2:
        raise ValueError("not a DoH stamp")
    props = struct.unpack("<Q", raw[1:9])[0]
    off = 9

    def take():
        nonlocal off
        n = raw[off]
        off += 1
        value = raw[off:off + n]
        off += n
        return value
    addr = take().decode()
    hashes = []
    while True:
        n = raw[off]
        off += 1
        if n == 0:
            break
        more = n & 0x80
        hashes.append(raw[off:off + (n & 0x7F)])
        off += n & 0x7F
        if not more:
            break
    host = take().decode()
    path = take().decode()
    return {"props": props, "addr": addr, "hashes": hashes, "host": host, "path": path}


def mobileconfig(server="1.1.1.1"):
    info = _info(server)
    pair = info["pair"]
    payload_id, profile_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "tapik-dns-" + server)).upper(), \
        str(uuid.uuid5(uuid.NAMESPACE_URL, "tapik-dns-profile-" + server)).upper()
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>{doh_url(server)}</string>
        <key>ServerAddresses</key>
        <array>
          <string>{server}</string>
          <string>{pair}</string>
        </array>
      </dict>
      <key>PayloadDisplayName</key>
      <string>TapikVPN DNS ({info['name']} {server})</string>
      <key>PayloadIdentifier</key>
      <string>com.tapik.vpn.dns.{server.replace('.', '-')}</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>{payload_id}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>TapikVPN encrypted DNS</string>
  <key>PayloadIdentifier</key>
  <string>com.tapik.vpn.dns</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile_id}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"""


def android(server="1.1.1.1"):
    info = _info(server)
    return f"""TapikVPN: encrypted DNS on Android
==================================
Settings > Network & internet > Private DNS > Private DNS provider hostname:

    {info['dot_host']}

Android's Private DNS is DNS over TLS on port 853 and only accepts a host name. If it shows
"Couldn't connect", port 853 or this name is filtered on your network: turn Private DNS off and use
the TapikVPN app instead (it resolves names through the Bridge or {doh_url(server)}).
Chrome on Android can use DoH by IP itself: Settings > Privacy and security > Use secure DNS >
Custom: {doh_url(server)}
"""


def chrome(server="1.1.1.1"):
    """Chrome/Edge policy (Windows registry, macOS profile or /etc/opt/chrome/policies/managed/*.json)."""
    _info(server)
    return json.dumps({"DnsOverHttpsMode": "secure", "DnsOverHttpsTemplates": doh_url(server)}, indent=2) + "\n"


def resolved(server="1.1.1.1"):
    info = _info(server)
    return f"""# /etc/systemd/resolved.conf.d/tapik-dns.conf  (then: sudo systemctl restart systemd-resolved)
# DNS over TLS to a bare IP; the name after # is only used to check the certificate.
[Resolve]
DNS={server}#{info['tls_name']} {info['pair']}#{info['tls_name']}
DNSOverTLS=yes
Domains=~.
FallbackDNS=
"""


def dnscrypt(server="1.1.1.1"):
    info = _info(server)
    stamps = [(f"tapik-{s.replace('.', '-')}", doh_stamp(s)) for s in (server, info["pair"])]
    lines = ["# dnscrypt-proxy.toml fragment: DoH to bare IP addresses (no bootstrap resolver needed)",
             "server_names = [" + ", ".join(f"'{n}'" for n, _ in stamps) + "]",
             "doh_servers = true", "dnscrypt_servers = false", "ipv6_servers = false", "",
             "[static]"]
    for name, stamp in stamps:
        lines += [f"  [static.'{name}']", f"  stamp = '{stamp}'"]
    return "\n".join(lines) + "\n"


def render(kind, server="1.1.1.1"):
    builders = {"mobileconfig": mobileconfig, "android": android, "chrome": chrome, "resolved": resolved,
                "dnscrypt": dnscrypt}
    if kind not in builders:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    return builders[kind](server)
