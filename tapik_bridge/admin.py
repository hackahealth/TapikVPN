"""Manage bridge_server.json (the running server reloads it automatically).

    python -m tapik_bridge.admin init [--port 443] [--no-tls] [--path /ws] [--fallback 127.0.0.1:8080]
    python -m tapik_bridge.admin add ali --port 8443 --speed 20 --quota 50 --days 30
    python -m tapik_bridge.admin set ali --speed 0 --quota 100 --expires 2027-06-01
    python -m tapik_bridge.admin disable ali | enable ali | remove ali
    python -m tapik_bridge.admin reset ali          # zero the traffic counter
    python -m tapik_bridge.admin list
    python -m tapik_bridge.admin publish android TapikVPN-0.2.0.apk --version 0.2.0 [--min-version 0.2.0]
    python -m tapik_bridge.admin publish windows /path/to/TapikVPN --version 0.2.0   # folder or ready .zip
    python -m tapik_bridge.admin unpublish android
    python -m tapik_bridge.admin self-update [--check]   # update this bridge server from GitHub
    python -m tapik_bridge.admin auto-update on|off      # automatic update (default on, every 6 hours)

speed: Mbps per direction (0 = unlimited); quota: GB upload+download (0 = unlimited).
"""

import argparse
import datetime
import hashlib
import shutil
import tempfile
import zipfile
import json
import os
import secrets
import socket
import sys
import time

from .server import DEFAULT_CONFIG, GB

CONFIG_TEMPLATE = {
    "listen": "0.0.0.0",
    "port": 443,
    "path": "",
    "tls": True,
    "cert": "",
    "key": "",
    "cert_name": "localhost",
    "auto_certificate": {"port": 8444},
    "fallback": "",
    "allow_private": False,
    "data_dir": "bridge_data",
    "ws_path": "/tapik",
    "proxy_ports": [],
    "protocols": {"vless": True, "trojan": True, "socks": True, "http": True},
    "users": [],
}


# Files of the Windows client that an update may replace (never profiles, settings or bin/).
WINDOWS_CLIENT_FILES = [
    "vpn_client.py", "run.bat", "requirements.txt", "README.md", "LICENSE",
    "settings.example.json", "profiles.example.json", "tor_snowflake_tun.sample.json",
    "bridge_server.bat", "bridge_server.example.json", "bin/README.md", "setup_windows.ps1",
    "assets/tapik.ico", "assets/tapik.png", "assets/bridge.ico", "assets/bridge.png",
    "docs/windows-client.md", "docs/bridge-server.md", "docs/validation-0.9.4.md", "CHANGELOG.md",
]


def build_windows_zip(source_dir, dest):
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        names = list(WINDOWS_CLIENT_FILES)
        pkg = os.path.join(source_dir, "tapik_bridge")
        names += [f"tapik_bridge/{n}" for n in sorted(os.listdir(pkg)) if n.endswith(".py")]
        for name in names:
            path = os.path.join(source_dir, *name.split("/"))
            if os.path.isfile(path):
                z.write(path, name)
        if "vpn_client.py" not in z.namelist():
            raise SystemExit(f"{source_dir} does not contain vpn_client.py")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def publish(args, cfg):
    data_dir = os.path.join(os.path.dirname(os.path.abspath(args.config)), cfg.get("data_dir", "bridge_data"))
    updates = os.path.join(data_dir, "updates")
    os.makedirs(updates, exist_ok=True)
    ext = ".apk" if args.platform == "android" else ".zip"
    filename = f"tapikvpn-{args.platform}-{args.version}{ext}"
    dest = os.path.join(updates, filename)
    with tempfile.TemporaryDirectory() as tmp:
        staged = os.path.join(tmp, filename)
        if args.platform == "windows" and os.path.isdir(args.path):
            build_windows_zip(args.path, staged)
        else:
            shutil.copyfile(args.path, staged)
        with open(staged, "rb") as f:
            if f.read(2) != b"PK":
                raise SystemExit(f"{args.path} is not an {'APK' if ext == '.apk' else 'zip'} file")
        if ext == ".zip":
            with zipfile.ZipFile(staged) as z:
                bad = [n for n in z.namelist() if n.startswith(("/", "\\")) or ".." in n.replace("\\", "/").split("/")]
                if bad or "vpn_client.py" not in z.namelist():
                    raise SystemExit("zip must contain vpn_client.py at its root and only relative paths")
        shutil.move(staged, dest)
    entry = {
        "version": args.version,
        "min_version": args.min_version or "",
        "file": filename,
        "size": os.path.getsize(dest),
        "sha256": sha256_file(dest),
        "notes": args.notes or "",
    }
    old = (cfg.get("client_updates") or {}).get(args.platform, {}).get("file")
    cfg.setdefault("client_updates", {})[args.platform] = entry
    save(args.config, cfg)
    if old and old != filename:
        try:
            os.remove(os.path.join(updates, old))
        except OSError:
            pass
    print(f"Published {args.platform} {args.version} ({entry['size']} bytes, sha256 {entry['sha256']})")
    if entry["min_version"]:
        print(f"Clients older than {entry['min_version']} must update before connecting.")


def load(path):
    if not os.path.exists(path):
        raise SystemExit(f"{path} not found. Run: python -m tapik_bridge.admin init")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save(path, cfg):
    # Removing/disabling a user must not leave an invalid grant which causes
    # the running Bridge to reject the entire reload and retain old access.
    grants = (cfg.get("egress_policy") or {}).get("users")
    if isinstance(grants, dict):
        enabled = {u.get("name") for u in cfg.get("users", []) if u.get("enabled", True) is True}
        for name in set(grants) - enabled:
            del grants[name]
    if cfg.get("service_routing") is not None:
        from .service_routing_setup import reconcile_revocations
        reconcile_revocations(cfg)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def find(cfg, name):
    for entry in cfg["users"]:
        if entry.get("name") == name:
            return entry
    raise SystemExit(f"User {name!r} not found.")


def usage_of(path, cfg):
    usage_file = os.path.join(os.path.dirname(os.path.abspath(path)), cfg.get("data_dir", "bridge_data"), "usage.json")
    try:
        with open(usage_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def wireguard_profile_info(path,name,wait=0):
    """Read local administrator-approved peer info, optionally wait for readiness.
    
    Inspired by Behno-VPN fba1341 (MIT); no mobile login, remote polling,
    external service calls or new privileges. Recheck current account each
    time, and distinguish peer generation from actual helper readiness.
    """
    from .wireguard import load_state,settings
    from .server import User
    if type(wait) is not int or not 0<=wait<=15:
        raise SystemExit("WireGuard wait must be between 0 and 15 seconds")
    deadline=time.monotonic()+wait
    while True:
        cfg=load(path)
        entry=find(cfg,name)
        user=User(name)
        user.update(entry)
        user.load_usage(usage_of(path,cfg).get(name,{}))
        user.check_period()
        if user.require_named_egress or user.block_status() is not None:
            raise SystemExit("Account cannot use WireGuard under its current policy.")
        wg=settings(cfg)
        if not wg["enabled"]:
            raise SystemExit("WireGuard is off: python -m tapik_bridge.admin wireguard on")
        data_dir=os.path.join(os.path.dirname(os.path.abspath(path)),cfg.get("data_dir","bridge_data"))
        state=load_state(data_dir)
        peer=state["peers"].get(name)
        ready=not wait
        if wait:
            try:
                with open(os.path.join(data_dir,"live.json"),"r",encoding="utf-8") as f:
                    live=json.load(f)
                snapshot=live.get("wireguard") or {}
                stamp=float(live.get("time",0))
                age=time.time()-stamp
                ready=(0<=age<=15 and stamp>=os.path.getmtime(path) and snapshot.get("running") is True
                       and name in snapshot.get("ready_peers",[]))
            except (OSError,ValueError,TypeError):
                ready=False
        if ready and peer and peer.get("address") and peer.get("private_key") and state["server"].get("public_key"):
            return {"port":wg["port"],"public_key":state["server"]["public_key"],"private_key":peer["private_key"],
                    "address":peer["address"],"dns":wg["dns"],"mtu":wg["mtu"],"keepalive":wg["keepalive"]},wg
        remaining=deadline-time.monotonic()
        if remaining<=0:
            raise SystemExit("WireGuard peer not ready yet. Check the local Bridge service, then retry.")
        time.sleep(min(.25,remaining))


def send_command(path, cfg, command):
    """Ask the running server to do something now (disconnect a user or device)."""
    folder = os.path.join(os.path.dirname(os.path.abspath(path)), cfg.get("data_dir", "bridge_data"), "control")
    os.makedirs(folder, exist_ok=True)
    name = f"{int(time.time() * 1000)}-{secrets.token_hex(3)}.json"
    tmp = os.path.join(folder, name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(command, f)
    os.replace(tmp, os.path.join(folder, name))


def guess_public_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 53))
            return s.getsockname()[0]
    except OSError:
        return "<server-ip>"


def apply_limits(entry, args):
    if args.port:
        entry["ports"] = args.port
    if args.speed is not None:
        entry["speed_mbps"] = args.speed
    if args.upload is not None:
        entry["upload_mbps"] = args.upload
    if args.download is not None:
        entry["download_mbps"] = args.download
    if args.quota is not None:
        entry["quota_gb"] = args.quota
    if args.days is not None:
        entry["expires"] = (datetime.date.today() + datetime.timedelta(days=args.days)).isoformat()
    if args.expires is not None:
        entry["expires"] = args.expires
    if args.max_connections is not None:
        entry["max_connections"] = args.max_connections
    if args.max_devices is not None:
        entry["max_devices"] = args.max_devices
    if args.monthly is not None:
        if args.monthly:
            entry["quota_period"] = "month"
        else:
            entry.pop("quota_period", None)
    if getattr(args, "add_quota", None):
        entry["quota_gb"] = round(float(entry.get("quota_gb") or 0) + args.add_quota, 3)
    if getattr(args, "add_days", None):
        base = datetime.date.today()
        try:
            base = max(base, datetime.date.fromisoformat(str(entry.get("expires"))[:10]))
        except ValueError:
            pass
        entry["expires"] = (base + datetime.timedelta(days=args.add_days)).isoformat()
    if args.note is not None:
        entry["note"] = args.note
    if getattr(args, "upstream", None) is not None:
        if args.upstream:
            entry["upstream"] = args.upstream
        else:
            entry.pop("upstream", None)
    if getattr(args, "smart_dns_choice", None) is not None:
        entry["smart_dns_client_choice"] = args.smart_dns_choice == "on"
    if args.password:
        entry["password"] = args.password


def print_client_settings(cfg, entry):
    ports = entry.get("ports") or [cfg.get("port")]
    print("\nClient settings (TapikVPN -> Add Profile -> Tapik Bridge):")
    print(f"  Server   : {guess_public_ip()}")
    print(f"  Port     : {', '.join(str(p) for p in ports)}")
    print(f"  Username : {entry['name']}")
    print(f"  Password : {entry['password']}")
    print(f"  TLS      : {'on' if cfg.get('tls', True) else 'off'}")
    if cfg.get("path"):
        print(f"  Path     : {cfg['path']}")


def server_running(cfg, config_path, max_age=15):
    """True when a server writes live.json for this config right now."""
    data_dir = os.path.join(os.path.dirname(os.path.abspath(config_path)), cfg.get("data_dir", "bridge_data"))
    try:
        with open(os.path.join(data_dir, "live.json"), "r", encoding="utf-8") as f:
            return time.time() - float(json.load(f).get("time", 0)) < max_age
    except (OSError, ValueError, TypeError):
        return False


def self_update(args, cfg):
    from . import __version__, selfupdate
    data_dir = os.path.join(os.path.dirname(os.path.abspath(args.config)), cfg.get("data_dir", "bridge_data"))
    try:
        manifest, entry = selfupdate.check()
    except Exception as error:
        raise SystemExit(f"Could not check GitHub: {error}")
    if entry is None:
        latest = ((manifest.get("files") or {}).get("server") or {}).get("version") or manifest.get("version")
        print(f"This bridge ({__version__}) is up to date (GitHub: {latest}).")
        return
    version = selfupdate.entry_version(manifest, entry)
    print(f"Bridge server {version} is on GitHub (this is {__version__}).")
    notes = manifest.get("notes")
    if notes:
        print(f"  {notes}")
    if args.check:
        return
    if server_running(cfg, args.config):
        send_command(args.config, cfg, {"action": "update_now"})
        print("The running server downloads, checks and installs it now, then restarts by itself "
              "(clients reconnect). Watch its log.")
        return

    def progress(done, total):
        if total:
            print(f"\r  downloading... {done * 100 // total}%", end="", flush=True)
    try:
        selfupdate.install(manifest, entry, data_dir, progress=progress)
    except Exception as error:
        raise SystemExit(f"\nUpdate failed: {error}")
    print(f"\nInstalled {version}. Start the server again (Linux: sudo systemctl restart tapik-bridge).")


def server_tools(args):
    """sni-scan and bbr (explicit commands only)."""
    import subprocess
    from . import audit as au
    if args.command == "sni-scan":
        results = au.sni_scan(tuple(args.names) or au.SNI_CANDIDATES)
        if args.json:
            print(json.dumps(results, indent=1))
            return 0
        for r in results:
            print(f"{'OK ' if r['ok'] else '-- '} {r['name']:<24} "
                  + (f"{r['ms']} ms" if r["ms"] is not None else r["error"])
                  + ("" if r["ok"] or r["ms"] is None else f" (TLS1.3={r['tls13']}, h2={r['h2']})"))
        print("Use one of the OK names in the Bridge's SNI field (fronting only works where the CDN allows it).")
        return 0
    state = os.path.join(os.path.dirname(os.path.abspath(args.config)), "bridge_data", "bbr_backup.json")
    run = lambda cmd: subprocess.run(cmd, capture_output=True, text=True)   # noqa: E731
    if args.action == "status":
        st = au.bbr_status()
        print(json.dumps(st))
        return 0
    if args.action == "on":
        if not args.yes:
            raise SystemExit("This changes kernel settings (net.ipv4.tcp_congestion_control=bbr, default_qdisc=fq). "
                             "Run again with --yes to confirm; `bbr off` restores the previous values.")
        changed = au.enable_bbr(run, state)
        print("BBR is on" + ("" if changed else " (already)") + f"; previous values saved in {state}")
        return 0
    print("previous values restored" if au.disable_bbr(run, state) else "nothing saved to restore; sysctl file removed")
    return 0


def hosts_pin(hosts_file="/etc/hosts", remove=False, verify=True):
    """Write the update hosts' verified nodes into the hosts file (explicit command only; Linux Bridge)."""
    import tempfile
    from . import github_update as gu
    pins = {}
    if not remove:
        if verify:
            manifest = gu.fetch_latest()
            entry = (manifest.get("files") or {}).get("server")
            if entry:
                with tempfile.TemporaryDirectory() as tmp:
                    gu.download(manifest, entry, tmp)       # full verified download pins the node it came from
        pins = gu.load_state().get("pins") or {}
        if not pins:
            raise SystemExit("no verified update node yet; check the network and try again")
    with open(hosts_file, encoding="utf-8") as f:
        text = f.read()
    new = gu.hosts_with_pins(text, pins)
    if new != text:
        with open(hosts_file, "w", encoding="utf-8") as f:     # in place: keeps owner and mode
            f.write(new)
    for host, ip in sorted(pins.items()):
        print(f"{ip} {host}")
    print("removed Tapik's pins from " + hosts_file if remove else f"pinned in {hosts_file}; undo: hosts-pin --remove")
    return 0



def print_qr(text, show, path):
    """QR code of text on the terminal (show) and/or as an SVG file (path)."""
    if not show and not path:
        return
    from . import qr
    try:
        matrix = qr.encode(text, ecl="L")
    except qr.QrError as error:
        print(f"(no QR code: {error})")
        return
    if show:
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
        print(qr.to_text(matrix))
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(qr.to_svg(matrix))
        print(f"QR image: {path}")

def main(argv=None):
    parser = argparse.ArgumentParser(description="TapikVPN bridge user management")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    sub = parser.add_subparsers(dest="command", required=True)

    p_routes = sub.add_parser("routes", help="Register local egress services or grant per-account access")
    route_cmd = p_routes.add_subparsers(dest="routes_cmd", required=True)
    route_cmd.add_parser("list")
    r = route_cmd.add_parser("register")
    r.add_argument("name")
    r.add_argument("kind", choices=("tor", "socks5", "openvpn-sidecar"))
    r.add_argument("port", type=int)
    r.add_argument("--isolated", action="store_true", help="confirm an isolated fail-closed OpenVPN sidecar")
    r = route_cmd.add_parser("grant")
    r.add_argument("name")
    r.add_argument("--allow", action="append", default=[], help="route (repeatable); unlisted named grants are revoked")
    r.add_argument("--bridge-default", choices=("on", "off"), required=True)
    r.add_argument("--smart-dns-choice", choices=("on", "off"), required=True)

    p_init = sub.add_parser("init", help="create a new config file")
    p_init.add_argument("--port", type=int, default=443)
    p_init.add_argument("--no-tls", action="store_true")
    p_init.add_argument("--path", default="")
    p_init.add_argument("--fallback", default="", help="host:port of a real web site to show to non-clients")
    p_init.add_argument("--force", action="store_true")

    def limit_args(p):
        p.add_argument("--password")
        p.add_argument("--port", type=int, action="append", help="dedicated port (repeat for several)")
        p.add_argument("--speed", type=float, help="Mbps per direction, 0 = unlimited")
        p.add_argument("--upload", type=float, help="upload Mbps (overrides --speed)")
        p.add_argument("--download", type=float, help="download Mbps (overrides --speed)")
        p.add_argument("--quota", type=float, help="GB, 0 = unlimited")
        p.add_argument("--days", type=int, help="valid for N days from today")
        p.add_argument("--expires", help="YYYY-MM-DD, empty = never")
        p.add_argument("--max-connections", type=int)
        p.add_argument("--max-devices", type=int, help="devices connected at the same time, 0 = unlimited")
        p.add_argument("--monthly", type=int, choices=[0, 1], help="1 = quota restarts on the 1st of every month")
        p.add_argument("--note", help="free text (phone number, ...)")
        p.add_argument("--upstream", help="this user's way out: an upstream name, direct, block; '' = bridge default")
        p.add_argument("--smart-dns-choice", choices=["on", "off"], help="allow this user to negotiate Smart DNS per session; default off")

    p_add = sub.add_parser("add", help="add a user")
    p_add.add_argument("name")
    limit_args(p_add)
    p_set = sub.add_parser("set", help="change a user")
    p_set.add_argument("name")
    p_set.add_argument("--clear-ports", action="store_true", help="accept the user on every port")
    p_set.add_argument("--add-quota", type=float, help="add GB to the current quota")
    p_set.add_argument("--add-days", type=int, help="extend the expiry date by N days")
    limit_args(p_set)
    for cmd in ("remove", "enable", "disable", "reset", "show", "kick"):
        sub.add_parser(cmd).add_argument("name")
    sub.add_parser("list")
    p_links = sub.add_parser("links", help="VLESS / Trojan / SOCKS / HTTP links of a user for other apps")
    p_links.add_argument("name")
    p_links.add_argument("--host", default="", help="server address in the links (default: this server's public IP)")
    p_links.add_argument("--qr", action="store_true", help="also print each link as a QR code")
    p_links.add_argument("--qr-file", default="", help="write QR images: PREFIX-<kind>.svg")
    p_pub = sub.add_parser("publish", help="offer a client update to every user of this bridge")
    p_pub.add_argument("platform", choices=["android", "windows"])
    p_pub.add_argument("path", help="APK for android; project folder or zip for windows")
    p_pub.add_argument("--version", required=True)
    p_pub.add_argument("--min-version", default="", help="older clients must update before connecting")
    p_pub.add_argument("--notes", default="", help="short release notes shown to users")
    sub.add_parser("unpublish").add_argument("platform", choices=["android", "windows"])
    p_wg = sub.add_parser("wg-conf", help="WireGuard .conf of a user (WireGuard must be on and the server started)")
    p_wg.add_argument("name")
    p_wg.add_argument("--host", default="", help="server address in the file (default: wireguard.endpoint or public IP)")
    p_wg.add_argument("--wait",type=int,default=0,help="wait up to 15s for current local peer readiness; no connectivity probe")
    p_wg.add_argument("--qr", action="store_true", help="print the file as a QR code for the WireGuard app")
    p_wg.add_argument("--qr-file", default="", help="write the QR code as an SVG image to this path")
    p_wgon = sub.add_parser("wireguard", help="turn the WireGuard server on or off")
    p_wgon.add_argument("state", choices=["on", "off"])
    p_wgon.add_argument("--port", type=int, help="UDP port (default 51820)")
    p_wgon.add_argument("--endpoint", help="public address written into .conf files")
    p_wgon.add_argument("--mtu", type=int, help="tunnel MTU, 1280-1500 (new installs: 1280)")
    p_wgon.add_argument("--keepalive", type=int, help="PersistentKeepalive seconds in exported files (0 = off, default 25)")
    p_dns = sub.add_parser("dns", help="how the bridge resolves destination names: system or doh (poison-resistant)")
    p_dns.add_argument("mode", choices=["system", "doh"])
    p_dns.add_argument("--servers", help="comma list of bare-IP DoH servers (default 1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4)")
    p_dns.add_argument("--tcp53", action="store_true", help="allow plain DNS over TCP/53 as a last resort")
    p_sd = sub.add_parser("smart-dns", help="optional authorized per-domain resolver for direct routes")
    sd = p_sd.add_subparsers(dest="smart_dns_command", required=True)
    sd.add_parser("show", help="show Smart DNS scope only (no other configuration)")
    p_sd_set = sd.add_parser("set", help="configure an authorized Smart DNS provider; no fallback")
    p_sd_set.add_argument("--domain", action="append", required=True, help="domain suffix (repeat)")
    p_sd_set.add_argument("--server", action="append", required=True, help="approved public resolver IP (repeat)")
    p_sd_set.add_argument("--transport", choices=["tcp", "udp"], default="tcp",
                          help="DNS transport (default tcp); UDP retries TCP only on valid truncation")
    p_sd_set.add_argument("--default", choices=["off", "on"], dest="default_mode",
                          help="Bridge default (off=normal, on=Smart DNS); omitted preserves existing policy, new policy defaults off")
    p_sd_set.add_argument("--provider", choices=["shecan"], help="label the authorized resolver as Shecan; otherwise generic Smart DNS")
    p_sd_set.add_argument("--provider-approved", action="store_true", required=True,
                          help="confirm provider authorization and selected DNS transport, including truncation retry")
    p_sd_default = sd.add_parser("default", help="set Bridge default independently of provider availability")
    p_sd_default.add_argument("mode", choices=["on", "off"])
    sd.add_parser("disable", help="disable Smart DNS, restore ordinary direct name resolution")
    p_dc = sub.add_parser("dns-config", help="DNS settings file for users: mobileconfig, android, chrome, resolved, dnscrypt")
    p_dc.add_argument("kind", choices=["mobileconfig", "android", "chrome", "resolved", "dnscrypt"])
    p_dc.add_argument("--server", default="1.1.1.1", help="bare-IP DoH server (default 1.1.1.1)")
    p_dc.add_argument("-o", "--output", help="write to this file (default: print)")
    sub.add_parser("wireguard-safe-defaults", help="set WireGuard MTU 1280 and keepalive 25 (existing installs keep their values until this)")
    p_vs = sub.add_parser("vpnserver", help="also act as an OpenVPN / SSTP / L2TP / PPTP server (bridge stays a bridge)")
    p_vs.add_argument("protocol", choices=["openvpn", "sstp", "l2tp", "pptp"])
    p_vs.add_argument("state", choices=["on", "off"])
    p_vs.add_argument("--port", type=int)
    p_vs.add_argument("--proto", choices=["udp", "tcp"], help="openvpn only")
    p_vs.add_argument("--psk", help="l2tp: IPsec pre-shared key")
    p_vs.add_argument("--no-tls-crypt", action="store_true", help="openvpn: needed for MikroTik clients")
    p_vs.add_argument("--endpoint", help="public address written into client files")
    p_ovpn = sub.add_parser("ovpn", help="client .ovpn of the OpenVPN server (turn it on and start the server first)")
    p_ovpn.add_argument("name")
    p_ovpn.add_argument("--host", default="")
    p_mt = sub.add_parser("mikrotik", help="RouterOS commands that make a MikroTik a client of this bridge")
    p_mt.add_argument("name")
    p_mt.add_argument("type", choices=["wireguard", "sstp", "l2tp", "pptp", "ovpn"])
    p_mt.add_argument("--host", default="")
    p_mt.add_argument("--lan", default="192.168.88.0/24", help="router LAN that goes through the bridge")
    p_up = sub.add_parser("upstream", help="upstream VPNs the bridge itself goes out through (double VPN)")
    up_sub = p_up.add_subparsers(dest="up_command", required=True)
    up_sub.add_parser("list")
    p_upadd = up_sub.add_parser("add", help="add or replace an upstream")
    p_upadd.add_argument("name")
    p_upadd.add_argument("type", choices=["tor", "link", "socks5", "http"])
    p_upadd.add_argument("value", nargs="?", default="",
                         help="link: the link or a path to a WireGuard .conf; socks5/http: host:port")
    p_upadd.add_argument("--username", default="")
    p_upadd.add_argument("--password", default="")
    p_upadd.add_argument("--no-udp", action="store_true")
    p_upadd.add_argument("--exit-countries", default="", help="tor: e.g. de,nl")
    p_upadd.add_argument("--bridge", action="append", default=[], help="tor: a bridge line (repeat)")
    up_sub.add_parser("remove").add_argument("name")
    p_upd = up_sub.add_parser("default", help="way out for everything without a rule")
    p_upd.add_argument("name")
    p_route = sub.add_parser("route", help="which services/domains go out through which upstream")
    route_sub = p_route.add_subparsers(dest="route_command", required=True)
    route_sub.add_parser("list")
    p_radd = route_sub.add_parser("add")
    p_radd.add_argument("upstream", help="upstream name, direct or block")
    p_radd.add_argument("--service", action="append", default=[], help="ai, telegram, meta, youtube, x (repeat)")
    p_radd.add_argument("--domain", action="append", default=[], help="e.g. gemini.google.com (repeat)")
    p_radd.add_argument("--ip", action="append", default=[], help="IP range, e.g. 1.2.3.0/24 (repeat)")
    p_radd.add_argument("--user", action="append", default=[], help="only for these users (repeat)")
    route_sub.add_parser("remove").add_argument("number", type=int, help="rule number from 'route list'")
    p_self = sub.add_parser("self-update", help="update this bridge server from GitHub")
    p_self.add_argument("--check", action="store_true", help="only show whether a newer version exists")
    p_auto = sub.add_parser("auto-update", help="install new bridge versions from GitHub automatically")
    p_auto.add_argument("state", choices=["on", "off"])
    p_auto.add_argument("--hours", type=float, default=0, help="check interval (default 6)")
    p_eng = sub.add_parser("engine", help="VLESS+Reality (TCP) and Hysteria2 (UDP) through sing-box; same users and quotas")
    p_eng.add_argument("protocol", choices=["reality", "hysteria2"])
    p_eng.add_argument("state", choices=["on", "off"])
    p_eng.add_argument("--port", type=int, help="reality: TCP port (default 2053); hysteria2: UDP port (default: the Bridge port)")
    p_eng.add_argument("--sni", help="reality: a real site with TLS 1.3 + h2 (see sni-scan); default www.microsoft.com")
    p_eng.add_argument("--obfs", choices=["on", "off"], help="hysteria2: salamander obfuscation")
    p_audit = sub.add_parser("audit", help="check this server: hosting risk, BBR, open ports (changes nothing)")
    p_audit.add_argument("--json", action="store_true")
    p_audit.add_argument("--lang", choices=["en", "fa"], default="en")
    p_sni = sub.add_parser("sni-scan", help="find SNI names that answer with TLS 1.3 + h2 (for the Bridge SNI field)")
    p_sni.add_argument("names", nargs="*", help="names to test (default: a list of large sites)")
    p_sni.add_argument("--json", action="store_true")
    p_bbr = sub.add_parser("bbr", help="Linux: BBR congestion control (status, on with --yes, off restores)")
    p_bbr.add_argument("action", choices=["status", "on", "off"])
    p_bbr.add_argument("--yes", action="store_true", help="confirm turning BBR on")
    p_pin = sub.add_parser("hosts-pin", help="Linux: pin the update hosts (GitHub/jsDelivr) to nodes that just "
                           "delivered a verified download, in /etc/hosts (also helps apt/pip on this server)")
    p_pin.add_argument("--remove", action="store_true", help="remove Tapik's block from the hosts file")
    p_pin.add_argument("--hosts-file", default="/etc/hosts")
    p_doc = sub.add_parser("doctor", help="network diagnostics from this server (DNS, DoH, ports, DPI, QUIC, MTU)")
    from .diagnose.__main__ import add_arguments as doctor_arguments
    doctor_arguments(p_doc)
    args = parser.parse_args(argv)

    if args.command == "doctor":
        from .diagnose.__main__ import main_with as doctor_main
        return doctor_main(args)

    if args.command == "hosts-pin":
        return hosts_pin(args.hosts_file, args.remove)

    if args.command in ("sni-scan", "bbr"):
        return server_tools(args)

    if args.command == "audit":
        from . import audit as au
        cfg = load(args.config) if os.path.exists(args.config) else {}
        findings = au.audit(cfg)
        if args.json:
            print(json.dumps(findings, ensure_ascii=False, indent=1))
        else:
            print("\n".join(au.report_lines(findings, args.lang)))
        return 0

    if args.command == "init":
        if os.path.exists(args.config) and not args.force:
            raise SystemExit(f"{args.config} already exists (use --force to overwrite).")
        cfg = dict(CONFIG_TEMPLATE, port=args.port, tls=not args.no_tls, path=args.path, fallback=args.fallback)
        save(args.config, cfg)
        print(f"Created {args.config}. Add users with: python -m tapik_bridge.admin add <name>")
        return 0

    if args.command == "routes":
        from . import route_access
        try:
            if args.routes_cmd == "register":
                route_access.save_registration(args.config, args.name, args.kind, args.port, args.isolated)
                print("Service registered. Account permission has not been granted.")
            elif args.routes_cmd == "grant":
                route_access.save_access(args.config, args.name, args.allow,
                                         allow_default=args.bridge_default == "on", allow_dns=args.smart_dns_choice == "on")
                print("Account permissions saved; reconnect to refresh.")
            else:
                for name, kind in sorted(route_access.eligible(load(args.config)).items()):
                    print(f"{name}: {kind}")
        except (ValueError, OSError) as exc:
            raise SystemExit(str(exc))
        return 0

    if args.command == "smart-dns":
        from . import smartdns_config
        try:
            if args.smart_dns_command == "show":
                policy = smartdns_config.current_policy(args.config)
            elif args.smart_dns_command == "set":
                policy = smartdns_config.save_policy(args.config, args.domain, args.server,
                                                     approved=args.provider_approved, transport=args.transport,
                                                     default_mode=args.default_mode, provider=args.provider)
            elif args.smart_dns_command == "default":
                policy = smartdns_config.save_default(args.config, args.mode)
            else:
                policy = smartdns_config.save_policy(args.config)
        except (ValueError, OSError) as error:
            raise SystemExit(f"Smart DNS: {error}")
        print(smartdns_config.describe(policy))
        return 0

    cfg = load(args.config)
    cfg.setdefault("users", [])

    if args.command == "add":
        if any(u.get("name") == args.name for u in cfg["users"]):
            raise SystemExit(f"User {args.name!r} already exists.")
        entry = {"name": args.name, "password": args.password or secrets.token_urlsafe(12), "enabled": True}
        apply_limits(entry, args)
        cfg["users"].append(entry)
        save(args.config, cfg)
        print(f"User {args.name} added.")
        print_client_settings(cfg, entry)
    elif args.command == "set":
        entry = find(cfg, args.name)
        if args.clear_ports:
            entry.pop("ports", None)
        apply_limits(entry, args)
        save(args.config, cfg)
        print(f"User {args.name} updated.")
    elif args.command == "remove":
        entry = find(cfg, args.name)
        cfg["users"].remove(entry)
        save(args.config, cfg)
        print(f"User {args.name} removed.")
    elif args.command in ("enable", "disable"):
        find(cfg, args.name)["enabled"] = args.command == "enable"
        save(args.config, cfg)
        print(f"User {args.name} {args.command}d.")
    elif args.command == "reset":
        find(cfg, args.name)["reset_usage"] = secrets.token_hex(4)
        save(args.config, cfg)
        print(f"Traffic counter of {args.name} will be reset by the running server.")
    elif args.command == "kick":
        find(cfg, args.name)
        send_command(args.config, cfg, {"action": "kick_user", "user": args.name})
        print(f"{args.name} will be disconnected within a few seconds (clients still running reconnect; "
              f"use 'disable' to block).")
    elif args.command == "show":
        print_client_settings(cfg, find(cfg, args.name))
    elif args.command == "publish":
        publish(args, cfg)
    elif args.command == "unpublish":
        entry = (cfg.get("client_updates") or {}).pop(args.platform, None)
        save(args.config, cfg)
        print(f"{args.platform} update {'removed' if entry else 'was not published'}.")
    elif args.command == "self-update":
        self_update(args, cfg)
    elif args.command == "auto-update":
        cfg["auto_update"] = args.state == "on"
        if args.hours:
            cfg["auto_update_hours"] = args.hours
        save(args.config, cfg)
        print(f"Automatic update {args.state}" + (f" (checks GitHub every {cfg.get('auto_update_hours', 6):g} h)"
                                                 if cfg["auto_update"] else ""))
    elif args.command == "links":
        from .inbounds import user_links
        from .engine import load_state as engine_state
        entry = find(cfg, args.name)
        host = args.host or guess_public_ip()
        data_dir = os.path.join(os.path.dirname(os.path.abspath(args.config)), cfg.get("data_dir", "bridge_data"))
        for kind, link in user_links(cfg, entry, host, engine_state(data_dir)).items():
            print(f"{kind}: {link}")
            print_qr(link, args.qr, f"{args.qr_file}-{kind}.svg" if args.qr_file else "")
    elif args.command == "wg-conf":
        from .wireguard import client_conf
        info,wg=wireguard_profile_info(args.config,args.name,args.wait)
        conf = client_conf(info, args.host or wg["endpoint"] or guess_public_ip(), args.name)
        print(conf)
        print_qr(conf, args.qr, args.qr_file)
    elif args.command == "engine":
        from .engine import settings as engine_settings
        eng = cfg.setdefault("engine", {}).setdefault(args.protocol, {})
        eng["enabled"] = args.state == "on"
        if args.port:
            eng["port"] = args.port
        if args.sni is not None:
            eng["sni"] = args.sni
        if args.obfs is not None:
            eng["obfs"] = args.obfs == "on"
        try:
            engine_settings(cfg)
        except ValueError as error:
            raise SystemExit(str(error))
        save(args.config, cfg)
        print(f"{args.protocol} {args.state}. A running server picks this up within seconds; "
              "user links: python -m tapik_bridge.admin links <name>")
    elif args.command == "wireguard":
        wg = cfg.setdefault("wireguard", {})
        wg["enabled"] = args.state == "on"
        if args.port:
            wg["port"] = args.port
        if args.endpoint is not None:
            wg["endpoint"] = args.endpoint
        if args.mtu is not None:
            if not 1280 <= args.mtu <= 1500:
                raise SystemExit("MTU must be 1280-1500")
            wg["mtu"] = args.mtu
        elif "mtu" not in wg:
            from .wireguard import DEFAULT_MTU
            wg["mtu"] = DEFAULT_MTU
        if args.keepalive is not None:
            if not 0 <= args.keepalive <= 600:
                raise SystemExit("keepalive must be 0-600 seconds")
            wg["keepalive"] = args.keepalive
        save(args.config, cfg)
        print(f"WireGuard {args.state}" + (f" (UDP port {wg.get('port', 51820)}: open it in the firewall)"
                                          if wg["enabled"] else ""))
    elif args.command == "dns":
        cfg["dns_mode"] = args.mode
        if args.servers:
            import ipaddress as _ip
            servers = [x.strip() for x in args.servers.split(",") if x.strip()]
            for x in servers:
                _ip.ip_address(x)
            cfg["doh_servers"] = servers
        cfg["dns_tcp53"] = bool(args.tcp53)
        save(args.config, cfg)
        print(f"DNS: {args.mode}" + (" (" + ", ".join(cfg.get("doh_servers") or ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]) + ")"
                                     if args.mode == "doh" else "") + ". The running bridge picks this up by itself.")
    elif args.command == "dns-config":
        from .dnsconfig import render
        text = render(args.kind, args.server)
        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            print(f"Written: {args.output}")
        else:
            print(text)
    elif args.command == "wireguard-safe-defaults":
        from .wireguard import safe_defaults
        changed = safe_defaults(cfg)
        save(args.config, cfg)
        print("WireGuard: MTU 1280, keepalive 25" + (f" (changed: {', '.join(changed)}). Send users new .conf files."
                                                   if changed else " (already set)."))
    elif args.command == "vpnserver":
        vs = cfg.setdefault("vpn_servers", {})
        entry = vs.setdefault(args.protocol, {})
        entry["enabled"] = args.state == "on"
        for key, value in (("port", args.port), ("proto", args.proto), ("psk", args.psk)):
            if value:
                entry[key] = value
        if args.no_tls_crypt:
            entry["tls_crypt"] = False
        if args.endpoint is not None:
            vs["endpoint"] = args.endpoint
        if args.protocol == "l2tp" and entry["enabled"] and not entry.get("psk"):
            entry["psk"] = secrets.token_urlsafe(12)
            print(f"IPsec pre-shared key: {entry['psk']}")
        save(args.config, cfg)
        print(f"{args.protocol} server {args.state}. Needs Linux and root; the running bridge picks this up by itself."
              + (" Open the port in the firewall." if entry["enabled"] else ""))
    elif args.command in ("ovpn", "mikrotik"):
        from . import vpnserver
        find(cfg, args.name)
        data_dir = os.path.join(os.path.dirname(os.path.abspath(args.config)), cfg.get("data_dir", "bridge_data"))
        kind = "ovpn" if args.command == "ovpn" else "mikrotik-" + args.type
        try:
            print(vpnserver.export(cfg, data_dir, args.name, kind, args.host, getattr(args, "lan", "192.168.88.0/24")),
                  end="")
        except (ValueError, OSError) as error:
            raise SystemExit(str(error))
    elif args.command == "upstream":
        upstreams = cfg.setdefault("upstreams", [])
        if args.up_command == "list":
            from .upstream import upstream_summary
            for u in upstreams:
                print(f"{u.get('name'):<14}{u.get('type'):<8}{upstream_summary(u)}")
            print(f"default: {cfg.get('default_upstream') or 'direct'}")
        elif args.up_command == "add":
            entry = {"name": args.name, "type": args.type}
            if args.type == "link":
                value = args.value
                if value and os.path.isfile(value):
                    with open(value, "r", encoding="utf-8") as f:
                        value = f.read()
                from .links import LinkError, link_to_outbound
                try:
                    link_to_outbound(value, "check")
                except (LinkError, ValueError) as error:
                    raise SystemExit(f"This link cannot be used: {error}")
                entry["link"] = value.strip()
            elif args.type in ("socks5", "http"):
                host, _, port = args.value.rpartition(":")
                if not host or not port.isdigit():
                    raise SystemExit("Give host:port")
                entry.update({"server": host.strip("[]"), "port": int(port)})
                if args.username:
                    entry.update({"username": args.username, "password": args.password})
                if args.type == "socks5":
                    entry["udp"] = not args.no_udp
            else:
                if args.exit_countries:
                    entry["exit_countries"] = args.exit_countries
                if args.bridge:
                    entry["bridges"] = args.bridge
            cfg["upstreams"] = [u for u in upstreams if u.get("name") != args.name] + [entry]
            save(args.config, cfg)
            print(f"Upstream {args.name} saved.")
        elif args.up_command == "remove":
            cfg["upstreams"] = [u for u in upstreams if u.get("name") != args.name]
            save(args.config, cfg)
            print(f"Upstream {args.name} removed.")
        elif args.up_command == "default":
            cfg["default_upstream"] = args.name
            save(args.config, cfg)
            print(f"Default way out: {args.name}")
    elif args.command == "route":
        rules = cfg.setdefault("route_rules", [])
        if args.route_command == "list":
            from .upstream import rule_summary
            for i, rule in enumerate(rules, 1):
                users = ", ".join(rule.get("users") or []) or "everyone"
                print(f"{i}. {rule_summary(rule)}  [{users}]  -> {rule.get('upstream')}")
            print(f"*. everything else -> {cfg.get('default_upstream') or 'direct'}")
        elif args.route_command == "add":
            if not (args.service or args.domain or args.ip):
                raise SystemExit("Give --service, --domain or --ip")
            rule = {"upstream": args.upstream}
            for key, value in (("services", args.service), ("domains", args.domain), ("ip_cidr", args.ip),
                               ("users", args.user)):
                if value:
                    rule[key] = value
            rules.append(rule)
            save(args.config, cfg)
            print(f"Rule {len(rules)} added.")
        elif args.route_command == "remove":
            if not 1 <= args.number <= len(rules):
                raise SystemExit("No such rule")
            rules.pop(args.number - 1)
            save(args.config, cfg)
            print("Rule removed.")
    elif args.command == "list":
        usage = usage_of(args.config, cfg)
        print(f"{'user':<16}{'ports':<14}{'speed Mbps':<12}{'used/quota GB':<18}{'expires':<12}state")
        for u in cfg["users"]:
            used = usage.get(u["name"], {}).get("bytes", 0) / GB
            quota = u.get("quota_gb") or 0
            speed = u.get("speed_mbps") or 0
            if "upload_mbps" in u or "download_mbps" in u:
                speed = f"{u.get('upload_mbps', speed) or '-'}/{u.get('download_mbps', speed) or '-'}"
            ports = ",".join(str(p) for p in u.get("ports", [])) or f"{cfg.get('port')}*"
            print(f"{u['name']:<16}{ports:<14}{str(speed or '-'):<12}"
                  f"{used:>7.2f}/{(quota or '-')!s:<10}{u.get('expires') or '-':<12}"
                  f"{'on' if u.get('enabled', True) else 'off'}")
        print("(* = shared default port; the usage file is updated every 15 s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
