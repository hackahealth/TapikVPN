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
    "docs/windows-client.md", "docs/bridge-server.md", "CHANGELOG.md",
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="TapikVPN bridge user management")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    sub = parser.add_subparsers(dest="command", required=True)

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
    p_pub = sub.add_parser("publish", help="offer a client update to every user of this bridge")
    p_pub.add_argument("platform", choices=["android", "windows"])
    p_pub.add_argument("path", help="APK for android; project folder or zip for windows")
    p_pub.add_argument("--version", required=True)
    p_pub.add_argument("--min-version", default="", help="older clients must update before connecting")
    p_pub.add_argument("--notes", default="", help="short release notes shown to users")
    sub.add_parser("unpublish").add_argument("platform", choices=["android", "windows"])
    args = parser.parse_args(argv)

    if args.command == "init":
        if os.path.exists(args.config) and not args.force:
            raise SystemExit(f"{args.config} already exists (use --force to overwrite).")
        cfg = dict(CONFIG_TEMPLATE, port=args.port, tls=not args.no_tls, path=args.path, fallback=args.fallback)
        save(args.config, cfg)
        print(f"Created {args.config}. Add users with: python -m tapik_bridge.admin add <name>")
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
    elif args.command == "links":
        from .inbounds import user_links
        entry = find(cfg, args.name)
        host = args.host or guess_public_ip()
        for kind, link in user_links(cfg, entry, host).items():
            print(f"{kind}: {link}")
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
