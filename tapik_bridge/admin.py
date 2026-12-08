"""Manage bridge_server.json (the running server reloads it automatically).

    python -m tapik_bridge.admin init [--port 443] [--no-tls] [--path /ws] [--fallback 127.0.0.1:8080]
    python -m tapik_bridge.admin add ali --port 8443 --speed 20 --quota 50 --days 30
    python -m tapik_bridge.admin set ali --speed 0 --quota 100 --expires 2027-06-01
    python -m tapik_bridge.admin disable ali | enable ali | remove ali
    python -m tapik_bridge.admin reset ali          # zero the traffic counter
    python -m tapik_bridge.admin list

speed: Mbps per direction (0 = unlimited); quota: GB upload+download (0 = unlimited).
"""

import argparse
import datetime
import json
import os
import secrets
import socket
import sys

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
    "users": [],
}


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

    p_add = sub.add_parser("add", help="add a user")
    p_add.add_argument("name")
    limit_args(p_add)
    p_set = sub.add_parser("set", help="change a user")
    p_set.add_argument("name")
    p_set.add_argument("--clear-ports", action="store_true", help="accept the user on every port")
    limit_args(p_set)
    for cmd in ("remove", "enable", "disable", "reset", "show"):
        sub.add_parser(cmd).add_argument("name")
    sub.add_parser("list")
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
    elif args.command == "show":
        print_client_settings(cfg, find(cfg, args.name))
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
