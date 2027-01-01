"""Register an operator-managed OpenVPN sidecar as a TCP egress, without OS changes.

This module does not run OpenVPN, read provider profiles, contact a proxy, or make
any routing/ACL decisions. The operator owns the tunnel, DNS, and its kill switch.
"""
import argparse
import json
import re


def build_openvpn_egress(name, port, *, isolated):
    """Generate one bridge upstream for a loopback-only, isolated SOCKS5 service.

    isolated=True is the administrator's attestation, not a tunnel health check.
    Input is intentionally limited: no remote socket, credentials, config file,
    command, or OpenVPN directive can be supplied to this adapter.
    """
    if isolated is not True:
        raise ValueError("confirm the isolated sidecar and its fail-closed routing first")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", name):
        raise ValueError("use a lowercase route ID of 1 to 48 ASCII letters, digits, underscores or hyphens")
    if name in {"block", "direct", "default", "auto"}:
        raise ValueError("reserved route ID")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("specify the loopback SOCKS5 port (1..65535)")
    return {"name": name, "type": "socks5", "provider": "openvpn-sidecar",
            "server": "127.0.0.1", "port": port, "udp": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=(
        "Print a TCP-only OpenVPN sidecar upstream entry. Does not start a tunnel, "
        "edit a configuration, or grant any access."))
    parser.add_argument("--name", required=True, help="unique upstream ID, e.g. ovpn-office")
    parser.add_argument("--port", required=True, type=int, help="local SOCKS5 listener port")
    parser.add_argument("--confirm-isolated", action="store_true",
                        help="I control this loopback SOCKS5 service; its TCP and DNS cannot exit outside the VPN")
    args = parser.parse_args(argv)
    try:
        upstream = build_openvpn_egress(args.name, args.port, isolated=args.confirm_isolated)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(upstream, indent=2))


if __name__ == "__main__":
    main()
