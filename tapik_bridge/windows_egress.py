"""Windows named Bridge profiles: explicit local SOCKS only.

No automatic provider discovery, system proxy/TUN/route/DNS/firewall edits,
or legacy protocol fallback. Network operations are limited to the user's
configured Bridge client and its authenticated, negotiated local listener.
"""
from .client import BridgeClient, BridgeError
from .egress_policy import _name as egress_name
from .client_service_routing import PROFILE_KEY as SERVICE_KEY, normalize_policy

PROFILE_KEY = "bridge_egress_route"
LOCAL_MODE = "named-egress"
SERVICE_MODE = "service-routing"
SERVICE_UDP_KEY = "bridge_service_udp"
MODE_LABELS = {
    "inherit": "Bridge default (legacy / inherit)",
    "off": "Ordinary Bridge (Smart DNS off, if allowed)",
    "on": "Bridge Smart DNS (operator provider, if allowed)",
    "named": "Operator-approved named upstream (local SOCKS only)",
    "service": "Bridge service routing (configure in Routes and account)",
    "invalid": "Invalid saved selection — choose a valid mode",
}


class NamedEgressCancelled(Exception):
    pass


def has_named_egress(profile):
    value = profile.get(PROFILE_KEY)
    return SERVICE_KEY in profile or profile.get(SERVICE_UDP_KEY,False) is not False or (value is not None and value != "")


def route_for_profile(profile):
    """Missing/null/blank means inherited legacy behavior. Never strip invalid names."""
    udp=profile.get(SERVICE_UDP_KEY,False)
    if type(udp) is not bool or (udp and SERVICE_KEY not in profile):
        raise ValueError("Named service UDP requires a service policy")
    if not has_named_egress(profile):
        return None
    if SERVICE_KEY in profile:
        policy=normalize_policy(profile[SERVICE_KEY])
        if udp and "direct" not in (*policy["groups"].values(),policy["default"]):
            raise ValueError("Named service UDP requires a selected direct route")
        if profile.get(PROFILE_KEY) not in (None, ""):
            raise ValueError("Service routing and a single named route cannot be combined")
        route = SERVICE_MODE
    else:
        route = egress_name(profile[PROFILE_KEY])
    if profile.get("protocol") != "Tapik Bridge" or profile.get("bridge_transport", "tapik") != "tapik":
        raise ValueError("Named egress requires the native Tapik Bridge transport")
    if profile.get("bridge_tls", True) is not True:
        raise ValueError("Named egress requires TLS and an acknowledged MUX session")
    if profile.get("bridge_smart_dns", "inherit") != "inherit":
        raise ValueError("Named egress cannot be combined with an explicit Smart DNS choice")
    if profile.get("use_tun", True) is not False:
        raise ValueError("Named egress requires TUN off (local SOCKS listener only)")
    return route


def save_profile_route(profile, value):
    """Validate a profile copy before serialization; no endpoint fields are accepted as names."""
    result = dict(profile)
    result[PROFILE_KEY] = "" if value is None else value
    route_for_profile(result)
    return result


def profile_mode(profile):
    if has_named_egress(profile):
        try:
            route_for_profile(profile)
        except ValueError:
            return "invalid"
        return "service" if SERVICE_KEY in profile else "named"
    mode = profile.get("bridge_smart_dns", "inherit")
    return mode if mode in ("inherit", "off", "on") else "invalid"


def save_profile_mode(profile, mode, route_name=""):
    """An explicit single-route choice may replace a saved service policy."""
    profile = dict(profile)
    if mode == "service":
        route_for_profile(profile)
        if SERVICE_KEY not in profile:
            raise ValueError("Configure service routing from Routes and account")
        return profile
    profile.pop(SERVICE_KEY, None)
    profile.pop(SERVICE_UDP_KEY,None)
    if mode == "named":
        if not isinstance(route_name, str) or not route_name:
            raise ValueError("Enter the exact operator-approved upstream name")
        result = dict(profile, bridge_smart_dns="inherit")
        return save_profile_route(result, route_name)
    if mode not in ("inherit", "off", "on"):
        raise ValueError("Choose a valid Bridge route mode")
    result = dict(profile, bridge_smart_dns=mode)
    return save_profile_route(result, "")


def scope_label(capability):
    if capability == "tcp-udp-service-policy":
        return "Named TCP + confirmed direct-only UDP/QUIC; local SOCKS only"
    if capability == "tcp-service-policy":
        return "Service policy / original hostname TCP; local SOCKS only"
    if capability == "tcp-ip-only":
        return "numeric TCP only"
    if capability == "tcp-ip-tor-domain":
        return "numeric TCP + permitted domains on TCP 80/443"
    return None


def validate_ping(info, route):
    ack = info.get("egress") if isinstance(info, dict) else None
    if (not isinstance(ack, dict) or type(ack.get("version")) is not int
            or ack["version"] != 1 or ack.get("accepted") is not True
            or ack.get("route") != route or scope_label(ack.get("transport")) is None):
        raise BridgeError("Bridge did not acknowledge the named route")


def current_scope(client, expected_route):
    if type(getattr(client, 'service_routing', None)) is dict:
        if client.negotiated_service_routing != client.service_routing:
            return None
        return 'tcp-udp-service-policy' if getattr(client,'negotiated_service_udp',False) is True else 'tcp-service-policy'
    ack = getattr(client, "negotiated_egress", None)
    if (not isinstance(ack, dict) or ack.get("route") != expected_route
            or scope_label(ack.get("transport")) is None):
        return None
    return ack["transport"]


def preview(profile):
    if not has_named_egress(profile):
        return MODE_LABELS[profile_mode(profile)]
    try:
        route = route_for_profile(profile)
    except ValueError:
        return "Invalid named egress profile — connection refused"
    if SERVICE_KEY in profile:
        suffix="TCP + requested named direct UDP/QUIC (requires fresh ACK)" if profile.get(SERVICE_UDP_KEY) else "TCP only"
        return f"Service routing: managed groups + explicit default | local SOCKS, {suffix}"
    return f"Requested upstream {route} | local SOCKS only; scope after server acknowledgement"


def consent_text(route, *, service=False, service_udp=False):
    if service:
        udp_text="Only explicitly approved direct hostname UDP/QUIC is enabled; other UDP is blocked." if service_udp else "UDP is blocked."
        return f"Use the saved service routing policy? The Bridge must acknowledge the complete policy. Local SOCKS only; applications must pass original hostnames for classification. {udp_text} No automatic fallback. Other device traffic is unchanged. This is not a whole-device VPN."
    return (f"Open a local SOCKS listener using operator-provided upstream '{route}'?\n\n"
            "The Bridge must acknowledge this name. Any local process connecting to the "
            "loopback SOCKS address can use it; configure intended apps. This connection does not restrict local processes. This is NOT a full-device VPN, "
            "general browsing, DNS/UDP protection, or a claim of provider security. "
            "Other traffic retains its existing network paths. System proxy, DNS, firewall, "
            "TUN and routing settings will not be changed. No alternative route or automatic "
            "fallback will be tried. The exact numeric/domain capability is shown after login.")


def start_named_proxy(profile, *, confirmed, cancelled=lambda: False, factory=BridgeClient,
                      known_hosts_path, log, client_version="", device_id="", device_name=""):
    """Connect only to the configured Bridge and return one acknowledged listener.

    Confirmation is per connection, not a stored profile property.
    The live MUX acknowledgement (not the earlier PING) controls readiness.
    On any denial/error/cancellation the client is stopped, with no retries
    to another port/protocol/route or external discovery.
    """
    route = route_for_profile(profile)
    if route is None or confirmed is not True:
        raise BridgeError("Named egress needs explicit connection consent")
    if cancelled():
        raise NamedEgressCancelled()
    service = profile.get(SERVICE_KEY)
    kwargs = {"service_routing":normalize_policy(service)} if SERVICE_KEY in profile else {"egress_route":route}
    udp=profile.get(SERVICE_UDP_KEY,False)
    if udp:
        kwargs.update(service_udp=True,block_quic=False)
    client = factory(
        profile["server"], int(profile["port"]), profile["username"], profile["password"],
        use_tls=True, use_mux=True, domain=profile.get("bridge_domain", ""),
        sni=profile.get("bridge_sni", ""), path=profile.get("bridge_path") or "/",
        listen_host="127.0.0.1", listen_port=0, known_hosts_path=known_hosts_path, log=log,
        client_platform="windows", client_version=client_version,
        device_id=device_id, device_name=device_name,
        tls_fragment=profile.get("bridge_fragment", ""), smart_dns_mode="inherit", **kwargs,
    )
    success = False
    try:
        from .client_route_catalog import account
        ping = client.test()
        if service is None:
            validate_ping(ping, route)
        else:
            from .client_service_routing import validate_ack
            validate_ack(ping, service)
        client.verified_account_snapshot = account(ping)
        update = client.available_update()
        if update and update[1]:
            raise BridgeError("A Bridge client update is required; update manually before named egress")
        if cancelled():
            raise NamedEgressCancelled()
        port = client.start()
        if cancelled():
            raise NamedEgressCancelled()
        scope = current_scope(client, route)
        if scope is None or (udp and scope!="tcp-udp-service-policy") or type(port) is not int or not 1 <= port <= 65535:
            raise BridgeError("Named egress MUX was not acknowledged")
        success = True
        return client, port, scope
    finally:
        if not success:
            client.stop()
