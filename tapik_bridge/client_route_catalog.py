"""Render an authenticated Bridge account without exposing private provider fields."""
from dataclasses import dataclass
from .egress_policy import _name
from .client_service_routing import discovery, ServiceCatalog


@dataclass(frozen=True)
class Choice:
    mode: str
    route: str
    label: str
    enabled: bool


@dataclass(frozen=True)
class Account:
    balance: str
    state: str
    choices: tuple
    service_routing: ServiceCatalog | None = None


def _amount(info, key):
    if key not in info:
        return "نامشخص"
    n = info[key]
    if n is None:
        return "نامحدود" if key == "remaining_bytes" else "بدون انقضا"
    if type(n) is not int or not 0 <= n <= 2**63 - 1:
        return "نامشخص"
    if key == "days_remaining":
        return f"{n} روز"
    for unit, size in (("GiB", 2**30), ("MiB", 2**20), ("KiB", 1024)):
        if n >= size:
            return f"{n / size:,.2f} {unit}"
    return f"{n} B"


def account(info):
    info = info if isinstance(info, dict) else {}
    balance = "حجم باقی‌مانده: {}  |  اعتبار: {}".format(
        _amount(info, "remaining_bytes"), _amount(info, "days_remaining"))
    cat = info.get("route_catalog")
    service_catalog = discovery(info)
    invalid = Account(balance, "فهرست مسیرها تأیید نشده؛ مسیری خودکار انتخاب نمی‌شود.", (), service_catalog)
    if (not isinstance(cat, dict) or type(cat.get("version")) is not int or cat["version"] != 1
            or type(cat.get("bridge_default_allowed")) is not bool or type(cat.get("smart_dns_choice")) is not bool
            or type(cat.get("routes")) is not list or len(cat["routes"]) > 512):
        return invalid
    choices = []
    if cat["bridge_default_allowed"]:
        choices.append(Choice("inherit", "", "پیش‌فرض بریج", True))
    dns = info.get("smart_dns")
    if (cat["smart_dns_choice"] and cat["bridge_default_allowed"] and isinstance(dns, dict)
            and type(dns.get("version")) is int and dns["version"] == 1 and dns.get("client_choice") is True):
        if dns.get("configured") is True:
            label = "شکن" if dns.get("provider") in ("shecan", "shekan") else "ارائه‌دهنده تنظیم‌شده"
            choices.append(Choice("on", "", f"DNS هوشمند بریج ({label})", True))
        choices.append(Choice("off", "", "بریج بدون DNS هوشمند", True))
    kinds = {"direct":"Direct", "tor":"Tor", "socks5":"SOCKS5"}
    seen = set()
    for row in cat["routes"]:
        if not isinstance(row, dict):
            return invalid
        try:
            name = _name(row.get("id"))
        except ValueError:
            return invalid
        kind = row.get("kind")
        if name in seen or type(row.get("available")) is not bool:
            return invalid
        seen.add(name)
        transport = row.get("transport")
        supported = isinstance(kind, str) and kind in kinds and (
            transport == "tcp-ip-only" or (kind == "tor" and transport == "tcp-ip-tor-domain"))
        label = kinds[kind] if supported else "پشتیبانی‌نشده"
        if kind == "socks5" and row.get("provider") == "openvpn-sidecar":
            label = "OpenVPN via SOCKS5"
        enabled = supported and row["available"] and row.get("health") != "unavailable"
        choices.append(Choice("named", name, f"{name} · {label} · SOCKS محلی" + ("" if enabled else " · غیرفعال"), enabled))
    return Account(balance, "مسیرهای مجاز حساب؛ سلامت اتصال هنگام استفاده بررسی می‌شود." if choices else
                   "هیچ مسیر مجازی برای این حساب ثبت نشده است.", tuple(choices), service_catalog)


def apply_choice(profile, snapshot, selected):
    """Windows persistence only. Changing to local SOCKS must be explicitly confirmed by UI."""
    from .windows_egress import save_profile_mode
    if (profile.get("protocol") != "Tapik Bridge" or profile.get("bridge_transport", "tapik") != "tapik"
            or profile.get("bridge_tls", True) is not True or selected not in snapshot.choices or not selected.enabled):
        raise ValueError("این انتخاب برای این پروفایل مجاز نیست.")
    updated = dict(profile)
    if selected.mode == "named":
        updated["use_tun"] = False
    return save_profile_mode(updated, selected.mode, selected.route)
