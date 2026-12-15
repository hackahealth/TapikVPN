"""Validate local client configuration without overwriting an unreadable original."""
import copy
import json
import os

BOOL_SETTINGS = {"kill_switch", "anti_leak", "experimental_tor_fakeip", "block_quic",
                 "bypass_updates", "auto_update_check"}
LIST_SETTINGS = {"split_apps", "services", "services_custom"}


def load_config(path, default, log=lambda *_: None, on_invalid=lambda: None):
    if not os.path.exists(path):
        return copy.deepcopy(default)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, type(default)):
            raise ValueError("unexpected JSON structure")
        if isinstance(default, dict):
            result = copy.deepcopy(default)
            result.update(data)
            for key in BOOL_SETTINGS:
                if key in result and not isinstance(result[key], bool):
                    result[key] = default.get(key, key not in {"kill_switch", "experimental_tor_fakeip"})
            for key in LIST_SETTINGS:
                if key in result and (not isinstance(result[key], list) or
                                      any(not isinstance(v, str) for v in result[key])):
                    result[key] = copy.deepcopy(default.get(key, []))
            for key in ("device_id", "split_mode", "route_mode"):
                if key in result and not isinstance(result[key], str):
                    result[key] = default.get(key, "")
            return result
        profiles = []
        required = ("name", "protocol")
        string_fields = ("server", "port", "username", "password", "psk", "ovpn_path", "singbox_path",
                         "proxy_link", "tor_bridges", "bridge_domain", "bridge_path", "bridge_sni", "bridge_transport")
        for entry in data:
            if not isinstance(entry, dict) or any(not isinstance(entry.get(k), str) or not entry[k] for k in required):
                on_invalid()
                log("[Config] An invalid profile was skipped; the original file was kept.")
                continue
            profile = dict(entry)
            for key in string_fields:
                value = profile.get(key, "")
                profile[key] = str(value) if isinstance(value, (str, int)) else ""
            for key in ("use_tun", "bridge_tls"):
                if key in profile and not isinstance(profile[key], bool):
                    profile[key] = True
            profiles.append(profile)
        return profiles
    except (OSError, ValueError, TypeError) as error:
        on_invalid()
        log(f"[Config] Cannot use {os.path.basename(path)} ({type(error).__name__}); using defaults. Original file kept.")
        return copy.deepcopy(default)
