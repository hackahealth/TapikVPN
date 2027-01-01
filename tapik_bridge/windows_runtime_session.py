"""Windows GUI reservation for an explicitly authorized existing localhost runtime."""
from __future__ import annotations

import asyncio
import threading
import time
from .local_runtime_proxy import LOOPBACK, LocalRuntimeProxy, RuntimeProxyError

RUNTIME_PROFILE = "Local SOCKS runtime (app-only)"
_TICK = .05
_MAX_SESSION = 30 * 60


def runtime_profile(name, port):
    if not isinstance(name, str) or not name.strip():
        raise RuntimeProxyError("Profile name is required")
    if type(port) is not str or not port.isascii() or not port.isdecimal() or len(port) > 5:
        raise RuntimeProxyError("Enter the existing runtime's local port (1–65535)")
    value = int(port)
    if not 1 <= value <= 65535:
        raise RuntimeProxyError("Enter the existing runtime's local port (1–65535)")
    return {"protocol": RUNTIME_PROFILE, "name": name.strip(), "runtime_port": value}


def runtime_port(profile):
    if (type(profile) is not dict or set(profile) != {"protocol", "name", "runtime_port"}
            or profile.get("protocol") != RUNTIME_PROFILE
            or not isinstance(profile.get("name"), str) or not profile["name"].strip()
            or type(profile.get("runtime_port")) is not int
            or not 1 <= profile["runtime_port"] <= 65535):
        raise RuntimeProxyError("Save a valid local runtime profile")
    return profile["runtime_port"]


class WindowsRuntimeSession:
    """One explicit, app-only session; does not launch or administer the runtime."""
    runtime_mode = True

    def __init__(self, profile, *, app_idle, confirmed_this_attempt=False):
        self._port = runtime_port(profile)
        self._app_idle = app_idle
        self._confirmed = confirmed_this_attempt is True
        self._cancel = threading.Event()
        self._started = False
        self._proxy = None

    def _allowed(self):
        try:
            return self._confirmed and not self._cancel.is_set() and self._app_idle() is True
        except Exception:
            return False

    def cancel(self):
        self._cancel.set()

    def endpoint_active(self, endpoint):
        return endpoint is not None and self._allowed() and self._proxy is not None and endpoint is self._proxy.endpoint

    async def run(self, ready):
        if self._started or not self._allowed():
            raise RuntimeProxyError("Fresh manual application-only consent required")
        self._started = True
        self._proxy = LocalRuntimeProxy(LOOPBACK, self._port)
        launch = asyncio.create_task(self._proxy.start(confirmed=True))
        try:
            while not launch.done() and self._allowed():
                await asyncio.sleep(_TICK)
            if not self._allowed():
                return
            endpoint = await launch
            if not self.endpoint_active(endpoint):
                return
            ready(endpoint)
            deadline = time.monotonic() + _MAX_SESSION
            while self.endpoint_active(endpoint) and time.monotonic() < deadline:
                await asyncio.sleep(_TICK)
        finally:
            self._cancel.set()
            if not launch.done():
                launch.cancel()
            await asyncio.gather(launch, return_exceptions=True)
            await self._proxy.stop()
