"""Windows-owned standalone SmartDNS app-mode lifecycle, not OS DNS/VPN.

The GUI reserves all locally managed network changes and holds its recovery
lock while run() is active. The async guard serializes proxy network writes.
External Windows snapshots are observational, not an atomic OS firewall.
"""
from __future__ import annotations

import asyncio
import copy
import threading
import time

from .direct_smartdns import DirectAccessState, DirectSmartDnsDenied
from .direct_smartdns_proxy import DirectSmartDNSProxy
from .windows_direct_smartdns import DIRECT_PROFILE, profile_config

DIRECT_PROXY_PROFILE = "Direct Smart DNS (local SOCKS app proxy)"
DIRECT_PROFILE_TYPES = (DIRECT_PROFILE, DIRECT_PROXY_PROFILE)
_OS_REFRESH = .25
_OS_FRESH = 5.5  # windows_network_clear itself has a 5 s command deadline
_TICK = .05
_MAX_SESSION = 30 * 60


def is_direct_profile(profile):
    from .windows_runtime_session import RUNTIME_PROFILE
    return isinstance(profile,dict) and profile.get("protocol") in (*DIRECT_PROFILE_TYPES, RUNTIME_PROFILE)


def proxy_profile_config(profile):
    if not isinstance(profile,dict) or profile.get("protocol") != DIRECT_PROXY_PROFILE:
        raise DirectSmartDnsDenied("Select the direct local SOCKS application profile")
    copy_profile=copy.deepcopy(profile)
    copy_profile["protocol"]=DIRECT_PROFILE
    return profile_config(copy_profile)


class WindowsDirectProxySession:
    """One fresh authorized GUI reservation; can never be restarted.

    app_idle must be authoritative, cheap, thread-safe, and must check
    ownership, cancellation, settings/recovery/transition state and fresh consent.
    The caller keeps the Windows recovery lock held until run() returns.
    """
    def __init__(self,profile,*,app_idle,os_clear,confirmed_this_attempt=False):
        self._adapter=proxy_profile_config(profile)
        self._app_idle=app_idle
        self._os_clear=os_clear
        self._confirmed=confirmed_this_attempt is True
        self._stop=threading.Event()
        self._started=False
        self._os_ok=False
        self._os_at=0.0
        self._proxy=None

    def cancel(self):
        self._stop.set()

    def _app_ok(self):
        try:
            return self._confirmed and not self._stop.is_set() and self._app_idle() is True
        except Exception:
            return False

    def _state(self):
        if (not self._app_ok() or not self._os_ok or not self._os_at
                or time.monotonic()-self._os_at > _OS_FRESH):
            return DirectAccessState()
        return DirectAccessState(vpn_active=False,vpn_connecting=False,vpn_disconnecting=False,
            kill_switch_active=False,leak_protection_active=False,
            direct_egress_confirmed=True,device_egress_entitlement_confirmed=True)

    async def _sample(self):
        if not self._app_ok():
            self._os_ok=False
            return
        try:
            ok=await asyncio.to_thread(self._os_clear)
        except Exception:
            ok=False
        self._os_at=time.monotonic()
        self._os_ok=ok is True and self._app_ok()

    async def _refresh(self):
        while self._app_ok():
            await asyncio.sleep(_OS_REFRESH)
            await self._sample()
            if not self._os_ok:
                return

    def endpoint_active(self,endpoint):
        """Check again at UI reveal time; stale callbacks never show credentials."""
        try:
            self._state().assert_safe()
            return self._proxy is not None and self._proxy.endpoint is endpoint
        except DirectSmartDnsDenied:
            return False

    async def run(self,ready):
        if self._started or not self._app_ok():
            raise DirectSmartDnsDenied("Fresh manual direct application consent required")
        self._started=True
        refresh=None
        try:
            await self._sample()
            self._state().assert_safe()
            self._proxy=DirectSmartDNSProxy(self._adapter,state=self._state,transition_guard=asyncio.Lock())
            endpoint=await self._proxy.start(confirmed=True)
            if not self.endpoint_active(endpoint):
                raise DirectSmartDnsDenied("Local direct proxy state changed before readiness")
            refresh=asyncio.create_task(self._refresh())
            ready(endpoint)
            deadline=time.monotonic()+_MAX_SESSION
            while self.endpoint_active(endpoint) and time.monotonic()<deadline:
                await asyncio.sleep(_TICK)
        finally:
            self._stop.set()
            if refresh is not None:
                refresh.cancel()
                await asyncio.gather(refresh,return_exceptions=True)
            if self._proxy is not None:
                await self._proxy.stop()
            self._os_ok=False
