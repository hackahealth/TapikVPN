"""TapikVPN Bridge: a small authenticated TCP relay (client <-> remote server).

The remote side (``python -m tapik_bridge.server``) runs on Linux or Windows.
The local side (``BridgeClient`` / ``python -m tapik_bridge.client``) exposes a
local SOCKS5 port and forwards every TCP connection to the remote server over
TLS, authenticated with a username and password.
"""

__version__ = "0.1.0"
