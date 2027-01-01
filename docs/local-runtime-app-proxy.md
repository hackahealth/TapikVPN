# Optional externally operated local SOCKS runtime

This is an independent **application-only** compatibility mode. It does not
implement Patterniha methods or launch PattN/PattNG, Xray, sing-box, or another
provider. Use only if the operator has already started a trusted runtime with
standard no-auth SOCKS5 listening on literal `127.0.0.1`.

```text
python -m tapik_bridge.local_runtime_proxy --runtime-port 10808 --confirm
```

Replace 10808 with the actual local runtime port. The explicit confirmation is
required per session; without it no socket is opened. An ephemeral distinct
loopback SOCKS5 listener prints its temporary username/password in the local
terminal. Configure only intended apps to use that address and credentials.
Keep the terminal/private credentials private; Ctrl+C ends the session and
closes all owned local connections. There is no installer, GUI or automated
provider configuration in this increment.

The adapter probes SOCKS method agreement only, not a destination or provider
health. Each supported TCP CONNECT is forwarded to the selected local runtime;
the adapter never opens a direct destination connection and never resolves
destination DNS itself. The original hostname is retained. Numeric private and
special addresses, malformed or single-label names, TCP DNS relay ports and
UDP/BIND are refused. The external runtime remains responsible for remote DNS,
including privately resolved addresses, traffic routing, trust, and security.
A local runtime may see application traffic; only use one you explicitly
trust. Compatibility with any specific provider depends on whether its actual
running endpoint supports this standard interface.

There are no subprocess launches, downloads, TLS interception, root CA
installs, SNI/TCP injection, proxy/firewall/TUN/network changes or automatic
provider/route fallback. A missing or refusing runtime fails closed.
Neither whole-device VPN nor UDP/QUIC is provided by this adapter.
