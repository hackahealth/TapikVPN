# External Windows runtimes

Download Windows builds for your system architecture from the upstream projects:

- [sing-box releases](https://github.com/SagerNet/sing-box/releases): `sing-box.exe`
- [Tor Expert Bundle](https://www.torproject.org/download/tor/): `tor.exe` and its bundled libraries; Lyrebird/Snowflake where included
- [Lyrebird](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird): `lyrebird.exe` (or a compatible `snowflake-client.exe`)
- [OpenVPN Community](https://openvpn.net/community-downloads/): install the Windows package with its required driver; the client also checks the standard Program Files locations

Keep required DLLs alongside each executable, including `libcronet.dll` if supplied by your transport distribution. Preserve upstream license notices. Do not mix architectures or libraries from different releases.

No exact runtime version was supplied with this source. Record `sing-box.exe version` and validate configurations with `sing-box.exe check -c <config.json>` before connecting. The application does not download these runtimes automatically. All contents here except this README are ignored by Git.
