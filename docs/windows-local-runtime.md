# Windows: independent local runtime (app-only)

Use a separately operated, explicitly authorized local SOCKS5 runtime. This is not a full-device VPN, not Smart DNS, not a Tapik Bridge session, not a new provider integration.

1. Independently launch and configure your trusted runtime with a literal `127.0.0.1` SOCKS5 **no-auth** listener. Do not expose that runtime on LAN or Internet interfaces. Tapik does not launch, discover, download or manage it.
2. In Windows TapikVPN, add profile → **Local SOCKS runtime (app-only)** → set existing local port. Only the name, protocol and port are stored. Select that profile, press Connect and confirm fresh consent.
3. Tapik checks only SOCKS method agreement on the selected loopback port and opens a separate ephemeral authenticated listener. Reveal temporary credentials locally and enter its endpoint, username and password in individual trusted SOCKS5-compatible apps. Apps without SOCKS authentication support cannot use this listener. The external runtime controls hostname resolution, eventual destinations, privacy and outgoing IP; Tapik does not establish or test remote connectivity.
4. Stop from the dialog or main Connect button; closing the dialog or app also stops and drains the listener. Credentials disappear and are invalidated. The separate runtime remains under your ownership.

TCP CONNECT only. No raw DNS relay, UDP, private/special numeric destinations, TUN, firewall modifications, system proxy, system DNS or direct/other profile fallback. The existing external runtime may resolve hostnames differently; the local adapter does not prove that runtime's resolved addresses, trustworthiness, confidentiality, or public IP. Other applications are not routed or protected. Do not treat this as a leak-protection tool.

The manual profile is excluded from Auto and Emergency connection paths. Tapik's own VPN, direct Smart DNS, recovery and update actions are mutually exclusive with the local app reservation; the Windows GUI cannot verify every external application's state. Each session lasts up to 30 minutes. Test command: `python -m unittest discover -s tests -p test_windows_runtime_session.py -v`; synthetic loopback only, no external provider. Native Windows display/installer and third-party runtime compatibility require an actual Windows test.
