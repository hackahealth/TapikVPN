# Third-party code

## FilterNet

- Source: https://github.com/v7lthronyx1/filternet (commit `ad1d22b`, v2.3.0)
- Author: Aiden Azad (V7lthronyx)
- License: MIT (full text below)
- Used for: algorithms and ideas ported, with changes, into the TapikVPN diagnostics, WireGuard
  preparation, bare-IP DoH, stale-route cleanup, update-mirror pinning and bridge protocol
  engine work described in [docs/roadmap-1.0.0.md](docs/roadmap-1.0.0.md). Files that contain
  ported code say so in their header and list the FilterNet file they come from.

```
MIT License

Copyright (c) 2026 Aiden Azad (V7lthronyx)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## QR Code generator library (Project Nayuki)

- Source: https://www.nayuki.io/page/qr-code-generator-library
- License: MIT, Copyright (c) Project Nayuki
- Used for: `tapik_bridge/qr.py` follows its encoding steps (block layout, Reed-Solomon, module
  placement, mask penalty). Written again for TapikVPN; output is checked against the python-qrcode
  package in `tests/test_qr.py`.

## Behno-VPN (downstream of TapikVPN)

- Source: https://github.com/Behnam-Bashiri/Behno-VPN, reviewed at `008ff2c6457c4e3d416b35d1ec0a1d75898b53f2`.
- License: MIT; the downstream repository retains the original TapikVPN copyright and permission notice. Preserve that notice and any applicable additional upstream notices.
- Used for: selected, independently reviewed bridge compatibility fixes, WireGuard readiness, read-only local status-web UX, Android quick controls, and experimental manual iOS profile workflow. See [bridge review](docs/behno-bridge-review.md), [local dashboard](docs/local-status-dashboard.md), [Android quick controls](android/QUICK-CONTROLS.md), and [iOS](ios/README.md) for specific commits, boundaries and attribution. No upstream artwork, credentials, binaries, or administration API are reused.

## WireGuardKit (experimental iOS source template)

- Source: https://github.com/WireGuard/wireguard-apple at `2fec12a6e1f6e3460b6ee483aa00ad29cddadab1`.
- Copyright © 2018–2023 WireGuard LLC; [MIT notice at pinned revision](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/COPYING).
- Used by experimental iOS source template; not vendored or distributed as an iOS binary. Before any binary distribution, include the full applicable upstream notices and satisfy dependency redistribution obligations.

## Independently licensed runtimes and assets

- [sing-box](https://github.com/SagerNet/sing-box), [Tor](https://www.torproject.org/), [Lyrebird](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird), [Snowflake](https://snowflake.torproject.org/), [OpenVPN](https://github.com/OpenVPN/openvpn), [WireGuard](https://www.wireguard.com/), [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (Android JNI), and [Vazirmatn](https://github.com/rastikerdar/vazirmatn) must retain their own applicable notices. This is an attribution index, not a substitute for exact dependency-version license files or corresponding-source obligations. See [runtime notes](bin/README.md) and [Android](android/README.md).

## Patterniha community interoperability

- Source: [Free-Configs](https://github.com/patterniha/Free-Configs) at `5ef75c327c8816bfaa0779517d78eea715251d33` (MIT). Its documented mixed subscription-export format informs an independently written [offline candidate intake](docs/patterniha-community-intake.md); no list contents, credentials, upstream source code or GPL configuration copied.
- [PattN](https://github.com/patterniha/PattN) and [PattNG](https://github.com/patterniha/PattNG) are independently licensed external-app interoperability targets; optional [local SOCKS runtime](docs/local-runtime-app-proxy.md) uses the standard interface, not bundled Patterniha executables or source. Actual runtime/platform interoperability is not asserted until tested. See [review](docs/patterniha-interop-review.md).

## V2Ray domain-list-community

- Source: [Patterniha/domain-list-community](https://github.com/patterniha/domain-list-community), documentation revision `8f2ef5bc`; MIT, Copyright (c) 2018–2019 V2Ray. The documented category text format informs our independent [offline domain-list import adapter](docs/domain-list-intake.md). No third-party category contents or code bundled; do not flatten unsupported exact/regex/keyword/include/attribute rules or create automatic route grants.

## Additional native dependency source evidence (Android release gate)

- [OpenVPN](https://github.com/OpenVPN/openvpn) 2.6.14, [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) 3.6.5, [LZO](https://www.oberhumer.com/opensource/lzo/) 2.10, [LZ4](https://github.com/lz4/lz4) 1.9.4: [exact source and notice inventory](docs/android-openvpn-source-evidence-2027-01-01.md).
- HEV native includes a libyaml derivative; original [libyaml 0.2.5 License](https://github.com/yaml/libyaml/blob/2c891fc7a770e8ba2fec34fc6b545c672beb37e6/License), Copyright (c) 2017–2020 Ingy döt Net, 2006–2016 Kirill Simonov, must be retained alongside the fork notice. [Exact source evidence](docs/android-hev-native-notice-evidence-2027-01-01.md).
- [WireGuard Android](https://github.com/WireGuard/wireguard-android) tunnel 1.0.20230706, [Tor Android](https://github.com/guardianproject/tor-android) 0.4.9.18.1, [IPtProxy](https://github.com/tladesignz/IPtProxy) 5.10.0: [WireGuard evidence](docs/wireguard-android-1.0.20230706-source-evidence.md) and [Tor/IPtProxy evidence](docs/android-tor-iptproxy-source-closure-2027-01-01.md). Tor packaged data originates from the [IPFire Location project](https://location.ipfire.org/), CC BY-SA 4.0. Exact bundled GPL/LGPL license material, source and build obligations remain under review. This index does not replace full legal notices or corresponding-source distribution.
