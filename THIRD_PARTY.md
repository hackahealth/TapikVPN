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
