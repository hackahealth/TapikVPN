## 1.0.3 — unified development preview candidate

- Bridge/Windows/Android: opt-in Smart DNS choice for compatible approved Bridge accounts (inherit/on/off, exact acknowledgement and no silent fallback); isolated direct named HTTPS Smart DNS adapter remains non-UI and is not a VPN.
- Bounded Windows and Android target diagnostics, with offline preview and explicit probe consent. Android diagnostic preview/menu UI is included; field validation remains open.
- Operator-owned named egress through an approved already-running local Tor/SOCKS runtime, scoped destination checks; synthetic loopback evidence only, not general browsing or anonymity proof.
- Signed catalog import and explicit authorized HTTPS metadata source; no public profile discovery or automatic route activation.
- Signed update trust-floor durability on Python and pure Android signed-metadata verifier; no production signing-key enrollment, rotation or Android runtime OTA wiring.
- Manual Windows issue report export and bounded delivery/transport adapters; no automatic GitHub posting or production credentials.
- New versioned Bridge, Windows and Linux ZIPs and Android release candidate; prior published APK/ZIPs and Chrome unchanged. Android APK release requires signed build and emulator acceptance. Emergency activation and real provider/field tests remain pending.

## Android 1.0.2 — saved route selection (development preview)

- Normal (non-emergency) Android route chooser for configured saved Tapik Bridge and supported independent Tor profiles, with explicit confirmation and English/Persian labels.
- Displays the service-owned active profile instead of inferring it from the current UI selection. Binds VPN permission to the exact unchanged profile; stale, denied or competing attempts cannot substitute another profile.
- Existing normal VPN and Always-on behavior remain unchanged. Emergency Tor activation, pre-connection lockdown verification, automatic failover and field network acceptance are not included.
- Android-only packaging preserves the published Bridge, Windows, Linux and Chrome ZIPs without rebuilding them. APK signing/build and Android emulator checks are release-candidate gates.

## 1.0.2 — development preview (Bridge, Windows, Linux)

- Optional Bridge Smart DNS for administrator-approved domains; not a full VPN. Real provider/network acceptance pending.
- Explicit Windows emergency saved-profile policy; no runtime Android emergency route, public-pool routing, or Bridge Tor egress yet.
- Bounded diagnostics, optional local history, signed-update and issue-reporting pilots.
- Preview: see docs/DEVELOPMENT-REV00.md; no production acceptance or signed-release guarantee. Android/Chrome versions unchanged.

## Bridge 1.0.1 and Linux 1.0.1

- Linux service: the kill switch now stays up between a crash and the reconnect. The systemd unit ran `disconnect` after every end of the service, crashes included, so the internet was open for about 5 seconds. A failed session now gets the full lock (also after `kill -9` of the client), and the reconnect uses the saved bridge address and DNS servers instead of opening the lock; `systemctl stop` restores the network as before. If the service is stopped while it waits to retry, run `tapik-linux disconnect` too. To update: run `install_linux.sh` of the new package.
- Tested in CI with the real systemd service, Bridge, sing-box, TUN and nftables (`tests/linux_service_smoke.py`): client and sing-box killed, Bridge down and back, normal stop. Not yet tested against a remote Bridge.
- Bridge panel: after a client-only release it no longer says that a newer bridge server is on GitHub; the server file's own version is compared (issue #28).
- Linux guide: installing, writing the profile for a Bridge and connecting are explained step by step, with the Bridge panel's fields mapped to the profile keys. The Bridge's default port is 443, not 8443 as the guide said.

## Windows 1.0.1 — Whole system mode and sing-box lifecycle (issue #27)

Only the Windows client changed; the Bridge server, Linux, Android and Chrome stay 1.0.0.

- **Whole system mode connects.** The tunnel itself started, but the Anti-Leak step (on by default, not used in Selected services mode) always failed on Windows: it asked for a rule on adapters without an IP interface and for the prefix `::/0`, both of which Windows Firewall rejects. Rules are now made per adapter in use, and all IPv6 is written as `::/1` + `8000::/1`. Kill Switch failed in the same way because of `::1`; fixed too.
- **sing-box never stays behind.** After such a failure the window said DISCONNECTED while sing-box kept running. Every failed, dropped, cancelled or closed session now stops it: Ctrl+C first, a forced stop after 4 seconds, and Windows itself ends it when the client crashes (job object). sing-box left by an earlier session is stopped at start and before connecting; the Bridge server's own sing-box is not touched.
- The window shows why a connection failed (including missing Administrator rights), and RECOVERY REQUIRED when something could not be stopped or restored.
- Tested on Windows Server 2022 in CI with the real window, sing-box, TUN adapter and firewall and a stand-in for the Bridge (`tests/test_windows_full_tunnel.py`): repeated connect/disconnect, reconnect after a failure, cancel, dropped tunnel, exit, crash, Kill Switch. Not yet tested on Windows 10/11 or against a real remote Bridge.

## 1.0.0 — Bridge, Windows, Linux, Android and Chrome together

- Every part is 1.0.0: Bridge server, Windows client, Linux client (first download: `TapikVPN-linux-1.0.0.zip`, listed in `latest.json` as `linux`), Android app and the experimental Chrome extension.
- Contents: the doctor in every client, WireGuard hardening, poison-resistant DNS, auto protocol and ClientHello split, cleanup before connecting, updates that do not get stuck, opt-in Iran direct, server audit, VLESS+Reality and Hysteria2 on the Bridge, and QR codes. Each part is described below.
- Release files are built by `tools/build_release.py` (reproducible zips, `latest.json`, `SHA256SUMS.txt`). Bridges update themselves from `latest.json` as before, with the same rollback.
- What was tested and what is still untested on real devices and networks: [docs/validation-1.0.0.md](docs/validation-1.0.0.md).

### QR codes for user links and WireGuard files (roadmap phase 13)

- New `tapik_bridge/qr.py`: QR encoder in plain Python (byte mode, versions 1-40, levels L/M/Q/H, standard mask choice), output as terminal text, SVG or PNG. No extra package.
- Panel: **QR code...** in Users → Client settings (choose any link or the WireGuard .conf) and in the Servers tab's client file window (.conf/.ovpn; an .ovpn with inline certificates is usually too long for one code and the window says so). **Save image...** writes PNG or SVG.
- `admin links NAME --qr [--qr-file PREFIX]` and `admin wg-conf NAME --qr [--qr-file PATH]` print the codes in the terminal (light-on-dark by default, as on paper) and/or write SVG files.
- Tested: matrices equal the python-qrcode package's for the same version and mask (all levels and masks, versions 1-40; the comparison runs in CI), terminal/SVG output, the admin options, and the panel window under Xvfb. The Android app has no profile export yet, so it shows no QR code.

### VLESS+Reality and Hysteria2 on the Bridge (roadmap phase 12)

- New `tapik_bridge/engine.py`: the Bridge can also serve **VLESS+Reality (Vision)** on its own TCP port and **Hysteria2** (optional salamander obfuscation) on UDP, through a sing-box child process. Off by default; `admin engine reality|hysteria2 on|off`, or the panel's Servers tab. Same users, quotas, speed limits, expiry, accounting and per-service routing: every connection re-enters the Bridge through its internal SOCKS5 port with a one-time token per user. The firewall port is opened and closed automatically.
- `admin links` and the panel's user page add `vless://…security=reality` and `hysteria2://` links (they round-trip through `links.py`, so the Windows client and apps such as v2rayNG/Hiddify/NekoBox can use them). Auto protocol already ranks Reality up under DPI and Hysteria2 down when UDP is blocked; the server audit now flags PPTP/L2TP and suggests Reality.
- Tested end to end with the pinned sing-box: a real Reality+Hysteria2 server and a real client per link carry traffic to the internal SOCKS5 port; the real Bridge accepts the engine only with its token. Android app and Chrome do not support these protocols yet; not yet measured on a VPS or behind real DPI. Design and limits: `docs/engine.md`.

### Bridge server audit (roadmap phase 11)

- `admin audit` and **Audit this server** in the panel's Doctor tab: hosting provider risk from the public AS number (`tapik_bridge/hosting_risk.json`, reported experience, editable), TCP congestion control, and public ports the Bridge does not use. Changes nothing.
- `admin sni-scan [names]`: which names answer with TLS 1.3 and h2, fastest first, for the Bridge's SNI field.
- `admin bbr status|on --yes|off` (Linux): BBR + fq through `/etc/sysctl.d/90-tapik-bbr.conf`; the previous values are saved and `off` puts them back.
- Tested with sample `/proc` files, a local TLS server (TLS 1.3+h2, http/1.1 only, TLS 1.2) and a fake sysctl. Not yet run on a real VPS.

### Iran direct, opt-in (roadmap phase 10)

- New option **Iran direct** in every client, **off by default**: with full routing, domestic destinations (the `.ir` suffix, a hand-checked list of domestic services in `regions/ir-domains.txt`, and Iran's IP ranges) go directly and everything else through the tunnel. Only domestic names are asked from the ISP's DNS; every other name keeps its in-tunnel/FakeIP path. Selected-services mode is unchanged.
- List: `downloads/ir-routing.json`, built by `tools/gen_ir_routes.py` from the RIPE NCC delegated statistics (country IR) and regenerated weekly by a workflow into the branch `auto/ir-routing` for review. Clients download it through the update mirrors, cache it 24 hours, reject damaged/unsafe files (private, reserved or very wide ranges, bad names, oversize) and never go back to an older version; until the first download they use the bundled domains-only list (same file for Python, Android and Chrome, kept equal by a test).
- Linux (`"iran_direct": true` in the profile): sing-box sends the list direct with its mark; the nftables final ruleset lets only sing-box's marked sockets out, the lock ruleset has no exception. Windows: settings switch with list status; with Kill Switch on only sing-box.exe gets an extra allow rule. Android: switch under routing; the Bridge client sends listed destinations directly and everything else through the tunnel (not for OpenVPN/WireGuard profiles). Chrome: options checkbox; the PAC returns DIRECT for listed names and IP-literal hosts only.
- Tested: list validation and generator (Python and Kotlin), sing-box configs and DNS rules, nft rulesets, PAC decisions. The IP ranges file itself is produced by the workflow; not yet tested on a real Iranian connection.

### Updates that do not get stuck (roadmap phase 9)

- Bridge, Windows and Linux (`github_update.py`) and Android (`GitHubUpdate.kt`): the mirror that worked last is tried first; connect and first-byte timeouts are short; a download that slows to almost nothing (under 4 KB/s for 12 s) or is reset moves to the next mirror and continues from the bytes it has (HTTP Range; a mirror without Range starts again); the SHA-256 check is unchanged.
- Python: IPv4 by default (`TAPIK_UPDATE_IPV6=1` allows IPv6); each host's addresses are tried in turn and the CDN node that delivered a verified file is pinned in the program's own state (forgotten when it fails). A system proxy (Windows while connected) is still used. Linux Bridge only: `admin hosts-pin [--remove]` writes the verified nodes into `/etc/hosts` for apt/pip.
- A workflow purges jsDelivr's cache of `downloads/` after every change on main, so the jsDelivr mirror sees a release at once instead of after up to 12 hours.
- Tested with local mirrors that hang, trickle, reset, ignore Range, redirect or serve a damaged file (Python and Kotlin). Not yet tested on a filtered network.

### Cleanup before connecting (roadmap phase 8)

- Linux: before connecting, leftovers of an earlier Tapik session (`tapik0`, sing-box rules and table 2022) are removed and `tapik0` is marked unmanaged for NetworkManager. `tapik-linux clean [--dry-run] [--all] [--undo]` lists and removes leftovers; items made by other programs (wg-quick rules without a WireGuard interface, blackhole default routes, a default route through a missing interface, a Docker bridge overlapping the tunnel/FakeIP range) are only reported unless `--all` is given. A fail-closed lock is never lifted by the pre-connect cleanup. Idea from FilterNet (MIT).
- Windows: before connecting, Kill Switch / anti-leak firewall rules left without an active session are removed and the DNS cache is flushed when it holds sinkhole answers (10.10.34.x). Stale split-default (`0.0.0.0/1`, `128.0.0.0/1`) and persistent routes left by other VPNs are reported; **Clean network leftovers** in Settings removes them after confirmation and **Undo cleanup** restores them. Nothing is removed while connected or while the Kill Switch holds a recovery snapshot.
- Every cleanup writes the undo commands first (`clean_backup.json`). Tested with sample `ip -j`, `route print` and `ipconfig /displaydns` output; not yet run on a real Windows or Linux machine with leftovers.

### Auto protocol and ClientHello split (roadmap phase 7)

- Windows and Android: **Auto: test and connect** runs the quick doctor, ranks the saved profiles by what the network blocks (UDP/QUIC, signature DPI, filtered ports, unreachable Bridge) and connects with the best one, explaining the choice in the log. Python `tapik_bridge/autoprotocol.py` and `AutoProtocol.kt` use the same scores.
- Experimental **Split ClientHello** per Bridge profile (Windows profile editor, Linux profile `"tls_fragment"`, Android profile `fragment`, `tapik_bridge.client --tls-fragment`): the first TLS record is sent in pieces so SNI-matching DPI misses it. When the doctor found that only a split passes, Auto turns it on for that connection only. Chrome cannot split TLS and keeps its normal connection.
- Tested against loopback TLS servers (Python and Kotlin). Not yet tested against real DPI.

### Poison-resistant DNS (roadmap phase 6)

- Bridge: `"dns_mode": "doh"` (panel Settings checkbox or `admin dns doh [--servers] [--tcp53]`) resolves destination names through DoH to bare IPs (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4) with the certificate checked against the IP, moves on to the next server on failure, rejects sinkhole/private/reserved answers, caches by TTL, and uses plain DNS over TCP/53 only when explicitly allowed. Default stays the system resolver.
- Linux client: a poisoned (sinkhole/private) or missing system answer for the Bridge name is replaced by bare-IP DoH; profile `"direct_dns": "doh"` makes the direct names of services mode resolve through https://1.1.1.1/dns-query instead of the ISP resolver. Windows client: a sinkhole or missing answer for a server name falls back to bare-IP DoH.
- `admin dns-config mobileconfig|android|chrome|resolved|dnscrypt` and the Servers tab export DNS settings files for users (iOS/macOS profile, Android Private DNS steps, Chrome policy, systemd-resolved DoT, dnscrypt-proxy with IP-only stamps). Idea from FilterNet (MIT).
- Tested with local DoH/TCP-53 servers (poisoned server first, HTTP 500, wrong certificate, NXDOMAIN, cache), plist/stamp/JSON validity and `sing-box check` of the DoH config. Not yet run on a Bridge on a filtered network. Android keeps the system resolver for the Bridge name.

### WireGuard hardening (roadmap phase 5)

- New installs use WireGuard MTU 1280 and PersistentKeepalive 25 (new `keepalive` setting, also in the panel and in exported .conf and MikroTik scripts). An existing install keeps its MTU until **Safe defaults** in the Servers tab or `admin wireguard-safe-defaults`; `admin wireguard on --mtu --keepalive` sets them directly.
- `tapik_bridge/wgprep.py` (`python -m tapik_bridge.wgprep in.conf [--resolve]`) and `WgPrep.kt`: an imported .conf gets MTU 1280 when it has none or more than 1420, keepalive 25 when missing, duplicate/non-address DNS entries removed, and a name Endpoint resolved through bare-IP DoH (the original kept as a comment). The Windows and Android clients apply this to imported WireGuard configs at connect time without changing the saved profile.
- The doctor advises against WireGuard when UDP/QUIC is dropped, next to the MTU it already suggests from the path MTU.
- Python and Kotlin versions are tested with the same cases. Not yet tested with a real WireGuard server on a filtered link.

### Doctor in every client (roadmap phase 4)

- Android: **Network diagnostics** in the main menu (`Diagnose.kt`, a Kotlin port of the quick doctor): domestic/foreign latency, the selected profile's Bridge (system DNS vs bare-IP DoH, TLS, which ClientHello split passes), plain DNS poisoning, bare-IP DoH, ports and SNI DPI, with a Persian/English verdict; full report in the log. The app is always outside its own tunnel, so it measures the raw path. Targets are a copy of `targets.json` (`assets/diagnose_targets.json`, kept equal by a test). ClientHello and DNS bytes are tested to be identical to the Python doctor; probes are tested against loopback servers. Not yet run on a phone.
- Windows: after a failed connection a quick diagnosis runs by itself (at most every 10 minutes) and writes the failing checks and the verdict to the log. Linux: the failure message points to `tapik-linux doctor`.
- Chrome: **Why can't I connect?** in the popup (`diagnose.mjs`): whether the check request passes the Bridge and how fast, and what Chrome's proxy error means (port blocked, certificate on 8444, login, refused tunnel, reset, timeout, DNS). DNS/DPI/ports/QUIC/MTU are shown as not measurable in Chrome. Not yet released as a new Chrome zip.

### Doctor speed test (roadmap phase 3)

- New `speed` group: download from a domestic and a foreign server with 1 stream and with 4 streams (per-flow shaping shows as 4 streams being much faster than one), adaptive upload (the POST grows until it can be measured), and the same foreign download through a SOCKS5 proxy (`--proxy socks5://127.0.0.1:10808`, the local Tapik client) so the raw path and the Bridge can be compared.
- The verdict reports Mbps per row and the bottleneck (Bridge vs international path) and advises parallel connections when each flow is shaped. `--quick` skips the speed test; it runs after the other groups so it does not skew their timings. The Windows client measures through the Bridge automatically when connected.
- Tested against loopback servers with per-connection rate limits and a SOCKS5 proxy with login. The URLs in `targets.json` (Cloudflare speed endpoints, ArvanCloud mirror) were not reachable from the test environment and are not yet verified from Iran.

### Doctor verdict and reports (roadmap phase 2)

- Three-tier fault attribution: TCP latency/loss to the router (default gateway), a domestic server and a foreign server tells a weak local link from a congested ISP network, active filtering or a degraded international path.
- Verdict: health score 0-100, severity, root cause, Persian/English findings and the settings TapikVPN should use (DNS via Bridge or bare-IP DoH, avoid UDP, port 443, working ClientHello split modes, WireGuard MTU, healthy CDN node). Weights and limits live in one table (`verdict.py`).
- Self-contained bilingual HTML report (offline, print/PDF, embedded JSON with SHA-256); support bundle zip with routes, rules, DNS and firewall state. Saved output hides the user's addresses, the Bridge name/IP, MAC addresses and host names by default (`--no-redact` to keep them); measurement targets and forged answers stay as evidence.
- `--html`, `--bundle`, `--no-redact` for `tapik-linux doctor` and `admin doctor`; the panel saves HTML/zip/json/txt; the Windows client opens the HTML report after diagnostics. Scoring adapted from FilterNet's verdict.go (MIT). Not yet run on a filtered Iranian connection.

### Doctor (diagnostics engine, roadmap phase 1)

- Add `tapik_bridge/diagnose`: finds why a connection fails instead of a vague error. Groups: Bridge (system vs DoH resolution, TLS reachability, which ClientHello split passes), plain DNS on 53/5353 over UDP/TCP (sinkhole, forced SafeSearch, private-address hijack, stripped HTTPS records), bare-IP and domain DoH, DoT, TCP 443/853/2083/8443/51820, QUIC/DoQ Initial, NTP, SNI DPI (dual-server trap, ClientHello split modes, HTTP block pages), CDN download stalls, cloud reachability and path MTU. Targets live in `targets.json`; probes can be bound to an interface or source address.
- `tapik-linux doctor` and `admin doctor` (`--quick`, `--json`, `--bridge`, `--groups`, `--iface`, `--lang`). Exit code 1 when a check fails.
- Bridge panel: new **Doctor** tab (run, per-row advice in Persian or English, save as txt/json). Windows client: **Network diagnostics** button in Settings (tests the selected Tapik Bridge profile; report in the Log tab) and a pointer to it after a failed connection.
- Ported with changes from FilterNet (MIT, Aiden Azad); see THIRD_PARTY.md. QUIC keys and header protection are tested against RFC 9001 vectors; every probe is tested against loopback servers that imitate poisoning, resets, block pages and stalls. The panel tab passed a headless Tk smoke test; the Windows client button is untested on Windows. Not yet run on a filtered Iranian connection; no Android UI yet.

## Linux 0.1.0 — Zero-leak Linux client (source, not yet released as a download)

- Add `tapik_linux.py` (`connect`, `disconnect`, `status`, `leaktest`, `dry-run`, `init`): Tapik Bridge client -> local SOCKS5 -> sing-box TUN. Default mode sends only the AI group through the bridge; `full` sends everything.
- nftables lock goes up before the tunnel and stays up if sing-box dies; plain DNS (53/853) never leaves outside the tunnel; the system resolver is pointed at the tunnel (systemd-resolved or resolv.conf, restored on disconnect). Protected names get FakeIP and are resolved by the bridge; AAAA/HTTPS/SVCB are empty, IPv6 and QUIC are refused, no DIRECT fallback.
- Add systemd unit, `install_linux.sh`, docs/linux-client.md and tests (config/ruleset builders, `sing-box check`, `nft -c`, real sing-box DNS policy). Not validated with a real TUN and bridge on a Linux host; ECH/browser DoH and WebRTC limits are documented.

## Chrome 0.2.1 — Fix permanent "bridge not responding" status

- Fix `Illegal invocation` thrown by the bridge check fetch in the service worker, which made the status always blocked even when the bridge worked. The failure message now also shows the technical cause.

## Chrome 0.2.0 — Configurable kill switch and automatic startup

- Add a persistent DNR block with a session-only allow after Bridge health succeeds, plus an extension-only probe exception. Session allows are discarded across browser shutdown and extension updates.
- Add always-on preference, explicit opt-out on disconnect, schema migration and proxy-failure handling. Preserve mandatory no-fallback proxy routing.
- The installed-browser test run was stopped at user request; runtime cold-start behavior is not claimed as validated by this release.

## 0.9.7 — Recover and explain automatic certificate retries

- Restore waiting state and retry time after restart instead of leaving Preparing visible. Preserve the previous error and expose a Retry certificate action without restarting the bridge.
- Recheck a busy local TCP 80 every minute without contacting the CA or downloading its tool; maintain a one-minute floor between actual CA attempts.
- Report setup stages and unexpected worker failures; isolate certificate work from the destination-DNS executor. Keep renewal failures visible while the last valid certificate remains active.
- Add regression tests for the reported restart/backoff sequence, manual retry, port recovery, executor starvation and unexpected failures.

## 0.9.6 — Automatic Windows IP certificates

- Automatically download verified lego, obtain/renew an IP certificate and hot-reload a dedicated Chrome HTTPS endpoint (8444). Preserve native-client certificates and live tunnels.
- Lease installation-owned Windows Firewall rules with SYSTEM expiry watchdogs; clean up on GUI stop. Bound child processes with Job Objects, persist retry timing, and retain the last valid certificate on failure.
- Show certificate status/endpoint/expiry in the panel. Chrome 0.1.1 defaults to the automatic endpoint port and explains server setup.
- Provider firewall/NAT reachability remains external to Windows; no production issuance on the user's server is claimed by CI.

## 0.9.5 — Chrome Bridge compatibility

- Return an HTTP 407 Basic challenge for unauthenticated CONNECT on the main TLS listener; do not forward before authentication.
- Add experimental Chrome 0.1.0 client: HTTPS Bridge/local SOCKS5 profiles, persistent mandatory PAC, service groups and privacy controls. See chrome-extension/README.md for installation, test evidence and limits.
- Windows artifact remains 0.9.4; Android remains 0.8.0.

<div dir="rtl">

# تغییرات

[← بازگشت به صفحهٔ اصلی](README.md) · فایل‌ها: [downloads](downloads)

## 0.9.4 (رفع باگ و رابط ویندوز)

- DNS حالت کل سیستم Tapik Bridge: FakeIP محلی، حل نام روی Bridge و تفکیک آداپتور فیزیکی از TUN در Anti-Leak.
- قواعد جداگانهٔ Kill Switch و Anti-Leak؛ ذخیره/بازیابی سیاست فایروال و پراکسی، بازیابی پس از crash، عدم بازنویسی DNS و metric کاربر.
- پاک‌سازی OpenVPN پس از خروج، جلوگیری از شروع دیررس worker لغوشده، و حفاظت از نمونه‌های مستقل Tor.
- هدرهای تکه‌تکهٔ VLESS/Trojan؛ جلوگیری از دورزدن محدودیت دستگاه از مسیر legacy؛ اعتبارسنجی فایل‌های تنظیمات و خروجی Split Tunneling.
- نرمال‌سازی مسیرهای ZIP پیش از حفاظت اطلاعات شخصی؛ آماده‌سازی strongSwan/VICI پیش از شروع L2TP.
- رابط ویندوز با الهام از اندروید و لینک GitHub؛ تست‌های رگرسیون و تست DNS با هستهٔ pin‌شده.
- اصلاح اعتبارسنجی CIDR و timeout/لغو handshake در سورس Android. APK دانلودی فعلاً همان 0.8.0 است؛ این تغییرات هنوز در آن بسته نیستند.
- نقشهٔ راه کلاینت Chrome اضافه شد.

## 0.9.3 (سرور و ویندوز)

- **پنل بریج مرتب شد:** نام تب‌ها کوتاه شد تا در صفحه‌های کوچک یا با بزرگ‌نمایی ویندوز همه دیده شوند (قبلاً تب Updates و بقیه از پنجره بیرون می‌افتادند). اندازهٔ پنجره با صفحه تنظیم می‌شود.
- **تب Servers:** سرور WireGuard (از تب Routing منتقل شد)، سرورهای OpenVPN/SSTP/L2TP/PPTP و ساخت فایل برای هر کاربر: WireGuard `.conf`، OpenVPN `.ovpn` و دستورهای MikroTik، با Copy و Save.
- MikroTik: ترافیک LAN به مقصدهای خصوصی (خود روتر، شبکه‌های داخلی) دیگر وارد تونل نمی‌شود. گزینهٔ «OpenVPN tls-crypt» در پنل برای اتصال میکروتیک با OpenVPN.
- روی بریج ویندوزی فقط پروتکل‌های قابل اجرا نشان داده می‌شوند.
- README و راهنمای بریج: بخش اتصال MikroTik و تصویر تب Servers.

## 0.9.2 (سرور و ویندوز)

- **تب جدید «VPN servers» در پنل بریج** (کارت قبلی داخل Routing حذف شد): روشن/خاموش کردن OpenVPN، SSTP، L2TP/IPsec و PPTP، وضعیت زنده، و دکمهٔ «Show file / commands» برای فایل `.ovpn` و دستورهای **MikroTik**.
- **نصب خودکار:** OpenVPN روی ویندوز با `setup_windows.ps1` و روی لینوکس با apt/dnf/yum/apk/pacman نصب می‌شود. پورت‌ها در Windows Firewall، ufw، firewalld یا iptables باز می‌شوند.
- **بریج ویندوزی:** OpenVPN پشتیبانی می‌شود (NAT با WinNAT). SSTP/L2TP/PPTP فقط روی لینوکس (accel-ppp). با WireGuard هم می‌توان میکروتیک را وصل کرد.
- رفع دو اشکال OpenVPN که با آزمون واقعی (سرور و کلاینت OpenVPN 2.6) پیدا شد: گواهی سرور بدون KeyUsage بود و `script-security 3` برای دریافت رمز لازم است. ورود با رمز درست وصل می‌شود و رمز غلط رد.

## 0.9.1 (سرور و ویندوز)

- پنل بریج، تب Routing: کارت **Also be a VPN server** برای روشن/خاموش کردن OpenVPN، SSTP، L2TP/IPsec و PPTP.
- بررسی نسخه از GitHub دیگر کش را نمی‌گیرد (پارامتر زمان به `latest.json`).

## 0.9.0 (سرور و ویندوز)

**سرور Tapik Bridge**
- بریج می‌تواند در صورت نیاز **سرور OpenVPN، SSTP، L2TP/IPsec و PPTP** هم باشد (پیش‌فرض خاموش؛ `admin vpnserver <پروتکل> on`). همان کاربران و رمزها؛ فقط لینوکس با root. روی سرور واقعی آزموده نشده.
- **MikroTik به‌عنوان کلاینت بریج:** `admin mikrotik <کاربر> wireguard|sstp|l2tp|pptp|ovpn` دستورهای RouterOS 7 می‌سازد.
- اصلاح: دریافت از GitHub شمارهٔ نسخهٔ هر فایل را جدا می‌خواند؛ ویندوز دیگر با شمارهٔ کل انتشار (0.8.0) ثبت نمی‌شود.

**ویندوز**
- آدرس سرور اشتباه یا ناپیدا اکنون پیام خطا نشان می‌دهد (قبلاً فقط در لاگ بود).
- تب Services: ورودی‌های «Other sites» نرمال یا رد می‌شوند (URL، پورت و مسیر حذف می‌شود)؛ ورودی نامعتبر دیگر اتصال را بی‌صدا خراب نمی‌کند.

**اندروید:** بدون تغییر (0.8.0). راهنمای انتشار روی Drive: [docs/google-drive.md](docs/google-drive.md).

## 0.8.0

**اندروید: پنج پروتکل جدید**
- **OpenVPN** (OpenVPN 2.6.14 با mbedTLS، داخل برنامه): وارد کردن یا جای‌گذاری فایل `.ovpn`، نام کاربری/رمز، UDP/TCP، پذیرش خودکار `cipher` قدیمی سرورها.
- **SSTP** با TLS و crypto binding (SHA-256/SHA-1)، MS-CHAPv2/CHAP/PAP، پین اثر انگشت گواهی برای سرورهای خودامضا.
- **L2TP / IPsec**: IKEv1 Main Mode با کلید مشترک، Quick Mode و ESP روی UDP 4500 (AES-128/256، 3DES، HMAC-SHA1/SHA256، پاسخ DPD)؛ یا L2TP ساده.
- **PPTP** با MPPE 128 بیتی، از طریق بریج تاپیک (اندروید بدون روت نمی‌تواند GRE بفرستد).
- **Tor** داخل برنامه با پل‌های Snowflake، obfs4، meek، WebTunnel یا خطوط پل دلخواه.
- موتور PPP (LCP، PAP، CHAP، MS-CHAPv2 با بررسی پاسخ سرور، IPCP با DNS، CCP/MPPE) با آزمون‌های واحد بر اساس بردارهای RFC 2759 و RFC 3079؛ SSTP و L2TP/IPsec با سرور SoftEther و OpenVPN با سرور واقعی آزموده شده‌اند.
- در این پروتکل‌ها IPv6 مسدود می‌شود تا نشت نکند.

**سرور Tapik Bridge**
- رلهٔ GRE برای کلاینت‌های PPTP اندروید (`pptp_relay`، پیش‌فرض روشن؛ روی لینوکس با root یا `CAP_NET_RAW`).

**برنامهٔ آینده**
- همگام‌سازی کاربران بریج از Active Directory (AD DC) — [نقشهٔ راه](ROADMAP.md).

## 0.7.0

**سرور Tapik Bridge**
- **به‌روزرسانی خودکار از GitHub** (پیش‌فرض روشن، هر ۶ ساعت؛ `auto_update` و `auto_update_hours` در تنظیمات): دانلود فایل سرور، بررسی SHA-256، کامپایل و اجرای آزمایشی نسخهٔ جدید، نسخهٔ پشتیبان در `bridge_data/backup/`، جایگزینی فایل‌ها و ری‌استارت در چند ثانیه (لینوکس با همان PID برای systemd؛ ویندوز از طریق پنل یا `bridge_server.bat --console`). اگر نسخهٔ جدید سه بار پشت سر هم اجرا نشود، نسخهٔ قبلی خودکار برمی‌گردد و آن نسخه دیگر خودکار نصب نمی‌شود. `bridge_server.json`، کاربران، گواهی‌ها، `bridge_data/` و `bin/` هرگز دست نمی‌خورند.
- پنل: تب **Updates** (قبلاً Client updates) با وضعیت به‌روزرسانی، دکمهٔ «Update now from GitHub» و روشن/خاموش کردن خودکار؛ سرور به‌روزشده خودکار دوباره اجرا و بازکردن دوبارهٔ پنل پیشنهاد می‌شود.
- `admin self-update [--check]` و `admin auto-update on|off [--hours N]`.
- آینهٔ اختیاری به‌روزرسانی با متغیر `TAPIK_UPDATE_URL` وقتی GitHub روی سرور در دسترس نیست.

**مستندات**
- [کاتالوگ محصول (PDF)](docs/TapikVPN-catalog.pdf) و صفحهٔ اصلی جدید.

## 0.6.1

**اندروید — مصرف باتری**
- Keepalive تطبیقی: فقط وقتی ترافیکی نیست فرستاده می‌شود؛ هر ۳۰ ثانیه با صفحهٔ روشن و هر ۱۰۰ ثانیه با صفحهٔ خاموش (قبلاً همیشه هر ۱۵ ثانیه، که رادیو را هیچ‌وقت به خواب نمی‌برد). با سرورهای قدیمی سازگار است.
- با صفحهٔ خاموش آمار و اعلان به‌روز نمی‌شوند (قبلاً هر ۲ ثانیه)؛ با صفحهٔ روشن اعلان حداکثر هر ۵ ثانیه و فقط اگر تغییر کرده باشد.
- وقتی اینترنت قطع است، تلاش دوباره برای اتصال به بریج به‌تدریج کند می‌شود (۲، ۴، ۸، ۱۶ تا ۳۰ ثانیه) به‌جای هر ۲ ثانیه.

## 0.6.0

**سرور Tapik Bridge**
- **وایرگارد**: سرور WireGuard داخل بریج (یک کلید برای هر کاربر؛ حجم، سرعت، دستگاه و مسیرها برای آن هم اعمال می‌شود). فایل `.conf` هر کاربر در پنل و `admin wg-conf` برای برنامه‌های رسمی WireGuard.
- **VPN دوبل**: خود بریج می‌تواند از Tor، پراکسی SOCKS5/HTTP یا هر لینک VLESS، VMess، Trojan، Shadowsocks، Hysteria2، TUIC یا کانفیگ WireGuard (مثلاً WARP) به اینترنت برود. فقط برنامهٔ بریج از آن استفاده می‌کند؛ شبکهٔ خود سرور و اتصال SSH/Remote Desktop دست نمی‌خورد.
- **مسیر خروج هر سرویس**: قانون بر اساس گروه سرویس (هوش مصنوعی، تلگرام، ...)، دامنه، IP و کاربر؛ مثلاً Gemini از Tor، تلگرام از سرور آلمان، بقیه مستقیم. مسیر پیش‌فرض برای هر کاربر. نام سایت از SNI/Host خوانده می‌شود حتی وقتی کلاینت فقط IP بفرستد. UDP هم از مسیر انتخابی (SOCKS5 UDP).
- تب جدید پنل **Routing & WireGuard** و فرمان‌های `admin upstream`، `admin route`، `admin wireguard`، `admin wg-conf`.
- نصب ویندوز: sing-box و Tor در `bin\` و قانون فایروال UDP برای وایرگارد؛ لینوکس: sing-box خودکار دانلود (بررسی SHA-256)، Tor با `apt install tor`.

**کلاینت ویندوز**
- پروتکل **WireGuard**: وارد کردن فایل `.conf`؛ و اتصال به بریج با Transport وایرگارد (کلیدها خودکار از بریج).
- پروفایل لینک اکنون vmess، ss، hysteria2، tuic، socks و http را هم می‌پذیرد.

**اندروید**
- **وایرگارد** با موتور رسمی WireGuard: اتصال به بریج با وایرگارد و وارد کردن `.conf` (فایل یا کلیپ‌بورد). انتخاب برنامه‌ها حفظ می‌شود؛ «فقط سرویس‌های انتخابی» و اشتراک هات‌اسپات در حالت وایرگارد نیستند.

## 0.5.2

**کلاینت ویندوز**
- حالت «فقط سرویس‌های انتخابی»: علت اصلی باز نشدن سایت‌های دیگر برطرف شد. DNS آدرس IPv6 می‌داد ولی اینترنت شما IPv6 ندارد؛ مرورگر اول IPv6 را امتحان می‌کرد و صفحه فقط با چند رفرش باز می‌شد. اکنون وقتی اتصال شما IPv6 ندارد فقط IPv4 داده می‌شود.
- سرویس‌های انتخابی با **FakeIP**: پاسخ DNS فوری است و نام را سرور بریج resolve می‌کند (دیگر منتظر DoH از داخل تونل نیست). پس از قطع اتصال، کش DNS ویندوز پاک می‌شود.
- اتصال به بریج: به‌جای یک تلاش ۱۵ ثانیه‌ای، هر ۳ ثانیه یک تلاش موازی (تا ۳ تا)؛ اتصال تونل پیش از روشن شدن TUN باز می‌شود. خطاهای «timed out connecting to bridge» و «socks5: request rejected» در ثانیه‌های اول اتصال برطرف شد.

## 0.5.1

**کلاینت ویندوز**
- حالت «فقط سرویس‌های انتخابی»: رفع حلقهٔ DNS که سایت‌های دیگر را فقط با چند بار رفرش باز می‌کرد. DNS سایت‌های دیگر اکنون مستقیم از DNS اینترنت خودتان، و DNS سرویس‌های انتخابی از 1.1.1.1 از طریق تونل.
- نمایش Public IP در این حالت هم از تونل (IP خروجی سرور) است.

## 0.5.0

**سرور Tapik Bridge**
- ورودی‌های جدید روی همان پورت TLS: **VLESS** و **Trojan** (TLS خام یا WebSocket، UDP، XUDP/mux.cool، sing-mux) و **HTTPS proxy**؛ پورت‌های **SOCKS5** (با UDP) و **HTTP proxy** ساده (`proxy_ports`). همه با همان کاربر، حجم، سرعت و محدودیت دستگاه.
- لینک‌های آمادهٔ VLESS/Trojan/SOCKS5/HTTP برای هر کاربر در پنل و `admin links`.
- «What uses the traffic»: پرمصرف‌ترین مقصدهای هر کاربر.
- گواهی self-signed جدید با SAN (برای sing-box/Xray)؛ نمایش آدرس IPv6 سرور در پنل.
- دریافت آخرین نسخهٔ کلاینت‌ها از GitHub و انتشار با یک دکمه.

**کلاینت ویندوز**
- رفع crashها: همهٔ به‌روزرسانی‌های رابط از نخ اصلی، لاگ محدود و دسته‌ای، ثبت همهٔ خطاها در `client_error.log`، خروج امن با بازگرداندن فایروال/DNS.
- رفع حجم دانلود غیرعادی: حلقهٔ ترافیک sing-box (اتصال خودش به سرور دوباره وارد TUN می‌شد) برطرف شد؛ sniff برای DNS؛ Windows Update/Store/OneDrive و دانلودهای بزرگ مستقیم.
- حالت **فقط سرویس‌های انتخابی** (هوش مصنوعی، تلگرام، واتساپ، اینستاگرام، یوتیوب، X و سایت‌های دلخواه).
- اتصال به بریج با **VLESS** یا **Trojan** (sing-box، گواهی pin شده).
- **بررسی به‌روزرسانی از GitHub** (دکمه + بررسی خودکار هنگام اجرا).

**اندروید**
- اتصال به بریج با VLESS یا Trojan، و به هر سرور VLESS/Trojan با لینک (WebSocket یا TCP + TLS).
- حالت **فقط سرویس‌های انتخابی**.
- **اشتراک روی هات‌اسپات** با پراکسی SOCKS5 و HTTP (رمز اختیاری).
- بررسی به‌روزرسانی از GitHub و سپس بریج.

## 0.4.0

**سرور Tapik Bridge**
- مدیریت دستگاه‌ها: هر کلاینت شناسهٔ ثابت دستگاه دارد؛ محدودیت «دستگاه هم‌زمان»، اتصال دوبارهٔ همان دستگاه جایگزین اتصال قبلی‌اش می‌شود، مسدود کردن دستگاه.
- قطع فوری یک کاربر، یک دستگاه یا همه؛ افزودن حجم، تمدید روز، حجم ماهانه (صفر شدن خودکار اول ماه)، یادداشت.
- تقسیم منصفانهٔ سرعت بین اتصال‌ها و دستگاه‌های یک کاربر (رفع تداخل دو کلاینت روی یک اینترنت یا یک یوزر روی دو اینترنت).
- تب‌های جدید پنل: Overview با نمودار ۱۰ دقیقه، Connected devices، Connection history (با CSV)؛ تب Users با نمودار زنده و ۳۰ روزه.
- IPv6: گوش دادن هم‌زمان روی IPv4 و IPv6.
- آیکون دسکتاپ و منوی Start؛ ماندن در کنار ساعت ویندوز پس از بستن پنجره.
- فرمان‌های `admin kick`، `--max-devices`، `--monthly`، `--note`، `--add-quota`، `--add-days`.

**کلاینت ویندوز**
- رفع شمارش دوبرابری مصرف (قبلاً مجموع همهٔ آداپتورها شمرده می‌شد).
- حذف پینگ دوره‌ای؛ پینگ از keepalive تونل.
- ترافیک خود بریج از TUN مستثنا شد؛ QUIC مسدود (قابل تغییر).
- نمودار سرعت ۵ دقیقه، مصرف نشست، مدت اتصال؛ لاگ در تب جداگانه.
- آیکون دسکتاپ و system tray؛ اتصال با بستن پنجره قطع نمی‌شود.
- اتصال به سرور با آدرس IPv6.

**اندروید**
- طراحی جدید: کارت وضعیت رنگی، دکمهٔ بزرگ اتصال، آمار و نمودار سرعت ۵ دقیقه.
- لاگ از صفحهٔ اصلی به منوی ⋮ ← لاگ منتقل شد.
- امضای v1 (قدیمی) + v2 + v3؛ آزمایش نصب خودکار روی اندروید 8، 10 و 13.
- شناسهٔ دستگاه، پینگ واقعی، مسدود کردن QUIC.

## 0.3.0
- یک اتصال چندجریانی (multiplexing) برای همهٔ ترافیک؛ SNI؛ مدیریت IPv6؛ گزارش مصرف.

## 0.2.0
- پنل گرافیکی سرور در ویندوز، نصب خودکار پیش‌نیازها، به‌روزرسانی کلاینت‌ها از طریق بریج، انتخاب برنامه‌ها در اندروید.

## 0.1.0
- نسخهٔ اول: کلاینت ویندوز، Tapik Bridge و کلاینت اندروید.

</div>
