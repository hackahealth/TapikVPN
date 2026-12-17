<div dir="rtl">

# Tapik Bridge — راهنمای سرور

[← بازگشت به صفحهٔ اصلی](../README.md)

Tapik Bridge روی یک سرور خارج از شبکهٔ فیلترشده (لینوکس یا ویندوز) اجرا می‌شود و کلاینت‌های ویندوز و اندروید ترافیک خود را از آن عبور می‌دهند. فقط Python 3.10 یا جدیدتر لازم است.

```text
برنامه‌ها ── TUN ── کلاینت Tapik ══ یک اتصال WebSocket داخل TLS (چندجریانی) ══ Tapik Bridge ── اینترنت
```

![پنل سرور](images/bridge-overview.png)

## نصب روی ویندوز (پنل گرافیکی)

1. فایل `TapikBridge-server-0.9.4.zip` را از پوشهٔ [downloads](../downloads) دانلود و باز کنید.
2. `bridge_server.bat` را اجرا کنید. Python، بسته‌های لازم و قانون Windows Firewall خودکار بررسی و نصب می‌شوند.
3. آیکون **Tapik Bridge** روی دسکتاپ و منوی Start ساخته می‌شود. با بستن پنجره، پنل در کنار ساعت ویندوز (system tray) می‌ماند و سرور کار می‌کند؛ با کلیک روی آیکون دوباره باز می‌شود. خروج کامل از منوی همان آیکون.

اجرای سرور بدون پنل: `bridge_server.bat --console`.

## نصب روی لینوکس

```bash
python3 -m tapik_bridge.admin init --port 443
python3 -m tapik_bridge.admin add ali --quota 50 --monthly 1 --max-devices 2 --days 30
python3 -m tapik_bridge.server
```

اجرای دائمی: `deploy/tapik-bridge.service` (systemd). سرور در اولین اجرا گواهی self-signed می‌سازد و اثر انگشت SHA-256 آن را در لاگ نشان می‌دهد (بستهٔ `cryptography` یا دستور `openssl` لازم است).

## پروتکل‌های ورودی

روی همان پورت TLS، علاوه بر پروتکل Tapik، این‌ها هم پذیرفته می‌شوند (با همان کاربر، حجم، سرعت، انقضا و محدودیت دستگاه):

| پروتکل | آدرس | احراز هویت |
| --- | --- | --- |
| **VLESS** | TLS خام، یا WebSocket روی `ws_path` (پیش‌فرض `/tapik`)؛ TCP، UDP، XUDP/mux.cool و sing-mux | UUID کاربر (`uuid` در کاربر، یا خودکار از نام و رمز) |
| **Trojan** | TLS خام یا WebSocket روی `ws_path`؛ TCP، UDP و sing-mux | رمز `name:password` (یا خود رمز اگر یکتا باشد) |
| **HTTPS proxy** | همان پورت TLS | Basic: نام و رمز کاربر |
| **SOCKS5 و HTTP proxy** | پورت‌های ساده در `proxy_ports` (مثلاً `[1080]`)، بدون TLS | نام و رمز کاربر؛ SOCKS5 با UDP |

- فعال/غیرفعال: `"protocols": {"vless": true, "trojan": true, "socks": true, "http": true}`.
- لینک‌های آمادهٔ هر کاربر: پنل ← Users ← **Client settings**، یا `python3 -m tapik_bridge.admin links NAME`. دکمهٔ **QR code...** همان پنجره، هر لینک یا فایل WireGuard را به‌صورت کد QR نشان می‌دهد تا با گوشی (v2rayNG، Hiddify، NekoBox، Streisand، WireGuard) اسکن شود؛ **Save image...** آن را PNG یا SVG ذخیره می‌کند.
- لینک‌ها در v2rayNG، Hiddify، NekoBox، sing-box و Xray کار می‌کنند. با گواهی self-signed، `allowInsecure=1` در لینک است؛ کلاینت‌های Tapik گواهی را pin می‌کنند.
- پنل ← Users ← **What uses the traffic**: پرمصرف‌ترین مقصدهای هر کاربر (امروز و کل).
- SOCKS5 و HTTP ساده رمزنگاری ندارند: فقط برای شبکهٔ داخلی یا تونل دیگر. برای OpenVPN، SSTP، L2TP و PPTP بخش [سرورهای VPN](#سرور-openvpn-sstp-l2tp-و-pptp-اختیاری) را ببینید.

## وایرگارد (WireGuard)

بریج یک سرور WireGuard دارد (یک کلید برای هر کاربر). ترافیک وایرگارد هم داخل خود بریج می‌آید، پس حجم، سرعت، دستگاه، انقضا و مسیرهای خروج (پایین) برای آن هم اعمال می‌شود. تغییری در شبکهٔ خود سرور داده نمی‌شود (بدون TUN و بدون تغییر route).

- روشن کردن: پنل ← **Servers** ← تیک WireGuard ← Save. یا `python3 -m tapik_bridge.admin wireguard on --port 51820 --endpoint SERVER-IP`
- پورت UDP (پیش‌فرض 51820) را در فایروال سرور / پنل دیتاسنتر باز کنید. روی ویندوز `setup_windows.ps1` قانون فایروال `bin\sing-box.exe` را خودش می‌سازد.
- فایل `.conf` هر کاربر: پنل ← **Servers** ← «Client file for a user» ← WireGuard .conf ← Show (یا Users ← Client settings)، یا `admin wg-conf NAME`. در برنامهٔ رسمی WireGuard (همهٔ سیستم‌ها) یا TapikVPN وارد کنید.
- پیش‌فرض نصب جدید MTU ۱۲۸۰ و keepalive ۲۵ است (برای خطوط موبایل و ADSL ایران). نصب قدیمی مقدار خود را نگه می‌دارد تا دکمهٔ **Safe defaults** در همان بخش را بزنید و Save کنید.
- کلاینت‌های TapikVPN (ویندوز و اندروید) با پروتکل «WireGuard» کلیدها را خودشان هنگام ورود از بریج می‌گیرند.
- اجرا با sing-box (نسخهٔ 1.12.25): ویندوز از `bin\`؛ لینوکس اگر نباشد خودکار از GitHub دانلود و با SHA-256 بررسی می‌شود.
- کلیدها و آدرس‌ها: `bridge_data/wireguard.json` (پشتیبان بگیرید؛ با حذف آن همهٔ کلیدها عوض می‌شوند).
- وایرگارد UDP است و روی برخی اینترنت‌های ایران کند یا مسدود است؛ در آن صورت Tapik، VLESS یا Trojan.

## VPN دوبل و مسیر خروج هر سرویس

خود بریج می‌تواند از یک VPN یا پراکسی دیگر به اینترنت برود (مثلاً Tor)، و برای هر سرویس، دامنه، IP یا کاربر مشخص کنید از کدام راه خارج شود. **فقط برنامهٔ بریج** از این مسیرها استفاده می‌کند؛ شبکه و route خود سرور دست نمی‌خورد و اتصال SSH / Remote Desktop و اتصال کلاینت‌ها به بریج قطع نمی‌شود.

```text
کلاینت ══ بریج ──┬── Gemini، ChatGPT ... ── Tor ── اینترنت
                 ├── تلگرام ── سرور VLESS آلمان ── اینترنت
                 └── بقیه ── مستقیم از IP سرور
```

**راه‌های خروج (Upstreams)** — پنل ← **Routing** ← Add:

| نوع | توضیح | UDP |
| --- | --- | --- |
| **Tor** | یک Tor جداگانه برای بریج (پورت 19050)؛ کشورهای خروج و پل (obfs4/snowflake/webtunnel) اختیاری. لینوکس: `sudo apt install tor`؛ ویندوز: نصب خودکار در `bin\` | ندارد |
| **VPN link / WireGuard config** | هر لینک `vless://`، `vmess://`، `trojan://`، `ss://`، `hysteria2://`، `tuic://`، `socks://`، `http://` یا کل فایل `.conf` وایرگارد (مثلاً Cloudflare WARP یا سرویس VPN دیگر). با یک sing-box جداگانه فقط با پورت SOCKS محلی | دارد |
| **SOCKS5 proxy** | سرور، پورت، نام و رمز اختیاری | اختیاری |
| **HTTP proxy** | با CONNECT | ندارد |

`direct` (اینترنت خود سرور) و `block` (مسدود) همیشه وجود دارند.

**قانون‌ها** — اولین قانون منطبق اعمال می‌شود:
- **Services**: گروه‌های آماده (هوش مصنوعی، تلگرام، واتساپ/اینستاگرام، یوتیوب، X) و/یا **Domains** (هر خط یک دامنه؛ زیردامنه‌ها هم شامل می‌شوند، مثل `gemini.google.com`) و/یا **IP ranges**.
- **Only users**: خالی = همه.
- **Everything else goes out through**: مسیر پیش‌فرض بقیهٔ ترافیک.
- هر کاربر هم می‌تواند مسیر پیش‌فرض خودش را داشته باشد: Users ← Edit ← **Goes out through**.
- **If an upstream is down, go direct**: اگر خاموش باشد (پیش‌فرض)، وقتی مسیر انتخاب‌شده در دسترس نیست آن سایت‌ها باز نمی‌شوند تا ناخواسته با IP سرور باز نشوند.
- وقتی کلاینت فقط IP فرستاده باشد، بریج نام سایت را از SNI یا Host همان اتصال می‌خواند؛ پس قانون‌های دامنه برای همهٔ پروتکل‌ها (Tapik، VLESS، Trojan، SOCKS، وایرگارد) کار می‌کنند.
- وضعیت هر مسیر (ready / starting / ERROR) در همان تب دیده می‌شود.

خط فرمان:

```bash
python3 -m tapik_bridge.admin upstream add tor tor --exit-countries de,nl
python3 -m tapik_bridge.admin upstream add warp link /root/warp.conf
python3 -m tapik_bridge.admin upstream add de link "vless://UUID@1.2.3.4:443?security=reality&pbk=...&sni=...#de"
python3 -m tapik_bridge.admin route add tor --service ai --domain gemini.google.com
python3 -m tapik_bridge.admin route add de --service telegram --user ali
python3 -m tapik_bridge.admin upstream default direct
python3 -m tapik_bridge.admin route list
```

در `bridge_server.json`: `upstreams`، `route_rules`، `default_upstream`، `upstream_fallback` و `upstream` هر کاربر (نمونه در `bridge_server.example.json`).

## رلهٔ PPTP برای اندروید

کلاینت اندروید نمی‌تواند بستهٔ GRE (پروتکل ۴۷) بفرستد، پس اتصال PPTP را از طریق بریج انجام می‌دهد: کانال کنترل (TCP 1723) مثل هر اتصال دیگری و بسته‌های GRE از «رلهٔ GRE» بریج. برای این کار بریج روی لینوکس باید root باشد یا `CAP_NET_RAW` داشته باشد (فایل `deploy/tapik-bridge.service` آن را دارد). برای خاموش کردن: `"pptp_relay": false` در `bridge_server.json`. مقصدهای خصوصی/محلی مثل بقیهٔ اتصال‌ها مسدودند مگر `allow_private` روشن باشد. روی ویندوز رلهٔ GRE در دسترس نیست.

## IPv6

اگر `listen` خالی، `0.0.0.0`، `::` یا `*` باشد، سرور هم‌زمان روی همهٔ آدرس‌های IPv4 و IPv6 گوش می‌دهد. کلاینت‌ها می‌توانند با آدرس IPv6 سرور (با یا بدون `[]`) وصل شوند و اگر سرور IPv6 خروجی داشته باشد، سایت‌های IPv6 هم از بریج باز می‌شوند. اگر نداشته باشد، کلاینت درخواست‌های IPv6 را بلافاصله رد می‌کند تا برنامه‌ها بدون معطلی با IPv4 کار کنند.

**فایدهٔ IPv6 سرور:**
- اینترنت‌هایی که IPv6 دارند (به‌ویژه اپراتورهای موبایل) معمولاً روی IPv6 فیلترینگ و اختلال کمتری دارند: در پروفایل یک بار Server را آدرس IPv6 سرور بگذارید و مقایسه کنید.
- اگر IPv4 سرور مسدود شود، آدرس IPv6 جداگانه است و اغلب هنوز باز است.
- سایت‌ها و سرویس‌هایی که فقط IPv6 دارند از بریج باز می‌شوند و برنامه‌ها مجبور به برگشت به IPv4 نیستند.
- کلاینت باید خودش IPv6 داشته باشد؛ در غیر این صورت با آدرس IPv4 وصل شوید. پنل آدرس IPv6 را در Client settings نشان می‌دهد.

## پنل مدیریت

| بخش | امکانات |
| --- | --- |
| **Overview** | کاربران و دستگاه‌های آنلاین، سرعت لحظه‌ای کل، مصرف امروز و این ماه، نمودار ۱۰ دقیقهٔ اخیر و فهرست افراد آنلاین |
| **Users** | جستجو، وضعیت، دستگاه‌های آنلاین، سرعت لحظه‌ای، مصرف، درصد حجم، روزهای باقی‌مانده، یادداشت؛ افزودن، ویرایش، حذف، فعال/غیرفعال، **قطع فوری**، **افزودن حجم**، **تمدید روز**، صفر کردن مصرف؛ نمودار زندهٔ کاربر و نمودار ۳۰ روزه |
| **Devices** | همهٔ اتصال‌های باز با IP، دستگاه، نسخهٔ برنامه، مدت و مصرف؛ قطع یک دستگاه، **مسدود کردن دستگاه**، فهرست دستگاه‌های مسدود، قطع همه |
| **Usage** | گزارش یکجای مصرف همه، تاریخچهٔ روزانهٔ هر کاربر (۱۲۰ روز) و خروجی CSV |
| **History** | تاریخچهٔ اتصال‌ها: زمان شروع و پایان، IP، دستگاه، مصرف و علت قطع؛ فیلتر کاربر و خروجی CSV |
| **Servers** | سرور WireGuard داخلی؛ سرورهای OpenVPN، SSTP، L2TP و PPTP (پیش‌فرض خاموش)؛ ساخت فایل `.conf`، `.ovpn` و دستورهای MikroTik برای هر کاربر |
| **Routing** | VPN دوبل (راه‌های خروج) و مسیر خروج هر سرویس |
| **Doctor** | عیب‌یابی شبکه از دید همین سرور: DNS مسموم، DoH، پورت‌ها، QUIC، DPI روی SNI، گیر CDN و MTU؛ با کلیک روی هر ردیف راه‌حل فارسی نمایش داده می‌شود؛ نتیجهٔ کلی (امتیاز سلامت، علت اصلی از سنجش سه‌لایه)؛ ذخیره به‌صورت HTML آفلاین، بستهٔ پشتیبانی zip، txt یا json، به‌طور پیش‌فرض بدون آدرس‌های شخصی |
| **Updates** | به‌روزرسانی خودکار خود بریج از GitHub (روشن/خاموش و «Update now»)؛ انتشار نسخهٔ جدید اندروید و ویندوز برای کاربران (عادی یا اجباری)؛ **دریافت آخرین نسخه از GitHub و انتشار** با یک دکمه |
| **Settings / Log** | پورت‌ها، TLS، مسیر، fallback، شروع با ویندوز و لاگ زنده |

![کاربران](images/bridge-users.png)

![دستگاه‌ها](images/bridge-devices.png)

![سرورها](images/bridge-servers.png)

## کاربران، حجم و دستگاه‌ها

| تنظیم | توضیح |
| --- | --- |
| `quota_gb` | حجم (آپلود + دانلود). با `quota_period: "month"` در ابتدای هر ماه خودکار صفر می‌شود |
| `speed_mbps` / `upload_mbps` / `download_mbps` | سرعت هر جهت، بین همهٔ اتصال‌های کاربر **منصفانه** تقسیم می‌شود؛ `0` یعنی نامحدود |
| `max_devices` | حداکثر دستگاه هم‌زمان. اتصال دوبارهٔ همان دستگاه، اتصال قبلی‌اش را جایگزین می‌کند و جای دستگاه دیگری را نمی‌گیرد |
| `max_connections` | حداکثر اتصال هم‌زمان (کلاینت‌های قدیمی) |
| `blocked_devices` | شناسهٔ دستگاه‌های مسدود؛ از تب Connected devices مدیریت می‌شود |
| `expires` | تاریخ انقضا |
| `ports` | پورت اختصاصی کاربر |
| `note` | یادداشت (نام، تلفن، ...) |

هر کلاینت 0.4.0 یک شناسهٔ ثابت دستگاه و نام دستگاه را اعلام می‌کند. چند دستگاه با یک یوزر، چند یوزر پشت یک IP، یا یک یوزر روی چند اینترنت، هر کدام نشست جداگانه دارند و سرعت بینشان عادلانه تقسیم می‌شود.

### فرمان‌های خط فرمان

| فرمان | کار |
| --- | --- |
| `admin add NAME [--password P] [--port N] [--quota GB] [--monthly 1] [--max-devices N] [--days N] [--note TEXT]` | کاربر جدید |
| `admin set NAME --speed 10 --quota 100 --expires 2027-06-01` | تغییر محدودیت‌ها |
| `admin set NAME --add-quota 20 --add-days 30` | افزودن حجم و تمدید |
| `admin kick NAME` | قطع فوری همهٔ اتصال‌های کاربر |
| `admin disable NAME` / `enable` / `remove` | قطع، وصل یا حذف |
| `admin reset NAME` | صفر کردن مصرف |
| `admin list` | فهرست کاربران |
| `admin links NAME [--host IP] [--qr] [--qr-file PREFIX]` | لینک‌های VLESS، Trojan، SOCKS5 و HTTP کاربر؛ با `--qr` کد QR هر لینک در ترمینال، با `--qr-file` فایل SVG |
| `admin wg-conf NAME [--qr] [--qr-file PATH]` | فایل `.conf` وایرگارد کاربر؛ با `--qr` کد QR برای برنامهٔ WireGuard |
| `admin wireguard on/off [--port] [--endpoint] [--mtu] [--keepalive]` | روشن/خاموش کردن سرور وایرگارد |
| `admin dns doh [--servers 1.1.1.1,8.8.8.8] [--tcp53]` / `admin dns system` | resolve مقصدها با DoH به IP خالی (برای بریجی که خودش روی شبکهٔ فیلترشده است) یا با DNS سیستم |
| `admin dns-config mobileconfig\|android\|chrome\|resolved\|dnscrypt [-o FILE]` | فایل تنظیم DNS رمزنگاری‌شده برای کاربران (آیفون/مک، اندروید، Chrome، لینوکس، dnscrypt-proxy) |
| `admin wireguard-safe-defaults` | MTU ۱۲۸۰ و keepalive ۲۵ برای نصب قدیمی (بعد از آن فایل `.conf` جدید به کاربران بدهید) |
| `python -m tapik_bridge.wgprep in.conf [--resolve]` | آماده‌سازی فایل WireGuard دیگران: MTU امن، keepalive، حذف DNS نامعتبر، resolve نام Endpoint با DoH |
| `admin upstream add/remove/list/default` | مسیرهای خروج (VPN دوبل) |
| `admin route add/remove/list` | کدام سرویس از کدام مسیر |
| `admin set NAME --upstream NAME` | مسیر خروج پیش‌فرض یک کاربر |
| `admin self-update [--check]` | به‌روزرسانی همین حالای خود بریج از GitHub |
| `admin auto-update on/off [--hours 6]` | به‌روزرسانی خودکار بریج |
| `admin doctor [--quick] [--json] [--html FILE] [--bundle ZIP] [--bridge HOST:PORT]` | عیب‌یابی شبکه از دید همین سرور: DNS مسموم، DoH، پورت‌ها، QUIC، DPI روی SNI، گیر CDN و MTU |

تغییرات `bridge_server.json` در چند ثانیه بدون ری‌استارت اعمال می‌شوند. مصرف هر ۱۵ ثانیه در `bridge_data/usage.json` و تاریخچهٔ اتصال‌ها در `bridge_data/history.jsonl` ذخیره می‌شود. قالب کامل: `bridge_server.example.json`.

## VLESS+Reality و Hysteria2 (اختیاری)

```bash
python -m tapik_bridge.admin sni-scan                          # یک SNI تمیز پیدا کنید
python -m tapik_bridge.admin engine reality on --sni www.microsoft.com [--port 2053]
python -m tapik_bridge.admin engine hysteria2 on [--port 443] [--obfs on]
python -m tapik_bridge.admin links <user>                      # لینک‌های reality و hysteria2 هم اضافه می‌شوند
```

یا در پنل: تب **Servers** ← «Anti-filter protocols». پیش‌فرض خاموش؛ همان کاربرها، سهمیه، سرعت و مسیر خروج. sing-box بار اول خودکار دانلود و فایروال خودکار باز می‌شود. جزئیات و محدودیت‌ها: [engine.md](engine.md).

## ممیزی سرور، SNI تمیز و BBR

```bash
python -m tapik_bridge.admin audit [--lang fa] [--json]   # ریسک میزبان (ASN)، BBR، پورت‌های عمومی اضافه؛ چیزی تغییر نمی‌کند
python -m tapik_bridge.admin sni-scan [name ...]          # نام‌هایی که TLS 1.3 و h2 می‌دهند، سریع‌ترین اول
python -m tapik_bridge.admin bbr status|on --yes|off      # لینوکس: روشن کردن BBR + fq؛ off مقدارهای قبلی را برمی‌گرداند
```

- ریسک میزبان از `tapik_bridge/hosting_risk.json` خوانده می‌شود (تجربهٔ گزارش‌شده، نه اندازه‌گیری؛ قابل ویرایش). ارائه‌دهندهٔ ناشناخته «unknown» است؛ همیشه بریج را از داخل ایران با عیب‌یاب بسنجید.
- پورت‌هایی که بیرون از loopback باز هستند و بریج از آن‌ها استفاده نمی‌کند (جز 22) هشدار می‌گیرند.
- BBR فقط با `bbr on --yes` روشن می‌شود: فایل `/etc/sysctl.d/90-tapik-bbr.conf` ساخته و مقدارهای قبلی در `bridge_data/bbr_backup.json` نگه داشته می‌شود.
- در پنل: تب **Doctor** ← **Audit this server** (همان ممیزی و پنج SNI تمیز اول).

## به‌روزرسانی خودکار خود بریج

از نسخهٔ 0.7.0 بریج خودش را از GitHub به‌روز می‌کند (پیش‌فرض روشن؛ چند دقیقه پس از شروع و سپس هر ۶ ساعت):

1. `downloads/latest.json` از GitHub خوانده می‌شود (اگر raw.githubusercontent.com فیلتر باشد، github.com و jsDelivr هم امتحان می‌شوند).
   میروری که بار قبل کار کرد اول امتحان می‌شود؛ اتصال و پاسخ اول زمان کوتاهی دارند و دانلودی که تقریباً متوقف شود (کمتر از ۴ کیلوبایت بر ثانیه در ۱۲ ثانیه) یا قطع شود از میرور بعدی **ادامه** پیدا می‌کند (HTTP Range). پیش‌فرض IPv4 است (`TAPIK_UPDATE_IPV6=1` برای IPv6). آدرس سروری از CDN که یک دانلود کامل و درست داد در حافظهٔ برنامه (`~/.tapikvpn/update_state.json`) pin می‌شود، نه در فایل hosts. اگر پروکسی سیستم تنظیم باشد (ویندوز وقتی وصل هستید) دانلود از همان پروکسی می‌رود. پس از هر تغییر در `downloads/` روی main، کش jsDelivr خودکار پاک می‌شود (`.github/workflows/purge-jsdelivr.yml`).
2. فایل سرور دانلود و **SHA-256** آن بررسی می‌شود؛ همهٔ فایل‌های Python کامپایل و نسخهٔ جدید یک بار آزمایشی اجرا می‌شود.
3. از فایل‌های فعلی نسخهٔ پشتیبان در `bridge_data/backup/<نسخه>` گرفته می‌شود و فایل‌های جدید جایگزین می‌شوند. `bridge_server.json`، کاربران، گواهی‌ها، کلیدها، `bridge_data/` و `bin/` هرگز دست نمی‌خورند.
4. بریج در چند ثانیه دوباره اجرا می‌شود و کلاینت‌ها خودشان دوباره وصل می‌شوند. لینوکس: همان PID (systemd متوجه نمی‌شود). ویندوز: پنل یا `bridge_server.bat --console` سرور را دوباره اجرا می‌کند.
5. اگر نسخهٔ جدید سه بار پشت سر هم اجرا نشود، نسخهٔ قبلی خودکار برمی‌گردد و آن نسخه دیگر خودکار نصب نمی‌شود.

فقط روی بریج لینوکس و فقط با دستور صریح: `python -m tapik_bridge.admin hosts-pin` یک دانلود کامل از میرورها می‌گیرد و سرورهای تأییدشده را در `/etc/hosts` (بین دو خط `# tapik-pin`) می‌نویسد تا apt/pip هم از همان‌ها استفاده کنند؛ `hosts-pin --remove` برمی‌گرداند.

در پنل: تب **Updates** ← «This bridge server» (روشن/خاموش و دکمهٔ **Update now from GitHub**). خط فرمان:

```bash
python3 -m tapik_bridge.admin self-update --check   # فقط بررسی
python3 -m tapik_bridge.admin self-update           # نصب (اگر سرور روشن است، خود سرور نصب و ری‌استارت می‌کند)
python3 -m tapik_bridge.admin auto-update off       # خاموش کردن به‌روزرسانی خودکار
```

- کاربر سرویس (مثلاً `tapik` در لینوکس) باید مالک پوشهٔ نصب باشد: `sudo chown -R tapik /opt/TapikVPN`.
- اگر GitHub روی سرور در دسترس نیست، یک کپی از پوشهٔ `downloads/` روی وب‌سرور خودتان بگذارید و متغیر `TAPIK_UPDATE_URL=https://example.com/tapik/downloads/` را تنظیم کنید (systemd: `Environment=` در فایل سرویس).
- بریج‌های 0.6.x و قبل‌تر این قابلیت را ندارند: یک بار 0.7.0 را دستی نصب کنید؛ از آن به بعد خودکار است.

## سرور OpenVPN، SSTP، L2TP و PPTP (اختیاری)

بریج بریج می‌ماند؛ هر سرور پیش‌فرض خاموش است. در پنل: تب **Servers**، تیک پروتکل، Save. بریج همان کاربران و رمزها را برای آن پروتکل می‌پذیرد، برنامهٔ لازم را خودش نصب می‌کند و پورت را در فایروال باز می‌کند. با خاموش کردن، پروسه متوقف و قانون فایروال/NAT برداشته می‌شود. بریج باید با دسترسی Administrator (ویندوز؛ `bridge_server.bat` همین کار را می‌کند) یا root (لینوکس) اجرا شود.

| پروتکل | ویندوز | لینوکس |
| --- | --- | --- |
| OpenVPN | بله (OpenVPN نصب می‌شود، NAT با WinNAT) | بله (`openvpn` نصب می‌شود، NAT با iptables) |
| SSTP، L2TP/IPsec، PPTP | خیر | با accel-ppp (`accel-pppd`)؛ اگر بسته‌ای برای توزیع شما نبود باید خودتان بسازید |

خط فرمان (همان کار پنل):

```bash
python3 -m tapik_bridge.admin vpnserver openvpn on --port 1194 --proto udp --endpoint vpn.example.com
python3 -m tapik_bridge.admin vpnserver sstp on --port 8443
python3 -m tapik_bridge.admin ovpn ali > ali.ovpn        # فایل کلاینت OpenVPN
```

- **OpenVPN**: گواهی و کلید tls-crypt خودکار ساخته می‌شود (`bridge_data/vpnserver/`)، ورود با نام کاربری و رمز بریج، زیرشبکه `10.78.0.0/24`. فایروال ابری (پنل ارائه‌دهندهٔ سرور) را باید خودتان باز کنید.
- **SSTP، L2TP، PPTP**: یک پروسهٔ `accel-pppd` با زیرشبکهٔ `10.79.0.0/24`. SSTP پیش‌فرض روی 8443 است چون 443 مال بریج است. L2TP/IPsec به strongSwan هم نیاز دارد؛ `ipsec.conf` و `ipsec.secrets` آماده در `bridge_data/vpnserver/` گذاشته می‌شوند. PPTP به ماژول `nf_conntrack_pptp` نیاز دارد.
- ترافیک این کاربران را خود سیستم‌عامل NAT می‌کند؛ سهمیه، محدودیت سرعت و مسیریابی سرویس‌های بریج برایشان اعمال نمی‌شود. کاربر غیرفعال، منقضی یا بدون سهمیه از فایل‌های ورود حذف می‌شود (نشست باز تا قطع شدن می‌ماند).
- **آزمایش‌شده:** OpenVPN روی لینوکس با سرور و کلاینت واقعی OpenVPN 2.6 (رمز درست وصل، رمز غلط رد) و ساخت فایل‌ها با آزمون واحد. **آزمایش‌نشده:** نصب خودکار و NAT روی ویندوز، accel-ppp و RouterOS.

## اتصال MikroTik (RouterOS 7) به بریج

میکروتیک پروتکل خود بریج (Tapik، VLESS) را ندارد؛ پس با یکی از پروتکل‌های استاندارد به بریج وصل می‌شود. هر کاربر بریج می‌تواند یک روتر باشد.

| روش | کجا کار می‌کند | حجم/سرعت بریج اعمال می‌شود؟ | توضیح |
| --- | --- | --- | --- |
| **WireGuard** (پیشنهادی) | بریج ویندوز و لینوکس | بله | سریع‌ترین و سبک‌ترین؛ UDP است و روی بعضی اینترنت‌ها کند یا بسته است |
| OpenVPN | بریج ویندوز و لینوکس | خیر | TCP یا UDP؛ tls-crypt باید خاموش باشد (میکروتیک آن را ندارد) |
| SSTP | فقط بریج لینوکس | خیر | روی TCP و شبیه HTTPS |
| L2TP/IPsec، PPTP | فقط بریج لینوکس | خیر | قدیمی؛ فقط اگر بقیه ممکن نبود |

**مراحل (WireGuard):**
1. پنل ← **Servers** ← تیک **WireGuard** ← Save. پورت UDP (پیش‌فرض 51820) را در فایروال ابری سرور هم باز کنید. اگر آدرس عمومی سرور با IP خودکار فرق دارد، «Server address in client files» را پر کنید.
2. یک کاربر برای روتر بسازید (Users ← Add user)، با حجم/سرعت دلخواه.
3. پنل ← Servers ← «Client file for a user»: کاربر را انتخاب کنید، File = **MikroTik: WireGuard**، در «MikroTik LAN» شبکهٔ پشت روتر را بنویسید (پیش‌فرض میکروتیک `192.168.88.0/24`) و **Show**.
4. متن را Copy کنید و در Winbox ← New Terminal (یا SSH) روتر paste کنید. RouterOS باید نسخهٔ 7 باشد.
5. بررسی: `/interface wireguard peers print` باید `last-handshake` داشته باشد؛ از یک کامپیوتر پشت روتر IP عمومی را ببینید: باید IP سرور بریج باشد.

**دستورها چه می‌کنند:** یک اینترفیس `tapik-wireguard` با کلید همان کاربر و peer به سمت بریج می‌سازند؛ یک جدول مسیریابی `tapik` با مسیر پیش‌فرض از تونل؛ `routing rule` که فقط ترافیک شبکهٔ LAN را به آن جدول می‌فرستد (مقصدهای خصوصی 10/8، 172.16/12 و 192.168/16 از مسیر عادی می‌روند تا دسترسی به خود روتر و شبکه‌های داخلی قطع نشود)؛ و NAT (masquerade) روی تونل. خود روتر و بقیهٔ شبکه‌ها مسیر عادی‌شان را دارند. آخرین خط خروجی، دستور پاک کردن همه‌چیز است.

**OpenVPN برای میکروتیک:** پنل ← Servers ← تیک OpenVPN، تیک **OpenVPN tls-crypt را بردارید**، Save؛ بعد File = MikroTik: OpenVPN. (با برداشتن tls-crypt فایل‌های `.ovpn` قبلی کاربران دیگر باید دوباره ساخته شوند.)

خط فرمان (همان خروجی):

```bash
python3 -m tapik_bridge.admin mikrotik ali wireguard --lan 192.168.88.0/24
python3 -m tapik_bridge.admin mikrotik ali ovpn      # بعد از: vpnserver openvpn on --no-tls-crypt
python3 -m tapik_bridge.admin mikrotik ali sstp      # فقط بریج لینوکس
```

## به‌روزرسانی کلاینت‌ها از طریق بریج

```bash
python3 -m tapik_bridge.admin publish android TapikVPN-android-0.4.0.apk --version 0.4.0 --notes "توضیح کوتاه"
python3 -m tapik_bridge.admin publish windows TapikVPN-windows-0.4.0.zip --version 0.4.0
python3 -m tapik_bridge.admin unpublish windows
```

کلاینت‌ها هنگام اتصال نسخهٔ جدید را می‌بینند، فایل را از همان بریج دانلود و با SHA-256 بررسی می‌کنند. `--min-version` کلاینت‌های قدیمی‌تر را تا به‌روزرسانی وصل نمی‌کند. APK اندروید باید با همان کلید نسخهٔ نصب‌شده امضا شده باشد.

## مقاومت در برابر شناسایی

- همهٔ اتصال‌ها، DNS و UDP از **یک** اتصال ماندگار WebSocket داخل TLS عبور می‌کنند (multiplexing با کنترل جریان).
- **SNI**: برای گواهی خودامضا نام یک سایت فیلترنشده در فیلد SNI کلاینت وارد کنید؛ گواهی همچنان با اثر انگشت بررسی می‌شود.
- رمز روی شبکه ارسال نمی‌شود: HMAC با زمان و nonce یک‌بارمصرف.
- درخواست احراز هویت‌نشده همان 404/400 سرور nginx را می‌گیرد؛ با `"fallback": "127.0.0.1:8080"` به سایت واقعی فرستاده می‌شود.
- پشت CDN (WebSocket فعال): Domain کلاینت = دامنهٔ CDN؛ اگر CDN با HTTP به سرور وصل می‌شود `"tls": false`. `path` در دو طرف یکسان باشد.
- QUIC (UDP/443) در کلاینت‌ها مسدود است تا مرورگرها از TCP استفاده کنند؛ QUIC داخل تونل TCP کند و پرمصرف است.
- اتصال به شبکه‌های خصوصی و localhost سرور به‌طور پیش‌فرض رد می‌شود (`allow_private`).

</div>

## L2TP/IPsec در 0.9.4

راه‌اندازی L2TP اکنون به آماده‌بودن strongSwan/VICI وابسته است. روی توزیع‌های مبتنی بر Debian، بسته‌های `strongswan-swanctl` و `charon-systemd` تهیه و سرویس `strongswan` بررسی/شروع می‌شود. روی توزیع‌های دیگر باید بسته‌های معادل و سرویس VICI موجود باشند؛ خطای آماده‌نبودن در پنل ثبت می‌شود و L2TP ساده به‌عنوان جایگزین بی‌صدا شروع نمی‌شود.

تنظیمات در `bridge_data/vpnserver/swanctl.conf` ذخیره و فقط اتصال نام‌گذاری‌شدهٔ `tapik-l2tp` بارگذاری می‌شود؛ فایل‌های عمومی `/etc/ipsec.*` بازنویسی نمی‌شوند. هنگام خاموش‌کردن، اتصال Tapik terminate/unload می‌شود؛ سرویس مشترک strongSwan برای سایر کاربران متوقف نمی‌شود. اتصال نام‌گذاری‌شده را برای تنظیمات دیگری استفاده نکنید. آزمون نهایی IKE/NAT-T با Windows و MikroTik روی سرور واقعی هنوز لازم است.

## گواهی خودکار IP در ویندوز

از 0.9.6، دریافت و تمدید گواهی، بارگذاری TLS جدید و مدیریت قوانین اختصاصی فایروال برای ورودی Chrome خودکار است. [راهنمای کامل](automatic-windows-certificates.md).
