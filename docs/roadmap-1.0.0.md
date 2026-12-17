<div dir="rtl">

# نقشهٔ راه نسخهٔ ۱.۰.۰

[← بازگشت به صفحهٔ اصلی](../README.md) · [ROADMAP.md](../ROADMAP.md)

این سند برنامهٔ رسیدن به ۱.۰.۰ است. بخش FilterNet آن از **خواندن مستقیم کد** [v7lthronyx1/filternet](https://github.com/v7lthronyx1/filternet) (commit `ad1d22b`، نسخهٔ ۲.۳.۰، لایسنس MIT، Aiden Azad) نوشته شده، نه از خلاصه. هر کار فایل‌های درگیر، معیار پذیرش و تست دارد.

## ۱. وضعیت فعلی TapikVPN (۲۰۲۶-۱۲-۱۷)

| مؤلفه | نسخه | فایل‌های اصلی |
|---|---|---|
| سرور Bridge (ویندوز/لینوکس) | 0.9.7 | `tapik_bridge/server.py`, `inbounds.py`, `upstream.py`, `admin.py`, `gui.py` |
| کلاینت ویندوز | 0.9.4 | `vpn_client.py` (KillSwitchManager), `windows_network.py` |
| کلاینت اندروید | 0.8.0 | `android/app/src/main/java/com/tapik/vpn/*.kt` (tun2socks از نوع hev-socks5-tunnel) |
| کلاینت لینوکس | 0.1.0 (فقط سورس) | `tapik_linux.py`, `linux_client.py`, `linux_network.py` |
| اکستنشن Chrome | 0.2.1 | `chrome-extension/*.mjs` |
| WireGuard و سرورهای VPN | — | `wireguard.py`, `vpnserver.py`, `gui_vpnservers.py`, `links.py` |
| آپدیت | — | `github_update.py`, `selfupdate.py`, `GitHubUpdate.kt`, `downloads/latest.json` |
| مسیریابی سرویس‌ها | — | `routing.py`, `Services.kt` (فهرست‌های تولیدشده که باید هماهنگ بمانند) |

نکات واقعی کد:

- `wireguard.py`: `DEFAULT_MTU = 1408`، `DEFAULT_DNS = "1.1.1.1"`، `PersistentKeepalive = 25` ثابت. پورت پیش‌فرض WireGuard ‏51820.
- `github_update.py` و `GitHubUpdate.kt`: سه mirror ثابت و `TAPIK_UPDATE_URL`؛ mirror سالم ذخیره نمی‌شود و IPv4 اجبار نمی‌شود.
- `linux_client.py`: فقط `leaktest` دارد؛ عیب‌یاب و DoH ندارد.
- اندروید: DNS از `MAPPED_DNS` داخل تونل؛ بیرون آن ۱.۱.۱.۱ و ۸.۸.۸.۸.
- Tapik فعلاً هیچ مسیر «مستقیم برای ایران» ندارد؛ حالت‌ها «همه» یا «سرویس‌های منتخب» هستند.
- حدود ۹۹ تست پایتون، تست‌های Chrome و Kotlin، و ۴ workflow در `.github/workflows/`.

## ۲. بررسی FilterNet

ساختار: دو موتور موازی با رفتار یکسان. پایتون بدون وابستگی (`filternet/*.py`) و Go بدون وابستگی (`pkg/filternet`، `cmd/filternet-go`). منطق اصلی:

| بخش FilterNet | کار آن |
|---|---|
| `dns_raw.py` / `dns_probe.go` | کوئری DNS خام روی UDP/TCP پورت ۵۳ و ۵۳۵۳، تشخیص sinkhole (`10.10.34.`)، SafeSearch اجباری (`216.239.38.120`)، هایجک به IP خصوصی، حذف رکورد HTTPS (نوع ۶۵)، fallback تمیز روی TCP/53 |
| `proto_quic.go` / `dpi.py` | پورت‌های ۴۴۳/۸۴۴۳/۲۰۸۳/۵۱۸۲۰/۸۵۳، DoT، DoH با IP خالی در برابر دامنه، QUIC Initial (بردارهای RFC 9001)، DoQ، NTP |
| `dpi_probe.go` / `dpi.py` | ساخت ClientHello دستی با حالت‌های `normal`، `tls12`، `pad1800`، `ech_grease`، `split_5b`، `split_midsni`، `split_2b`، `rec_split_2`، `rec_split_5`؛ آزمون دو-سروری 404 مصنوعی برای SNI؛ امضای صفحهٔ مسدودسازی HTTP؛ تشخیص HTTP 302 تزریقی داخل TLS |
| `fastly_cloud.go` / `fastly.py` | دانلود range و کامل از Fastly POPها؛ تشخیص توقف در ۵.۵ KB، ~۴۱ KB و ۱۲۸–۲۵۶ KB؛ بررسی دسترسی به ابرها (Hetzner، Vultr، Cloudflare، Linode، DigitalOcean، OVH، Azure) |
| `verdict.go` | امتیاز سلامت ۰–۱۰۰، شدت (LOW/MODERATE/HIGH/EXTREME)، حکم سه‌گانه: `LOCAL_LINK_OR_SIGNAL_WEAK`، `DOMESTIC_BACKBONE_CONGESTED`، `ISP_CORE_FILTERING_CONFIRMED`، `INTERNATIONAL_THROTTLING_SEVERE`، `CLEAN_UNFILTERED_CONNECTION`؛ پیشنهاد پروتکل، fragment و DNS |
| `speedtest.go` | سنجش پینگ TCP (p50/p95/jitter/loss) برای سه لایه: گیت‌وی، داخلی، خارجی؛ دانلود ۱ جریانه در برابر ۴ جریانه؛ آپلود تطبیقی از ۹۶ KB تا بالاتر |
| `html_report.go` | گزارش HTML آفلاین دوزبانه، چاپ/PDF، نمودار SVG، SHA-256 |
| `netbind.go` | اتصال probe به اینترفیس فیزیکی، `SocketProtector` (اندروید) و `CustomDialContext` برای سنجش مسیر خام پشت VPN؛ `RedactIP`، `CompactNetErr` |
| `region.go` + `regions/*.json` | پیکربندی هر کشور (ir، cn، ru، global) که از GitHub/jsDelivr دانلود و ۲۴ ساعت کش می‌شود. **فقط برای سنجش** است |
| `hosts_mgr.py`, `scripts/fix-fastly-apt.sh` | pin کردن POP سالم Fastly در hosts پس از تأیید دانلود کامل، و `99-filternet-ipv4.conf` برای apt |
| `wg_conf.py`, `scripts/ss-wg` | `wg-prepare`: حذف DNS، `MTU=1280`، `PersistentKeepalive=25`، resolve کردن endpoint از راه DoH با IP خالی؛ `fix-system` پاک‌سازی `ip rule`/`nft` مانده از `wg-quick`، اسکریپت‌های خراب NetworkManager، و `unmanaged-devices` |
| `configs/dnscrypt-proxy/*`, `dns-config` | پیکربندی DoH فقط-IP برای لینوکس، مک، ویندوز، iOS (`mobileconfig`)، اندروید، Chrome |
| `scripts/diagnose-vpn.sh` | خروجی یک‌جای وضعیت: اینترفیس‌ها، مسیرها، `ip rule`، DNS، پورت‌ها |
| `vps_audit.py` | ارزیابی VPS: ریسک ASN، BBR، پورت‌های محلی، اسکن SNIهای تمیز TLS1.3/h2 |
| `server_mgr.py`, `config_gen.py`, `crypto_pure.py` | استقرار ۱۱ پروتکل (VLESS Reality، Hysteria2، TUIC، ...) و ساخت کلید |
| `qr.py` | تولید QR خالص پایتون |
| `docs/*FORENSIC*`, `TIMELINE_AND_FIXES.md` | یافته‌های میدانی روی MCI/TCI (ادعاهای خود FilterNet؛ ما تأیید مستقل نکرده‌ایم) |
| تست‌ها | تست‌های آفلاین پایتون، تست Go با `-race`، بردارهای RFC 9001، تست اعتبار فایل‌های region، تست بدون نام دامنهٔ حساس در باینری |

### تصمیم دربارهٔ هر بخش

| بخش | تصمیم | مقصد در TapikVPN |
|---|---|---|
| DNS raw + verdict | بردار و تطبیق | فاز ۱ |
| پروتکل‌ها/DoT/DoH/QUIC/NTP/پورت‌ها | بردار | فاز ۱ |
| DPI ClientHello + 404 مصنوعی + 302 | بردار | فاز ۱ و ۷ |
| Fastly + cloud blackhole | بردار | فاز ۱، ۹ و ۱۱ |
| حکم سه‌لایه + امتیاز | بردار | فاز ۲ |
| سنجش سرعت ۱/۴ جریان + آپلود | بردار | فاز ۳ |
| گزارش HTML + redaction + digest | بردار | فاز ۲ |
| اتصال به اینترفیس + protector | بردار | فاز ۱ و ۴ |
| `wg-prepare` | بردار | فاز ۵ |
| `dns-config` / DoH فقط-IP | بردار | فاز ۶ |
| fragment پیشنهادی (`tlshello`, `rec_split`) | بردار به‌صورت آزمایشی | فاز ۷ |
| `ss-wg fix-system` و `diagnose-vpn.sh` | بردار | فاز ۸ |
| mirror/IPv4 pin | بردار | فاز ۹ |
| region برای مسیریابی | **طراحی جدید** (در FilterNet فقط سنجش است) | فاز ۱۰ |
| `vps_audit` | بردار | فاز ۱۱ |
| `qr.py` | بردار | فاز ۱۲ |
| `server_mgr`, `config_gen`, `crypto_pure`, TUI | **نمی‌گیریم**: Tapik پروتکل و استقرار خودش را دارد و مدیریت Xray/sing-box خارج از هدف است | — |
| موتور Go | **مستقیم embed نمی‌کنیم**: پورت پایتون/Kotlin/JS؛ خروجی Go فقط مرجع تست (golden) است. اگر تیم بعداً Go را خواست، `SocketProtector` همان الگوی `VpnService.protect` است | — |

> فایل‌های `regions/*.json` فهرست دامنه/IP داخلی **ندارند**. فقط مقصدهای سنجش (آینه‌های Ubuntu، سرعت‌سنج‌ها، یک کوئری DNS مثل `mci.ir`) و `sinkhole_prefixes` و `http_block_signatures` دارند. فهرست مسیریابی داخلی را خودمان می‌سازیم (فاز ۱۰).

## ۳. اصول

1. هر فاز یک نسخهٔ قابل‌انتشار است. merge در `main` یعنی release (Bridge از `downloads/latest.json` به‌روز می‌شود).
2. هیچ DIRECT خودکار اضافه نمی‌شود. مسیر مستقیم برای ایران فقط وقتی کاربر آن را در کلاینت انتخاب کرده فعال است (فاز ۱۰). عیب‌یاب فقط تشخیص می‌دهد و پروتکل خودکار فقط درون پروتکل‌های مجاز کاربر انتخاب می‌کند.
3. هر ادعای «تست‌شده» فقط با تست واقعی ثبت شود. آنچه تست نشده در `CHANGELOG.md` صریح نوشته شود.
4. کد برداشته‌شده با نام Aiden Azad و لایسنس MIT در `THIRD_PARTY.md` و بالای فایل‌های مربوط ثبت شود.
5. CI هیچ‌وقت به اینترنت وصل نمی‌شود. probe با socket/resolver/ساعت تزریقی نوشته شود.
6. حریم خصوصی: گزارش و بستهٔ پشتیبانی به‌طور پیش‌فرض redacted (IP و نام کاربر حذف)، و probe فقط به مقصدهای ثابت و فهرست‌شده وصل می‌شود. غیرفعال‌کردن probe‌های خارجی ممکن باشد.
7. probe باید مسیر **خام** (بیرون تونل) و مسیر **از تونل** را جدا بسنجد؛ بدون این جدایی نتیجه گمراه‌کننده است (الگوی `SocketProtector`/اتصال به اینترفیس).
8. مقادیر میدانی FilterNet (مثل ۴۱ KB، ASN، TTL) در کد ثابت نشود. فقط الگوریتم و آستانه‌ها بیایند و آستانه‌ها قابل‌تنظیم باشند.

## ۴. فازها

### فاز ۰: آماده‌سازی (0.9.8)

**۰.۱ ثبت منبع و لایسنس** — `THIRD_PARTY.md` (جدید)، `README.md`. پذیرش: متن MIT، commit مبدأ و فهرست بخش‌های گرفته‌شده. تست: بازبینی.

**۰.۲ تست هم‌خوانی نسخه‌ها** — `tests/test_versions.py`: README، `latest.json`، `manifest.json`، `build.gradle.kts`، `__init__.py`. پذیرش: ناهماهنگی CI را می‌شکند.

**۰.۳ بردارهای مرجع (golden)** — `tests/vectors/` با خروجی‌های ثابت از FilterNet برای: بایت‌های ClientHello هر حالت، بستهٔ QUIC Initial (RFC 9001)، بسته‌های DNS ساخته/تجزیه‌شده، تقسیم رکورد TLS. پذیرش: پورت ما بایت‌به‌بایت برابر است. تست: `tests/test_vectors.py`.

### فاز ۱: موتور عیب‌یابی پایتون (0.10.0)

**۱.۱ بستهٔ `tapik_bridge/diagnose/`** (ماژول‌های `dnsraw.py`، `tlsprobe.py`، `quic.py`، `ports.py`، `fastly.py`، `cloud.py`، `pmtu.py`، `netbind.py`، `regioncfg.py`).
- ساختار نتیجه `{id, status: ok|warn|fail|skip, detail, hint}` و اجراکنندهٔ موازی با timeout هر بررسی ≤ ۸ ثانیه.
- DNS: ۵۳/۵۳۵۳ روی UDP و TCP، انواع A و HTTPS، طبقه‌بندی (`SINKHOLE`، `FORCED_SAFESEARCH`، `PRIVATE_HIJACK`، `HTTPS_RR_STRIPPED`)؛ پیشوند sinkhole و امضای صفحهٔ مسدودسازی از پیکربندی region خوانده شوند، نه کد.
- پروتکل: TCP پورت‌ها، DoT، DoH IP خالی در برابر دامنه‌ای، QUIC، DoQ.
- DPI: حالت‌های ClientHello بالا و آزمون دو-سروری SNI.
- مسیر تا Bridge: TCP/TLS روی پورت‌های پروفایل، PMTU، و زمان‌سنجی.
- CDN: دانلود range/کامل با تشخیص توقف.
- پذیرش: هر بررسی شناسهٔ پایدار دارد؛ هیچ بررسی بدون `--allow-external` به غیر از Bridge و مقصدهای فهرست‌شده وصل نمی‌شود.
- تست: `tests/test_diagnose_*.py` با سرور DNS/TLS محلی، پاسخ جعلی، reset بعد از ClientHello، و drop بستهٔ بزرگ؛ بردارهای فاز ۰.۳.

**۱.۲ اتصال به اینترفیس و سنجش بیرون از تونل**
- فایل‌ها: `diagnose/netbind.py`، `linux_network.py` (SO_BINDTODEVICE)، `windows_network.py` (bind به آدرس مبدأ اینترفیس فیزیکی).
- پذیرش: `--raw` مسیر فیزیکی را می‌سنجد و `--tunnel` مسیر تونل را؛ خروجی هر دو کنار هم.
- تست: واحد با اینترفیس جعلی.

**۱.۳ فرمان‌ها**
- `tapik_linux.py doctor [--json] [--raw|--tunnel] [--quick]`، `admin doctor`، دکمهٔ «عیب‌یابی» در پنل Bridge و کلاینت ویندوز (`gui.py`، `vpn_client.py`).
- پذیرش: کد خروج ≠ ۰ هنگام fail؛ خروجی JSON.
- تست: `tests/test_linux_client.py`، `tests/test_regressions.py`.

### فاز ۲: حکم سه‌لایه، امتیاز و گزارش (0.10.1)

**۲.۱ موتور حکم** — `diagnose/verdict.py`: امتیاز ۰–۱۰۰، شدت، حکم‌های ۵ گانهٔ بالا، و فهرست یافته‌ها با پیام فارسی/انگلیسی. وزن‌ها در یک جدول پیکربندی (نه پراکنده در شرط‌ها). پذیرش: اگر گیت‌وی محلی از آستانه بدتر باشد «مشکل محلی» و نه «فیلتر ISP» می‌دهد. تست: جدول‌محور با حالت‌های ساختگی برای هر حکم.

**۲.۲ گزارش HTML آفلاین** — `diagnose/report.py` با قالب دوزبانه، چاپ/PDF، نمودار SVG، و SHA-256. پذیرش: فایل بدون هیچ منبع خارجی باز می‌شود.

**۲.۳ redaction** — حذف/ماسک IP کاربر، IP سرور، نام کاربر، شناسهٔ پروفایل، و خلاصه‌کردن خطاهای شبکه (معادل `RedactIP`/`CompactNetErr`). پذیرش: خروجی JSON/HTML هیچ IP خصوصی یا اعتبارنامه‌ای ندارد؛ تست با الگوی جستجوی IP و توکن.

**۲.۴ بستهٔ پشتیبانی** — `tapik doctor --bundle`: گزارش + `ip route/rule/nft` یا `route print` + وضعیت DNS + لاگ آخر، همه redacted (جایگزین `diagnose-vpn.sh`). تست: واحد روی خروجی نمونه.

### فاز ۳: سنجش سرعت و تأخیر (0.10.2)

**۳.۱ سنجش لایه‌ای** — `diagnose/speedtest.py`: TCP burst برای گیت‌وی، لایهٔ داخلی، و لایهٔ خارجی (p50، p95، jitter، loss)؛ دانلود ۱ جریانه در برابر ۴ جریانه؛ آپلود تطبیقی. پذیرش: تفاوت ۱ و ۴ جریان نشانهٔ throttling هر جریان را نشان می‌دهد.
**۳.۲ مقایسه با Tapik** — همان سنجش «از تونل Bridge» تا کاربر ببیند گلوگاه مسیر خام است یا Bridge. پذیرش: خروجی سه ردیف: داخلی خام، خارجی خام، خارجی از Bridge.
**۳.۳ تست** — سرور HTTP محلی با پهنای باند محدود؛ تست آستانه‌های حکم.

### فاز ۴: رابط کلاینت‌ها (0.11.0)

**۴.۱ اندروید** — `Diagnose.kt` (پورت Kotlin: DNS خام با `DatagramSocket`، ClientHello دستی با `Socket`)، `MainActivity.kt`، `LogActivity.kt`. مسیر خام با `VpnService.protect()` یا اتصال به شبکهٔ فیزیکی. تست: Kotlin unit برای تجزیهٔ DNS/ClientHello و بردارهای فاز ۰.۳؛ تست دستگاه واقعی ثبت شود.
**۴.۲ ویندوز و لینوکس** — نمایش نتیجه، اجرای خودکار پس از شکست اتصال، لینک خطا به علت.
**۴.۳ Chrome** — `chrome-extension/diagnose.mjs`. Chrome سوکت خام ندارد؛ فقط بررسی‌های مبتنی بر `fetch` و DNR (سلامت Bridge، خطای گواهی/پورت ۸۴۴۴، DoH از راه fetch). محدودیت در رابط توضیح داده شود و بررسی‌های خام «در دسترس نیست» نشان داده شود. تست: `chrome-tests.yml` با fetch جعلی.
**۴.۴ پنل Bridge** — تب «عیب‌یابی» با اجرا از سرور و دانلود گزارش.

### فاز ۵: سخت‌سازی WireGuard (0.11.1)

**۵.۱ پیش‌فرض‌ها** — `wireguard.py`: `DEFAULT_MTU` برای نصب جدید ۱۲۸۰؛ فیلد `keepalive` (پیش‌فرض ۲۵)؛ نصب موجود دست نخورده و فقط با «اعمال پیش‌فرض ایمن» تغییر می‌کند. `gui_vpnservers.py` فیلد Keepalive؛ `vpnserver.py` خروجی MikroTik از تنظیم می‌خواند.
**۵.۲ `wg-prepare` برای ورودی‌ها** — `links.py` یا `tapik_bridge/wgprep.py`: تجزیه/قالب‌دهی `.conf`، حذف `DNS` متناقض، MTU/Keepalive، و resolve کردن endpoint دامنه‌ای از راه DoH IP خالی. اندروید: همان در `WireGuardTunnel.kt`.
**۵.۳ پورت و UDP** — probe پورت WireGuard (پیش‌فرض ۵۱۸۲۰) و QUIC؛ اگر مسدود بود، پنل پورت دیگری پیشنهاد دهد یا WireGuard را از فهرست پیشنهادی خارج کند.
**۵.۴ MTU از probe** — اگر PMTU کمتر از MTU تنظیم‌شده است هشدار و مقدار پیشنهادی.
تست: `tests/test_vpnserver.py` برای `.conf` و MikroTik؛ مهاجرت تنظیمات قدیمی؛ واحد برای `wg-prepare`.

### فاز ۶: DNS ضدمسمومیت (0.11.2)

DoH در `.conf` WireGuard ممکن نیست (فقط IP). پس DoH روی resolverهای Tapik اعمال می‌شود.
**۶.۱ Bridge** — `server.py`، `upstream.py`، `config_store.py`: `dns_mode: doh` با فهرست IP خالی (۱.۱.۱.۱، ۱.۰.۰.۱، ۸.۸.۸.۸، ۸.۸.۴.۴)، fallback بین آن‌ها، TCP/53 فقط وقتی صریح فعال شده. پاسخ‌های bogon/sinkhole رد می‌شوند. تست: `tests/test_bridge_dns.py` با DoH محلی و پاسخ مسموم.
**۶.۲ لینوکس** — `linux_network.py`: DNS خارج‌شونده از تونل به DoH IP؛ ۵۳/۸۵۳ همچنان بسته.
**۶.۳ ویندوز و اندروید** — همان رفتار برای حالت‌های سرور VPN ثالث.
**۶.۴ خروجی `dns-config`** — پنل برای کاربران فایل بسازد: `mobileconfig` (iOS/macOS)، تنظیم اندروید، سیاست Chrome، `systemd-resolved`، و `dnscrypt-proxy` با stampهای IP-only. تست: اعتبار ساختار فایل و stamp.

### فاز ۷: انتخاب خودکار پروتکل و fragment (0.12.0)

**۷.۱ موتور تصمیم** — `autoprotocol.py` + معادل Kotlin/MJS. ورودی نتیجهٔ probe و فهرست مرتب‌شدهٔ پروتکل‌های پروفایل. اگر DPI روی SNI فعال یا QUIC/UDP بسته است، پروتکل‌های حساس (OpenVPN/SSTP/L2TP/PPTP/WireGuard) پایین می‌آیند و HTTPS Bridge، سپس Tor جلو می‌افتند. تصمیم قطعی و توضیح‌دار؛ پروفایل ذخیره‌شده تغییر نمی‌کند؛ کاربر می‌تواند خاموش کند. تست: `tests/test_autoprotocol.py` جدول‌محور.
**۷.۲ اتصال در کلاینت‌ها** — گزینهٔ «خودکار» در ویندوز، لینوکس، اندروید و Chrome (جابه‌جایی بین پروفایل‌ها، هرگز DIRECT).
**۷.۳ TLS fragment برای اتصال به Bridge (آزمایشی)** — `client.py`، `BridgeClient.kt`: گزینهٔ تقسیم ClientHello با روش‌های `split_2b` و `rec_split` (مقادیر از probe)، خاموش به‌طور پیش‌فرض. پذیرش: Bridge همان handshake را می‌پذیرد و `server.py` با تقسیم بسته درست کار می‌کند. Chrome پشتیبانی نمی‌کند (کنترل بستهٔ TLS ندارد). تست: واحد روی بایت خروجی و تست یکپارچه با Bridge محلی.

### فاز ۸: پاک‌سازی پیش از اتصال (0.12.1)

**۸.۱ لینوکس** — `linux_network.py::cleanup_stale`، `linux_client.py`: شناسایی `ip rule`/جدول‌های `wg-quick` مانده، مسیرهای blackhole، اینترفیس‌های مجازی با زیرشبکهٔ متداخل (مثل `br-*` با `172.20.0.0/16`)، اسکریپت‌های خراب NetworkManager، و تنظیم `unmanaged-devices` برای اینترفیس Tapik. فقط موارد برچسب‌دار (ساخت Tapik) خودکار حذف می‌شوند؛ بقیه فقط گزارش و با تأیید کاربر. `--dry-run` چیزی تغییر نمی‌دهد. تست: خروجی نمونهٔ `ip route/rule/link`؛ تست اینکه مسیر نامرتبط حذف نمی‌شود.
**۸.۲ ویندوز** — `windows_network.py`، `vpn_client.py`: شناسایی مسیر/آداپتور مانده و پاک‌سازی ایمن بدون تداخل با Kill Switch؛ همیشه برگشت‌پذیر. تست: تجزیهٔ `route print`؛ تست واقعی ثبت شود.
**۸.۳ کش DNS کلاینت‌های دیگر** — هشدار دربارهٔ رکوردهای sinkhole مانده. تست: واحد.

### فاز ۹: آپدیت ضدگیرکردن و pin کردن (0.12.2)

**۹.۱ mirror سالم** — `github_update.py`، `selfupdate.py`، `GitHubUpdate.kt`: آخرین mirror موفق اول؛ timeout اتصال و بایت اول کوتاه؛ تشخیص نرخ نزدیک صفر و رفتن به mirror بعدی؛ ادامهٔ دانلود؛ IPv4 اجباری (قابل خاموش‌کردن). `sha256` فعلی حفظ شود. تست: سرور محلی که گیر می‌کند یا reset می‌دهد.
**۹.۲ pin کردن POP سالم** — برای میزبان‌های آپدیت، IP سالم با دانلود کامل تأیید و در حافظهٔ برنامه (نه فایل hosts سیستم) نگه داشته شود؛ pin در hosts فقط برای دستور صریح `hosts-pin` در Bridge لینوکس (apt/pip). تست: واحد با POP جعلی.
**۹.۳ purge کش jsDelivr** — در چک‌لیست انتشار (`bin/`) ثبت یا خودکار شود (کش تا ۱۲ ساعت).

### فاز ۱۰: مسیر مستقیم برای ایران (اختیاری) (0.13.0)

هدف: کاربر در کلاینت گزینهٔ «ترافیک داخلی ایران مستقیم» را انتخاب کند؛ ترافیک داخلی مستقیم برود و بقیه از تونل. **پیش‌فرض خاموش است** و بدون انتخاب کاربر هیچ ترافیکی DIRECT نمی‌شود.

**۱۰.۱ منبع و فرمت داده**
- FilterNet فهرست مسیریابی ندارد؛ فرمت و سازوکار دانلود/کش (۲۴ ساعت، mirror، fallback محلی) را از `region.go` می‌گیریم و داده را خودمان می‌سازیم.
- فایل `regions/ir-routing.json` در این ریپو: `{version, updated, domains:[...], cidrs:[...], notes}`. دامنه‌ها: پسوند `.ir` و فهرست دستی دامنه‌های داخلی؛ CIDRها: از دادهٔ عمومی تخصیص IP ایران (مثلاً فایل delegated مربوط به RIR) با اسکریپت تولید `bin/gen_ir_routes.py` و تاریخ تولید. **پیش از استفاده منبع و لایسنس داده بررسی شود.**
- فهرست داخل کد کامپایل یا در APK نشود؛ دانلودی باشد (همان رویکرد FilterNet برای دور ماندن از کد). فقط یک نسخهٔ اولیهٔ کم‌حجم همراه برنامه باشد.
- ورودی `regions` در `latest.json` با `sha256` و `version`؛ دانلود با همان mirrorهای فاز ۹ و کش محلی. `fetch` با اعتبارسنجی اندازه و ساختار.
- تست: `tests/test_region_routes.py` برای اعتبار فایل (CIDR معتبر، بدون همپوشانی خطرناک، بدون ورودی خصوصی/loopback)، تطبیق نمونه دامنه‌ها، و رد فایل خراب.

**۱۰.۲ منطق مسیریابی**
- `routing.py` و `Services.kt` («فهرست‌های تولیدشده باید هماهنگ بمانند»): افزودن حالت `domestic_direct` که کنار حالت‌های فعلی کار می‌کند؛ قاعده: دامنه/IP داخلی → مستقیم؛ بقیه طبق حالت انتخاب‌شده (همه یا سرویس‌های منتخب).
- جلوگیری از افتادن در دام نشت: نام داخلی از DNS مستقیم resolve می‌شود، اما هر نام غیرداخلی فقط از تونل (قفل ۵۳/۸۵۳ لینوکس و FakeIP بر جای خود). `linux_network.py::build_singbox_config` و `build_nft_ruleset` با افزودن دامنه/CIDR داخلی به allow دقیق (نه allow کل ۵۳).
- Kill Switch ویندوز و nftables لینوکس: استثناء فقط برای CIDRهای فهرست؛ قطع تونل ترافیک خارجی را همچنان می‌بندد.
- اندروید: `TapikVpnService.kt` با `addDisallowedApplication` نیست؛ استثناء بر اساس مسیر (`excludeRoute` برای CIDR) و دامنه از طریق مسیر DNS. محدودیت‌ها مستند شود.
- Chrome: قاعدهٔ PAC برای `.ir` و دامنه‌های فهرست به `DIRECT` فقط وقتی گزینه روشن است؛ در حالت خاموش مانند امروز بدون DIRECT. `policy.mjs`، `network-gate.mjs`.
- پذیرش: با گزینهٔ روشن، سایت داخلی مستقیم است و IP خروجی آن IP ایران؛ سایت خارجی از تونل؛ با گزینهٔ خاموش تفاوتی با 0.12 نیست.
- تست: جدول‌محور برای تصمیم هر دامنه/IP؛ `nft -c` و `sing-box check`؛ تست نشت DNS (نام خارجی هرگز به DNS مستقیم نمی‌رود).

**۱۰.۳ رابط و هشدار**
- تنظیم «ایران مستقیم» با توضیح: ترافیک داخلی از دید اپراتور است و ممکن است ثبت شود. نمایش وضعیت لیست (نسخه، تاریخ).
- پذیرش: گزینه در همهٔ کلاینت‌ها (جز محدودیت‌های Chrome) هست و پیش‌فرض خاموش.

**۱۰.۴ سنجش مقصد داخلی (از FilterNet)** — از فهرست `regions` فقط برای سنجش لایهٔ داخلی در عیب‌یاب (فاز ۳) استفاده شود؛ جدا از فهرست مسیریابی.

### فاز ۱۱: ممیزی سرور Bridge (0.13.1)

**۱۱.۱ ممیزی VPS** — `admin audit`، پنل: طبقه‌بندی ریسک ASN/ارائه‌دهنده (فهرست قابل‌به‌روزرسانی از `regions`/`latest.json`، نه ثابت در کد)، بررسی BBR، پورت‌های محلی، و نتیجهٔ دسترسی ابرها از دید کاربر (فاز ۱). پذیرش: هشدار قابل‌فهم، بدون تغییر خودکار.
**۱۱.۲ پیشنهاد SNI تمیز** — اسکن SNIهایی که TLS 1.3 و h2 می‌دهند، برای فیلد SNI دلخواه Bridge. تست: سرور TLS محلی.
**۱۱.۳ فعال‌سازی BBR (لینوکس)** — فقط با تأیید صریح و قابل‌برگشت.

### فاز ۱۲: QR و خروجی کاربر (0.13.2)

**۱۲.۱ QR** — `tapik_bridge/qr.py` (پورت `filternet/qr.py` با تطبیق): QR برای `.conf` WireGuard و لینک‌های ورود در پنل (`admin`) و اندروید. تست: رمزگشایی با کتابخانهٔ مرجع در CI (فقط توسعه)، و بردارهای نمونه.

### فاز ۱۳: هم‌ترازی و پایدارسازی (0.14.x → 1.0.0)

**۱۳.۱ اندروید** — از 0.8.0 به خط اصلی برسد؛ شامل عیب‌یاب، خودکار، DoH، ایران مستقیم. `android.yml` + تست روی دستگاه.
**۱۳.۲ لینوکس** — انتشار دانلودی (`install_linux.sh` + zip در `downloads/`) و ورودی `linux` در `latest.json`.
**۱۳.۳ Chrome** — 0.3.x با عیب‌یاب، خودکار و ایران مستقیم؛ zip در `downloads/`. بدون استور.
**۱۳.۴ اعتبارسنجی واقعی** — OpenVPN، SSTP، L2TP/IPsec، PPTP، WireGuard، Tor؛ MikroTik/RouterOS؛ accel-ppp؛ رابط ویندوز؛ TUN لینوکس. هر مورد در `docs/validation-1.0.0.md`.
**۱۳.۵ تست نشت** — DNS، IPv6، QUIC/WebRTC، Kill Switch، و حالت «ایران مستقیم» با capture روی هر کلاینت.
**۱۳.۶ مستندات** — README، `docs/*.md`، کاتالوگ PDF، `CHANGELOG.md`، راهنمای عیب‌یاب و پیام‌های خطا.
**۱۳.۷ انجماد** — در RC فقط رفع باگ.

## ۵. معیار انتشار ۱.۰.۰

- همهٔ CI سبز: `python-tests`، `chrome-tests`، `android`، `windows-certificate-tests`.
- نسخهٔ مؤلفه‌ها در `latest.json` و README یکی؛ `test_versions` سبز.
- `doctor` روی ویندوز، لینوکس، اندروید، پنل Bridge (و بخش قابل‌اجرا در Chrome) حکم سه‌لایه می‌دهد؛ بردارهای مرجع بایت‌به‌بایت می‌خوانند.
- گزارش HTML و بستهٔ پشتیبانی redacted‌اند و تست الگوی IP/توکن می‌گذرانند.
- پیش‌فرض‌های WireGuard در `.conf` و MikroTik؛ نصب قدیمی دست‌نخورده.
- DoH IP خالی با capture ثابت شده؛ هیچ DNS ساده خارج از تونل.
- «ایران مستقیم» پیش‌فرض خاموش است؛ روشن‌شدن فقط CIDR/دامنهٔ فهرست را مستقیم می‌کند؛ تست نشت DNS سبز.
- آپدیت با mirror مسدود/گیرکرده خودکار به mirror دیگر می‌رود.
- هیچ ادعای «تست‌نشده» برای پروتکل‌های اصلی در CHANGELOG نمانده.

## ۶. خطرها

| خطر | کاهش |
|---|---|
| تشخیص اشتباه DPI و حذف پروتکل مناسب | پروتکل حذف نمی‌شود، فقط پایین می‌رود؛ خاموش‌شدنی؛ علت در لاگ |
| ایران مستقیم باعث نشت یا افشای ترافیک داخلی شود | پیش‌فرض خاموش؛ هشدار؛ نام خارجی هرگز به DNS مستقیم نرود؛ تست نشت |
| فهرست IP/دامنهٔ داخلی ناقص یا نادرست | نسخه و تاریخ نمایش داده شود؛ افزودن/حذف دستی کاربر؛ تست اعتبار؛ بازگشت به نسخهٔ قبل |
| فهرست دانلودی دستکاری شود | `sha256` در `latest.json`، اندازهٔ حداکثر، اعتبارسنجی ساختار، رد فایل نامعتبر |
| پاک‌سازی مسیر، مسیرهای کاربر را بشکند | فقط موارد برچسب‌دار خودکار؛ `--dry-run`؛ تأیید کاربر |
| MTU 1280 سرعت را کم کند | فقط نصب جدید؛ قابل‌تنظیم؛ پیشنهاد از probe |
| TLS fragment با Bridge/CDN ناسازگار باشد | آزمایشی و خاموش؛ تست یکپارچه؛ فقط برای اتصال به Bridge |
| probe داده به شخص ثالث بفرستد | فقط مقصدهای ثابت؛ `--allow-external`؛ مستندسازی؛ خاموش‌شدنی |
| ادعاهای میدانی FilterNet اشتباه یا کهنه باشند | آستانه‌ها قابل‌تنظیم؛ هیچ ASN/TTL ثابت در کد؛ تأیید مستقل با capture خودمان |
| هر merge همهٔ Bridgeها را به‌روز می‌کند | فازهای کوچک؛ `startup_guard` و rollback موجود `selfupdate.py` حفظ شود |

## ۷. ترتیب پیشنهادی

۰ → ۱ → ۲ → ۵ → ۶ (کم‌هزینه و بیشترین اثر)، سپس ۳ و ۴ و ۹، بعد ۷ و ۸، بعد ۱۰ تا ۱۲، و در پایان ۱۳.

</div>
