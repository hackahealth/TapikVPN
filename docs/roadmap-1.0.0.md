<div dir="rtl">

# نقشهٔ راه نسخهٔ ۱.۰.۰

[← بازگشت به صفحهٔ اصلی](../README.md) · [ROADMAP.md](../ROADMAP.md)

این سند برنامهٔ رسیدن به ۱.۰.۰ است، با استفاده از ایده‌های [FilterNet](https://github.com/v7lthronyx1/filternet) (لایسنس MIT). هر کار فایل‌های درگیر، معیار پذیرش و تست دارد.

## ۱. وضعیت فعلی (۲۰۲۶-۱۲-۱۷)

| مؤلفه | نسخه | فایل‌های اصلی |
|---|---|---|
| سرور Bridge (ویندوز/لینوکس) | 0.9.7 | `tapik_bridge/server.py`, `inbounds.py`, `upstream.py`, `admin.py`, `gui.py` |
| کلاینت ویندوز | 0.9.4 | `vpn_client.py` (KillSwitchManager), `tapik_bridge/windows_network.py` |
| کلاینت اندروید | 0.8.0 | `android/app/src/main/java/com/tapik/vpn/*.kt` |
| کلاینت لینوکس | 0.1.0 (فقط سورس، بدون دانلود) | `tapik_linux.py`, `tapik_bridge/linux_client.py`, `linux_network.py` |
| اکستنشن Chrome | 0.2.1 | `chrome-extension/*.mjs` |
| WireGuard / سرورهای VPN | — | `tapik_bridge/wireguard.py`, `vpnserver.py`, `gui_vpnservers.py` |
| آپدیت | — | `tapik_bridge/github_update.py`, `selfupdate.py`, `android/.../GitHubUpdate.kt`, `downloads/latest.json` |

نکات واقعی کد که برنامه به آن‌ها تکیه دارد:

- `wireguard.py`: `DEFAULT_MTU = 1408`، `DEFAULT_DNS = "1.1.1.1"`، و `PersistentKeepalive = 25` ثابت در فایل صادرشده. MTU در GUI بین ۱۲۸۰ تا ۱۵۰۰ مجاز است.
- `github_update.py` و `GitHubUpdate.kt`: سه mirror ثابت (raw.githubusercontent، github.com/raw، jsDelivr) و `TAPIK_UPDATE_URL` اختیاری. mirror سالم به خاطر سپرده نمی‌شود و IPv4 اجبار نمی‌شود.
- `linux_client.py`: DNS ساده روی ۵۳/۸۵۳ بسته است، اما DoH ندارد و عیب‌یاب ندارد؛ فقط `leaktest` هست.
- اندروید: DNS داخل تونل با `MAPPED_DNS`، و در حالت‌های دیگر ۱.۱.۱.۱/۸.۸.۸.۸.
- ویندوز: Kill Switch هست، اما پاک‌سازی مسیر/اینترفیس باقی‌مانده از VPN دیگر ندارد.
- حدود ۹۹ تست پایتون در `tests/` و تست‌های Chrome و Kotlin وجود دارد (CI: `python-tests.yml`, `chrome-tests.yml`, `android.yml`, `windows-certificate-tests.yml`).

## ۲. ایده‌های FilterNet و جای هر کدام

> منبع FilterNet هنگام نوشتن این سند مستقیم خوانده نشد. خلاصهٔ آن از توضیح پروژه آمده است. **پیش از هر پورت، کد مربوط در FilterNet دوباره خوانده و با کد این ریپو تطبیق داده شود.**

| ایده | کجا | مؤلفه‌ها |
|---|---|---|
| `probe`: DNS ۵۳/۵۳۵۳، DPI/SNI، مسیر تا VPS، گیر Fastly | عیب‌یاب `doctor` | همهٔ کلاینت‌ها، پنل Bridge |
| انتخاب خودکار پروتکل بر پایهٔ نتیجهٔ probe | منطق انتخاب | ویندوز، اندروید، لینوکس، Chrome |
| `wg-prepare`: MTU 1280، Keepalive 25 | پیش‌فرض خروجی | Servers tab، فایل `.conf`، MikroTik |
| DoH با IP خالی (dnscrypt) | resolver | Bridge، لینوکس، ویندوز، اندروید |
| `ss-wg`: پاک‌سازی مسیر blackhole و bridge باقی‌مانده | پیش از اتصال | فقط لینوکس و ویندوز |
| pin کردن mirror سالم و IPv4 اجباری | آپدیت | Bridge، ویندوز، اندروید |

## ۳. اصول

1. هر مرحله یک نسخهٔ قابل‌انتشار است. merge در `main` یعنی release (Bridge از `downloads/latest.json` به‌روز می‌شود).
2. هیچ DIRECT fallback جدیدی اضافه نمی‌شود. عیب‌یاب فقط تشخیص می‌دهد؛ تغییر مسیر خودکار فقط داخل مجموعهٔ پروتکل‌های مجاز کاربر است.
3. هر ادعای «تست‌شده» فقط با تست واقعی ثبت شود. `CHANGELOG.md` همان سبک فعلی را نگه دارد: آنچه تست نشده صریح نوشته شود.
4. کد برداشته‌شده از FilterNet با نام و لایسنس در `THIRD_PARTY.md` ثبت شود (کار ۰.۱).
5. اتصال به اینترنت در تست‌های CI ممنوع است؛ probe باید با مقصد و resolver تزریقی تست شود.

## ۴. فازها

### فاز ۰: آماده‌سازی (نسخهٔ 0.9.8)

**۰.۱ ثبت منبع و لایسنس**
- فایل‌ها: `THIRD_PARTY.md` (جدید)، `README.md` (لینک).
- پذیرش: متن لایسنس MIT FilterNet و فهرست بخش‌های برداشته‌شده ثبت شده.
- تست: ندارد؛ بازبینی دستی.

**۰.۲ یکسان‌سازی منبع نسخه‌ها**
- فایل‌ها: `tapik_bridge/__init__.py`، `android/app/build.gradle.kts`، `chrome-extension/manifest.json`، `downloads/latest.json`، تگ README.
- پذیرش: اسکریپت `tests/test_versions.py` نسخهٔ README، `latest.json` و فایل‌های بسته را هم‌خوان بررسی می‌کند و در CI می‌افتد اگر نخواند.
- تست: `tests/test_versions.py`.

**۰.۳ چارچوب مشترک probe (بدون منطق شبکه)**
- فایل: `tapik_bridge/diagnose.py` (جدید) با ساختار نتیجه `{id, status: ok|warn|fail|skip, detail, hint}` و اجراکنندهٔ تزریقی (resolver، socket، زمان).
- پذیرش: خروجی JSON پایدار و قابل مصرف در GUI، CLI، اندروید و Chrome.
- تست: `tests/test_diagnose.py` با resolver جعلی.

### فاز ۱: عیب‌یاب `doctor` (نسخهٔ 0.10.0)

**۱.۱ probe های هسته**
- فایل: `tapik_bridge/diagnose.py`.
- بررسی‌ها: (الف) DNS ساده روی ۵۳ و ۵۳۵۳ و مقایسه با DoH برای تشخیص پاسخ جعلی/RFC1918/bogon؛ (ب) TLS با SNI مجاز و SNI مسدود برای تشخیص DPI؛ (پ) دسترسی TCP به Bridge/VPS و اندازهٔ MTU مؤثر (PMTU با بستهٔ بزرگ و DF)؛ (ت) گیر کردن دانلود از CDN (Fastly/jsDelivr) با timeout و بایت دریافتی.
- پذیرش: هر بررسی ≤ ۸ ثانیه، موازی، و علت دقیق را به فارسی/انگلیسی برمی‌گرداند (مثلاً «DNS مسموم است»، «SNI فیلتر شده»، «MTU کمتر از ۱۴۰۰»). هیچ داده‌ای جز نام آزمایشی به شخص ثالث ارسال نمی‌شود.
- تست: واحد با شبکهٔ شبیه‌سازی‌شده (پاسخ DNS جعلی، reset بعد از ClientHello، drop بستهٔ بزرگ).

**۱.۲ دستور CLI**
- فایل‌ها: `tapik_bridge/linux_client.py` (`doctor`)، `tapik_bridge/admin.py` (`admin doctor`)، `tapik_linux.py`.
- پذیرش: `tapik_linux.py doctor [--json]` کد خروج ≠ ۰ هنگام fail. `admin doctor` روی سرور هم همان را می‌زند.
- تست: `tests/test_linux_client.py`، `tests/test_regressions.py`.

**۱.۳ نمایش در پنل Bridge و کلاینت ویندوز**
- فایل‌ها: `tapik_bridge/gui.py`، `vpn_client.py`.
- پذیرش: دکمهٔ «عیب‌یابی» نتیجه را جدول‌وار نشان می‌دهد؛ هنگام شکست اتصال، پیام خطا به نتیجهٔ آخر probe لینک می‌دهد.
- تست: واحد برای قالب‌بندی نتیجه؛ دستی روی ویندوز (در CHANGELOG به‌عنوان تست‌نشده‌ی خودکار ثبت شود).

**۱.۴ اندروید**
- فایل‌ها: `Diagnose.kt` (جدید)، `MainActivity.kt`، `LogActivity.kt`.
- پذیرش: صفحهٔ «عیب‌یابی» با همان شناسه‌ها و پیام‌ها؛ هنگام خطای اتصال، پیشنهاد اجرا نمایش داده شود.
- تست: Kotlin unit با resolver/socket تزریقی در `android/app/src/test/...`.

**۱.۵ Chrome**
- فایل‌ها: `chrome-extension/diagnose.mjs` (جدید)، `popup.mjs`، `options.mjs`، `tests/`.
- پذیرش: بررسی health مسیر Bridge و خطای نام‌دار (DNS/TLS/پورت ۸۴۴۴) بدون خروج از سیاست fail-closed.
- تست: `chrome-tests.yml` با fetch جعلی.

### فاز ۲: سخت‌سازی WireGuard (نسخهٔ 0.10.1)

**۲.۱ MTU و Keepalive پیش‌فرض**
- فایل‌ها: `tapik_bridge/wireguard.py` (`DEFAULT_MTU` از ۱۴۰۸ به ۱۲۸۰ برای نصب‌های جدید؛ فیلد `keepalive` با پیش‌فرض ۲۵)، `gui_vpnservers.py` (فیلد Keepalive)، `vpnserver.py` (خروجی MikroTik `mtu`/`persistent-keepalive`)، `links.py` (ورودی `.conf`).
- پذیرش: نصب موجود MTU خودش را حفظ می‌کند و فقط با اقدام صریح کاربر («اعمال پیش‌فرض ایمن») عوض می‌شود. `.conf` و اسکریپت MikroTik هر دو MTU و Keepalive را از تنظیم می‌خوانند، نه از مقدار ثابت.
- تست: `tests/test_vpnserver.py` برای فایل صادرشده و اسکریپت MikroTik؛ تست مهاجرت تنظیمات قدیمی.

**۲.۲ اعتبارسنجی MTU از راه probe**
- فایل‌ها: `diagnose.py`، `gui_vpnservers.py`.
- پذیرش: اگر probe PMTU کمتر از MTU تنظیم‌شده باشد، پنل هشدار و مقدار پیشنهادی می‌دهد.
- تست: واحد.

### فاز ۳: DNS ضدمسمومیت با DoH بدون نیاز به resolve (نسخهٔ 0.10.2)

نکته: `DNS =` در فایل WireGuard فقط IP می‌پذیرد، پس DoH روی resolver خود Bridge و کلاینت‌ها اعمال می‌شود، نه در فایل `.conf`.

**۳.۱ resolver مقصد در Bridge**
- فایل‌ها: `tapik_bridge/server.py`، `upstream.py`، `config_store.py`، `tests/test_bridge_dns.py`.
- پذیرش: گزینهٔ `dns_mode: doh` با آدرس IP خالی (مثل `https://1.1.1.1/dns-query` با SNI/گواهی معتبر)، چند سرور و fallback بین آن‌ها؛ بدون fallback به DNS ساده مگر کاربر صریح خواسته باشد. پاسخ‌های bogon رد می‌شوند.
- تست: `tests/test_bridge_dns.py` با سرور DoH محلی و پاسخ مسموم.

**۳.۲ لینوکس**
- فایل‌ها: `linux_network.py` (`build_singbox_config`)، `linux_client.py`.
- پذیرش: DNS خارج‌شونده از مسیر تونل به DoH-IP می‌رود؛ سیاست FakeIP و مسدودسازی ۵۳/۸۵۳ ثابت می‌ماند.
- تست: `tests/test_linux_client.py` (ساخت config، `sing-box check`، `nft -c`).

**۳.۳ ویندوز و اندروید**
- فایل‌ها: `vpn_client.py`؛ `TapikVpnService.kt`، `Profile.kt`.
- پذیرش: وقتی DNS از Bridge می‌آید همان مسیر؛ در حالت‌های سرور VPN ثالث، DNS داخل تونل بدون نشت.
- تست: واحد روی ساخت تنظیمات؛ تست نشت دستی با capture و ثبت در `docs/validation-*.md`.

### فاز ۴: انتخاب خودکار پروتکل (نسخهٔ 0.11.0)

**۴.۱ موتور تصمیم**
- فایل: `tapik_bridge/autoprotocol.py` (جدید) و معادل Kotlin/MJS.
- قاعده: ورودی نتیجهٔ probe و فهرست پروتکل‌های پروفایل (مرتب‌شده توسط کاربر)؛ خروجی ترتیب تلاش. اگر DPI فعال بود، SSTP/OpenVPN/L2TP/PPTP کنار گذاشته و HTTPS Bridge، سپس Tor ترجیح داده می‌شود. اگر PMTU کم بود، WireGuard با MTU کوچک‌تر. کاربر می‌تواند خاموشش کند و انتخاب خودش را بدهد.
- پذیرش: تصمیم قطعی، توضیح‌پذیر (علت در لاگ) و بدون تغییر پروفایل ذخیره‌شده.
- تست: جدول‌محور `tests/test_autoprotocol.py`.

**۴.۲ اتصال در کلاینت‌ها**
- فایل‌ها: `vpn_client.py`، `linux_client.py`، `TapikVpnService.kt`/`TunnelFactory.kt`، `chrome-extension/controller.mjs`/`policy.mjs`.
- پذیرش: گزینهٔ «خودکار» در انتخاب پروتکل؛ Chrome بین پروفایل‌های HTTPS/SOCKS5 جابه‌جا می‌شود و هرگز به DIRECT برنمی‌گردد.
- تست: واحد برای ترتیب تلاش؛ Chrome با `chrome-tests.yml`.

### فاز ۵: پاک‌سازی پیش از اتصال (نسخهٔ 0.11.1)

**۵.۱ لینوکس**
- فایل‌ها: `linux_network.py` (تابع `cleanup_stale`)، `linux_client.py`.
- پذیرش: قبل از `connect` مسیرهای blackhole، اینترفیس‌ها و جدول‌های باقی‌مانده از VPN دیگر یا اجرای قبلی Tapik شناسایی و فقط موارد با برچسب شناخته‌شده حذف می‌شوند؛ بقیه فقط گزارش. حالت `--dry-run` چیزی تغییر نمی‌دهد.
- تست: `tests/test_linux_client.py` با خروجی `ip route`/`ip link` نمونه؛ تست حذف نکردن مسیرهای نامرتبط.

**۵.۲ ویندوز**
- فایل‌ها: `tapik_bridge/windows_network.py`، `vpn_client.py` (KillSwitchManager، Emergency Restore).
- پذیرش: شناسایی مسیر/اینترفیس مانده و پاک‌سازی ایمن بدون تداخل با Kill Switch؛ همیشه قابل برگشت.
- تست: واحد روی تجزیهٔ خروجی `route print`؛ تست واقعی روی ویندوز ثبت شود.

### فاز ۶: آپدیت ضدگیرکردن (نسخهٔ 0.11.2)

**۶.۱ حافظهٔ mirror سالم و IPv4**
- فایل‌ها: `github_update.py`، `selfupdate.py`، `GitHubUpdate.kt`.
- پذیرش: آخرین mirror موفق اول امتحان شود؛ timeout کوتاه برای اتصال و برای بایت اول؛ اگر دانلود گیر کرد (نرخ نزدیک صفر)، mirror بعدی؛ اجبار IPv4 برای اتصال‌های آپدیت با گزینهٔ خاموش‌کردن. بررسی `sha256` فعلی ثابت می‌ماند.
- تست: سرور HTTP محلی که گیر می‌کند/reset می‌دهد؛ بررسی ترتیب mirror و ادامهٔ دانلود.

**۶.۲ ابطال کش jsDelivr**
- فایل‌ها: اسکریپت انتشار (`bin/`)، `downloads/`.
- پذیرش: پس از انتشار، purge `latest.json` خودکار یا در چک‌لیست انتشار ثبت شود (کش تا ۱۲ ساعت).
- تست: بازبینی دستی.

### فاز ۷: هم‌ترازی کلاینت‌ها (نسخهٔ 0.12.0)

**۷.۱ اندروید**: نسخه از 0.8.0 به خط اصلی برسد؛ شامل عیب‌یاب، انتخاب خودکار و DoH. فایل‌ها: `build.gradle.kts`، `downloads/latest.json`. تست: `android.yml` و تست واقعی روی دستگاه.
**۷.۲ لینوکس**: انتشار artifact دانلودی (اسکریپت `install_linux.sh` + zip در `downloads/`) و ورودی `linux` در `latest.json`. پذیرش: آپدیت از همان مکانیزم. تست: نصب روی توزیع واقعی (Debian/Ubuntu) با TUN و Bridge واقعی؛ نتیجه در `docs/validation-*.md`.
**۷.۳ Chrome**: نسخه 0.3.0 با عیب‌یاب و انتخاب خودکار. بدون انتشار در استور (حساب استور در دسترس نیست)؛ بستهٔ zip در `downloads/`.

### فاز ۸: پایدارسازی و ۱.۰.۰

**۸.۱ اعتبارسنجی واقعی** (جایگزین ادعای تست‌نشده در CHANGELOG): OpenVPN، SSTP، L2TP/IPsec، PPTP، WireGuard، Tor روی سرور واقعی؛ MikroTik/RouterOS؛ accel-ppp؛ رابط ویندوز؛ Linux TUN. هر مورد با نتیجه در `docs/validation-1.0.0.md`.
**۸.۲ تست نشت**: DNS، IPv6، QUIC/WebRTC، Kill Switch با capture برای ویندوز، لینوکس، اندروید و Chrome.
**۸.۳ مستندات**: README، `docs/*.md`، کاتالوگ PDF، `CHANGELOG.md` به‌روز؛ راهنمای عیب‌یاب و پیام‌های خطا.
**۸.۴ انجماد قابلیت**: بدون قابلیت جدید در RC؛ فقط رفع باگ.

## ۵. معیار انتشار ۱.۰.۰

- همهٔ CI سبز: `python-tests.yml`، `chrome-tests.yml`، `android.yml`، `windows-certificate-tests.yml`.
- نسخهٔ همهٔ مؤلفه‌ها در `latest.json` و README یکی و تست `test_versions` سبز.
- `doctor` روی هر چهار کلاینت و پنل کار می‌کند و علت‌های مسموم‌بودن DNS، DPI و MTU را درست تشخیص می‌دهد.
- پیش‌فرض‌های WireGuard (MTU 1280، Keepalive 25) در `.conf` و MikroTik اعمال شده و نصب قدیمی دست نخورده است.
- DoH بدون نشتی ثابت‌شده با capture؛ هیچ DNS ساده خارج از تونل.
- هیچ ادعای «تست‌نشده» برای پروتکل‌های اصلی در CHANGELOG نمانده.
- آپدیت با mirror مسدود/گیرکرده خودش به mirror دیگر می‌رود (تست محلی).

## ۶. خطرها

| خطر | کاهش |
|---|---|
| تشخیص اشتباه DPI و حذف پروتکل مناسب | پروتکل حذف‌شده فقط پایین‌ترین اولویت می‌شود؛ پیش از ناموفق‌بودن همه حذف نمی‌شود؛ کاربر می‌تواند خاموش کند |
| پاک‌سازی مسیر، مسیرهای کاربر را بشکند | فقط موارد برچسب‌دار حذف شود؛ `--dry-run` و گزارش |
| MTU 1280 سرعت را کم کند | فقط برای نصب جدید و قابل‌تنظیم؛ پیشنهاد از probe |
| DoH-IP هم فیلتر شود | چند سرور، ترتیب قابل‌تنظیم، Bridge به‌عنوان resolver پیش‌فرض |
| ارسال داده به شخص ثالث در probe | فقط نام‌های آزمایشی ثابت؛ مستندسازی؛ قابل‌خاموش‌کردن |
| انتشار هر merge همه Bridgeها را به‌روز می‌کند | هر فاز کوچک؛ `startup_guard` و rollback فعلی `selfupdate.py` حفظ شود |

## ۷. ترتیب پیشنهادی

۰ → ۱ → ۲ → ۳ (کم‌هزینه و بیشترین اثر)، سپس ۶، سپس ۴ و ۵، سپس ۷ و ۸.

</div>
