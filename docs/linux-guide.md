<div dir="rtl">

# راهنمای کامل نصب و استفاده از Tapik VPN در لینوکس

[← بازگشت به صفحهٔ اصلی](../README.md) · [جزئیات فنی و محدودیت‌ها](linux-client.md)

این راهنما از صفر شروع می‌کند: دستورهای پایهٔ لینوکس، نصب، تنظیم پروفایل، اتصال، آزمایش نشتی، اجرای خودکار و رفع مشکل.

رابط گرافیکی اختیاری در شاخهٔ توسعه: [راهنمای Linux GUI](linux-gui.md). CLI و سرویس همچنان مستقل کار می‌کنند.

## ۱. دستورهای پایهٔ لینوکس که لازم دارید

- **ترمینال** را باز کنید (Ctrl+Alt+T در اغلب توزیع‌ها). هر خط داخل کادرهای زیر یک دستور است؛ آن را کپی و با Enter اجرا کنید.
- `sudo` یعنی «با دسترسی مدیر». کلاینت برای تغییر فایروال، DNS و ساخت تونل به آن نیاز دارد. رمز خود کاربر لینوکس را می‌پرسد (هنگام تایپ چیزی نمایش داده نمی‌شود).
- `cd پوشه` به پوشه می‌رود، `ls` محتوای پوشه را نشان می‌دهد، `nano فایل` فایل را ویرایش می‌کند (ذخیره: Ctrl+O و Enter، خروج: Ctrl+X).
- `Ctrl+C` برنامهٔ در حال اجرا در ترمینال را متوقف می‌کند.

## ۲. پیش‌نیازها

- توزیع با systemd و هستهٔ دارای TUN و nftables (Ubuntu 22.04+، Debian 12+، Fedora، Arch و مشابه). معماری amd64 یا arm64.
- دسترسی root (sudo).
- یک **Tapik Bridge نسخهٔ 0.9.5 یا بالاتر** که روی آن یک کاربر ساخته‌اید: آدرس (IP یا دامنه)، پورت (پیش‌فرض بریج 443)، نام کاربری و رمز.

بسته‌های لازم:

```sh
# Ubuntu / Debian
sudo apt update && sudo apt install -y python3 python3-cryptography nftables curl git

# Fedora
sudo dnf install -y python3 python3-cryptography nftables curl git

# Arch
sudo pacman -S --needed python python-cryptography nftables curl git
```

بررسی کنید `python3 --version` حداقل 3.10 باشد و `sudo nft --version` جواب بدهد.

## ۳. نصب، گام به گام

**گام ۱ — گرفتن فایل‌ها.** یکی از این دو راه کافی است.

راه الف، بستهٔ منتشرشده (بدون git):

```sh
cd ~
curl -LO https://github.com/hackahealth/TapikVPN/raw/main/downloads/TapikVPN-linux-1.0.1.zip
python3 -m zipfile -e TapikVPN-linux-1.0.1.zip .
cd TapikVPN-linux
```

راه ب، با git:

```sh
cd ~
git clone https://github.com/hackahealth/TapikVPN.git
cd TapikVPN
```

**گام ۲ — اجرای نصب‌کننده** (در همان پوشه):

```sh
sudo sh install_linux.sh
```

در پایان باید خط `Next: edit /etc/tapikvpn/profile.json ...` را ببینید. اگر به‌جای آن `nftables (nft) is required` یا `install python3-cryptography first` دیدید، بسته‌های بخش ۲ را نصب و دوباره اجرا کنید.

| چه چیزی ساخته شد | کجا |
|---|---|
| برنامه | `/opt/tapikvpn` |
| دستور `tapik-linux` | `/usr/local/bin/tapik-linux` |
| پروفایل خالی (0600، فقط root) | `/etc/tapikvpn/profile.json` |
| سرویس systemd (هنوز خاموش) | `/etc/systemd/system/tapik-linux.service` |

**گام ۳ — بررسی نصب:**

```sh
tapik-linux --help
sudo systemctl daemon-reload
```

باید فهرست دستورها (`init`، `connect`، `disconnect` و ...) چاپ شود.

هستهٔ sing-box (نسخهٔ 1.12.25 با SHA-256 ثابت) هنگام اولین اتصال خودکار در `/opt/tapikvpn/bin` دانلود می‌شود. اگر دستگاه به GitHub دسترسی ندارد، خودتان `sing-box` را در همان پوشه یا مسیر `PATH` بگذارید، یا مسیرش را با کلید `singbox` در پروفایل بدهید.

**به‌روزرسانی کلاینت:** اول `sudo tapik-linux disconnect`، بعد گام‌های ۱ و ۲ با نسخهٔ جدید. پروفایل شما دست نمی‌خورد.

## ۴. ساخت پروفایل برای اتصال به بریج، گام به گام

پروفایل یک فایل متنی JSON است که می‌گوید به کدام بریج و با چه کاربری وصل شوید.

### گام ۱ — گرفتن مشخصات از بریج

این کار روی **سرور بریج** انجام می‌شود (اگر مدیر بریج شخص دیگری است، همین مقادیر را از او بگیرید):

- **پنل گرافیکی:** تب **Users** ← **Add user** و ساخت یک کاربر ← انتخاب کاربر ← **Client settings / copy**.
- **بریج لینوکسی بدون پنل:** در پوشهٔ بریج `python3 -m tapik_bridge.admin add ali` کاربر را می‌سازد و همان‌جا Server، Port، Username، Password و TLS را چاپ می‌کند. این مقادیر را نگه دارید.

هر خط پنجرهٔ Client settings در یک کلید پروفایل نوشته می‌شود:

| در Client settings | در `profile.json` | نمونه |
|---|---|---|
| Server | `server` | `"203.0.113.10"` |
| Port | `port` (عدد، بدون گیومه) | `443` |
| Username | `username` | `"ali"` |
| Password | `password` | `"MyPass123"` |
| TLS: on / off | `tls` | `true` / `false` |
| Path (اگر نمایش داده شد) | `path` | `"/"` |

پورت پیش‌فرض بریج 443 است، ولی قالب خالی پروفایل `8443` دارد؛ حتماً عدد خود بریج را بنویسید. اگر چند پورت نوشته شده، یکی را انتخاب کنید. لینک‌های VLESS و Trojan آن پنجره برای برنامه‌های دیگر است و اینجا لازم نیست.

### گام ۲ — بازکردن فایل پروفایل

```sh
sudo nano /etc/tapikvpn/profile.json
```

اگر فایل وجود ندارد، اول `sudo tapik-linux init` را بزنید.

### گام ۳ — پرکردن چهار مقدار لازم

فقط همین چهار خط را تغییر دهید و بقیه را همان‌طور بگذارید:

```json
  "server": "203.0.113.10",
  "port": 443,
  "username": "ali",
  "password": "MyPass123",
```

- متن‌ها داخل گیومهٔ ساده `"` باشند، نه `“ ”`.
- ویرگول آخر هر خط را پاک نکنید؛ فقط آخرین خط پیش از `}` ویرگول ندارد.
- `true` و `false` و عدد پورت گیومه ندارند.
- اگر رمز `"` یا `\` دارد، پیش از آن یک `\` بگذارید.

### گام ۴ — انتخاب اینکه چه چیزی از بریج برود

| می‌خواهم | مقدارها |
|---|---|
| فقط هوش مصنوعی (پیش‌فرض) | `"mode": "services"` و `"services": ["ai"]` |
| هوش مصنوعی، تلگرام و یوتیوب | `"mode": "services"` و `"services": ["ai", "telegram", "youtube"]` |
| یک سایت دلخواه هم اضافه شود | `"custom": ["example.org"]` |
| همهٔ ترافیک دستگاه | `"mode": "full"` |
| همهٔ ترافیک، ولی چاپگر و شبکهٔ خانه در دسترس | `"mode": "full"` و `"allow_lan": true` |
| همهٔ ترافیک، سایت‌های ایرانی مستقیم | `"mode": "full"` و `"iran_direct": true` |

### گام ۵ — گواهی بریج

- **بریج را با IP یا گواهی خودامضا می‌شناسید (حالت معمول):** `domain` و `sni` را خالی بگذارید. در اولین اتصال اثر انگشت گواهی چاپ و ذخیره می‌شود. آن را با اثر انگشت خود بریج (لاگ شروع سرور یا بخش تنظیمات پنل) مقایسه کنید.
- **بریج دامنه و گواهی معتبر دارد:** نام دامنه را در `domain` بنویسید، مثلاً `"domain": "vpn.example.com"`.

### گام ۶ — ذخیره و بررسی

در nano: `Ctrl+O`، سپس Enter، سپس `Ctrl+X`. بعد:

```sh
sudo tapik-linux dry-run
```

اگر پروفایل درست باشد این دو خط چاپ می‌شود و چیزی در سیستم تغییر نمی‌کند:

```text
config ok
ruleset ok
```

| خطا | علت |
|---|---|
| `is not valid JSON: ... line 5` | گیومه یا ویرگول در همان خط یا خط قبلش جا افتاده است. |
| `profile needs server, username and password` | یکی از سه مقدار خالی است. |
| `unknown services [...]` | نام گروه اشتباه است؛ مجاز: `ai`، `telegram`، `meta`، `youtube`، `x`. |
| `cannot resolve bridge ...` | آدرس `server` اشتباه است یا اینترنت ندارید. |

`dry-run` به بریج وارد نمی‌شود؛ درستی رمز و پورت در بخش ۶ (اتصال) معلوم می‌شود.

### نمونهٔ کامل پروفایل

```json
{
  "server": "203.0.113.10",
  "port": 443,
  "username": "ali",
  "password": "MyPass123",
  "tls": true,
  "domain": "",
  "sni": "",
  "path": "/",
  "mode": "services",
  "services": ["ai"],
  "custom": [],
  "allow_lan": false,
  "block_quic": true,
  "singbox": "",
  "direct_dns": "system",
  "tls_fragment": "",
  "smart_dns_mode": "inherit",
  "iran_direct": false
}
```

### چند پروفایل (مثلاً دو بریج)

گزینهٔ `--profile` پیش از نام دستور می‌آید:

```sh
sudo tapik-linux --profile /etc/tapikvpn/germany.json init
sudo nano /etc/tapikvpn/germany.json
sudo tapik-linux --profile /etc/tapikvpn/germany.json connect
```

هر بار فقط یکی می‌تواند وصل باشد. سرویس systemd همیشه `/etc/tapikvpn/profile.json` را به کار می‌برد.

### شرح همهٔ کلیدها

| کلید | معنی |
|---|---|
| `server` | آدرس بریج: IP یا دامنه (الزامی). |
| `port` | پورت بریج، همان که در پنل بریج نشان داده می‌شود. |
| `username` / `password` | کاربر بریج (الزامی). به‌جای نوشتن رمز در فایل می‌توانید متغیر `TAPIK_BRIDGE_PASSWORD` را بدهید؛ مقدار آن بر فایل غلبه دارد. |
| `tls` | `true` پیش‌فرض. فقط اگر سرور با `"tls": false` تنظیم شده، `false` کنید. |
| `domain` | اگر بریج گواهی معتبر (CA) دارد، دامنهٔ گواهی را بنویسید؛ گواهی باید معتبر باشد. خالی = گواهی خودامضای بریج با **pin در اولین اتصال** (اثر انگشت در لاگ چاپ می‌شود؛ آن را با اثر انگشت چاپ‌شده هنگام شروع سرور مقایسه کنید. تغییر بعدی گواهی رد می‌شود). |
| `sni` | نامی که در handshake TLS فرستاده می‌شود (برای سرور خودامضا؛ همچنان pin بررسی می‌شود). معمولاً خالی. |
| `path` | مسیر WebSocket؛ پیش‌فرض `/`. |
| `mode` | `services` (پیش‌فرض): فقط سرویس‌های انتخاب‌شده از بریج می‌روند و بقیه مستقیم‌اند. `full`: همهٔ ترافیک دستگاه از بریج می‌رود. |
| `services` | گروه‌ها برای حالت `services`: `ai` (ChatGPT، Claude، Gemini، Copilot و ...)، `telegram`، `meta` (واتساپ، اینستاگرام، فیسبوک)، `youtube`، `x`. مثال: `["ai", "telegram"]`. |
| `custom` | دامنه یا IP/CIDR اضافه، مثلاً `["example.org", "203.0.113.0/24"]`. |
| `allow_lan` | فقط در `full`: `true` یعنی شبکهٔ محلی (چاپگر، NAS، روتر) در دسترس بماند. DNS محلی همچنان بسته است. |
| `iran_direct` | فقط در `full`، پیش‌فرض `false`: سایت‌های داخلی (پسوند `.ir`، سرویس‌های داخلی فهرست و بازه‌های IP ایران) مستقیم و بقیه از تونل. فقط نام‌های داخلی از DNS اپراتور پرسیده می‌شوند؛ هر نام دیگری FakeIP می‌گیرد و بیرون تونل نمی‌رود. قفل fail-closed هیچ استثنایی ندارد. فهرست از `downloads/ir-routing.json` (میرورهای آپدیت، کش ۲۴ ساعته در `/var/lib/tapikvpn/regions`) گرفته می‌شود؛ تا اولین دانلود فقط فهرست دامنه‌های همراه برنامه به کار می‌رود. اپراتور ترافیک داخلی را می‌بیند و ممکن است ثبت کند. |
| `direct_dns` | فقط در `services`: `system` (پیش‌فرض) نام سایت‌های مستقیم را از DNS اتصال شما می‌پرسد؛ `doh` از `https://1.1.1.1/dns-query`. |
| `smart_dns_mode` | `inherit` (پیش‌فرض)، `on` یا `off` با مجوز مدیر بریج و اتصال TLS/MUX؛ فقط DNS مسیر TCP مستقیم دارای نام دامنه در بریج. گزینه موقت: `connect --smart-dns on`. سرور قدیمی یا بدون مجوز رد می‌شود. |
| `tls_fragment` | آزمایشی، پیش‌فرض خالی: تکه‌کردن ClientHello برای وقتی که DPI اتصال TLS به بریج را می‌بندد. مقدارها: `split_2b`، `split_5b`، `split_midsni`، `rec_split_2`، `rec_split_5`. |
| `block_quic` | `true` پیش‌فرض؛ QUIC رد می‌شود و مرورگر به TCP برمی‌گردد. |
| `singbox` | مسیر دستی `sing-box` (اختیاری). |

اگر رمز را در فایل نمی‌نویسید، با سرویس systemd از `systemctl edit tapik-linux` یک `Environment=TAPIK_BRIDGE_PASSWORD=...` اضافه کنید.

## ۵. بررسی بدون تغییر در سیستم

```sh
sudo tapik-linux dry-run --print
```

تنظیمات sing-box و قوانین فایروال تولیدشده را نشان می‌دهد و چیزی را تغییر نمی‌دهد. اگر پروفایل ناقص یا نام سرویس اشتباه باشد همین‌جا خطا می‌گیرید.

## ۶. اتصال، گام به گام

**گام ۱ — وصل شوید:**

```sh
sudo tapik-linux connect
```

**گام ۲ — پیام‌ها را دنبال کنید.** به‌ترتیب این‌ها می‌آیند (چند خط دیگر هم بینشان هست):

| پیام | یعنی |
|---|---|
| `[Bridge] Logging in to ...` | در حال ورود به بریج |
| `[Bridge] First connection to ...; pinned certificate` | فقط بار اول: اثر انگشت گواهی ذخیره شد |
| `[Bridge] Account: ...` | آدرس، پورت، نام کاربری و رمز درست بود |
| `[Lock] Kill switch is up` | چند ثانیه همهٔ اتصال‌ها جز بریج بسته است |
| `[DNS] System resolver now uses the tunnel` | DNS از تونل می‌رود |
| `[Connected] Tunnel is up` | وصل شد |

**گام ۳ — این ترمینال را باز بگذارید** و در ترمینال دوم آزمایش کنید:

```sh
sudo tapik-linux leaktest
```

**گام ۴ — قطع:** در ترمینال اول `Ctrl+C`، یا در ترمینال دوم `sudo tapik-linux disconnect`. DNS و فایروال به حالت اول برمی‌گردد.

**گام ۵ — اگر خواستید همیشه وصل باشد،** اول قطع کنید و بعد سرویس را روشن کنید (بخش ۸):

```sh
sudo systemctl enable --now tapik-linux
```

اگر اتصال شکست خورد و اینترنت بسته ماند، `sudo tapik-linux disconnect` آن را باز می‌کند؛ علت را در بخش ۱۰ ببینید.

اگر نسخهٔ کلاینت برای بریج «اجباری به‌روزرسانی» باشد، اتصال رد می‌شود و پیام آن را می‌بینید.

دستورهای دیگر (در ترمینال دیگر):

```sh
sudo tapik-linux status        # JSON: connected / locked / mode
sudo tapik-linux leaktest      # آزمایش نشتی
sudo tapik-linux disconnect    # قطع، برداشتن قفل، بازگرداندن DNS
```

## ۷. آزمایش نشتی

وقتی متصل هستید:

```sh
sudo tapik-linux leaktest
```

هر خط PASS یا FAIL است و در پایان `RESULT` چاپ می‌شود (در صورت FAIL کد خروج 1). بررسی‌ها: اجرای کلاینت و sing-box، وجود اینترفیس `tapik0`، جدول فایروال، اشاره‌ی resolver به تونل، FakeIP گرفتن `claude.ai`، پاسخ‌گرفتن از تونل وقتی برنامه مستقیم به `8.8.8.8` و `1.1.1.1` DNS می‌زند، بسته‌بودن IPv6 بیرون از بریج و تفاوت IP خروجی با IP مستقیم شما. برای دیدن رفتار قفل می‌توانید عمداً `sudo pkill sing-box` بزنید؛ انتظار می‌رود اینترنت عمداً بسته شود (بخش ۹) و با `sudo tapik-linux disconnect` باز شود.

آزمایش دستی مکمل: در مرورگر یک سایت «IP من» را باز کنید، و در حالت `services` باید برای سایت‌های AI آی‌پی بریج و برای بقیه آی‌پی خودتان را ببینید. آزمایش WebRTC و DoH مرورگر را جدا انجام دهید (محدودیت‌ها در [linux-client.md](linux-client.md)).

## ۸. اجرای خودکار با systemd

```sh
sudo systemctl enable --now tapik-linux     # اجرا همین حالا و در هر بوت
sudo systemctl status tapik-linux
journalctl -u tapik-linux -f                # لاگ زنده
sudo systemctl disable --now tapik-linux    # توقف و غیرفعال‌سازی
```

سرویس با `Restart=on-failure` بعد از خطا دوباره وصل می‌شود و هنگام توقف شبکه را به حالت اول برمی‌گرداند. اگر برنامه کرش کند یا اتصال شکست بخورد، قفل تا اتصال مجدد بسته می‌ماند. تا وقتی نخواسته‌اید، همزمان `connect` را دستی و سرویس را روشن نگه ندارید.

## ۹. قفل (Kill Switch) چطور کار می‌کند

- پیش از ساخت تونل، قفل بالا می‌آید: فقط خود بریج، DHCP و (اگر `allow_lan`) شبکهٔ محلی رد می‌شوند. در همین چند ثانیه اتصال‌های دیگر قطع می‌شود؛ طبیعی است.
- اگر sing-box بمیرد یا اتصال به بریج در راه‌اندازی شکست بخورد، **قفل برداشته نمی‌شود** تا چیزی مستقیم نرود. برای برگشتن به اینترنت عادی: `sudo tapik-linux disconnect` (یا `sudo nft delete table inet tapik_ks` و بازگرداندن DNS). با سرویس systemd تلاش مجدد خودکار است و قفل در این فاصله بسته می‌ماند؛ برای بازکردن اینترنت: `sudo systemctl stop tapik-linux` و بعد `sudo tapik-linux disconnect`.
- بعد از قطع برق یا kill -9 هم همین `disconnect` همه‌چیز را بازیابی می‌کند.

## ۱۰. رفع مشکل

| علامت | کار |
|---|---|
| `tapik-linux needs root` | با `sudo` اجرا کنید. |
| `cannot read profile ... Run tapik-linux init` | `sudo tapik-linux init` و ویرایش فایل. |
| `profile needs server, username and password` | هر سه را پر کنید یا `TAPIK_BRIDGE_PASSWORD` بدهید. |
| `cannot connect to bridge` / timeout | آدرس/پورت، فایروال سرور و اینکه TLS درست است را بررسی کنید؛ بریج حداقل 0.9.5. |
| `certificate is not valid for ...` | اگر `domain` پر است گواهی باید معتبر باشد؛ برای گواهی خودامضا `domain` را خالی بگذارید. |
| `sing-box not found` | اینترنت برای دانلود لازم است یا فایل را دستی در `/opt/tapikvpn/bin/sing-box` بگذارید و `chmod +x` کنید. |
| `sing-box did not create the tunnel; staying locked` | لاگ بالایش را ببینید (هسته بدون TUN، یا کانتینر/VPS بدون `/dev/net/tun`)، سپس `disconnect`. |
| اینترنت بعد از خطا بسته است | `sudo tapik-linux disconnect`. |
| سایت‌های غیر AI کند یا باز نمی‌شوند (حالت services) | DNS مستقیم از resolver اتصال شما خوانده می‌شود؛ `resolvectl dns` را قبل از اتصال بررسی کنید. |
| در حالت `full` شبکهٔ محلی در دسترس نیست | `"allow_lan": true`. |

### DNS ضدمسمومیت

اگر DNS سیستم برای نام بریج آدرس sinkhole یا خصوصی بدهد، کلاینت خودکار نام را با DoH به IP خالی (1.1.1.1 و 8.8.8.8) resolve می‌کند. در حالت `services`، با `"direct_dns": "doh"` در پروفایل، نام سایت‌های مستقیم هم به‌جای DNS اپراتور از `https://1.1.1.1/dns-query` پرسیده می‌شود.

### پاک‌سازی باقی‌مانده‌ها (`clean`)

پیش از هر اتصال، باقی‌ماندهٔ جلسهٔ قبلی Tapik (اینترفیس `tapik0`، قانون‌ها و جدول 2022 sing-box) خودکار پاک و برای NetworkManager فایل `/etc/NetworkManager/conf.d/tapik-unmanaged.conf` ساخته می‌شود. قفل fail-closed یک جلسهٔ شکست‌خورده تا وقتی اتصال جدید آن را جایگزین کند می‌ماند. باقی‌ماندهٔ برنامه‌های دیگر فقط گزارش می‌شود: قانون‌های `wg-quick` (جدول 51820) بدون اینترفیس WireGuard، مسیر blackhole پیش‌فرض، مسیر پیش‌فرض به اینترفیسی که نیست، و اینترفیسی (مثل `br-*` داکر) که زیرشبکه‌اش با `172.19.0.0/30` یا `198.18.0.0/15` تداخل دارد.

```bash
sudo tapik-linux clean --dry-run   # فقط فهرست
sudo tapik-linux clean             # فقط موارد Tapik
sudo tapik-linux clean --all       # موارد برنامه‌های دیگر هم
sudo tapik-linux clean --undo      # برگرداندن آخرین پاک‌سازی
```

تداخل زیرشبکه خودکار رفع نمی‌شود؛ شبکهٔ داکر را با زیرشبکهٔ دیگر بسازید.

### عیب‌یاب (`doctor`)

وقتی علت قطعی معلوم نیست، عیب‌یاب را اجرا کنید (root لازم ندارد):

```bash
tapik-linux doctor            # همه بررسی‌ها، آدرس بریج از پروفایل
tapik-linux doctor --quick    # بدون تست سرعت و بررسی‌های کند
tapik-linux doctor --groups speed --proxy socks5://127.0.0.1:10808   # سرعت خام در برابر سرعت از راه Tapik
tapik-linux doctor --json     # خروجی ماشینی
tapik-linux doctor --bridge 203.0.113.5:443 --sni example.com
tapik-linux doctor --html report.html      # گزارش HTML آفلاین دوزبانه (چاپ/PDF)
tapik-linux doctor --bundle support.zip    # گزارش + وضعیت شبکهٔ سیستم برای پشتیبانی
```

در پایان، **نتیجه** می‌آید: امتیاز سلامت ۰ تا ۱۰۰، شدت اختلال، و علت اصلی از سنجش سه‌لایه (مودم/روتر، سرور داخلی، سرور خارجی): مشکل محلی، اختلال شبکهٔ داخلی اپراتور، فیلترینگ فعال، یا افت مسیر بین‌الملل؛ همراه با تنظیم پیشنهادی (DNS، پرهیز از UDP، پورت ۴۴۳، روش تقسیم ClientHello، MTU وایرگارد). فایل‌های `--json`، `--html` و `--bundle` به‌طور پیش‌فرض آدرس شما، نام و IP بریج، MAC و نام کامپیوتر را حذف می‌کنند؛ آدرس مقصدهای سنجش و IPهای جعلی (شواهد) می‌مانند. با `--no-redact` چیزی حذف نمی‌شود.

عیب‌یاب DNS مسموم (پورت ۵۳ و ۵۳۵۳)، حذف رکورد HTTPS، DoH با IP خالی و با دامنه، DoT، پورت‌های ۴۴۳/۸۵۳/۲۰۸۳/۸۴۴۳/۵۱۸۲۰، QUIC، ریست DPI روی SNI و روش‌های تقسیم ClientHello، صفحهٔ مسدودسازی HTTP، گیر کردن دانلود از CDN، MTU مسیر و دسترسی TLS به بریج را می‌سنجد و برای هر خطا راه‌حل می‌گوید. فقط به مقصدهای فهرست‌شده در `tapik_bridge/diagnose/targets.json` و بریج وصل می‌شود. وقتی وصل هستید، قفل فقط تونل را باز می‌گذارد، پس نتیجه مسیر تونل را نشان می‌دهد؛ برای مسیر خام اپراتور اول `disconnect` کنید. کد خروج ۱ یعنی دست‌کم یک بررسی شکست خورده.

برای گزارش مشکل، خروجی `journalctl -u tapik-linux` یا ترمینال، `tapik-linux status`، نتیجهٔ `leaktest` و `tapik-linux doctor` را همراه نسخهٔ توزیع (`cat /etc/os-release`) بفرستید؛ رمز را حذف کنید.

## ۱۱. حذف

```sh
sudo systemctl disable --now tapik-linux 2>/dev/null
sudo tapik-linux disconnect
sudo rm -rf /opt/tapikvpn /var/lib/tapikvpn /usr/local/bin/tapik-linux /etc/systemd/system/tapik-linux.service
sudo rm -rf /etc/tapikvpn      # پروفایل و رمز را هم پاک می‌کند
```

</div>
