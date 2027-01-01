<div align="center">

<img src="assets/tapik-512.png" width="120" alt="Tapik VPN">

# Tapik VPN

### اینترنت آزاد، با سرور خودتان

کلاینت **ویندوز**، **اندروید**، **لینوکس** و **اکستنشن Chrome** + سرور اختصاصی **Tapik Bridge** با پنل مدیریت کاربران<br>
با قابلیت‌های کاهش نشتی برای سرویس‌های هوش مصنوعی (بسته به حالت اتصال و پلتفرم) · WireGuard · OpenVPN · SSTP · L2TP · PPTP · Tor · MikroTik · VPN دوبل · مسیر خروج هر سرویس

[![version](https://img.shields.io/badge/version-1.0.2-1557BA?style=for-the-badge)](downloads)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=for-the-badge&logo=windows)](docs/windows-client.md)
[![Android](https://img.shields.io/badge/Android-8%2B-3DDC84?style=for-the-badge&logo=android&logoColor=white)](android/README.md)
[![Linux](https://img.shields.io/badge/Linux-nftables%20%7C%20sing--box-FCC624?style=for-the-badge&logo=linux&logoColor=black)](docs/linux-guide.md)
[![Chrome](https://img.shields.io/badge/Chrome-MV3%20(1.0.0)-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](chrome-extension/README.md)
[![Server](https://img.shields.io/badge/Bridge-Linux%20%7C%20Windows-7C5CE6?style=for-the-badge)](docs/bridge-server.md)

[![Android APK](https://github.com/hackahealth/TapikVPN/actions/workflows/android.yml/badge.svg?branch=main)](https://github.com/hackahealth/TapikVPN/actions/workflows/android.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](LICENSE)
[![Catalog](https://img.shields.io/badge/📘_کاتالوگ-PDF-17A398?style=flat-square)](docs/TapikVPN-catalog.pdf)

[**⬇ دانلود**](#-دانلود) &nbsp;·&nbsp; [راه‌اندازی](#-راه‌اندازی-در-۳-قدم) &nbsp;·&nbsp; [قابلیت‌ها](#-قابلیت‌ها) &nbsp;·&nbsp; [لینوکس](docs/linux-guide.md) &nbsp;·&nbsp; [Chrome](#-اکستنشن-chrome) &nbsp;·&nbsp; [MikroTik](#-اتصال-روتر-mikrotik) &nbsp;·&nbsp; [کاتالوگ](docs/TapikVPN-catalog.pdf) &nbsp;·&nbsp; [راهنماها](#-راهنماها) &nbsp;·&nbsp; [تغییرات](CHANGELOG.md)

<br>

<img src="docs/images/bridge-overview.png" width="72%" alt="پنل سرور Tapik Bridge">&nbsp;<img src="docs/images/android.png" width="20%" alt="Tapik VPN اندروید">

</div>

<div dir="rtl">

<br>

## 💡 چرا Tapik VPN؟

<table>
<tr>
<td width="33%" valign="top" align="center">
<h3>🛡️ کنترل نشتی</h3>
پوشش DNS، IPv6 و UDP به نوع تونل و سیستم‌عامل وابسته است؛ بعضی مسیرها فقط TCP هستند. Kill Switch در حالت‌های پشتیبانی‌شده؛ تأیید عدم نشتی نیازمند تست روی شبکهٔ واقعی است.
</td>
<td width="33%" valign="top" align="center">
<h3>🔑 سرور خودتان</h3>
قابل راه‌اندازی با سرور خودتان؛ اتصال رمزدار و اعتبارسنجی گواهی در مسیرهای پشتیبانی‌شده. ارائه‌دهنده‌های بیرونی اختیاری‌اند.
</td>
<td width="33%" valign="top" align="center">
<h3>🧭 هر سرویس، مسیر خودش</h3>
مثلاً Gemini از Tor، تلگرام از سرور آلمان، بقیه مستقیم؛ بدون دست زدن به شبکهٔ سرور.
</td>
</tr>
<tr>
<td valign="top" align="center">
<h3>⚡ سریع و کم‌مصرف</h3>
یک اتصال چندجریانی، محدودکنندهٔ منصفانهٔ سرعت و WireGuard برای کمترین مصرف باتری.
</td>
<td valign="top" align="center">
<h3>🔒 امنیت کانال ارتباطی</h3>
TLS و گزینه‌های انتقال بسته به پشتیبانی و تنظیمات؛ هیچ تضمینی برای غیرقابل‌شناسایی بودن یا سازگاری همهٔ CDNها وجود ندارد.
</td>
<td valign="top" align="center">
<h3>🔄 همیشه به‌روز</h3>
آپدیت از GitHub یا بریج در نسخه‌های پشتیبانی‌شده؛ انتشار و نصب موفق برای هر پلتفرم جداگانه بررسی می‌شود.
</td>
</tr>
</table>

## ⬇ دانلود

> نسخه عمومی و فهرست به‌روزرسانی در این جدول است. قابلیت‌های جدید شاخه توسعه، بسته‌های آزمایشی دستی و شواهد آزمایشگاهی لزوماً در 1.0.2 عمومی موجود نیستند. [وضعیت قابلیت‌ها و محدودیت‌ها](docs/feature-acceptance-jan02.md).

| | فایل | نسخه | برای |
| :---: | --- | :---: | --- |
| <img src="assets/tapik.png" width="30"> | [**TapikVPN-android-1.0.2.apk**](downloads/TapikVPN-android-1.0.2.apk) | 1.0.2 | گوشی و تبلت اندروید ۸ به بالا؛ انتخاب مسیر ذخیره‌شده |
| <img src="assets/tapik.png" width="30"> | [**TapikVPN-windows-1.0.2.zip**](downloads/TapikVPN-windows-1.0.2.zip) | 1.0.2 | کلاینت ویندوز ۱۰ و ۱۱ |
| <img src="assets/bridge.png" width="30"> | [**TapikBridge-server-1.0.2.zip**](downloads/TapikBridge-server-1.0.2.zip) | 1.0.2 | سرور بریج (لینوکس یا ویندوز) |
| <img src="assets/tapik.png" width="30"> | [**TapikVPN-chrome-1.0.0.zip**](downloads/TapikVPN-chrome-1.0.0.zip) | 1.0.0 | اکستنشن Chrome (آزمایشی) |
| 🐧 | [**TapikVPN-linux-1.0.2.zip**](downloads/TapikVPN-linux-1.0.2.zip) | 1.0.2 | کلاینت لینوکس: باز کنید و `sudo sh install_linux.sh` ([راهنما](docs/linux-guide.md)) |
| 📘 | [**TapikVPN-catalog.pdf**](docs/TapikVPN-catalog.pdf) | | کاتالوگ محصول (۸ صفحه) |
| 🔐 | [SHA256SUMS.txt](downloads/SHA256SUMS.txt) · [یادداشت انتشار](downloads/RELEASE-NOTES-fa.md) · [گزارش تست](docs/validation-1.0.0.md) | | بررسی سلامت فایل‌ها |

> [!TIP]
> بریج خودش را از GitHub به‌روز می‌کند (از 0.7.0 به بعد) و می‌تواند کلاینت‌ها را هم به کاربرانش برساند (تب Updates). بریج‌های قدیمی‌تر از 0.7.0 را یک بار دستی به‌روز کنید.

## 🧩 معماری

```mermaid
flowchart LR
    W["🖥️ ویندوز"] --> B
    L["🐧 لینوکس<br/>Kill Switch · DNS Guard"] --> B
    C["🌐 Chrome"] --> B
    A["📱 اندروید"] --> B
    O["🔌 برنامه‌های دیگر<br/>VLESS · Trojan · WireGuard · OpenVPN"] --> B
    M["📡 روتر MikroTik<br/>WireGuard · OpenVPN · SSTP"] --> B
    B{{"🌉 Tapik Bridge<br/>کاربران · حجم · دستگاه‌ها<br/>مسیر خروج هر سرویس"}}
    B -->|مستقیم| I(("🌐 اینترنت"))
    B -->|Tor| I
    B -->|VPN دیگر / WARP| I
```

## ✨ قابلیت‌ها

<table>
<tr>
<td width="33%" valign="top">

### 🖥️ ویندوز
- اتصال با یک کلیک؛ کل سیستم از تونل (TUN)
- **فقط سرویس‌های انتخابی**: هوش مصنوعی، تلگرام، واتساپ، اینستاگرام، یوتیوب
- Kill Switch، ضد نشت IPv6 و DNS
- Split Tunneling بر اساس برنامه
- بریج با Tapik، VLESS، Trojan یا **WireGuard**
- فایل `.conf` وایرگارد و لینک vless، vmess، trojan، ss، hysteria2، tuic
- SSTP، L2TP، PPTP، OpenVPN، Tor
- نمودار سرعت، مصرف و پینگ واقعی
- **عیب‌یاب** (چه چیزی در شبکه بسته است) و **اتصال خودکار** با بهترین پروفایل
- **ایران مستقیم** (اختیاری): سایت‌های داخلی بدون تونل
- پاک‌سازی باقی‌ماندهٔ VPNهای قبلی پیش از اتصال، با Undo

### 🐧 لینوکس <sub>(۱٫۰٫۰)</sub>
- خط فرمان: `connect` · `disconnect` · `status` · `leaktest` · `dry-run`
- **کنترل نشتی سرویس‌های هوش مصنوعی**: تونل sing-box TUN و Kill Switch با nftables؛ عملکرد در قطع تونل و محیط واقعی باید بررسی شود.
- DNS محافظت‌شده (FakeIP روی بریج)، IPv6 و QUIC بسته
- حالت `services` (فقط AI و سرویس‌های انتخابی) یا `full`
- سرویس systemd و نصب‌کنندهٔ `install_linux.sh`
- عیب‌یاب، `clean` و ایران مستقیم اختیاری
- [راهنمای کامل](docs/linux-guide.md) · [جزئیات فنی](docs/linux-client.md)

</td>
<td width="33%" valign="top">

### 📱 اندروید
- کارت وضعیت و دکمهٔ بزرگ اتصال
- **فقط سرویس‌های انتخابی** و انتخاب برنامه‌ها
- بریج با Tapik، VLESS، Trojan یا **WireGuard**
- لینک `vless://`، `trojan://` و فایل `.conf`
- **OpenVPN، SSTP، L2TP/IPsec، PPTP و Tor** (با پل‌های Snowflake و obfs4)
- **اشتراک روی هات‌اسپات** (SOCKS5 / HTTP)
- Always-on VPN
- عیب‌یاب، اتصال خودکار و ایران مستقیم اختیاری
- **کم‌مصرف**: keepalive تطبیقی، بدون کار اضافه با صفحهٔ خاموش
- به‌روزرسانی از GitHub یا از طریق بریج

### 🌐 اکستنشن Chrome <sub>(آزمایشی)</sub>
- چند پروفایل، HTTPS مستقیم به بریج یا SOCKS5 محلی
- حالت کل مرورگر یا گروه‌ها: AI/Gemini، Instagram/Meta، Telegram، YouTube، X و دامنهٔ دلخواه
- Kill Switch پایدار و همیشه‌روشن با شروع Chrome
- ضد نشت WebRTC · [جزئیات](#-اکستنشن-chrome)

</td>
<td width="33%" valign="top">

### 🌉 سرور Tapik Bridge
- پنل گرافیکی ویندوز یا سرویس لینوکس
- کاربر، حجم ماهانه، سرعت، انقضا، یادداشت
- سقف و مسدودسازی دستگاه، قطع فوری
- تاریخچهٔ اتصال‌ها و گزارش مصرف + CSV
- ورودی VLESS، Trojan، **WireGuard**، SOCKS5، HTTP(S)
- **VLESS+Reality و Hysteria2** با همان کاربر و سهمیه
- **کد QR** برای لینک‌ها و فایل WireGuard
- **بررسی سرور** (ریسک هاستینگ، پورت‌های باز، BBR، SNI تمیز)
- در صورت نیاز **سرور OpenVPN** (ویندوز و لینوکس) و **SSTP، L2TP، PPTP** (لینوکس)، با نصب خودکار و باز شدن فایروال
- **گواهی IP خودکار** برای اکستنشن Chrome (ویندوز)
- **اتصال MikroTik**: دستورهای آمادهٔ RouterOS برای هر کاربر
- **VPN دوبل** از Tor یا هر VPN دیگر
- **مسیر خروج هر سرویس**
- **به‌روزرسانی خودکار** با بازگشت خودکار
- IPv4 و IPv6، TLS، SNI، پشت CDN

</td>
</tr>
</table>

## 📸 تصاویر

<table>
<tr>
<td width="50%"><img src="docs/images/bridge-servers.png" alt="سرورها"><p align="center"><sub>WireGuard، OpenVPN و فایل/دستور MikroTik برای هر کاربر</sub></p></td>
<td width="50%"><img src="docs/images/bridge-users.png" alt="کاربران"><p align="center"><sub>مدیریت کاربران</sub></p></td>
</tr>
<tr>
<td><img src="docs/images/windows-client.png" alt="کلاینت ویندوز"><p align="center"><sub>کلاینت ویندوز</sub></p></td>
<td><img src="docs/images/bridge-updates.png" alt="به‌روزرسانی"><p align="center"><sub>به‌روزرسانی خودکار بریج و انتشار کلاینت‌ها</sub></p></td>
</tr>
</table>

<details>
<summary>تصاویر بیشتر از پنل سرور</summary>

![مسیر خروج هر سرویس](docs/images/bridge-routing.png)
![دستگاه‌ها](docs/images/bridge-devices.png)
![تاریخچه](docs/images/bridge-history.png)

</details>

## 🚀 راه‌اندازی در ۳ قدم

**۱. سرور** — روی یک سرور خارج از شبکهٔ فیلترشده:

- **ویندوز:** `TapikBridge-server-1.0.2.zip` را باز کنید و `bridge_server.bat` را اجرا کنید. همه‌چیز خودکار نصب و آیکون **Tapik Bridge** روی دسکتاپ ساخته می‌شود.
- **لینوکس:** ([راهنمای کامل](docs/bridge-server.md#نصب-روی-لینوکس))

```bash
python3 -m tapik_bridge.admin init --port 443
python3 -m tapik_bridge.server
```

**۲. کاربر** — در پنل: **Users ← Add user**، یا:

```bash
python3 -m tapik_bridge.admin add ali --quota 50 --monthly 1 --max-devices 2 --days 30
```

**۳. اتصال** — در کلاینت ویندوز یا اندروید یک پروفایل **Tapik Bridge** با IP سرور، پورت، نام کاربری و رمز بسازید و وصل شوید. کلاینت ویندوز: `TapikVPN-windows-1.0.2.zip` را باز کنید و `run.bat` را اجرا کنید؛ از آن به بعد از آیکون **Tapik VPN** روی دسکتاپ.

**لینوکس** (Ubuntu / Debian؛ [شرح گام به گام](docs/linux-guide.md)):

```bash
sudo apt install -y python3 python3-cryptography nftables curl
curl -LO https://github.com/hackahealth/TapikVPN/raw/main/downloads/TapikVPN-linux-1.0.2.zip
python3 -m zipfile -e TapikVPN-linux-1.0.2.zip . && cd TapikVPN-linux
sudo sh install_linux.sh
sudo nano /etc/tapikvpn/profile.json     # server، port، username و password بریج
sudo tapik-linux dry-run                 # بررسی پروفایل: config ok و ruleset ok
sudo tapik-linux connect                 # اتصال؛ قطع با Ctrl+C
```

## 📡 اتصال روتر MikroTik

هر روتر MikroTik (RouterOS 7) می‌تواند یکی از کاربران بریج باشد تا شبکهٔ پشت روتر از بریج به اینترنت برود:

1. پنل بریج ← **Servers** ← تیک **WireGuard** ← Save (پورت UDP 51820 را در فایروال ابری سرور هم باز کنید).
2. یک کاربر برای روتر بسازید.
3. Servers ← «Client file for a user» ← کاربر، **MikroTik: WireGuard**، شبکهٔ LAN روتر (مثلاً `192.168.88.0/24`) ← **Show** ← Copy.
4. در Winbox ← New Terminal روتر paste کنید.

فقط ترافیک همان LAN از بریج می‌رود؛ خود روتر و شبکه‌های داخلی مسیر عادی دارند. اگر UDP بسته است، OpenVPN (و روی بریج لینوکس SSTP) هم هست. جزئیات: [راهنمای بریج](docs/bridge-server.md#اتصال-mikrotik-routeros-7-به-بریج).

## 🔄 به‌روزرسانی خودکار بریج

بریج هر ۶ ساعت GitHub را بررسی می‌کند. نسخهٔ جدید دانلود، با **SHA-256** بررسی و یک بار آزمایشی اجرا می‌شود. سپس از فایل‌های فعلی نسخهٔ پشتیبان گرفته و نسخهٔ جدید نصب می‌شود و بریج در چند ثانیه ری‌استارت می‌شود؛ کلاینت‌ها خودشان دوباره وصل می‌شوند. اگر نسخهٔ جدید اجرا نشود، نسخهٔ قبلی خودکار برمی‌گردد. کاربران، تنظیمات و گواهی‌ها هرگز دست نمی‌خورند.

```bash
python3 -m tapik_bridge.admin self-update --check   # بررسی
python3 -m tapik_bridge.admin self-update           # نصب همین حالا
python3 -m tapik_bridge.admin auto-update off       # خاموش کردن
```

**رساندن کلاینت‌ها از طریق بریج** (وقتی GitHub برای کاربران فیلتر است): پنل ← **Updates** ← «Get the latest release from GitHub and publish it». کلاینت‌های ویندوز و اندروید هنگام اتصال نسخهٔ جدید را می‌بینند و از خود بریج دانلود می‌کنند.

## 🌐 اکستنشن Chrome

[⬇ TapikVPN-chrome-1.0.0.zip](downloads/TapikVPN-chrome-1.0.0.zip) · [نصب، اتصال بریج و حدود حفاظت](chrome-extension/README.md)

چند پروفایل، HTTPS مستقیم به Tapik Bridge 0.9.5+ با گواهی معتبر، SOCKS5 محلی، حالت کل مرورگر و انتخاب AI / Instagram و سرویس‌های دیگر. Kill Switch پایدار و گزینهٔ همیشه‌روشن با شروع Chrome در 0.2.1 هست. بریج ویندوز 0.9.6+ گواهی IP را خودکار دریافت و تمدید می‌کند و آدرس در پنل **Chrome HTTPS** (پورت 8444) نمایش داده می‌شود: [گواهی خودکار ویندوز](docs/automatic-windows-certificates.md).

> [!NOTE]
> این اکستنشن هنوز آزمایشی است و فقط از طریق Load unpacked نصب می‌شود؛ حدود حفاظت (مثلاً WebRTC) در [راهنمای اکستنشن](chrome-extension/README.md) آمده است.

## 🔒 امنیت و حریم خصوصی

- رمز روی شبکه ارسال نمی‌شود (HMAC + nonce یک‌بارمصرف)؛ گواهی سرور در اولین اتصال pin می‌شود.
- DNS از شبکهٔ بریج resolve می‌شود؛ موقعیت خروجی = موقعیت بریج.
- پروفایل‌ها فقط روی دستگاه خودتان ذخیره می‌شوند. سرویس یا سرور آماده‌ای همراه برنامه نیست.
- همهٔ به‌روزرسانی‌ها با SHA-256 بررسی می‌شوند؛ APK اندروید همیشه با یک کلید امضا می‌شود.

## 📚 راهنماها

<a href="docs/TapikVPN-catalog.pdf"><img src="docs/images/catalog-cover.png" width="200" align="left" alt="کاتالوگ Tapik VPN"></a>

| راهنما | محتوا |
| --- | --- |
| 📘 [کاتالوگ محصول (PDF)](docs/TapikVPN-catalog.pdf) | معرفی کامل برای کاربران و مشتریان |
| 🌉 [سرور Tapik Bridge](docs/bridge-server.md) | نصب، پنل، کاربران و دستگاه‌ها، پروتکل‌ها، WireGuard، سرورهای OpenVPN/SSTP/L2TP/PPTP، MikroTik، VPN دوبل، مسیر خروج هر سرویس، به‌روزرسانی خودکار |
| ☁️ [انتشار اندروید روی Google Drive](docs/google-drive.md) | لینک دانلود مستقیم و محدودیت‌ها |
| 🗺️ [نقشهٔ راه](ROADMAP.md) | برنامه‌های آینده: همگام‌سازی کاربران از Active Directory |
| 🐧 [راهنمای کامل لینوکس](docs/linux-guide.md) · [جزئیات فنی](docs/linux-client.md) | نصب از صفر، پروفایل، حالت‌ها، leaktest، systemd، رفع مشکل |
| 🌐 [اکستنشن Chrome](chrome-extension/README.md) · [گواهی خودکار ویندوز](docs/automatic-windows-certificates.md) | نصب، اتصال به بریج، Kill Switch، حدود حفاظت |
| 🖥️ [کلاینت ویندوز](docs/windows-client.md) | نصب، پیش‌نیازها، پروتکل‌ها، Kill Switch، مصرف پهنای باند |
| 📱 [کلاینت اندروید](android/README.md) | نصب، انتخاب برنامه‌ها، Always-on، ساخت محلی |
| 📝 [تغییرات نسخه‌ها](CHANGELOG.md) | فهرست تغییرات |

<br clear="left">

## 📄 مجوز

[MIT](LICENSE). هسته‌های Tor، Lyrebird، sing-box، OpenVPN و hev-socks5-tunnel و فونت Vazirmatn مجوزهای مستقل خودشان را دارند. کد برگرفته از FilterNet (MIT) در [THIRD_PARTY.md](THIRD_PARTY.md) ثبت شده است.

</div>


### Copyright and redistributions

TapikVPN is licensed under the original [MIT License](LICENSE), with existing [third-party notices](THIRD_PARTY.md). Distributions and forks must preserve applicable original copyright and permission notices, even when renamed or translated. See [distribution attribution and provenance](docs/DISTRIBUTION_ATTRIBUTION.md).

## مأموریت تاپیک | Our mission

دسترسی آزاد، امن و پایدار به هوش مصنوعی برای همه، همراه با حفظ حریم خصوصی و انتخاب آگاهانهٔ کاربر.

Free, secure and resilient access to AI for everyone, with privacy and informed user choice.

## Credits & Attribution | قدردانی و منابع توسعه

TapikVPN is an original MIT project by **Yaghoob Tayyebi**. Thanks to the contributors and upstream developers whose work informs or powers it. The distinction between ported code, independent adaptations, external runtimes and research candidates matters.

| پروژه / Project | نقش / Contribution |
| --- | --- |
| [FilterNet — Aiden Azad (V7lthronyx)](https://github.com/v7lthronyx1/filternet) | MIT؛ اقتباس و تطبیق الگوریتم‌های عیب‌یابی، DoH، آماده‌سازی WireGuard، به‌روزرسانی و موتور ارتباطی؛ [منابع دقیق](THIRD_PARTY.md). |
| [Project Nayuki QR Code generator](https://www.nayuki.io/page/qr-code-generator-library) | MIT؛ مرجع الگوریتم QR، پیاده‌سازی مجدد در تاپیک. |
| [Behno-VPN](https://github.com/Behnam-Bashiri/Behno-VPN) | MIT؛ پروژهٔ مشتق از تاپیک؛ اقتباس گزینشی از اصلاح سازگاری Bridge/WireGuard و ایده‌های کنترل سریع اندروید، پنل محلی و iOS؛ [شرح تغییرات](docs/behno-bridge-review.md). |
| [WireGuard / WireGuardKit](https://github.com/WireGuard/wireguard-apple) | موتور مستقل WireGuard؛ نمونهٔ آزمایشی iOS وابسته به نسخهٔ پین‌شدهٔ WireGuardKit است، [راهنما و انتساب](ios/README.md). |
| [sing-box](https://github.com/SagerNet/sing-box), [Tor](https://www.torproject.org/), [Lyrebird](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird), [Snowflake](https://snowflake.torproject.org/), [OpenVPN](https://github.com/OpenVPN/openvpn) | موتورهای خارجی برای مسیرهای اتصال؛ هر کدام مجوز مستقل دارند. |
| [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel), [Vazirmatn](https://github.com/rastikerdar/vazirmatn) | تونل اندروید و فونت فارسی؛ مجوزهای مستقل. |

### Research and interoperability candidates | منابع بررسی و سازگاری

[Patterniha](https://github.com/patterniha): [Free-Configs](https://github.com/patterniha/Free-Configs) (independently implemented offline export adapter; [guide](docs/patterniha-community-intake.md)), [Serverless-for-Iran](https://github.com/patterniha/Serverless-for-Iran), [MITM-DomainFronting](https://github.com/patterniha/MITM-DomainFronting), [PattN](https://github.com/patterniha/PattN), [PattNG](https://github.com/patterniha/PattNG), [Xray-core](https://github.com/patterniha/Xray-core), [SNI-Spoofing](https://github.com/patterniha/SNI-Spoofing). Also reviewed as roadmap candidates: [MahsaNG](https://github.com/GFW-knocker/MahsaNG), [Segaro_Dream](https://github.com/GFW-knocker/Segaro_Dream). The Free-Configs export adapter, [domain-list-community](https://github.com/patterniha/domain-list-community) offline managed-domain [adapter](docs/domain-list-intake.md), and [optional local SOCKS runtime compatibility](docs/local-runtime-app-proxy.md) use independently written code. The other links are research/interop references, not a claim that source code was imported, that their services are endorsed, or that they provide a working connection. See [compatibility review](docs/patterniha-interop-review.md) and [audit of all 32 public repositories](docs/patterniha-portfolio-audit.md). Using third-party credentials requires the provider's authorization. GPL-licensed components must not be copied into this MIT project as if they were MIT. Retain applicable attribution and licenses in each distributed artifact.

See [THIRD_PARTY.md](THIRD_PARTY.md), [distribution attribution](docs/DISTRIBUTION_ATTRIBUTION.md), and feature-specific provenance for exact revisions and implementation details.

### New development usability controls (pending native field acceptance)

- [Bridge local status dashboard](docs/local-dashboard.md), [reviewed community domain import](docs/gui-community-import.md).
- [Windows external local runtime app-only proxy](docs/windows-local-runtime.md), [Linux GUI independent runtime](docs/linux-gui.md). No system VPN or automatic provider activation is implied.
- Android account dialog: authenticated usage/expiry snapshot, available account-specific routes and explicit service-policy controls. Native-device acceptance remains open.
- [Android native redistribution inventory](docs/android-native-redistribution-inventory-2027-01-01.md): required exact dependency notices and corresponding-source review before any new public APK distribution. Signed preview success is not license certification or release approval.

- [Offline source/notice candidate builder](docs/android-offline-notice-candidate.md): exact-file and provenance checks; only a separate candidate, never public-release clearance.

- [Reviewed community subscription import GUI](docs/gui-patterniha-intake.md) and clearer Chrome account/route status; external provider and installed-browser acceptance remains separate.
- Native source evidence: [OpenVPN dependencies](docs/android-openvpn-source-evidence-2027-01-01.md), [HEV and libyaml](docs/android-hev-native-notice-evidence-2027-01-01.md), [WireGuard](docs/wireguard-android-1.0.20230706-source-evidence.md), [Tor/IPtProxy](docs/android-tor-iptproxy-source-closure-2027-01-01.md). The identified GPL/LGPL and data-license obligations require source-to-binary and distribution scope review before new public APK distribution.
