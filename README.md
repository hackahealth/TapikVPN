<div align="center">

<img src="assets/tapik-512.png" width="120" alt="Tapik VPN">

# Tapik VPN

### اینترنت آزاد، با سرور خودتان

کلاینت **ویندوز** و **اندروید** + سرور اختصاصی **Tapik Bridge** با پنل مدیریت کاربران<br>
بدون نشتی، حتی برای سرویس‌های هوش مصنوعی · WireGuard · VPN دوبل · مسیر خروج هر سرویس

[![version](https://img.shields.io/badge/version-0.8.0-1557BA?style=for-the-badge)](downloads)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=for-the-badge&logo=windows)](docs/windows-client.md)
[![Android](https://img.shields.io/badge/Android-8%2B-3DDC84?style=for-the-badge&logo=android&logoColor=white)](android/README.md)
[![Server](https://img.shields.io/badge/Bridge-Linux%20%7C%20Windows-7C5CE6?style=for-the-badge)](docs/bridge-server.md)

[![Android APK](https://github.com/hackahealth/TapikVPN/actions/workflows/android.yml/badge.svg?branch=main)](https://github.com/hackahealth/TapikVPN/actions/workflows/android.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](LICENSE)
[![Catalog](https://img.shields.io/badge/📘_کاتالوگ-PDF-17A398?style=flat-square)](docs/TapikVPN-catalog.pdf)

[**⬇ دانلود**](#-دانلود) &nbsp;·&nbsp; [راه‌اندازی](#-راه‌اندازی-در-۳-قدم) &nbsp;·&nbsp; [قابلیت‌ها](#-قابلیت‌ها) &nbsp;·&nbsp; [کاتالوگ](docs/TapikVPN-catalog.pdf) &nbsp;·&nbsp; [راهنماها](#-راهنماها) &nbsp;·&nbsp; [تغییرات](CHANGELOG.md)

<br>

<img src="docs/images/bridge-overview.png" width="72%" alt="پنل سرور Tapik Bridge">&nbsp;<img src="docs/images/android.png" width="20%" alt="Tapik VPN اندروید">

</div>

<div dir="rtl">

<br>

## 💡 چرا Tapik VPN؟

<table>
<tr>
<td width="33%" valign="top" align="center">
<h3>🛡️ بدون نشتی</h3>
DNS، IPv6 و UDP هم از تونل می‌روند؛ موقعیت شما همان موقعیت سرور است. Kill Switch در ویندوز.
</td>
<td width="33%" valign="top" align="center">
<h3>🔑 سرور خودتان</h3>
بدون سرویس شخص ثالث. رمز روی شبکه نمی‌رود و گواهی سرور در اولین اتصال pin می‌شود.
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
<h3>🕶️ پنهان در برابر اسکنر</h3>
ظاهر یک وب‌سایت معمولی برای غیرکلاینت‌ها؛ پورت 443، SNI دلخواه و پشت CDN.
</td>
<td valign="top" align="center">
<h3>🔄 همیشه به‌روز</h3>
بریج خودش را از GitHub به‌روز می‌کند؛ کلاینت‌ها از GitHub یا از خود بریج.
</td>
</tr>
</table>

## ⬇ دانلود

| | فایل | نسخه | برای |
| :---: | --- | :---: | --- |
| <img src="assets/tapik.png" width="30"> | [**TapikVPN-android-0.8.0.apk**](downloads/TapikVPN-android-0.8.0.apk) | 0.8.0 | گوشی و تبلت اندروید ۸ به بالا |
| <img src="assets/tapik.png" width="30"> | [**TapikVPN-windows-0.7.0.zip**](downloads/TapikVPN-windows-0.7.0.zip) | 0.7.0 | کلاینت ویندوز ۱۰ و ۱۱ |
| <img src="assets/bridge.png" width="30"> | [**TapikBridge-server-0.8.0.zip**](downloads/TapikBridge-server-0.8.0.zip) | 0.8.0 | سرور بریج (لینوکس یا ویندوز) |
| 📘 | [**TapikVPN-catalog.pdf**](docs/TapikVPN-catalog.pdf) | | کاتالوگ محصول (۸ صفحه) |
| 🔐 | [SHA256SUMS.txt](downloads/SHA256SUMS.txt) · [یادداشت انتشار](downloads/RELEASE-NOTES-fa.md) | | بررسی سلامت فایل‌ها |

> [!TIP]
> از نسخهٔ 0.7.0 بریج خودش را به‌روز می‌کند. بریج‌های قدیمی‌تر را یک بار دستی به 0.7.0 برسانید؛ کلاینت‌های قدیمی با سرور جدید کار می‌کنند.

## 🧩 معماری

```mermaid
flowchart LR
    W["🖥️ ویندوز"] --> B
    A["📱 اندروید"] --> B
    O["🔌 برنامه‌های دیگر<br/>VLESS · Trojan · WireGuard"] --> B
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
- **کم‌مصرف**: keepalive تطبیقی، بدون کار اضافه با صفحهٔ خاموش
- به‌روزرسانی از GitHub یا از طریق بریج

</td>
<td width="33%" valign="top">

### 🌉 سرور Tapik Bridge
- پنل گرافیکی ویندوز یا سرویس لینوکس
- کاربر، حجم ماهانه، سرعت، انقضا، یادداشت
- سقف و مسدودسازی دستگاه، قطع فوری
- تاریخچهٔ اتصال‌ها و گزارش مصرف + CSV
- ورودی VLESS، Trojan، **WireGuard**، SOCKS5، HTTP(S)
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
<td width="50%"><img src="docs/images/bridge-routing.png" alt="مسیر خروج هر سرویس"><p align="center"><sub>VPN دوبل و مسیر خروج هر سرویس</sub></p></td>
<td width="50%"><img src="docs/images/bridge-users.png" alt="کاربران"><p align="center"><sub>مدیریت کاربران</sub></p></td>
</tr>
<tr>
<td><img src="docs/images/windows-client.png" alt="کلاینت ویندوز"><p align="center"><sub>کلاینت ویندوز</sub></p></td>
<td><img src="docs/images/bridge-updates.png" alt="به‌روزرسانی"><p align="center"><sub>به‌روزرسانی خودکار بریج و انتشار کلاینت‌ها</sub></p></td>
</tr>
</table>

<details>
<summary>تصاویر بیشتر از پنل سرور</summary>

![دستگاه‌ها](docs/images/bridge-devices.png)
![تاریخچه](docs/images/bridge-history.png)

</details>

## 🚀 راه‌اندازی در ۳ قدم

**۱. سرور** — روی یک سرور خارج از شبکهٔ فیلترشده:

- **ویندوز:** `TapikBridge-server-0.8.0.zip` را باز کنید و `bridge_server.bat` را اجرا کنید. همه‌چیز خودکار نصب و آیکون **Tapik Bridge** روی دسکتاپ ساخته می‌شود.
- **لینوکس:** ([راهنمای کامل](docs/bridge-server.md#نصب-روی-لینوکس))

```bash
python3 -m tapik_bridge.admin init --port 443
python3 -m tapik_bridge.server
```

**۲. کاربر** — در پنل: **Users ← Add user**، یا:

```bash
python3 -m tapik_bridge.admin add ali --quota 50 --monthly 1 --max-devices 2 --days 30
```

**۳. اتصال** — در کلاینت ویندوز یا اندروید یک پروفایل **Tapik Bridge** با IP سرور، پورت، نام کاربری و رمز بسازید و وصل شوید. کلاینت ویندوز: `TapikVPN-windows-0.7.0.zip` را باز کنید و `run.bat` را اجرا کنید؛ از آن به بعد از آیکون **Tapik VPN** روی دسکتاپ.

## 🔄 به‌روزرسانی خودکار بریج

بریج هر ۶ ساعت GitHub را بررسی می‌کند. نسخهٔ جدید دانلود، با **SHA-256** بررسی و یک بار آزمایشی اجرا می‌شود. سپس از فایل‌های فعلی نسخهٔ پشتیبان گرفته و نسخهٔ جدید نصب می‌شود و بریج در چند ثانیه ری‌استارت می‌شود؛ کلاینت‌ها خودشان دوباره وصل می‌شوند. اگر نسخهٔ جدید اجرا نشود، نسخهٔ قبلی خودکار برمی‌گردد. کاربران، تنظیمات و گواهی‌ها هرگز دست نمی‌خورند.

```bash
python3 -m tapik_bridge.admin self-update --check   # بررسی
python3 -m tapik_bridge.admin self-update           # نصب همین حالا
python3 -m tapik_bridge.admin auto-update off       # خاموش کردن
```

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
| 🌉 [سرور Tapik Bridge](docs/bridge-server.md) | نصب، پنل، کاربران و دستگاه‌ها، پروتکل‌ها، VPN دوبل، مسیر خروج هر سرویس، به‌روزرسانی خودکار |
| 🗺️ [نقشهٔ راه](ROADMAP.md) | برنامه‌های آینده: همگام‌سازی کاربران از Active Directory |
| 🖥️ [کلاینت ویندوز](docs/windows-client.md) | نصب، پیش‌نیازها، پروتکل‌ها، Kill Switch، مصرف پهنای باند |
| 📱 [کلاینت اندروید](android/README.md) | نصب، انتخاب برنامه‌ها، Always-on، ساخت محلی |
| 📝 [تغییرات نسخه‌ها](CHANGELOG.md) | فهرست تغییرات |

<br clear="left">

## 📄 مجوز

[MIT](LICENSE). هسته‌های Tor، Lyrebird، sing-box، OpenVPN و hev-socks5-tunnel و فونت Vazirmatn مجوزهای مستقل خودشان را دارند.

</div>
