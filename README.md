<div align="center">

<img src="assets/tapik-512.png" width="112" alt="Tapik VPN">

# Tapik VPN

**اینترنت آزاد، با سرور خودتان — بدون نشتی، حتی برای سرویس‌های هوش مصنوعی**

کلاینت ویندوز و اندروید + سرور اختصاصی Tapik Bridge با پنل مدیریت کاربران

[![version](https://img.shields.io/badge/version-0.6.0-1557BA?style=flat-square)](downloads)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=flat-square&logo=windows)](docs/windows-client.md)
[![Android](https://img.shields.io/badge/Android-8%2B-3DDC84?style=flat-square&logo=android&logoColor=white)](android/README.md)
[![Server](https://img.shields.io/badge/Bridge-Linux%20%7C%20Windows-8B5CF6?style=flat-square)](docs/bridge-server.md)
[![Android APK](https://github.com/hackahealth/TapikVPN/actions/workflows/android.yml/badge.svg?branch=ta/confident-clarke-g11zro)](https://github.com/hackahealth/TapikVPN/actions/workflows/android.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](LICENSE)

[**⬇ دانلود**](#-دانلود) · [راه‌اندازی سریع](#-راه‌اندازی-در-۳-قدم) · [سرور بریج](docs/bridge-server.md) · [ویندوز](docs/windows-client.md) · [اندروید](android/README.md) · [تغییرات](CHANGELOG.md)

</div>

<div dir="rtl">

## ⬇ دانلود

نسخهٔ فعلی: **0.6.0** — همهٔ فایل‌ها در پوشهٔ [downloads](downloads)

| | فایل | برای |
| :---: | --- | --- |
| <img src="assets/tapik.png" width="28"> | [**TapikVPN-android-0.6.0.apk**](downloads/TapikVPN-android-0.6.0.apk) | گوشی و تبلت اندروید 8 به بالا |
| <img src="assets/tapik.png" width="28"> | [**TapikVPN-windows-0.6.0.zip**](downloads/TapikVPN-windows-0.6.0.zip) | کلاینت ویندوز 10 و 11 |
| <img src="assets/bridge.png" width="28"> | [**TapikBridge-server-0.6.0.zip**](downloads/TapikBridge-server-0.6.0.zip) | سرور بریج (لینوکس یا ویندوز) |
| | [SHA256SUMS.txt](downloads/SHA256SUMS.txt) · [یادداشت انتشار](downloads/RELEASE-NOTES-fa.md) | بررسی سلامت فایل‌ها |

> ابتدا سرور بریج را به‌روز کنید، سپس کلاینت‌ها را. کلاینت‌های قدیمی با سرور جدید کار می‌کنند.

## ✨ قابلیت‌ها

<table>
<tr>
<td width="33%" valign="top">

### 🖥 ویندوز
- اتصال با یک کلیک؛ کل سیستم از تونل (TUN)
- نمودار سرعت ۵ دقیقهٔ اخیر، مصرف و پینگ واقعی
- آیکون دسکتاپ و کنار ساعت ویندوز
- **فقط سرویس‌های انتخابی**: هوش مصنوعی، تلگرام، واتساپ، اینستاگرام، یوتیوب
- Kill Switch، ضد نشت IPv6 و DNS
- Split Tunneling بر اساس برنامه
- بریج با Tapik، VLESS، Trojan یا **WireGuard**؛ SSTP، L2TP، PPTP، OpenVPN، Tor
- WireGuard (.conf) و لینک vless/vmess/trojan/ss/hysteria2/tuic

</td>
<td width="33%" valign="top">

### 📱 اندروید
- طراحی جدید با کارت وضعیت و دکمهٔ بزرگ اتصال
- نمودار سرعت، دانلود، آپلود، مصرف و پینگ
- **فقط سرویس‌های انتخابی** (هوش مصنوعی، شبکه‌های اجتماعی)
- **اشتراک روی هات‌اسپات** با پراکسی SOCKS5 / HTTP
- بریج با Tapik، VLESS، Trojan یا **WireGuard**؛ لینک vless:// و trojan://، فایل .conf وایرگارد
- انتخاب برنامه‌ها (Split Tunneling)، Always-on VPN
- به‌روزرسانی از GitHub یا از طریق بریج
- امضای v1 + v2 + v3

</td>
<td width="33%" valign="top">

### 🌉 سرور Tapik Bridge
- پنل گرافیکی ویندوز یا سرویس لینوکس
- کاربر، حجم ماهانه، سرعت، انقضا، یادداشت
- محدودیت و مسدودسازی دستگاه، قطع فوری
- تاریخچهٔ اتصال‌ها و گزارش مصرف + CSV
- ورودی VLESS، Trojan، **WireGuard**، SOCKS5، HTTP(S) proxy + لینک آماده
- **VPN دوبل**: خروج بریج از Tor یا هر VPN دیگر
- **مسیر خروج هر سرویس** (مثلاً Gemini از Tor)
- IPv4 و IPv6، TLS، SNI، پشت CDN
- یک اتصال چندجریانی؛ ظاهر nginx برای اسکنرها

</td>
</tr>
</table>

## 📸 تصاویر

<table>
<tr>
<td width="62%"><img src="docs/images/bridge-overview.png" alt="پنل سرور"></td>
<td width="38%" rowspan="2" align="center"><img src="docs/images/android.png" width="300" alt="اندروید"></td>
</tr>
<tr>
<td><img src="docs/images/windows-client.png" alt="کلاینت ویندوز"></td>
</tr>
</table>

<details>
<summary>تصاویر بیشتر از پنل سرور</summary>

![کاربران](docs/images/bridge-users.png)
![دستگاه‌ها](docs/images/bridge-devices.png)
![تاریخچه](docs/images/bridge-history.png)

</details>

## 🚀 راه‌اندازی در ۳ قدم

**۱. سرور** — روی یک سرور خارج از شبکهٔ فیلترشده:

- ویندوز: `TapikBridge-server-0.6.0.zip` را باز کنید و `bridge_server.bat` را اجرا کنید. همه‌چیز خودکار نصب و آیکون **Tapik Bridge** روی دسکتاپ ساخته می‌شود.
- لینوکس:

```bash
python3 -m tapik_bridge.admin init --port 443
python3 -m tapik_bridge.server
```

**۲. کاربر** — در پنل: **Users ← Add user**، یا در لینوکس:

```bash
python3 -m tapik_bridge.admin add ali --quota 50 --monthly 1 --max-devices 2 --days 30
```

**۳. اتصال** — در کلاینت ویندوز یا اندروید یک پروفایل **Tapik Bridge** با IP سرور (IPv4 یا IPv6)، پورت، نام کاربری و رمز بسازید و وصل شوید. کلاینت ویندوز: `TapikVPN-windows-0.6.0.zip` را باز کنید و `run.bat` را اجرا کنید؛ از آن به بعد از آیکون **Tapik VPN** روی دسکتاپ.

## 🔒 امنیت و حریم خصوصی

- رمز روی شبکه ارسال نمی‌شود (HMAC + nonce یک‌بارمصرف)؛ گواهی سرور در اولین اتصال pin می‌شود.
- DNS از شبکهٔ بریج resolve می‌شود؛ موقعیت خروجی = موقعیت بریج.
- پروفایل‌ها فقط روی دستگاه خودتان ذخیره می‌شوند. سرویس یا سرور آماده‌ای همراه برنامه نیست.

## 📚 راهنماها

| راهنما | محتوا |
| --- | --- |
| [سرور Tapik Bridge](docs/bridge-server.md) | نصب، پنل، کاربران و دستگاه‌ها، پروتکل‌های VLESS/Trojan/WireGuard/SOCKS/HTTP، VPN دوبل و مسیر خروج هر سرویس، IPv6، به‌روزرسانی کلاینت‌ها، مقاومت در برابر شناسایی |
| [کلاینت ویندوز](docs/windows-client.md) | نصب، پیش‌نیازها، پروتکل‌ها، Kill Switch، مصرف پهنای باند |
| [کلاینت اندروید](android/README.md) | نصب، انتخاب برنامه‌ها، Always-on، ساخت محلی |
| [تغییرات نسخه‌ها](CHANGELOG.md) | فهرست تغییرات |

## مجوز

[MIT](LICENSE). هسته‌های Tor، Lyrebird، sing-box، OpenVPN و hev-socks5-tunnel مجوزهای مستقل خودشان را دارند.

</div>
