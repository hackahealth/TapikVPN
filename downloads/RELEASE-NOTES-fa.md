<div dir="rtl">

# Tapik VPN 0.9.4

- اصلاح DNS حالت کل سیستم با Tapik Bridge؛ حل نام روی Bridge و جلوگیری از مسدودشدن DNS تونل توسط Anti-Leak.
- اصلاح حفاظت‌ها، بازیابی شبکه، لغو اتصال، آپدیت و مدیریت ورودی‌ها؛ آمادگی strongSwan/VICI پیش از L2TP.
- رابط جدید روشن ویندوز و لینک GitHub، با الهام از کلاینت اندروید.
- [گزارش تست و روش امتحان نسخه](../docs/validation-0.9.4.md): ۵۹ تست محلی موفق؛ تست نهایی TUN/Firewall روی ویندوز و IPsec روی سرور واقعی هنوز لازم است.
- APK دانلودی اندروید فعلاً همان 0.8.0 است؛ اصلاحات جدید اندروید در سورس/CI قرار دارند.

---

# Tapik VPN 0.9.3

## 0.9.3 (ویندوز و سرور)

- **پنل بریج:** تب‌ها کوتاه شد تا Updates و بقیه در صفحه دیده شوند. تب **Servers**: WireGuard، OpenVPN (و SSTP/L2TP/PPTP روی لینوکس) و ساخت فایل `.conf`، `.ovpn` و دستورهای **MikroTik** برای هر کاربر.
- راهنمای اتصال MikroTik در [README](../README.md#-اتصال-روتر-mikrotik) و [راهنمای بریج](../docs/bridge-server.md).

| فایل | SHA-256 |
|---|---|
| `TapikVPN-android-0.8.0.apk` | `bf1cf89abba94784f15e13285c5f88ad428ed15737e0f7ff5524b35f63f65ff1` |
| `TapikVPN-windows-0.9.3.zip` | `45f32d30dc94cd9a08b9853f7b1793af2a61f8083f4aece5566a8ee9d9242cac` |
| `TapikBridge-server-0.9.3.zip` | `79e9398ebe30f3c3c7883cc46fc84c9c5dc4ae3c4e0bfd0092df657304376d31` |

---

# Tapik VPN 0.9.2

## 0.9.2 (ویندوز و سرور)

- **پنل بریج:** تب جدید **VPN servers**: OpenVPN (ویندوز و لینوکس) با نصب خودکار و باز شدن پورت فایروال؛ SSTP/L2TP/PPTP فقط لینوکس. دکمهٔ «Show file / commands» برای `.ovpn` و دستورهای **MikroTik**.
- رفع دو اشکال OpenVPN (گواهی بدون KeyUsage، `script-security 3`) که با آزمون واقعی پیدا شد.

| فایل | SHA-256 |
|---|---|
| `TapikVPN-android-0.8.0.apk` | `bf1cf89abba94784f15e13285c5f88ad428ed15737e0f7ff5524b35f63f65ff1` |
| `TapikVPN-windows-0.9.2.zip` | `12337ca798bb6b881cd4730555b29d414f85d8998f797ff6d385345149ac46cf` |
| `TapikBridge-server-0.9.2.zip` | `4c0d73744d392024ccacab3423d36a7caf96abbd79990781e53f0935218d810f` |

---

# Tapik VPN 0.9.1

## 0.9.1 (ویندوز و سرور)

- **پنل بریج:** تب Routing، کارت «Also be a VPN server» برای OpenVPN، SSTP، L2TP/IPsec و PPTP. بررسی نسخه از GitHub کش نمی‌شود.
- شامل همهٔ تغییرات 0.9.0 (خطای آدرس اشتباه، اعتبارسنجی Services، سرور VPN، میکروتیک). اندروید همان 0.8.0.

| فایل | SHA-256 |
|---|---|
| `TapikVPN-android-0.8.0.apk` | `bf1cf89abba94784f15e13285c5f88ad428ed15737e0f7ff5524b35f63f65ff1` |
| `TapikVPN-windows-0.9.1.zip` | `0bba0c37ae1e305e36ca782be22dfcb4363e4f1c3cb6290b3a11042f69975d28` |
| `TapikBridge-server-0.9.1.zip` | `fcdd00c935b20d5293b505a34dd7aadd21d770c7dd11eedcdc4760ad542c7a4b` |

---

# Tapik VPN 0.9.0

## 0.9.0 (ویندوز و سرور)

- **سرور:** بریج در صورت نیاز می‌تواند سرور **OpenVPN، SSTP، L2TP/IPsec و PPTP** هم باشد (پیش‌فرض خاموش، فقط لینوکس root، روی سرور واقعی آزموده نشده). **MikroTik** با `admin mikrotik` دستورهای RouterOS 7 می‌گیرد. اصلاح شمارهٔ نسخهٔ ویندوز هنگام دریافت از GitHub. راهنما: [docs/bridge-server.md](../docs/bridge-server.md).
- **ویندوز:** آدرس سرور اشتباه پیام خطا می‌دهد؛ ورودی‌های تب Services اعتبارسنجی می‌شوند.
- اندروید همان 0.8.0 است ([انتشار روی Drive](../docs/google-drive.md)).

| فایل | SHA-256 |
|---|---|
| `TapikVPN-android-0.8.0.apk` | `bf1cf89abba94784f15e13285c5f88ad428ed15737e0f7ff5524b35f63f65ff1` |
| `TapikVPN-windows-0.9.0.zip` | `ba1231bc3a3f0744ff5d4550488874057aeae3ce9f7d1589b0b68b5ef83f0e23` |
| `TapikBridge-server-0.9.0.zip` | `021e77ef43e725fbebd51777d88f7a473d178f42e0efdf73e07dfd7a137baffd` |

---

# Tapik VPN 0.8.0

## 0.8.0 (اندروید و سرور)

- **اندروید:** پنج پروتکل جدید: **OpenVPN** (فایل `.ovpn`)، **SSTP**، **L2TP / IPsec** (کلید مشترک)، **PPTP** (از طریق بریج تاپیک) و **Tor** (با پل‌های Snowflake، obfs4، meek، WebTunnel). راهنما: [android/README.md](../android/README.md).
- **سرور:** رلهٔ GRE برای PPTP کلاینت‌های اندروید (`pptp_relay`؛ روی لینوکس با root یا `CAP_NET_RAW`). بریج‌های 0.7.0 خودکار به 0.8.0 به‌روز می‌شوند.
- حجم APK به خاطر Tor و OpenVPN حدود ۵۴ مگابایت است. همان کلید امضا: مستقیم روی نسخهٔ قبلی نصب می‌شود.
- ویندوز همان 0.7.0 است.

| فایل | SHA-256 |
|---|---|
| `TapikVPN-android-0.8.0.apk` | `bf1cf89abba94784f15e13285c5f88ad428ed15737e0f7ff5524b35f63f65ff1` |
| `TapikVPN-windows-0.7.0.zip` | `55c53d5d5a0fb89eb0d75189f7ee586b0dfe33e22287bf7b1555a2957d0a5c48` |
| `TapikBridge-server-0.8.0.zip` | `15391e2c6fb8cd4d7dea547386be110e1ac8ba53aa1fb9243d672e0b8666eff7` |

---

# Tapik VPN 0.7.0

[← دانلودها](README.md)

## 0.7.0 (سرور و ویندوز)

- **بریج خودش را از GitHub به‌روز می‌کند** (پیش‌فرض روشن، هر ۶ ساعت): بررسی SHA-256، اجرای آزمایشی، نسخهٔ پشتیبان، ری‌استارت در چند ثانیه و بازگشت خودکار اگر نسخهٔ جدید اجرا نشود. کاربران، تنظیمات و گواهی‌ها دست نمی‌خورند.
- پنل: تب **Updates** با «Update now from GitHub» و روشن/خاموش کردن به‌روزرسانی خودکار. خط فرمان: `admin self-update` و `admin auto-update on|off`.
- این قابلیت در بریج‌های قدیمی نیست: یک بار `TapikBridge-server-0.7.0.zip` را دستی نصب کنید (فایل‌ها را روی پوشهٔ فعلی کپی کنید؛ `bridge_server.json` و `bridge_data` دست نمی‌خورند).
- [کاتالوگ محصول (PDF)](../docs/TapikVPN-catalog.pdf) و صفحهٔ اصلی جدید.

| فایل | SHA-256 |
| --- | --- |
| `TapikVPN-android-0.6.1.apk` | `663f083d6776e6f55b7d18c9d1848de4cd5d6fd7358f7347b29140d1217897d3` |
| `TapikVPN-windows-0.7.0.zip` | `55c53d5d5a0fb89eb0d75189f7ee586b0dfe33e22287bf7b1555a2957d0a5c48` |
| `TapikBridge-server-0.7.0.zip` | `8a36cc51d75416997a1026b2aa57dd13581808462644f515826de5f272d4cf0d` |

---

# Tapik VPN 0.6.1

## 0.6.1 (فقط اندروید)

- مصرف باتری اندروید بسیار کمتر شد: keepalive تطبیقی (۳۰ ثانیه با صفحهٔ روشن، ۱۰۰ ثانیه با صفحهٔ خاموش و فقط وقتی ترافیکی نیست)، توقف به‌روزرسانی آمار و اعلان با صفحهٔ خاموش، و تلاش دوبارهٔ تدریجی (تا ۳۰ ثانیه) وقتی اینترنت قطع است.
- فایل: `TapikVPN-android-0.6.1.apk`. ویندوز و سرور همان 0.6.0 هستند.

---

# Tapik VPN 0.6.0

[← دانلودها](README.md)

## فایل‌ها

| فایل | توضیح |
| --- | --- |
| `TapikBridge-server-0.6.0.zip` | سرور بریج (ویندوز با پنل، لینوکس) |
| `TapikVPN-windows-0.6.0.zip` | کلاینت ویندوز (همین فایل بستهٔ ارتقای ویندوز روی بریج هم هست) |
| `TapikVPN-android-0.6.1.apk` | اندروید 8 به بالا؛ همان کلید امضا، مستقیم روی نسخه‌های قبلی نصب می‌شود |
| `latest.json` | اطلاعات آخرین نسخه برای بررسی خودکار به‌روزرسانی از GitHub |
| `SHA256SUMS.txt` | چک‌سام‌ها |

## مهم‌ترین تغییرات

- 0.6.0: **وایرگارد** روی بریج (فایل .conf هر کاربر) و در کلاینت‌های ویندوز و اندروید (اتصال به بریج با وایرگارد و وارد کردن .conf)؛ **VPN دوبل**: خود بریج از Tor یا هر VPN/پراکسی دیگر خارج می‌شود (فقط برنامهٔ بریج، نه کل سرور)؛ **مسیر خروج هر سرویس** (مثلاً Gemini از Tor، تلگرام از سرور دیگر). تب جدید پنل: Routing & WireGuard. ویندوز: لینک vmess/ss/hysteria2/tuic.
- 0.5.2: حالت «فقط سرویس‌های انتخابی» ویندوز: سایت‌های دیگر بدون رفرش باز می‌شوند (فقط IPv4 وقتی اینترنت شما IPv6 ندارد)، سرویس‌های انتخابی با FakeIP و DNS سرور بریج؛ اتصال اولیه به بریج دیگر ۱۵ ثانیه گیر نمی‌کند (تلاش موازی و باز کردن تونل پیش از روشن شدن TUN). اندروید همان 0.5.1.
- 0.5.1: رفع DNS و نمایش IP در حالت «فقط سرویس‌های انتخابی» ویندوز.
- سرور: ورودی VLESS، Trojan، SOCKS5 و HTTP(S) proxy با همان کاربران؛ لینک آمادهٔ هر کاربر؛ «What uses the traffic».
- ویندوز: رفع crashها، رفع حلقهٔ ترافیک sing-box (حجم دانلود غیرعادی)، حالت «فقط سرویس‌های انتخابی»، اتصال با VLESS/Trojan، به‌روزرسانی از GitHub.
- اندروید: VLESS/Trojan و لینک، «فقط سرویس‌های انتخابی»، اشتراک روی هات‌اسپات (SOCKS5/HTTP)، به‌روزرسانی از GitHub.

فهرست کامل: [CHANGELOG](../CHANGELOG.md)

## ترتیب ارتقا

0.6.0: پس از باز کردن zip سرور روی همان پوشه، `bridge_server.bat` را اجرا کنید تا sing-box و Tor در `bin\` نصب و قانون فایروال UDP وایرگارد ساخته شود (لینوکس: sing-box خودکار، Tor با `sudo apt install tor`). برای وایرگارد پورت UDP (پیش‌فرض 51820) را در فایروال دیتاسنتر هم باز کنید.

1. **سرور**: پنل را ببندید، zip سرور را روی همان پوشه باز کنید (`bridge_server.json` و `bridge_data` حفظ می‌شوند) و `bridge_server.bat` را اجرا کنید. برای لینک‌های VLESS/Trojan در sing-box و Xray، گواهی self-signed قدیمی را با گواهی جدید (دارای SAN) جایگزین کنید: `bridge_data/bridge_cert.pem` و `bridge_key.pem` را پاک کنید تا ساخته شوند؛ سپس در کلاینت‌ها «Forget certificate» (اندروید) یا حذف ورودی از `bridge_known_hosts.json` (ویندوز).
2. **کلاینت‌ها**: پنل ← Client updates ← «Get the latest release from GitHub and publish it»؛ یا مستقیم: zip ویندوز را باز کنید و `run.bat` را اجرا کنید، APK را نصب کنید.
3. کلاینت‌های 0.4.0 با سرور 0.5.2 کار می‌کنند.
