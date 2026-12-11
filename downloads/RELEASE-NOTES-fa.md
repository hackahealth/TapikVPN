<div dir="rtl">

# Tapik VPN 0.5.1

[← دانلودها](README.md)

## فایل‌ها

| فایل | توضیح |
| --- | --- |
| `TapikBridge-server-0.5.1.zip` | سرور بریج (ویندوز با پنل، لینوکس) |
| `TapikVPN-windows-0.5.1.zip` | کلاینت ویندوز (همین فایل بستهٔ ارتقای ویندوز روی بریج هم هست) |
| `TapikVPN-android-0.5.1.apk` | اندروید؛ امضای v1 + v2 + v3، مستقیم روی 0.4.0 نصب می‌شود |
| `latest.json` | اطلاعات آخرین نسخه برای بررسی خودکار به‌روزرسانی از GitHub |
| `SHA256SUMS.txt` | چک‌سام‌ها |

## مهم‌ترین تغییرات

- 0.5.1: رفع DNS و نمایش IP در حالت «فقط سرویس‌های انتخابی» ویندوز.
- سرور: ورودی VLESS، Trojan، SOCKS5 و HTTP(S) proxy با همان کاربران؛ لینک آمادهٔ هر کاربر؛ «What uses the traffic».
- ویندوز: رفع crashها، رفع حلقهٔ ترافیک sing-box (حجم دانلود غیرعادی)، حالت «فقط سرویس‌های انتخابی»، اتصال با VLESS/Trojan، به‌روزرسانی از GitHub.
- اندروید: VLESS/Trojan و لینک، «فقط سرویس‌های انتخابی»، اشتراک روی هات‌اسپات (SOCKS5/HTTP)، به‌روزرسانی از GitHub.

فهرست کامل: [CHANGELOG](../CHANGELOG.md)

## ترتیب ارتقا

1. **سرور**: پنل را ببندید، zip سرور را روی همان پوشه باز کنید (`bridge_server.json` و `bridge_data` حفظ می‌شوند) و `bridge_server.bat` را اجرا کنید. برای لینک‌های VLESS/Trojan در sing-box و Xray، گواهی self-signed قدیمی را با گواهی جدید (دارای SAN) جایگزین کنید: `bridge_data/bridge_cert.pem` و `bridge_key.pem` را پاک کنید تا ساخته شوند؛ سپس در کلاینت‌ها «Forget certificate» (اندروید) یا حذف ورودی از `bridge_known_hosts.json` (ویندوز).
2. **کلاینت‌ها**: پنل ← Client updates ← «Get the latest release from GitHub and publish it»؛ یا مستقیم: zip ویندوز را باز کنید و `run.bat` را اجرا کنید، APK را نصب کنید.
3. کلاینت‌های 0.4.0 با سرور 0.5.1 کار می‌کنند.
