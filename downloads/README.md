<div dir="rtl">

# دانلود Tapik VPN

[← بازگشت به صفحهٔ اصلی](../README.md)

## ویندوز 1.0.1 · بقیه 1.0.0: لینوکس · سرور · اندروید · Chrome آزمایشی

| فایل | برای | نصب |
| --- | --- | --- |
| [TapikVPN-android-1.0.0.apk](TapikVPN-android-1.0.0.apk) | اندروید 8 به بالا | فایل را باز کنید و نصب را بپذیرید |
| [TapikVPN-windows-1.0.1.zip](TapikVPN-windows-1.0.1.zip) | ویندوز 10 و 11 | باز کنید، `run.bat` را اجرا کنید |
| [TapikVPN-linux-1.0.0.zip](TapikVPN-linux-1.0.0.zip) | لینوکس (nftables) | باز کنید، `sudo sh install_linux.sh` ([راهنما](../docs/linux-guide.md)) |
| [TapikBridge-server-1.0.0.zip](TapikBridge-server-1.0.0.zip) | سرور (ویندوز یا لینوکس) | ویندوز: `bridge_server.bat`؛ لینوکس: [راهنما](../docs/bridge-server.md) |

- [یادداشت انتشار](RELEASE-NOTES-fa.md)
- [کاتالوگ محصول (PDF)](../docs/TapikVPN-catalog.pdf)
- [SHA256SUMS.txt](SHA256SUMS.txt)

بررسی فایل در ویندوز:

```bat
certutil -hashfile TapikVPN-windows-1.0.1.zip SHA256
```

در لینوکس:

```bash
sha256sum -c SHA256SUMS.txt
```

نسخه‌های قبلی در تاریخچهٔ گیت این پوشه در دسترس‌اند.

</div>

[دانلود Chrome 1.0.0](TapikVPN-chrome-1.0.0.zip) · [راهنمای نصب و حفاظت](../chrome-extension/README.md)

[گواهی خودکار IP برای بریج ویندوز 0.9.6](../docs/automatic-windows-certificates.md)
