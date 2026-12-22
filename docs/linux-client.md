<div dir="rtl">

# کلاینت لینوکس Tapik VPN (نشتی صفر برای هوش مصنوعی)

[← بازگشت به صفحهٔ اصلی](../README.md) · [راهنمای کامل نصب و استفاده](linux-guide.md)

کلاینت خط فرمان برای لینوکس (systemd یا بدون آن). با Tapik Bridge 0.9.5 به بالا کار می‌کند و مثل کلاینت ویندوز، یک SOCKS5 محلی را با sing-box در حالت TUN قرار می‌دهد. پیش‌فرض، فقط **هوش مصنوعی** (ChatGPT، Claude، Gemini، Copilot و ...) از بریج می‌رود؛ حالت `full` کل دستگاه را می‌برد.

## نصب و اجرا

نیازمندی‌ها: root، Python 3.10+، `python3-cryptography`، `nftables`. sing-box 1.12.25 با SHA-256 ثابت خودکار دانلود می‌شود (یا از `PATH` / `/opt/tapikvpn/bin` برداشته می‌شود).

```sh
sudo sh install_linux.sh
sudo nano /etc/tapikvpn/profile.json     # server, port, username, password
sudo tapik-linux dry-run --print         # فقط نمایش تنظیمات تولیدشده
sudo tapik-linux connect                 # پیش‌زمینه؛ یا systemctl enable --now tapik-linux
sudo tapik-linux leaktest                # آزمایش نشتی
sudo tapik-linux disconnect              # قطع، برداشتن قفل، بازگرداندن DNS
```

پروفایل (`0600`): `mode` (`services` پیش‌فرض یا `full`)، `services` (پیش‌فرض `["ai"]`؛ `telegram`، `meta`، `youtube`، `x`)، `custom` (دامنه یا CIDR)، `allow_lan`، `block_quic`، `tls`/`domain`/`sni`/`path` مثل کلاینت ویندوز. رمز را می‌توان با `TAPIK_BRIDGE_PASSWORD` داد. گواهی بریج بدون دامنه با pin ذخیره می‌شود (TOFU)، با دامنه باید معتبر باشد.

## چه چیزی نشت نمی‌کند

1. **قفل قبل از تونل:** جدول `inet tapik_ks` در nftables پیش از بالا آمدن تونل نصب می‌شود. فقط loopback، تونل، خود بریج، DHCP/ND (و در صورت `allow_lan` شبکهٔ محلی) رد می‌شود.
2. **DNS:** resolver سیستم (systemd-resolved با `~.` روی لینک تونل، یا `/etc/resolv.conf`) به تونل اشاره می‌کند. DNS ساده (پورت ۵۳ و ۸۵۳) بیرون از تونل drop می‌شود؛ برنامه‌ای که مستقیم به `8.8.8.8` کوئری بزند، جواب را از تونل می‌گیرد. نام‌های انتخاب‌شده FakeIP می‌گیرند و **خود بریج** resolve می‌کند؛ هرگز محلی.
3. **IPv6:** اگر بریج IPv6 ندارد، IPv6 در sing-box رد و در nftables drop می‌شود. رکوردهای AAAA/HTTPS/SVCB (راهنمای آدرس و ECH) برای نام‌های محافظت‌شده خالی جواب داده می‌شود.
4. **QUIC** رد می‌شود (مرورگر به TCP برمی‌گردد و از تونل می‌رود).
5. **بدون DIRECT fallback:** ترافیک مسیرداده‌شده به بریج هیچ مسیر مستقیمی ندارد. اگر sing-box بمیرد، کلاینت قفل کامل را اعمال می‌کند (حتی در حالت `services`) و قفل تا `disconnect` باقی می‌ماند. با systemd شروع مجدد خودکار است (`Restart=on-failure`) و قفل بین دو تلاش هم باز نمی‌شود؛ حتی اگر خود کلاینت با `kill -9` بمیرد.
6. در حالت `services` تشخیص مقصد با نام DNS و SNI sniff شده است؛ آدرس‌های IP انتخاب‌شده در nftables هم خارج از تونل drop می‌شوند.

## محدودیت‌ها (صادقانه)

- **حالت `services` عمداً ترافیک غیرانتخابی را مستقیم می‌فرستد.** آن ترافیک «نشت» حساب نمی‌شود، ولی از بریج هم نمی‌رود. برای کل دستگاه `mode: full` بگذارید.
- در `services`، اگر برنامه‌ای با ECH (SNI رمزشده) و بدون DNS قابل‌مشاهده مستقیم به IP واقعی سرویس وصل شود، sing-box نامش را نمی‌بیند. DNS سیستم این را معمولاً پوشش می‌دهد (FakeIP)، ولی DoH داخلی مرورگر + ECH را نه؛ در مرورگر DoH را خاموش کنید یا `full` بگیرید.
- **WebRTC** داخل مرورگر است. UDP آن از TUN می‌گذرد (در `full` از بریج)، ولی در `services` آدرس STUN غیر‌AI مستقیم می‌ماند؛ برای مرورگر از افزونهٔ Chrome با سیاست WebRTC استفاده کنید.
- بین شروع sing-box و تأیید تونل، قفل کامل است؛ اتصال‌های موجود دستگاه در این چند ثانیه قطع می‌شوند.
- نیاز به هستهٔ لینوکس با TUN و nftables؛ iptables-legacy بدون nft پشتیبانی نمی‌شود.

## وضعیت اعتبارسنجی

- تست‌های واحد روی تنظیمات sing-box و ruleset، `sing-box check` روی هر ترکیب mode/IPv6، `nft -c`، اجرای واقعی سیاست DNS در sing-box (A→FakeIP، AAAA/HTTPS خالی)، و چرخهٔ DNS guard/بازیابی: در `tests/test_linux_client.py`.
- اجرای کامل با TUN و بریج واقعی و `tapik-linux leaktest` روی ماشین لینوکس واقعی هنوز انجام نشده؛ محیط ساخت این نسخه TUN را پشتیبانی نمی‌کند. تا آن آزمایش ادعای «نشتی صفر» تأیید‌نشده است. `leaktest` را روی شبکهٔ خودتان اجرا کنید.

</div>
