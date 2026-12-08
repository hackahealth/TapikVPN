# Tapik VPN برای اندروید

کلاینت اندروید Tapik Bridge. با IP، پورت، نام کاربری و رمز به سرور بریج وصل می‌شود و **کل ترافیک گوشی** را از آن عبور می‌دهد.

## موقعیت خروجی = موقعیت بریج

- همهٔ برنامه‌ها، همهٔ ترافیک IPv4 و IPv6 از تونل عبور می‌کنند (مسیر `0.0.0.0/0` و `::/0`).
- DNS روی گوشی resolve نمی‌شود: نام دامنه به بریج فرستاده می‌شود و سرور آن را از شبکهٔ خودش resolve می‌کند؛ پس پاسخ‌ها مطابق موقعیت بریج‌اند.
- UDP (تماس صوتی، بازی، QUIC، WebRTC) هم از بریج خارج می‌شود؛ WebRTC آدرس واقعی را نشان نمی‌دهد.
- پس از اتصال، IP و شهر/کشور خروجی (از ip-api.com، از طریق بریج) در برنامه و لاگ نمایش داده می‌شود.
- برای جلوگیری کامل از نشت قبل از اتصال یا هنگام قطع: دکمهٔ «مسدود کردن اتصال بدون VPN» ← چرخ‌دندهٔ Tapik VPN ← **Always-on VPN** و **Block connections without VPN**. در این حالت اندروید خودش برنامه را با بریج انتخاب‌شده وصل می‌کند.
- اگر ارتباط با بریج در حین کار قطع شود، تونل باز می‌ماند و ترافیک بیرون نمی‌رود (fail-closed) تا خودتان قطع کنید.
- VPN فقط شبکه را تغییر می‌دهد: GPS، منطقهٔ زمانی، زبان دستگاه و سیم‌کارت را تغییر نمی‌دهد.

## نصب

فایل APK از بخش Actions مخزن (`Android APK` ← Artifacts ← `TapikVPN-android`) دانلود می‌شود. اندروید 8 به بالا؛ برای arm64، armv7، x86 و x86_64.

بدون کلید امضای اختصاصی، APK با کلید debug امضا می‌شود. برای انتشار، این secretها را در مخزن تعریف کنید: `TAPIK_KEYSTORE_BASE64`، `TAPIK_KEYSTORE_PASSWORD`، `TAPIK_KEY_ALIAS`، `TAPIK_KEY_PASSWORD`.

## ساخت محلی

JDK 17، Android SDK (platform 35) و NDK `27.2.12479018` لازم است:

```bash
android/scripts/fetch-hev.sh
cd android && ./gradlew assembleRelease
```

## ساختار

| فایل | کار |
| --- | --- |
| `BridgeProtocol.kt` | قالب پروتکل (همان `tapik_bridge/protocol.py`) و WebSocket |
| `BridgeClient.kt` | اتصال TLS/WebSocket به بریج، pinning گواهی، SOCKS5 محلی با رمز تصادفی، UDP-in-TCP |
| `TapikVpnService.kt` | VpnService، اجرای موتور تونل، اعلان و آمار |
| `TProxy.kt` | JNI به [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT، نسخهٔ 2.21.0 با هش ثابت در `scripts/fetch-hev.sh`) |
| `MainActivity.kt` | رابط کاربری: پروفایل‌ها، اتصال، وضعیت حساب، موقعیت خروجی، لاگ |

پروفایل‌ها (شامل رمز) در حافظهٔ خصوصی برنامه ذخیره می‌شوند و از پشتیبان‌گیری اندروید خارج‌اند.
