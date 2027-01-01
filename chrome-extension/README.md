# Tapik VPN برای Chrome — 0.2.1 آزمایشی

کلاینت مرورگر برای [Tapik Bridge](https://github.com/hackahealth/TapikVPN)، با رابط فارسی، چند پروفایل، انتخاب AI / Gemini، Instagram / Meta، Telegram، YouTube و X، دامنه‌های دلخواه و حالت کل مرورگر.

## نصب و اتصال

1. بستهٔ [TapikVPN-chrome-0.2.1.zip](../downloads/TapikVPN-chrome-0.2.1.zip) را باز کنید.
2. در `chrome://extensions`، Developer mode و سپس Load unpacked را انتخاب کنید و پوشهٔ دارای `manifest.json` را بدهید. سیاست‌های سازمانی ممکن است نصب را منع کنند؛ این محدودیت را دور نزنید.
3. در «پروفایل‌ها»، نام، دامنهٔ بریج، پورت، نام کاربری و رمز را ثبت کنید. دامنه بدون `https://` و بدون مسیر وارد می‌شود.
4. پروفایل و حالت را انتخاب و حفاظت را روشن کنید. **تب‌های از قبل باز را دوباره بارگذاری کنید**؛ اتصال‌های قدیمی، به‌ویژه WebRTC، با تغییر پراکسی لزوماً بسته نمی‌شوند. برای اولین استفاده یک نشست تازهٔ Chrome مناسب‌تر است.
5. «بررسی مجدد» باید پاسخ بریج را نشان دهد. برای کار حساس، آزمایش زیر را روی مرورگر و شبکهٔ خودتان انجام دهید.

### بریج ویندوز: گواهی بدون تنظیم دستی

در **Tapik Bridge 0.9.6**، اگر گواهی دستی تنظیم نشده باشد، دریافت و تمدید گواهی IP به‌صورت پیش‌فرض خودکار است. آدرس **Chrome HTTPS** را از پنل بردارید؛ پورت معمولاً **8444** است. تغییر گواهی اصلی کلاینت‌های بومی لازم نیست. [جزئیات اتوماسیون، مدیریت فایروال و پیش‌شرط شبکه](../docs/automatic-windows-certificates.md).

### دو روش اتصال

- **HTTPS مستقیم:** سرور **Tapik Bridge 0.9.5+**، ورودی `http` فعال و TLS فعال، با گواهی معتبر برای دامنهٔ بریج و مورد اعتماد Chrome. گواهی خودامضای پیش‌فرض سرور کافی نیست. تنظیمات سرور `cert` و `key` را به گواهی معتبر خود بدهید. رمز Basic داخل اتصال TLS به بریج ارسال می‌شود؛ HTTPS مقصد نیز داخل CONNECT باقی می‌ماند. پورت باید مستقیماً به ورودی بریج برسد؛ عبور CONNECT از پراکسی/CDN لزوماً پشتیبانی نمی‌شود.
- **SOCKS5 محلی:** یک برنامهٔ همراه باید قبلاً تونل را برقرار کرده و SOCKS5 بدون احراز هویت روی `127.0.0.1`، `::1` یا `localhost` ارائه کند. این گزینه با هسته/کلاینت بومی Tapik کار می‌کند؛ رمز SOCKS5 در Chrome پشتیبانی نمی‌شود. برنامهٔ همراه و حفاظت خودش باید روشن بمانند.

Chrome نمی‌تواند Tor/Snowflake، WireGuard، VLESS، VMess یا پروتکل اختصاصی Tapik را مستقیماً داخل این اکستنشن اجرا کند. دسترسی به آن‌ها از طریق پراکسی محلی یک برنامهٔ همراه ممکن است، اگر آن برنامه پروتکل را پشتیبانی کند.

## Kill Switch و شروع خودکار — 0.2.0

در پنجرهٔ افزونه، در بخش **حفاظت اتصال**، **Kill Switch** و **همیشه‌روشن با شروع Chrome** را روشن کنید. گزینهٔ همیشه‌روشن همین حالا اتصال را فعال می‌کند؛ پیش از بستن مرورگر منتظر پیام آماده‌بودن حفاظت شروع Chrome بمانید. بازبودن پنجرهٔ افزونه لازم نیست.

قانون مسدودسازی پایدار Chrome روی دیسک می‌ماند؛ اجازهٔ عبور فقط برای همان نشست و پس از موفقیت بررسی بریج صادر می‌شود. Chrome اجازهٔ نشست را هنگام خروج کامل پاک می‌کند؛ در شروع بعد، درخواست‌های وب HTTP(S) و WebSocket تا تأیید بریج بسته می‌مانند. درخواست آزمایشی دقیق خود افزونه از این قفل عبور می‌کند؛ صفحهٔ وب نمی‌تواند از آن استثنا استفاده کند.

پس از تأیید بریج، حالت «منتخب» همچنان سایت‌های دیگر را مستقیم می‌فرستد؛ آن سایت‌ها جزو ترافیک تحت حفاظت نیستند. هنگام تشخیص خطای پراکسی یا شکست بررسی اتصال، قفل دوباره بسته می‌شود. مسیر مستقیم جایگزین برای مقصد انتخابی وجود ندارد، حتی اگر گزینهٔ Kill Switch خاموش باشد. بررسی دوره‌ای هر ۳۰ ثانیه و رویدادهای خطای پراکسی برای بازیابی تعریف شده‌اند.

قطع دستی حفاظت، گزینهٔ همیشه‌روشن را هم خاموش می‌کند و پیش از آن تأیید گرفته می‌شود. خاموش‌کردن صرفِ گزینهٔ شروع خودکار، اتصال جاری را قطع نمی‌کند؛ بعد از خروج کامل و اجرای بعدی Chrome، اتصال دستی از سر گرفته نمی‌شود. هنگام ارتقا از نسخهٔ قبلی، روشن‌بودن اتصال قبلی به گزینهٔ شروع خودکار منتقل می‌شود تا حفاظت قبلی از بین نرود.

این قابلیت در محدودهٔ APIهای وب Chrome است؛ ترافیک داخلی مرورگر، زمان قبل از بارگذاری لایهٔ اکستنشن، سایر برنامه‌ها و حذف/غیرفعال‌کردن افزونه تحت تضمین آن نیستند. برای تضمین در سطح تمام بسته‌های دستگاه از لحظهٔ اجرای فرایند Chrome، فایروال/کلاینت بومی هم لازم است. تب‌ها و نشست‌های WebRTC از قبل باز را بعد از اولین فعال‌سازی دوباره بارگذاری کنید.

## ایران مستقیم (اختیاری)

در تنظیمات افزونه، «ایران مستقیم» (پیش‌فرض خاموش) در حالت «همهٔ مرورگر» دامنه‌های `.ir` و سرویس‌های داخلی فهرست همراه افزونه را DIRECT می‌کند و بقیه از بریج می‌روند. PAC هیچ نامی را resolve نمی‌کند، پس تصمیم فقط بر اساس نام است (بازه‌های IP فقط برای آدرس‌های IP مستقیم). اگر بریج قطع باشد Kill Switch سایت‌های داخلی را هم می‌بندد. فهرست افزونه با هر نسخهٔ افزونه به‌روز می‌شود، نه آنلاین.

## عیب‌یابی

دکمهٔ «چرا وصل نمی‌شود؟» در پنجرهٔ افزونه بررسی می‌کند که درخواست بررسی از بریج عبور می‌کند یا نه و چقدر طول می‌کشد، و خطای پراکسی Chrome را به زبان ساده توضیح می‌دهد (پورت بسته، گواهی پورت ۸۴۴۴، نام کاربری/رمز، رد تونل، قطع وسط کار، timeout، DNS). Chrome به افزونه سوکت خام نمی‌دهد، پس DNS مسموم، DPI روی SNI، پورت‌ها، QUIC و MTU اینجا سنجیده نمی‌شوند؛ برای آن‌ها از عیب‌یابی شبکه در کلاینت ویندوز، لینوکس یا اندروید استفاده کنید.

## رفتار حفاظت و Gemini

- پس از روشن کردن، تنظیم PAC اجباری در Chrome ذخیره می‌شود؛ تعلیق service worker آن را حذف نمی‌کند. راه‌اندازی مجدد و بررسی دوره‌ای برای بازیابی وضعیت تعریف شده‌اند. اولین نصب به‌صورت خاموش است؛ روشن کردن صریح لازم است.
- برای مقصدهای انتخاب‌شده، PAC فقط بریج را برمی‌گرداند و **DIRECT fallback ندارد**؛ قطع بریج مسیر مستقیم اضافه نمی‌کند. در حالت انتخابی، سایر سایت‌ها عمداً مستقیم‌اند. در حالت کل مرورگر، همهٔ مقصدهای تابع پراکسی Chrome به بریج می‌روند. استثناهای ذاتی Chrome، از جمله برخی درخواست‌های داخلی و loopback، زیر کنترل کامل اکستنشن نیستند.
- PAC از `dnsResolve` استفاده نمی‌کند؛ نام مقصد به پراکسی ارسال می‌شود. DNS دامنهٔ خود بریج و سایت‌های مستقیم می‌تواند محلی باشد. این ویژگی ادعای کنترل تمام DNS یا تمام ترافیک دستگاه نیست.
- پیش‌بینی شبکه غیرفعال و سیاست WebRTC روی `disable_non_proxied_udp` قرار می‌گیرد. اسکریپت ابتدایی صفحات HTTP(S)، ساخت `RTCPeerConnection` را مسدود می‌کند؛ تماس، Meet و قابلیت‌های زنده ممکن است کار نکنند. این اسکریپت روی اسناد جدید اعمال می‌شود، تضمین پوشش تمام زمینه‌های مرورگر یا نشست‌های قبلی نیست.
- گروه AI عمداً شامل دامنه‌های گستردهٔ Google، حساب گوگل، API و منابع ثابت است تا ورود Gemini و منابع آن پوشش بیشتری داشته باشند. بنابراین تعدادی از سرویس‌های دیگر گوگل هم از بریج می‌روند. فهرست ثابت است و ممکن است با تغییر سرویس‌ها نیاز به اصلاح داشته باشد؛ برای پوشش بیشتر «کل مرورگر» را انتخاب کنید.
- IP نمایش‌داده‌شده مربوط به درخواست آزمایشی Cloudflare از بریج است؛ اثبات IP تک‌تک درخواست‌های Gemini نیست. دسترسی Gemini به خروجی سرور، کشور حساب و سیاست گوگل هم وابسته است.
- خاموش کردن، حذف/غیرفعال کردن اکستنشن یا گرفتن کنترل پراکسی توسط افزونه/سیاست دیگر می‌تواند حفاظت را از بین ببرد. تداخل در رابط اعلام می‌شود، ولی افزونه نمی‌تواند کنترل سیاست اجباری Chrome را پس بگیرد. Incognito در این نسخه پشتیبانی نمی‌شود.
- رمزها در `chrome.storage.local`، بدون sync و قابل دسترس فقط برای contextهای مورد اعتماد اکستنشن نگهداری می‌شوند؛ رمزگذاری مستقل روی دیسک ندارند. PAC و پاسخ رابط شامل رمز نیستند. درخواست احراز هویت فقط برای پراکسی HTTPS همان میزبان و پورت پاسخ می‌گیرد.

## آزمایش پیش از استفادهٔ حساس

با یک نشست تازه و بدون افزونهٔ پراکسی دیگر، حفاظت را روشن کنید؛ در DevTools درخواست‌های Gemini و `accounts.google.com` و زیرمنابع را همراه لاگ بریج بررسی کنید. سپس بریج را قطع کنید: درخواست تازه به مقصد انتخابی باید خطا بخورد، نه اینکه مستقیم باز شود. IP، DNS و WebRTC را روی شبکهٔ واقعی خود، همراه IPv4/IPv6 بررسی کنید. پس از restart مرورگر و تعلیق worker نیز این آزمایش را تکرار کنید. قبل از بازکردن مجدد سرویس، نشست‌های قدیمی را ببندید. **تا پایان این آزمایش‌ها ادعای «نشتی صفر»، به‌خصوص برای Gemini، نداریم.**

## توسعه و شواهد تست

Node 20+، Python و وابستگی‌های ریشهٔ مخزن:

```sh
cd chrome-extension
npm ci
npm test
npm run test:components
npm run test:browser
```

دو فرمان آخر به Chromium/Chrome نیاز دارند؛ مسیر را با `CHROMIUM` مشخص کنید. `test:components` از Chrome عادی، بریج TLS واقعی روی loopback، SOCKS5 برنامهٔ همراه و UI با Chrome API شبیه‌سازی‌شده استفاده می‌کند. گواهی آزمایشی فقط در همان مرورگر تست مورد اعتماد قرار می‌گیرد؛ اکستنشن هیچ گزینهٔ عبور از TLS ندارد.

اعتبارسنجی پیش از درخواست توقف تست: ۳۶ تست واحد سیاست/کنترلر و قفل شبکه. شواهد نسخهٔ قبلی شامل ۶۰ تست پایتون شامل چالش 407 بدون اطلاعات ورود، و تست واقعی انتقال Chrome از HTTPS و SOCKS5، نام مقصد Gemini/ورود گوگل، عدم انتقال رمز به مقصد، مسدودشدن سازندهٔ WebRTC و نمایش رابط. در تست قطع بریج، DNS مقصد محلی در دسترس نیست؛ بنابراین این تست به‌تنهایی نبود fallback مستقیم را ثابت نمی‌کند. نبود DIRECT fallback در سیاست PAC با تست واحد بررسی شده است.

**تست نصب واقعی MV3 در محیط توسعهٔ فعلی مسدود است**: Chrome با پیام «Loading of unpacked extensions is disabled by the administrator» نصب را رد می‌کند. بنابراین `test:browser` اینجا پاس نشده است. اجرای CI نصب واقعی برای نسخهٔ 0.2.0 به درخواست کاربر متوقف شد؛ صحت APIهای واقعی اکستنشن، چرخهٔ restart و پوشش نشتی در محیط واقعی هنوز نیاز به تأیید دارد. تست components جای آن را نمی‌گیرد. فقط در مرورگری که نصب اکستنشن طبق سیاست مجاز است اجرا کنید.

کد و گزارش مشکلات: https://github.com/hackahealth/TapikVPN


## Smart DNS: profile request versus verified routing

The official [Chrome proxy API](https://developer.chrome.com/docs/extensions/reference/api/proxy)
configures proxy modes and PAC/rules, not a per-site DNS provider or the native
Tapik TLS/MUX Smart DNS acknowledgement. Ordinary HTTPS proxy authentication
and a local unauthenticated SOCKS5 listener do not prove effective Smart DNS
selection. Do not infer that selection from an exit IP, a successful health
probe, an operator-entered profile label, or JSON supplied by a web page.

The profile now stores one finite DNS preference. **Bridge/companion default**
preserves the existing routes and uses whatever the operator actually configured,
but Chrome does not claim to verify normal versus Smart DNS. Changing the
Bridge's authorized default externally may affect the proxy, not this preference.
Explicit normal/Smart DNS requests are visible and can be saved for future
verified companion support; they are not currently operational. The direct
standalone option is unsupported. Attempting to connect any explicit
unverified request installs the mandatory blocked PAC, never silently uses the
Bridge default or falls back to DIRECT, even if extra Kill Switch is off.
No automatic health probe or credentials are sent for the unverified request.
Choose the default profile explicitly to restore prior proxy behavior.

### Remaining companion acceptance contract

A real implementation needs a locally installed and independently trusted
native messaging host (registered to this extension's allowed origin;
[Chrome native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)).
The companion must authenticate the configured Tapik Bridge via TLS/MUX,
request the selected on/off mode and receive the matching authenticated
Bridge ACK, including the account's current grant. The companion must bind its
local SOCKS listener to loopback and the exact live, acknowledged session;
verify listener identity and lifetime (no other process may replace it),
and close it immediately on disconnect, revocation or policy generation change.
The extension may only activate a route when its trusted control channel
confirms that binding, fixed loopback address/port, selected mode and session
freshness; re-validate and block on any mismatch or unavailable companion.
Never accept a caller-provided `verified=true`, self-asserted endpoint mode,
or unauthenticated localhost HTTP reply as evidence. Do not export native
credentials to Chrome or set OS-wide DNS. Native host enrollment, actual
verified listener, protected direct mode and Windows/Linux/Chrome runtime
acceptance are not implemented by this profile gate.

The offline contract now lives in `tapik_bridge/chrome_dns_companion_contract.py`
and `companion-contract.mjs`. It bounds native messages to 4 KiB, validates the
launcher-provided exact approved extension origin, correlates mode/port/request
ID, rejects extra fields/credentials, requires an internally supplied active
TLS/MUX session, an authenticated loopback HTTP CONNECT listener, exact
Bridge ACK, and a lease of at most 30 seconds. Responses default to unavailable;
even a matching fixture response is candidate-only and inactive. Existing
unauthenticated SOCKS5 is deliberately not accepted for the verified contract.
No native host executable, registry/manifest install, new extension permission,
credential exchange or actual connection has been wired yet. The explicit
profile gate remains blocked until those protections are demonstrated.

### Read-only Bridge routes, remaining data and days (Linux companion preview)

In the popup, **مسیرهای مجاز و اعتبار حساب → بررسی حساب** reads an account
snapshot. It never selects an upstream or changes DNS. A Chrome HTTPS proxy
connection alone does not supply authenticated Tapik account metadata, so that
profile deliberately shows *unavailable*, not zero usage or unlimited service.
Direct Shekan and route selection in Chrome are not delivered by this feature.

For a local, administrator-managed Linux pilot:

1. Use a Bridge with the v1 authenticated route catalog and a certificate whose
   hostname is verified by the companion's trusted CA. Start the normal client
   with, for example, `python -m tapik_bridge.client --server bridge.example
   --domain bridge.example --user NAME --listen-host 127.0.0.1 --listen-port
   10808 --chrome-account-status` (one command; password via existing prompt).
   It keeps the usual SOCKS transport. The status channel does not listen on an
   IP/HTTP port and does nothing until asked. Omit the flag to disable it.
2. In a private, operator-controlled installation, register a Chrome native
   messaging host named `ir.tapik.bridge_account`, type `stdio`. Its manifest
   `path` must be the absolute path to an owner-controlled executable launcher.
   Its only `allowed_origins` entry must be
   `chrome-extension://YOUR_ACTUAL_EXTENSION_ID/`. The launcher sets
   `TAPIK_CHROME_EXTENSION_ID` to that same installed 32-letter ID, changes to
   the trusted installed project directory, and execs its Python interpreter
   with `-m tapik_bridge.chrome_account_status "$@"`. The executable, Python
   environment, project directory and manifest must not be writable by others.
   Nothing here installs the host, changes browser settings, or grants permission.
3. Connect Chrome with a **local SOCKS5** profile targeting `127.0.0.1:10808`.
   Click the account button and grant the optional native messaging permission.
   Only the local port and a fresh request ID leave the extension. No passwords,
   provider addresses, account usernames, profile paths or routing commands
   are sent to Chrome. A dedicated same-UID Linux socket binds this lookup
   to the running companion's actual local listener. Other processes running
   as the same OS user are trusted; use separate OS accounts on shared hosts.
4. Results are snapshots, not a live meter. The companion caches at most five
   seconds and the popup clears the result after twenty seconds from observation.
   An old Bridge, disconnected MUX, missing host or denied permission yields
   *unavailable*. Only an explicit null from the server means unlimited/no expiry.
   This preview has no Windows/macOS registration or route-setting capability.

### Local Linux companion: choose Bridge exits per service (development)

This is distinct from the read-only account button above. With the same
operator-registered native host, replace `--chrome-account-status` with
`--chrome-service-policy edit`. In the selected local SOCKS5 profile (Chrome does not have to pass its web health check) open
**خروجی هر سرویس در بریج → انتخاب مسیرهای مجاز حساب**. Each row is a group
published by that authenticated Bridge, not a local address list. Select the
granted exit for each group and the default for other destinations. A fresh
draft starts with **block** everywhere. Saving requires an explicit confirmation.
This does **not** change the current connection.

Stop the companion intentionally, then rerun the same command with
`--chrome-service-policy apply` instead of `edit`, using the same Linux user,
Bridge identity, account and local SOCKS port. It will only open the local
listener with the freshly authorized policy and an exact MUX acknowledgement;
missing, changed or revoked selections never fall back to the default route.
Edits can be staged again in apply mode. To keep strict behavior on subsequent
restarts keep using `apply`. The stage file is private to the OS user in
`XDG_RUNTIME_DIR`; logout/reboot can clear it. If it is gone, re-enter edit
mode deliberately to make a new draft. The initial edit session negotiates an explicit block-all policy before binding the listener; it cannot silently use any exit. A running apply session retains its previously acknowledged policy while staging a replacement.

The policy covers **all** users of this same local SOCKS listener, not only
Chrome. In the extension's selected-sites mode, sites not sent to this
listener are outside the policy. Only Bridge-supported named TCP destinations
are supported in policy mode. No standalone Chrome HTTPS/Windows/macOS
companion steering, direct Shekan, automatic traffic switch, or OS DNS change
is implied. Same-UID processes share trust; do not use a shared OS login.


### License and attribution

This extension includes the original [MIT License](LICENSE), [third-party notices](THIRD_PARTY.md) and [redistribution guidance](DISTRIBUTION_ATTRIBUTION.md). Retain them when distributing or rebranding the extension.


### Reading the actual route on Chrome / choosing Bridge Smart DNS

The popup separates **browser transport** (HTTPS proxy or local no-auth SOCKS)
from **Bridge egress**. A successful browser web probe only proves the selected
proxy answered; it is not proof of a selected Smart DNS provider, native
companion identity or individual upstream. The authenticated Linux companion
account inspection is a separate, short-lived snapshot.

For each managed service group, choose only options actually advertised by the
registered Linux companion. `smartdns` is scoped Bridge Smart DNS, potentially
Shecan if the manager configured it; the provider's identity and real health
are not attested by this route ID. Block all starts or resets the draft safely,
without sending a request. Save is explicitly confirmed and stages the policy
for the next companion connection; it does not change the current listener or
activate it. Restart the operator-owned companion using the same account/port
and documented `--chrome-service-policy apply` workflow. The Chrome profile
must use its companion/default DNS preference for that connection.

The popup can explicitly save the current profile's DNS request after consent,
without altering the stored credentials or other profile settings. Requests
for on/off/direct DNS still lack Chrome's own verified acknowledgement and
therefore **remain fail-closed**, including after restart; nothing automatically
switches to an inherited route. Changing to companion/default is a separate
explicit decision, not confirmation that Smart DNS is active.

Chrome cannot launch Tor/Aether/PattN, use arbitrary external runtime
credentials, or perform direct native DNS changes. Chrome's SOCKS proxy still
requires a trusted loopback listener without SOCKS username/password; the
independent authenticated application proxy is not supported directly by
Chrome. No new extension permission or native messaging action is added.
