# رابط گرافیکی اختیاری TapikVPN برای لینوکس

نسخهٔ توسعه؛ رابط گرافیکی Tk در کنار CLI و سرویس موجود، بدون تغییر رفتار
Kill Switch، DNS، TUN یا نصب خودکار سرویس. این بسته GUI جایگزین سرویس root
نیست و رمز sudo یا polkit را نمی‌گیرد.

- پیش‌نیاز اختیاری رابط: Python به همراه Tk (در Debian/Ubuntu معمولاً
  `python3-tk`). CLI بدون Tk همچنان کار می‌کند.
- پس از نصب از سورسی که فایل‌های این رابط را دارد، `tapik-linux-gui`
  یا میان‌بر Tapik VPN (Linux) را با کاربر عادی اجرا کنید. در پوشهٔ سورس
  نیز `python3 tapik_linux_gui.py` قابل استفاده است.
- GUI هنگام اجرا هیچ اتصال، فرمان مدیریتی یا دانلودی آغاز نمی‌کند و
  سرویس را فعال (enable) نمی‌کند. وضعیت ابتدا «بررسی نشده» است.

## پروفایل‌ها و مجوز

پیش‌فرض ویرایش، فایل خصوصی کاربر
`~/.config/tapikvpn/profile.json` است. تا زدن Save چیزی نوشته نمی‌شود.
می‌توانید پروفایل موجود را باز کنید. فایل باید معمولی، متعلق به کاربر،
با مجوز دقیق 0600 و بدون لینک نمادین باشد. ذخیرهٔ اتمیک، اعتبارسنجی و
کنترل تغییر همزمان قبل از ذخیره به‌کار می‌رود. رمز در فیلد ماسک‌شده و
فایل خصوصی باقی می‌ماند؛ در فرمان، گزارش یا خطای GUI چاپ نمی‌شود.

سرویس نصب‌شده به‌طور معمول تنظیمات /etc/tapikvpn/profile.json را می‌خواند.
فایل فعلی GUI به سرویس کپی یا تزریق نمی‌شود. اگر سرویس تنظیمات کاربر
را لازم دارد، مدیر باید به‌طور مستقل فایل سرویس را ویرایش کند
(مثلاً `sudoedit /etc/tapikvpn/profile.json`). اجرای GUI با root توصیه
نمی‌شود. GUI نمی‌تواند مجوز root یا سیاست systemd/polkit را ایجاد کند.

## استفاده

- **Dry-run:** فقط پس از تأیید کاربر برای فایل ذخیره‌شده اجرا می‌شود؛
  نام بریج ممکن است resolve شود، ولی اتصال احراز هویت، TUN، DNS یا
  قوانین فایروال اعمال نمی‌شوند. خروجی خام پردازش (که ممکن است
  اطلاعات خصوصی داشته باشد) در GUI منتشر نمی‌شود.
- **Refresh status:** وضعیت واقعی CLI و سرویس را جدا بررسی می‌کند.
  عدم دسترسی یعنی «نامشخص»، نه «قطع» یا «بدون قفل».
- **Start/Stop service:** فقط با تأیید صریح، از دستور ثابت
  `systemctl --no-ask-password start|stop tapik-linux.service` استفاده
  می‌شود. GUI هیچ shell، sudo، pkexec یا دستور دلخواه اجرا نمی‌کند.
  در صورت رد مجوز، مدیر یا سیاست سرویس باید آن را حل کند؛ GUI دور
  نمی‌زند. پذیرفته‌شدن دستور معادل اتصال موفق نیست؛ وضعیت را دوباره
  بررسی کنید.
- **Recover lock / disconnect:** آزادکردن قفل و بازیابی شبکه اقدامی
  مستقل است. فقط با تأیید صریح و وقتی فرایند GUI از قبل دسترسی root
  دارد دستور موجود `tapik-linux disconnect` اجرا می‌شود. کاربر عادی
  از طریق ترمینال خودش مجوز مدیریت را اعمال می‌کند.

## Smart DNS

گزینهٔ پروفایل `inherit` (پیش‌فرض بریج)، `on` (DNS هوشمند بریج با
مجوز)، `off` (DNS معمولی بریج با مجوز) همان رفتار CLI را حفظ می‌کند.
مثلاً شکن از طریق بریج فقط هنگامی ممکن است که ارائه‌دهندهٔ مجاز و
حق انتخاب حساب در بریج تنظیم شده باشند. انتخاب on/off به TLS/MUX و
تأیید بریج قبل از تغییر شبکه نیاز دارد. حالت‌های services/full و DNS
مستقیم ترافیک bypass همان قواعد CLI را دارند.

شکن مستقیم بدون بریج/حالت مستقل Smart DNS در لینوکس هنوز در این
GUI فعال نشده و نمی‌توان آن را VPN کامل یا عدم نشت نامید.

## وضعیت آزمون

`python -m unittest discover -s tests -p test_linux_gui.py`

ذخیره و خواندن امن پروفایل، عدم بازنویسی در ورودی نامعتبر یا فایل تغییرکرده،
رد symlink/مجوز ناامن، حفظ کلیدهای CLI، انتخاب Smart DNS، فرمان‌های
ثابت با تأیید، عدم sudo/رمز و وضعیت نامشخص آزمون شده‌اند. GUI import و
رفتار بدون display بررسی شده‌اند؛ آزمون بصری Tk، مجوز واقعی systemd،
TUN و ارائه‌دهنده واقعی همچنان لازم‌اند. این شاخه شماره نسخه/بسته منتشرشده
را تغییر نمی‌دهد.

### اجرای smoke با نمایشگر واقعی در CI

در runner استاندارد Ubuntu دارای `python3-tk` و `xvfb`:

```sh
TAPIK_REQUIRE_GUI_SMOKE=1 xvfb-run -a python3 -m unittest discover -s tests -p test_linux_gui_display.py
```

آزمون به‌صورت واقعی widgetهای Tk را ایجاد و پروفایل آزمایشی خصوصی را باز
می‌کند؛ انتخاب Smart DNS، ذخیره، نمایش وضعیت و لغو اجرای دستور مدیریتی
را از طریق دکمه‌های واقعی بررسی می‌کند. تمام فرمان‌های سرویس و شبکه mock
هستند؛ هیچ DNS، firewall یا سرویس واقعی تغییر نمی‌کند. متغیر
`TAPIK_REQUIRE_GUI_SMOKE=1` باعث می‌شود در صورت نبود نمایشگر، آزمون fail
شود و به‌اشتباه به‌عنوان PASS گزارش نشود.

### Account routes (preview)

Save your private profile, then use **Refresh account routes**. The desktop uses an
authenticated TLS PING, not a tunnel, to display this account's available choices,
remaining traffic and days. An absent catalog on an older Bridge does not invent
grants or change your saved selection. For a self-signed Bridge, a previously verified,
readable service pin is required; otherwise configure its trusted certificate domain.
The desktop never asks for sudo to read the profile or replace a certificate.

A named route (including **OpenVPN via SOCKS5**, where configured on the Bridge) is
a TCP-only application proxy. Select it, **Save**, then **Start saved app proxy** and
configure the application for SOCKS5 at 127.0.0.1 on the port shown. Non-Tor named
routes accept numeric TCP destinations; negotiated Tor domain support is limited to
HTTP(S) ports. UDP and system-wide DNS are not provided by these routes; use neither a
whole-device promise nor unapproved automatic fallback. Stop it with **Stop app proxy**.
The installed TUN service is separate and will not start a named proxy. Saving changes
never switches an active session. In the CLI: `tapik-linux --profile FILE account`,
then `tapik-linux --profile FILE proxy --egress-route ID`.

### Per-service routes (development preview)

After saving the Bridge account, **Refresh account routes**, then **Per-service routes…**.
The dialog shows only service groups and route IDs advertised for your authenticated
account (including custom groups configured by the Bridge administrator). Choose a
route or explicit **block** for each group and for all other destinations, then
**Save policy**. This replaces the single route in the private profile; selecting
and saving an authorized single route later replaces the policy. No active session
is switched. Start the saved app proxy and configure the application for SOCKS5
with remote hostname resolution so the Bridge can identify the domain.

CLI (see `tapik-linux --profile FILE account` for your own IDs):
`tapik-linux --profile FILE proxy --service-default block --service-group ai=smartdns --service-group telegram=office`.
The CLI choices apply to that session only. This mode uses one acknowledged TLS/MUX
session. It is TCP-only and does not modify TUN, DNS, firewall or whole-system
routing. IP-only requests cannot identify a named domain; they are subject to the
Bridge's conservative policy. Unavailable, ungranted or revoked choices are not
silently replaced with another route. Older Bridges do not advertise this feature;
their existing single-route modes remain intact.


## Independent local SOCKS runtime (application-only)

Use **Independent local SOCKS runtime…** on the Linux desktop. This is separate
from the saved Bridge profile and the installed system service.

1. Independently start a trusted runtime with standard no-auth SOCKS5 on
   literal `127.0.0.1`; the GUI does not start or install the runtime.
2. Enter its actual local port, select **Start local runtime app proxy**, and
   approve the one-session trust warning. Only local SOCKS method agreement
   is probed, not an external destination or particular provider.
3. Use the generated loopback SOCKS5 address and temporary credentials in the
   intended application. The password is hidden by default; reveal only on
   a private screen. These credentials are not saved in the Bridge profile
   or printed in GUI activity logs.
4. Stop the local app proxy or close its dialog to close its owned
   connections. Exiting the Linux GUI also closes this independent session.

This mode is TCP application SOCKS only. It does not claim whole-device VPN
coverage, UDP/QUIC, provider reachability or private resolved-address
enforcement by the operator's runtime. The runtime controls destination DNS
and application traffic; trust it accordingly. Existing host routing,
including any separately running system VPN, is not changed, and no direct
fallback occurs. See [local-runtime-app-proxy.md](local-runtime-app-proxy.md).
