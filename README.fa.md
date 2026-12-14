<div dir="rtl">

# آپادانا

[English](README.md) · [Русский](README.ru.md) · [نسخهٔ v1.0.0](https://github.com/Karrari-Dev/apadana/releases/tag/v1.0.0)

آپادانا یک پنل متن‌باز و خودمیزبان برای مدیریت کاربران و نودهای VPN است. از یک پنل می‌تونی دسترسی کاربران، نشست‌های فعال، مصرف ترافیک و سهمیه‌ها رو مدیریت کنی و دسترسی محدود به ریسلرها بدی.

- **پروتکل‌ها:** OpenVPN، WireGuard، AnyConnect سازگار با ocserv و L2TP/IPsec
- **نودها:** نود محلی و ریموت، با نصب از طریق SSH یا ثبت دستی
- **کاربران:** لینک اشتراک، سهمیه، محدودیت اتصال و گزارش نشست و ترافیک
- **سیستم‌عامل:** Ubuntu 22.04 یا 24.04، یا Debian 12 یا 13، روی amd64 و arm64

![صفحهٔ ورود پنل آپادانا](docs/apadana-sign-in.webp)

## نصب

روی سرور لینوکسی با systemd، دسترسی root یا sudo و `/dev/net/tun`، اسکریپت همین نسخه رو بگیر و پس از بررسی اجرا کن:

</div>

```bash
curl -fsSLo install-apadana.sh https://raw.githubusercontent.com/Karrari-Dev/apadana/v1.0.0/install.sh
sudo bash install-apadana.sh
```

<div dir="rtl">

لینک راه‌اندازی یک‌بارمصرف رو از خروجی نصاب باز کن. پورت پیش‌فرض پنل **8443**، پورت اشتراک **2099** و پورت ارتباط نود به پنل **TCP 8000** است. راه‌اندازی اولیه با HTTP را فقط در شبکهٔ مورداعتماد انجام بده و پیش از دسترسی عمومی، HTTPS را از تنظیمات پنل فعال کن.

برای اضافه‌کردن نود، در بخش **Nodes** نصب از طریق SSH یا ثبت دستی با توکن یک‌بارمصرف را انتخاب کن. جزئیات فایروال، TLS، بیلد و CLI در [راهنمای نصب](docs/installation.md) آمده.

## فایل‌ها و پشتیبانی

از [صفحهٔ انتشار](https://github.com/Karrari-Dev/apadana/releases/tag/v1.0.0) بستهٔ مناسب amd64 یا arm64 و فایل `SHA256SUMS` را بگیر. توی [گزارش باگ](https://github.com/Karrari-Dev/apadana/issues) نسخه، سیستم‌عامل و مراحل بازتولید را بنویس، ولی رمز، توکن، کلید خصوصی یا IP واقعی نفرست.

## انجمن و پشتیبانی

- [کانال رسمی آپادانا](https://t.me/panel_Apadana) — خبر نسخه‌ها و آموزش‌ها
- [گروه پشتیبانی آپادانا](https://t.me/ApadanaGap) — پرسش و پاسخ

مجوز پروژه [AGPL-3.0-only](LICENSE) است. [اطلاعیه‌های اجزای جانبی](THIRD-PARTY-NOTICES) را هم ببین.

</div>
