<div dir="rtl" align="right">

<div align="center">

# ⚡ آذرخش (Azarakhsh)

**کلاینت اندروید چندپروتکله برای عبور از محدودیت‌های شبکه و شرایط قطعی اینترنت، با هسته‌ی بومی Go (`azarakhsh-core`)**

[![Release](https://img.shields.io/badge/version-1.0.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/Android-7.0%2B%20(API%2024%2B)-3DDC84.svg?style=flat-square&logo=android&logoColor=white)](app/build.gradle.kts)
[![Go Core](https://img.shields.io/badge/Go-1.25%2B-00ADD8.svg?style=flat-square&logo=go&logoColor=white)](azarakhsh-core/go.mod)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square)](LICENSE)

[English](README.md) | **فارسی**

</div>

---

## معرفی

**آذرخش (Azarakhsh)** یک اپلیکیشن متن‌باز VPN و پروکسی محلی SOCKS5 برای اندروید است که با **Kotlin / Jetpack Compose** و هسته‌ی بومی **Go (`libazarakhsh.so`)** ساخته شده است. این برنامه هم برای استفاده‌ی روزمره و پرسرعت و هم برای شرایط **قطعی کامل اینترنت بین‌الملل** طراحی شده است و از پروتکل‌های **VLESS (Xray-core)**، **WireGuard با مبهم‌سازی ضد DPI**، **ورکر کلودفلر (WS + TGX)**، **تونل DNS (`dnstt` / ARQ)** و **رله‌ی بدون سرور Google Apps Script (GAS)** پشتیبانی می‌کند.

## پروتکل‌ها و ترنسپورت‌های پشتیبانی‌شده

| پروتکل / حالت | ترنسپورت و امنیت | قابلیت‌های کلیدی |
| :--- | :--- | :--- |
| **VLESS** (`xray-core`) | `TCP`, `WS`, `HTTPUpgrade`, `gRPC`, `XHTTP` · `TLS`, `REALITY`, `xtls-rprx-vision` | سوییچ خودکار `leastPing`، `Mux`، `FakeDNS`، فرگمنت `finalmask`، جایگزینی با IP تمیز |
| **رله‌ی GAS** (`gas`) | HTTPS از طریق Google Apps Script (`/exec`) | بدون نیاز به سرور خارجی، پخش بار چندنودی، مدیریت سهمیه (cooldown)، کش ایستا، پل تلگرام |
| **WireGuard** (`wg` / `wg-shim`) | UDP همراه با رمزنگاری فریم AES-256-GCM | چرخش کلید ۶ ساعته (PBKDF2)، پدینگ تصادفی و پکت junk برای عبور از DPI، تنظیم خودکار MTU |
| **کلودفلر TGX** (`tgx` / `cf-ws`) | تونل WebSocket و API نشست TCP مستقیم (`/__tgx/`) | ورکر یکپارچه (`tgx/worker-unified.js`)، عبور مستقیم ترافیک obfuscated2 تلگرام |
| **تونل DNS** (`dnstunnel` / `dnstt`) | موتور داخلی ARQ DNS + هسته‌ی تعبیه‌شده‌ی `dnstt-client` | استخر چندرزولوری با امتیازدهی هوشمند، کدک‌های Base32/Base36/RawBase64، سنجش MTU |

## امکانات اصلی

- **اسکنر IP تمیز (گوگل و کلودفلر)**: سنجش جداگانه‌ی زمان اتصال TCP و تأخیر واقعی روی کانکشن باز، جست‌وجوی رنج‌های همسایه و تست مجدد IPهای سالم قبلی.
- **مسیریابی هوشمند (Smart Router)**: جداسازی خودکار سایت‌های ایرانی (اتصال مستقیم) از ترافیک بین‌الملل با ساختار Suffix Trie، پشتیبانی از DoH و FakeIP.
- **پایداری تلگرام در شرایط سخت**: پروکسی SOCKS5 محلی (`127.0.0.1:10808`) با پل تطبیقی MTProto به HTTP روی GAS و تونل مستقیم obfuscated2 روی کلودفلر TGX.
- **مرورگر داخلی (In-App Browser)**: مجهز به پل اختصاصی `AzBridge` برای اجرای تلگرام وب و ورود به حساب گوگل از طریق تونل.
- **مدیریت و تست دسته‌جمعی کانفیگ‌ها**: پشتیبانی از لینک‌های `azarakhsh://`، `azarakhshbundle://` و `vless://` با تست همزمان تأخیر واقعی (`vless-ping`) و حذف خودکار کانفیگ‌های خراب.
- **گزارش‌گیری و محافظ حرارتی (Thermal Guard)**: نمایش زنده‌ی پایداری و پینگ، کنترل دمای دستگاه و خروجی لاگ تشخیصی بدون اطلاعات حساس.

## معماری سیستم

<div dir="ltr" align="left">

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                         Android App (Kotlin / Compose)                  │
│   Dashboard · Servers · Scripts Guide · In-App Browser · Reports · Logs │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ VpnService (TUN) / Local SOCKS5
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     azarakhsh-core (Go -> libazarakhsh.so)              │
│  ┌───────────┐  ┌──────────┐  ┌──────────┐  ┌───────────┐  ┌─────────┐  │
│  │   VLESS   │  │   GAS    │  │WireGuard │  │  CF-TGX   │  │   DNS   │  │
│  │ Xray-core │  │  Relay   │  │  + Obfs  │  │  Worker   │  │ Tunnel  │  │
│  └─────┬─────┘  └────┬─────┘  └────┬─────┘  └─────┬─────┘  └────┬────┘  │
│        └─────────────┴─────────────┴──────────────┴─────────────┘       │
│              Smart Router (Suffix Trie · DoH · FakeIP) · Scanner        │
└─────────────────────────────────────────────────────────────────────────┘
```

</div>

## راهنمای راه‌اندازی سریع

### ۱. اتصال با VLESS (Xray-core)
1. در بخش **سرورها (Servers)** لینک(های) `vless://` خود را وارد کنید (نمونه قالب‌ها در [`docs/examples/vless-configs.txt`](docs/examples/vless-configs.txt) موجود است).
2. *(اختیاری)* اگر از کانفیگ‌های مبتنی بر CDN کلودفلر استفاده می‌کنید، در بخش اسکنر یک IP تمیز انتخاب و اعمال کنید.
3. در داشبورد دکمه‌ی اتصال را بزنید.

### ۲. رله‌ی Google Apps Script *(حالت اضطراری بدون سرور)*
1. در بخش **راهنمای اسکریپت** داخل اپ، کد تولیدشده را کپی کرده و در [Google Apps Script](https://script.google.com/) به‌صورت **Web App** منتشر کنید (`Execute as: Me` و `Who has access: Anyone`).
2. لینک `/exec` هر اکانت گوگل را در بخش سرورها اضافه کنید (برای هر اکانت گوگل یک نود کافی است).
3. اسکن IP تمیز گوگل را اجرا کرده، بهترین IP را اعمال کنید، VPN را روشن کنید و در صورت نیاز گواهی CA محلی را برای HTTPS نصب کنید.
4. برای تلگرام در این حالت، گزینه‌ی **پل HTTP به MTProto تلگرام** را روشن کرده و پروکسی SOCKS5 تلگرام را روی `127.0.0.1:10808` تنظیم کنید.

> **نکته درباره محدودیت‌های GAS:** هر درخواست یک اجرای کامل Apps Script است (تأخیر معمول پیام تلگرام بین ۱.۸ تا ۵ ثانیه). ترافیک UDP (تماس صوتی/تصویری)، TCP خام، WebSocket و gRPC روی GAS پشتیبانی نمی‌شود و هر اکانت گوگل سهمیه‌ی روزانه‌ی `UrlFetch` دارد.

### ۳. ورکر کلودفلر (WS + TGX)
1. فایل [`tgx/worker-unified.js`](tgx/worker-unified.js) را روی Cloudflare Workers دیپلوی کنید و یک مقدار امن برای `APP_SECRET` بگذارید.
2. آدرس ورکر و کلید را در بخش سرورها وارد کنید (در صورت نیاز همراه با IP تمیز کلودفلر).

### ۴. مبهم‌سازی WireGuard (`wg-shim`)
برای عبور از فیلترینگ DPI روی WireGuard، روی سرور باینری `azarakhsh-core` را در حالت `wg-shim` کنار سرور WireGuard اجرا کنید:

<div dir="ltr" align="left">

```bash
# روی سرور (WireGuard روی 127.0.0.1:51820)
AZX_OBFS_KEY="your-long-random-secret-key" \
  ./azarakhsh -mode wg-shim -shim-listen :443 -shim-upstream 127.0.0.1:51820
```

</div>

سپس در کانفیگ کلاینت زیر `[Peer]` کلید و پورت شیم را قرار دهید:

<div dir="ltr" align="left">

```ini
[Peer]
Endpoint = SERVER_IP:443
ObfsKey = your-long-random-secret-key
```

</div>

- کلید باید حداقل ۱۶ کاراکتر تصادفی و بدون فاصله، `#` یا `;` باشد (مثلاً خروجی `openssl rand -base64 24`).
- کلید رمز هر ۶ ساعت با PBKDF2 می‌چرخد؛ ساعت سرور و گوشی نباید بیشتر از ۶ ساعت اختلاف داشته باشد.

## ساختار پروژه

<div dir="ltr" align="left">

```text
.
├── app/                        # اپلیکیشن اندروید (Kotlin, Jetpack Compose, Material 3)
│   ├── src/main/java/          # صفحات رابط کاربری، VpnService، MITM CA و لایه شبکه
│   └── src/test/               # تست‌های واحد اندروید
├── azarakhsh-core/             # هسته‌ی بومی Go (libazarakhsh.so)
│   ├── carrier/                # دایلر فرگمنت و SplitHTTP
│   ├── dnstunnel/              # موتور تونل DNS (ARQ)، کدک‌ها و بالانسر رزولورها
│   ├── gas/                    # رله‌ی چندنودی GAS، بچینگ، hedging و پل تلگرام
│   ├── router/                 # مسیریاب هوشمند، DoH و FakeIP
│   ├── scanner/                # اسکنر IP تمیز
│   ├── socks/                  # سرورهای SOCKS5 محلی
│   ├── tgx/                    # کلاینت تونل TGX مستقیم به ورکر
│   ├── vless/                  # اجرای Xray-core، پارسر لینک و فرگمنت
│   └── wg/                     # اجرای WireGuard و شیم مبهم‌سازی فریم
├── tgx/                        # ورکر یکپارچه کلودفلر (worker-unified.js)
├── docs/                       # یادداشت‌های فنی و فایل‌های نمونه
└── .github/workflows/          # پایپ‌لاین بیلد و تست خودکار گیتهاب (build.yml)
```

</div>

## ساخت از سورس (Build from Source)

### پیش‌نیازها
- **Android Studio** (با `compileSdk 36`، `minSdk 24` و JDK 17+)
- **Go 1.25+** (برای کامپایل `libazarakhsh.so` برای معماری `arm64-v8a`)

### مراحل ساخت

<div dir="ltr" align="left">

```bash
# ۱. تست و کامپایل هسته Go
cd azarakhsh-core
go test ./... -count=1
mkdir -p ../app/src/main/jniLibs/arm64-v8a
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -trimpath \
  -o ../app/src/main/jniLibs/arm64-v8a/libazarakhsh.so .

# ۲. ساخت APK اندروید
cd ..
./gradlew assembleDebug
```

</div>

ورک‌فلو [`.github/workflows/build.yml`](.github/workflows/build.yml) به‌صورت خودکار تست‌های Go، ساخت `libazarakhsh.so`، تست‌های اندروید و تولید APK نهایی را روی گیتهاب اکشنز انجام می‌دهد.

## مشارکت و امنیت

- برای مشارکت در توسعه، راهنمای [CONTRIBUTING.md](CONTRIBUTING.md) را مطالعه کنید.
- برای گزارش آسیب‌پذیری‌های امنیتی، فایل [SECURITY.md](SECURITY.md) را ببینید.
- تاریخچه‌ی تغییرات در [CHANGELOG.md](CHANGELOG.md) ثبت شده است.

## سلب مسئولیت

این نرم‌افزار صرفاً با هدف حفظ حریم خصوصی، پژوهش و دسترسی آزاد به اطلاعات در چارچوب قوانین مربوطه ارائه شده است. مسئولیت نحوه‌ی استفاده از برنامه بر عهده‌ی کاربر است.

## لایسنس

این پروژه تحت مجوز **[GNU General Public License v3.0 (GPLv3)](LICENSE)** منتشر شده است.

</div>
