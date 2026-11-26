# LaptopGuard 🛡️

[![CI](https://github.com/amiraghasi746-commits/laptop-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/amiraghasi746-commits/laptop-guard/actions/workflows/ci.yml)

ربات تلگرامی برای پایش لپ‌تاپ شخصی (ویندوز، با پشتیبانی لینوکس) — با اولویت **امنیت**:
فقط long-polling (بدون هیچ پورت باز یا وب‌هوک)، اسرار در OS Keyring، دو عاملی رمز + TOTP
برای دوربین، لاگ audit با زنجیره هش ضد دستکاری، و صف آفلاین برای قطعی اینترنت.

> زبان کد و کامنت‌ها انگلیسی است؛ مستندات فارسی.

## فهرست

- [قابلیت‌ها](#قابلیتها)
- [معماری](#معماری)
- [اتصال ربات به تلگرام](#اتصال-ربات-به-تلگرام)
- [راه‌اندازی گام‌به‌گام (ویندوز)](#راهاندازی-گامبهگام-ویندوز)
- [اجرا خودکار در بوت](#اجرا-خودکار-در-بوت)
- [دستورهای ربات](#دستورهای-ربات)
- [ابزار محلی (CLI)](#ابزار-محلی-cli)
- [آزمون‌ها](#آزمونها)
- [عیب‌یابی](#عیبیابی)
- [لینوکس](#لینوکس)
- [ریسک‌های امنیتی باقیمانده](#ریسکهای-امنیتی-باقیمانده)
- [ساختار پروژه](#ساختار-پروژه)
- [لایسنس](#لایسنس)

## قابلیت‌ها

| | توضیح |
|---|---|
| 🟢 بوت/ریزوم/شات‌داون/ری‌استارت | تشخیص روشن شدن، بیداری از خواب، خاموش/ری‌استارت (حتی ناسالم) |
| 🪟 باز/بسته شدن برنامه‌ها | با psutil + شمارش پنجره‌های واقعاً نمایان ویندوز (بدون نویز) |
| 📄 فایل‌ها فقط در پوشه‌های تعیین‌شده | باز/تغییر/حذف/جابه‌جایی با watchdog و debounce؛ **فقط نام فایل و مسیر ماسک‌شده** |
| 🔒 `/lock` | بستن فوری همه دستورهای حساس؛ باز شدن فقط با CLI روی لپ‌تاپ |
| 📷 `/image` | عکس وبکم با جریان امن: رمز → حذف پیام → TOTP → عکس → حذف امن فایل |
| 🔔 اعلان محلی | وقتی دوربین استفاده می‌شود، توست ویندوزی نمایش داده می‌شود |
| 📨 صف آفلاین | قطعی اینترنت هیچ رویدادی را از دست نمی‌دهد (SQLite + WAL) |
| 🫀 heartbeat + watchdog فرآیند بیرونی | اگر ربات بمیرد یا کانفیگ دستکاری شود، هشدار می‌رسد |
| 🧾 audit ضد دستکاری | زنجیره HMAC-SHA256 با کلید در keyring؛ `verify-audit` |

## معماری

```mermaid
flowchart LR
    subgraph Laptop["Laptop (Windows / Linux)"]
        M[Monitors<br/>system · apps · files] -->|events| Q[(Offline queue<br/>SQLite WAL)]
        A[Audit hash-chain] <--> B
        K[(OS Keyring<br/>token · argon2id · TOTP)] --> B[Bot core<br/>long-poll dispatcher]
        C[Camera + secure delete] --> B
        H[Heartbeat writer] --> S[(state.json)]
        W[Watchdog task<br/>every 5 min] --> S
    end
    Q -->|sender thread| T
    B <-->|HTTPS long-poll only| T[Telegram API]
    W -->|alerts| T
```

## اتصال ربات به تلگرام

سه چیز لازم است و هیچ‌کدام داخل کد/کانفیگ ذخیره نمی‌شود:

1. **توکن ربات** — در تلگرام به [@BotFather](https://t.me/BotFather) پیام بده:
   `/newbot` → یک نام و یک username انتخاب کن (باید با `bot` تمام شود) → توکن به شکل
   `123456789:AA...` به تو داده می‌شود. توکن را به کسی نشان نده.
2. **شناسه عددی خودت** — به [@userinfobot](https://t.me/userinfobot) پیام بده؛ عدد `Id` را
   یادداشت کن. چون ربات فقط با چت خصوصی تو کار می‌کند، `chat_id` همان مقدار است.
3. **TOTP** — اسکریپت setup خودش یک seed می‌سازد و QR نمایش می‌دهد؛ آن را با
   Google Authenticator / Aegis / Microsoft Authenticator اسکن کن.

سپس در `config/config.toml` این دو عدد را بگذار:

```toml
[telegram]
allowed_user_id = 123456789
allowed_chat_id = 123456789
```

## راه‌اندازی گام‌به‌گام (ویندوز)

پیش‌نیاز: Python 3.11+ (توسعه و تست روی 3.14 انجام شده) و ویندوز 10/11.

```bat
git clone https://github.com/<you>/laptop-guard.git
cd laptop-guard
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

1. **کانفیگ:** `python -m guard.cli init` سپس `config\config.toml` را باز کن و
   `allowed_user_id`/`allowed_chat_id` و پوشه‌های `[[folders]]` را تنظیم کن.
2. **اسرار:** `python scripts\setup_secrets.py` — توکن (ورودی مخفی)، رمز (حداقل ۱۲ کاراکتر)،
   و QR توتپ. بعد از اسکن، یک کد ۶ رقمی را وارد کن تا seed تأیید شود. همه‌چیز در
   **Windows Credential Manager** می‌رود؛ هیچ چیزی روی دیسک نوشته نمی‌شود.
3. **آیکن اعلان (اختیاری):** `python scripts\make_icon.py` (فایل از قبل در ریپو هست).
4. **آزمون:** `python -m guard.cli run` و در تلگرام `/status` و بعد `/image`.
5. **سرویس خودکار:** `python scripts\install_service.py` (بخش بعدی).
6. حذف کامل: `python scripts\uninstall_service.py`.

## اجرا خودکار در بوت

`install_service.py` دو تسک Task Scheduler با Run Level **Limited** (بدون admin) می‌سازد:

| تسک | تریگر | کار |
|---|---|---|
| `LaptopGuard` | At logon (یا AtStartup با S4U اگر Administrator اجرا کنی) | اجرای دائمی ربات با `pythonw` |
| `LaptopGuardWatchdog` | At logon + هر ۵ دقیقه | اگر ربات ساکت/کانفیگ تغییر کرده/زنجیره شکسته باشد → هشدار |

- شل عادی: حالت `logon` (دوربین و توست همیشه کار می‌کنند).
- شل Administrator با `--mode boot`: شروع در بوت **بدون نیاز به لاگین** (S4U)؛ در این حالت
  اگر وبکم در session 0 باز نشد، پیام شفاف می‌گیری — همان‌جا از `--mode logon` استفاده کن.
- اگر پوشه پروژه را جابه‌جا کردی، دوباره `install_service.py` را اجرا کن.

## دستورهای ربات

| دستور | توضیح | نیاز به تأیید |
|---|---|---|
| `/status` | CPU/RAM/دیسک/باتری/آپتایم/وضعیت قفل/سلامت زنجیره/صف | خیر |
| `/apps` | ۱۲ فرآیند پر مصرف (نام ماسک‌شده) | خیر |
| `/lock` | بستن همه دستورهای حساس تا unlock محلی | خیر |
| `/image` | عکس وبکم؛ هر مرحله ۶۰ ثانیه مهلت دارد | **بله: رمز + TOTP** |
| `/help` | راهنما | خیر |

جریان `/image`:

```
/image → verify user+chat → «رمز بفرست» → پیام تو بلافاصله حذف می‌شود
       → argon2id check → «کد TOTP بفرست» → پیام حذف، کد یک‌بارمصرف
       → یک عکس → ارسال → حذف امن فایل از دیسک → توست «دوربین در حال استفاده»
```

خطای ۳ بار پشت‌سرهم → قفل حساس‌ها + هشدار فوری + backoff نمایی (۶۰s → ۳۶۰۰s) —
باز شدن **فقط با CLI روی لپ‌تاپ**.

## ابزار محلی (CLI)

| دستور | کار |
|---|---|
| `python -m guard.cli run` | اجرای ربات در foreground |
| `python -m guard.cli unlock` | پاک کردن قفل و شمارنده خطا (محلی) |
| `python -m guard.cli lock` | قفل محلی |
| `python -m guard.cli status` | وضعیت local به JSON |
| `python -m guard.cli verify-audit` | تأیید زنجیره audit (exit code 2 اگر شکسته) |
| `python -m guard.cli watchdog` | یک تیک watchdog (تسک زمان‌بندی همین را صدا می‌زند) |

## آزمون‌ها

```bat
.venv\Scripts\python tests\smoke_test.py      :: ماسک، زنجیره audit، TOTP replay، صف، کانفیگ
.venv\Scripts\python tests\monitor_test.py    :: رویدادهای واقعی فایل و برنامه (notepad باز/بسته)
.venv\Scripts\python tests\bot_flow_test.py   :: FSM کامل با تلگرام/دوربین ساختگی
.venv\Scripts\python tests\api_test.py        :: ترنسپورت (multipart، 429، 401)
```

CI روی `windows-latest` با همین تست‌ها اجرا می‌شود (`.github/workflows/ci.yml`).

## عیب‌یابی

- لاگ: `%LOCALAPPDATA%\LaptopGuard\guard.log` — audit: `audit.log.jsonl` در همان پوشه.
- `startup blocked: secret ... missing` → اسکریپت setup اجرا نشده.
- توکن رد شد (401) → از BotFather دوباره کپی کن و setup را تکرار کن (rotate می‌کند).
- ربات جواب نمی‌دهد ولی لاگ ساکت است → watchdog باید هشدار بدهد؛ تسک را در Task Scheduler چک کن.
- پیام‌های تکراری نمی‌آید → یک نمونه ربات در حال اجراست؛ mutex جلوی دوبل را می‌گیرد.

## لینوکس

`pip install -r requirements.txt` سپس `packaging/laptop-guard.service` را در
`~/.config/systemd/user/` بگذار: `systemctl --user enable --now laptop-guard`.
برای keyring به SecretService (مثل gnome-keyring) نیاز داری. تست‌ها عمداً مستقل از
پلتفرم نوشته شده‌اند؛ فقط مسیر توست فرق می‌کند (`notify-send`).

## ریسک‌های امنیتی باقیمانده

1. **session 0:** در حالت بوت بدون لاگین ممکن است وبکم باز نشود یا توست دیده نشود → `--mode logon`.
2. **بدافزار هم‌رتبه کاربر:** می‌تواند keyring (DPAPI) را بخواند → تسک‌ها Limited هستند؛ EDR/BitLocker توصیه می‌شود.
3. **حذف امن روی SSD:** wear-leveling تضمین کامل نمی‌دهد؛ تصویر در ابر تلگرام می‌ماند → `max_width` کم، BitLocker.
4. **ACL فایل‌های state** برای Admin/SYSTEM خواناست → محتوای ارسالی از مبدأ ماسک شده.
5. **سرقت گوشی بازشده:** چت + رمز + TOTP → TOTP روی دستگاه دوم، عادت `/lock`.

## ساختار پروژه

```
laptop-guard/
├── guard/
│   ├── bot.py            # whitelist، dispatcher، FSM دو مرحله‌ای /image
│   ├── auth.py           # argon2id + TOTP یک‌بارمصرف + قفل/backoff
│   ├── audit.py          # زنجیره HMAC-SHA256
│   ├── camera.py         # تک‌عکس + حذف امن
│   ├── config.py         # TOML سخت‌گیر + fingerprint
│   ├── secretstore.py    # keyring (fail-closed)
│   ├── statestore.py     # قفل/backoff/cursor ضدreplay
│   ├── queue_store.py    # صف آفلاین SQLite
│   ├── ratelimit.py      # سطل توکن
│   ├── telegram_api.py   # کلاینت long-poll
│   ├── notify.py         # توست محلی
│   ├── heartbeat.py  watchdog.py  instance.py  cli.py  logging_setup.py
│   └── monitor/
│       ├── system.py     # بوت/ریزوم/شات‌داون/ری‌استارت
│       ├── apps.py       # باز/بسته شدن برنامه‌ها (پنجره‌های نمایان)
│       ├── files.py      # watchdog پوشه‌ها + debounce
│       └── manager.py    # هماهنگی + reload امن کانفیگ
├── scripts/              # setup_secrets / install_service / make_icon
├── tests/                # ۴ سوئیت بدون نیاز به توکن واقعی
└── packaging/            # systemd unit برای لینوکس
```

## لایسنس

MIT — جزئیات در [LICENSE](LICENSE).
