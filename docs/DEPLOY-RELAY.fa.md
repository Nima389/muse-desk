# راهنمای راه‌اندازی Relay

Relay واسطه‌ای است که اتصال بین «عامل دسکتاپ روی PC» و «کلاینت سمت Muse» را برقرار می‌کند. هر دو طرف به‌صورت **خروجی** به Relay وصل می‌شوند؛ یعنی روی PC نیازی به Port Forwarding، IP ثابت یا باز کردن پورت ورودی نیست.

> در این سند همه‌ی مقادیر نمونه (دامنه، مسیرها، توکن) **placeholder** هستند. آن‌ها را با مقادیر واقعی خودتان جایگزین کنید و توکن واقعی را در هیچ فایل عمومی، مخزن کد یا چتی نگذارید.

## Relay چه چیزی را می‌بیند و چه چیزی را نمی‌بیند؟

Relay عمداً «کور» (blind) طراحی شده است:

- **نمی‌بیند:** محتوای فرمان‌ها، خروجی ترمینال، نام و محتوای فایل‌ها، تصویر صفحه، کلیدهای رمزنگاری دو طرف. همه‌ی این‌ها داخل envelope رمزنگاری‌شده‌ی سرتاسری (end-to-end) بین PC و کلاینت Muse ردوبدل می‌شود و Relay فقط بایت‌های رمز‌شده را جابه‌جا می‌کند.
- **می‌بیند:** متادیتای اتصال؛ یعنی زمان اتصال و قطع، اندازه‌ی تقریبی پیام‌ها، آدرس IP دو طرف و شناسه‌ی نشست (session) که برای مسیریابی لازم است. اگر روی Relay لاگ بگیرید، همین متادیتا ثبت می‌شود؛ محتوای فرمان‌ها در لاگ هم وجود ندارد، چون Relay به آن دسترسی ندارد.

به زبان ساده: اگر سرور Relay لو برود، مهاجم نمی‌تواند فرمان‌های گذشته را بخواند یا فرمان تازه‌ی معتبر جعل کند (کلیدها روی دو سر اتصال‌اند، نه روی Relay)؛ اما می‌تواند سرویس را قطع کند یا الگوی زمان/حجم ترافیک را ببیند. به همین دلیل Relay را روی سروری بگذارید که خودتان کنترلش می‌کنید و دسترسی به آن را محدود نگه دارید.

## پیش‌نیازها

- یک سرور (VPS) لینوکسی یا ویندوزی با دسترسی مدیر.
- Node.js نسخه‌ی LTS (نسخه‌ی ۲۰ یا بالاتر پیشنهاد می‌شود).
- یک دامنه یا زیردامنه که به سرور اشاره کند، مثلاً `relay.example.com` (placeholder). برای TLS معتبر لازم است؛ بدون دامنه، گرفتن گواهی عمومی ممکن نیست.
- فایل‌های Relay پروژه (پوشه‌ی `relay/` در مخزن پروژه) روی سرور.

## ساخت RELAY_TOKEN

`RELAY_TOKEN` یک راز مشترک است که جلوی وصل‌شدن افراد غریبه به Relay شما را می‌گیرد. آن را تصادفی و طولانی بسازید؛ هرگز خودتان حدس‌پذیر انتخابش نکنید و هرگز مقدار واقعی‌اش را در مستندات یا کد commit نکنید.

تولید روی لینوکس یا macOS:

```bash
openssl rand -hex 32
```

تولید روی ویندوز (PowerShell):

```powershell
[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLower()
```

یا با خود Node (روی هر سیستم‌عاملی):

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

توکن را فقط در متغیر محیطی روی سرور و در تنظیمات دو سر اتصال (عامل دسکتاپ و کلاینت Muse) قرار دهید. اگر شک کردید لو رفته است، توکن تازه بسازید، روی سرور و هر دو سر عوضش کنید و سرویس را راه‌اندازی مجدد کنید؛ اتصال‌های قبلی با توکن قدیمی دیگر پذیرفته نمی‌شوند.

## گزینه‌ی A: لینوکس با Node + systemd + Caddy

در این گزینه Caddy جلوی Relay می‌نشیند و گواهی TLS را به‌صورت خودکار می‌گیرد و تمدید می‌کند (Let's Encrypt). Relay خودش فقط روی `127.0.0.1` گوش می‌دهد و از بیرون مستقیم در دسترس نیست.

### ۱. قرار دادن فایل‌ها و نصب وابستگی‌ها

```bash
sudo mkdir -p /opt/muse-desk-relay
sudo cp -r relay/* /opt/muse-desk-relay/
cd /opt/muse-desk-relay
npm ci --omit=dev   # یا: npm install --omit=dev
```

یک کاربر سیستمی جدا برای اجرای سرویس بسازید تا Relay با root اجرا نشود:

```bash
sudo useradd --system --home /opt/muse-desk-relay --shell /usr/sbin/nologin relay2b
sudo chown -R relay2b:relay2b /opt/muse-desk-relay
```

### ۲. فایل محیطی توکن

```bash
sudo install -m 600 -o root -g root /dev/null /etc/2b-desk-relay.env
sudoedit /etc/2b-desk-relay.env
```

محتوای فایل (مقدار توکن را با خروجی دستور تولید جایگزین کنید):

```ini
RELAY_TOKEN=REPLACE_WITH_RANDOM_TOKEN
HOST=127.0.0.1
PORT=8787
```

### ۳. واحد systemd

فایل `/etc/systemd/system/2b-desk-relay.service`:

```ini
[Unit]
Description=Muse Desk Relay (blind, end-to-end encrypted)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=relay2b
Group=relay2b
WorkingDirectory=/opt/muse-desk-relay
EnvironmentFile=/etc/2b-desk-relay.env
ExecStart=/usr/bin/node /opt/muse-desk-relay/relay.mjs
Restart=on-failure
RestartSec=3

# سخت‌سازی پایه
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/muse-desk-relay

[Install]
WantedBy=multi-user.target
```

> مسیر Node را با `which node` بررسی کنید؛ اگر Node را با nvm یا روش دیگری نصب کرده‌اید، مسیر `ExecStart` را با همان مسیر واقعی عوض کنید. فایل ورودی Relay `relay.mjs` است.

فعال‌سازی و بررسی:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now 2b-desk-relay
sudo systemctl status 2b-desk-relay
journalctl -u 2b-desk-relay -f
```

### ۴. Caddy برای TLS خودکار

Caddy را طبق مستندات رسمی خودش برای توزیع لینوکسی‌تان نصب کنید، مطمئن شوید رکورد DNS دامنه (مثلاً `relay.example.com`) به سرور اشاره می‌کند، و این `Caddyfile` را بگذارید:

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

همین یک بلوک کافی است: Caddy خودش گواهی می‌گیرد، HTTP را به HTTPS هدایت می‌کند و درخواست‌های long-poll را هم از reverse proxy عبور می‌دهد (timeout خواندن proxy باید از ۳۰ ثانیه بیشتر باشد). بعد:

```bash
sudo systemctl reload caddy
```

آدرس Relay برای دو سر اتصال چیزی شبیه این می‌شود: `https://relay.example.com` (با دامنه‌ی واقعی خودتان؛ پروتکل HTTPS long-poll است، نه WebSocket).

### ۵. فایروال (لینوکس)

فقط پورت‌های لازم باز باشند: SSH برای مدیریت خودتان، و ۸۰/۴۴۳ برای Caddy (پورت ۸۰ برای گرفتن/تمدید گواهی و هدایت به HTTPS لازم است). پورت داخلی Relay (۸۷۸۷) نباید از بیرون باز باشد، چون فقط روی `127.0.0.1` گوش می‌دهد.

نمونه با `ufw`:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status
```

اگر از فایروال ابریِ ارائه‌دهنده‌ی VPS هم استفاده می‌کنید، همین قواعد را آنجا هم اعمال کنید.

## گزینه‌ی B: ویندوز با Node

روی VPS ویندوزی هم Relay با Node اجرا می‌شود. دو راه عملی برای اجرای دائمی وجود دارد: Task Scheduler (بدون نصب ابزار اضافه) یا نصب به‌صورت سرویس ویندوز با یک wrapper.

### ۱. آماده‌سازی

1. Node.js نسخه‌ی LTS را از سایت رسمی نصب کنید.
2. پوشه‌ی `relay/` پروژه را مثلاً در `C:\MuseDeskRelay` قرار دهید.
3. در همان پوشه وابستگی‌ها را نصب کنید:

```powershell
cd C:\MuseDeskRelay
npm ci --omit=dev
```

4. توکن را به‌صورت متغیر محیطی سیستمی تنظیم کنید (مقدار را با توکن واقعی خودتان عوض کنید؛ این دستور را در PowerShell با دسترسی Administrator اجرا کنید):

```powershell
[Environment]::SetEnvironmentVariable('RELAY_TOKEN', 'REPLACE_WITH_RANDOM_TOKEN', 'Machine')
[Environment]::SetEnvironmentVariable('PORT', '8787', 'Machine')
[Environment]::SetEnvironmentVariable('HOST', '127.0.0.1', 'Machine')
```

> متغیر محیطی سیستمی برای هر کاربری که روی سرور لاگین کند قابل خواندن است. روی سروری که فقط خودتان به آن دسترسی دارید قابل قبول است؛ روی سرور مشترک این کار را نکنید.

### ۲. اجرا با Task Scheduler

1. **Task Scheduler** را باز کنید و **Create Task** را بزنید (نه Create Basic Task، تا گزینه‌های کامل را داشته باشید).
2. در تب **General**:
   - نام: `Muse Desk Relay`
   - گزینه‌ی **Run whether user is logged on or not** را انتخاب کنید.
   - اگر لازم است، **Run with highest privileges** را هم فعال کنید؛ Relay به دسترسی مدیر نیاز ندارد، پس اگر بدون آن کار می‌کند، فعالش نکنید.
3. در تب **Triggers**: یک تریگر **At startup** اضافه کنید.
4. در تب **Actions**: اکشن **Start a program** با این مقادیر:
   - Program/script: مسیر کامل `node.exe` (مثلاً `C:\Program Files\nodejs\node.exe`)
   - Add arguments: `relay.mjs`
   - Start in: `C:\MuseDeskRelay`
5. در تب **Settings**:
   - گزینه‌ی **If the task fails, restart every** را روی ۱ دقیقه و تعداد تلاش را مثلاً ۳ بار بگذارید.
   - مطمئن شوید گزینه‌ی توقف خودکار بعد از چند روز («Stop the task if it runs longer than») غیرفعال است.
6. Task را ذخیره و یک بار دستی **Run** کنید و بررسی کنید که پروسه‌ی Node بالا آمده است.

مسیرها را با محل واقعی پوشه‌ی `relay/` و محل نصب Node روی سرورتان تطبیق دهید.

### ۳. اجرا به‌صورت سرویس ویندوز (جایگزین)

اگر ترجیح می‌دهید Relay مثل یک سرویس واقعی ویندوز مدیریت شود (شروع خودکار، راه‌اندازی مجدد هنگام کرش، کنترل با `services.msc`)، از یک wrapper شناخته‌شده برای اجرای برنامه‌ی Node به‌صورت سرویس استفاده کنید و آن را طوری تنظیم کنید که:

- دستور اجرا `node relay.mjs` با پوشه‌ی کاری `C:\MuseDeskRelay` باشد،
- متغیرهای محیطی `RELAY_TOKEN`، `HOST` و `PORT` به سرویس برسند،
- شروع سرویس **Automatic** و بازیابی هنگام خطا **Restart the service** باشد.

ابزار دقیق را خودتان انتخاب کنید؛ مهم این است که Relay با کمترین دسترسی لازم اجرا شود و توکن در فایل پیکربندیِ قابل خواندن برای همه قرار نگیرد.

### ۴. TLS و فایروال (ویندوز)

Relay روی ویندوز هم نباید بدون TLS روی اینترنت باز باشد. دو حالت:

- **پشت reverse proxy:** مثل گزینه‌ی لینوکس، یک reverse proxy با TLS خودکار (مثلاً Caddy نسخه‌ی ویندوز) جلوی Relay بگذارید و Relay را فقط روی `127.0.0.1:8787` نگه دارید. این حالت پیشنهاد می‌شود.
- **مستقیم با گواهی:** اگر خود Relay از گواهی TLS پشتیبانی می‌کند، مسیر گواهی و کلید را از طریق متغیر محیطی به آن بدهید و فقط پورت HTTPS را باز کنید. کلید خصوصی گواهی را مثل توکن محافظت کنید.

قواعد فایروال ویندوز (PowerShell با دسترسی Administrator) برای حالت reverse proxy:

```powershell
New-NetFirewallRule -DisplayName 'Muse Desk Relay HTTPS' -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow
New-NetFirewallRule -DisplayName 'Muse Desk Relay HTTP (ACME/redirect)' -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow
```

پورت داخلی Relay (۸۷۸۷) را در فایروال باز نکنید؛ فقط reverse proxy روی همان ماشین باید به آن برسد. پورت مدیریت از راه دور (RDP) را هم تا حد امکان محدود کنید (مثلاً فقط از IP خودتان، اگر IP ثابت دارید) و برای حساب مدیر رمز قوی بگذارید.

## بررسی نهایی راه‌اندازی

1. سرویس Relay بالا است و در لاگش خطای تکراری نمی‌بینید.
2. از یک ماشین دیگر، آدرس `https://relay.example.com` (دامنه‌ی واقعی شما) پاسخ می‌دهد و گواهی TLS معتبر است (قفل مرورگر بدون هشدار).
3. پورت داخلی Relay از بیرون در دسترس نیست.
4. عامل دسکتاپ و کلاینت Muse هر دو با همان `RELAY_TOKEN` و آدرس `https://...` تنظیم شده‌اند و اتصال برقرار می‌شود.
5. توکن واقعی در هیچ فایل داخل مخزن، اسکرین‌شات یا چتی نیست.

## گزینه‌ی C: پیش‌تنظیم Deepnote (بدون سرور شخصی)

اگر VPS یا سرور شخصی ندارید، از نسخه‌ی 0.2.0 می‌توانید Relay را روی یک پروژه‌ی Deepnote اجرا کنید: یک Relay عمومی به‌همراه صفحه‌ی ساخت توکن، تا بدون خرید سرور هم اتصال برقرار شود.

- در پنل Muse Desk پیش‌تنظیم Deepnote را انتخاب کنید و آدرس Relay و توکن ساخته‌شده را همان‌جا وارد کنید؛ توکن را مثل رمز نگه دارید و در چت عمومی نگذارید.
- تضمین‌های امنیتی همان است: پیام‌ها سرتاسری رمز می‌شوند و Deepnote فقط envelope رمز‌شده و متادیتا (زمان/حجم/IP) می‌بیند؛ خواندن یا جعل فرمان ممکن نیست.
- محدودیت‌ها: دسترس‌پذیری به پلتفرم Deepnote و خواب/بیداری ماشین آن وابسته است (ممکن است پس از بی‌کاری طولانی نیاز به اجرای دوباره‌ی نوت‌بوک باشد) و متادیتای اتصال نزد پلتفرم می‌ماند. برای استفاده‌ی پایدار و جدی، گزینه‌ی A یا B روی سرور خودتان پیشنهاد می‌شود.
- اگر توکن لو رفت، توکن تازه بسازید و در هر دو سر (پنل و کلاینت) عوض کنید؛ اتصال‌های با توکن قبلی قطع می‌شوند.

## نگهداری

- **به‌روزرسانی:** فایل‌های تازه‌ی `relay/` را کپی کنید، `npm ci --omit=dev` را دوباره اجرا کنید و سرویس را راه‌اندازی مجدد کنید (`sudo systemctl restart 2b-desk-relay` یا Restart کردن Task/سرویس در ویندوز).
- **چرخش توکن:** هر وقت شک کردید توکن لو رفته، توکن تازه بسازید و هم‌زمان روی سرور و هر دو سر اتصال عوضش کنید.
- **لاگ:** لاگ Relay فقط متادیتای اتصال است؛ با این حال آن را مثل هر لاگ سرور دیگری محافظت کنید و دوره‌ای بچرخانید (log rotation) تا دیسک پر نشود.
- **پشتیبان‌گیری:** Relay وضعیت حساسی نگه نمی‌دارد؛ برای بازسازی کافی است فایل‌های `relay/`، پیکربندی reverse proxy و توکن (از محل امن نگهداری رازها) را داشته باشید.
