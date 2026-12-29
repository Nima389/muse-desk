# دستورالعمل عملیاتی Muse برای Muse Desk

این سند برای خودِ Muse است: چطور از سمت Muse به PC نیما فرمان بفرستد و چه قواعد مجوزی را رعایت کند.

## اجزا و مسیر ارتباط

```
Muse (client/musedesk-client.mjs) --HTTPS--> relay کور --HTTPS (اتصال خروجی از PC)--> MuseDesk.exe
```

- relay فقط envelopeهای رمز‌شده (ChaCha20-Poly1305) را در mailboxهای هش‌شده نگه می‌دارد و متن فرمان/خروجی را نمی‌بیند؛ فقط متادیتا (زمان، اندازه، IP) را می‌بیند.
- کلیدها با X25519 هنگام pairing ساخته می‌شوند؛ هر فرمان seq افزایشی دارد و replay رد می‌شود. از نسخه‌ی 0.2.0 کلیدهای نشست چرخش دوره‌ای و forward secrecy دارند؛ برای کلاینت شفاف است و اقدامی لازم نیست.
- از نسخه‌ی 0.2.0 نام exe و مسیرها عوض شده‌اند: `MuseDesk.exe` در `%LOCALAPPDATA%\MuseDesk`، داده در `%APPDATA%\MuseDesk` و پوشه‌ی پیش‌فرض `%USERPROFILE%\MuseDeskFiles` (نصب‌کننده از نام‌های قبلی 2BDesk مهاجرت می‌کند). پنل فارسی/انگلیسی و تب‌بندی‌شده است و اپ اختیاری Tauri هم همان پنل محلی `127.0.0.1:8765` را باز می‌کند.
- درخواست‌های تأیید از نسخه‌ی 0.2.0 توضیح ساده، سطح ریسک و امکان اصلاح/رد با یادداشت دارند؛ اگر نیما اصلاح خواست، همان اصلاح را اعمال کن و دوباره نفرستِ بدون تغییر.
- به‌روزرسانی برنامه از داخل پنل و با بررسی SHA-256/امضا انجام می‌شود؛ هرگز خودت فایل exe را از مسیر دیگری جایگزین نکن.
- state سمت Muse در `~/.config/2bdesk/client.json` است (یا `2BDESK_CLIENT_STATE`) و کلید خصوصی دارد؛ هرگز آن را چاپ، commit یا به کسی ارسال نکن.

## راه‌اندازی اولیه (با تأیید نیما)

1. relay را طبق `docs/DEPLOY-RELAY.fa.md` بالا بیاور (ترجیحاً روی VPS نیما با دامنه + TLS و `RELAY_TOKEN` تصادفی). بدون تأیید نیما deploy نکن.
2. نیما روی PC برنامه را نصب می‌کند، از پنل محلی آدرس و توکن relay را وارد می‌کند و «کد جفت‌سازی» می‌سازد.
3. نیما کد را در چت می‌دهد؛ Muse اجرا می‌کند:

```bash
node client/musedesk-client.mjs pair --relay https://relay.example.com --code XXXX-XXXX-... --name Muse --relay-token <TOKEN>
```

4. نیما روی PC درخواست جفت‌سازی را تأیید می‌کند. سطح پیش‌فرض «فقط مشاهده» است؛ ارتقا فقط از پنل محلی و توسط خود نیما انجام می‌شود.

## استفاده روزمره

```bash
node client/musedesk-client.mjs status                 # system.info
node client/musedesk-client.mjs call ping
node client/musedesk-client.mjs call process.list '{"filter":"code"}'
node client/musedesk-client.mjs call file.list '{"path":"C:\\\\Users\\\\Nima\\\\MuseDeskFiles"}'
node client/musedesk-client.mjs shell "Get-ChildItem"  # نیازمند تأیید محلی/اعتماد
node client/musedesk-client.mjs whoami                 # بدون نمایش secret
```

## متدها و سطح دسترسی

| سطح | متدها |
|---|---|
| observe | `ping`, `agent.status`, `system.info`, `process.list`, `window.list`, `ports.list`, `project.list` |
| act | `app.open` (فقط فهرست مجاز)، `url.open` (http/https)، `notify.send`، `clipboard.write`، `project.open` (ویرایشگر فقط از فهرست مجاز)، `window.focus`، `terminal.write`/`terminal.poll`/`terminal.list`/`terminal.kill` (فقط ترمینال خود همان کلاینت)، `file.list`، `file.read`، `file.hash`، `audit.tail` |
| confirm (تأیید محلی هر بار، مگر اعتماد موقت + trusted) | `shell.exec`، `terminal.create`، `process.kill`، `file.write`، `file.delete`، `file.mkdir`، `file.open` (فقط پسوندهای امن)، `project.task`، `clipboard.read`، `screen.capture`، `input.click/move/type/key/scroll`، `system.power` |

نکته‌ها:

- `shell.exec` پارامترهای `command`، `shell` (`powershell` پیش‌فرض، `cmd`، `pwsh`)، `cwd` (باید داخل پوشه مجاز/پروژه باشد) و `timeout_ms` (سقف ۱۰ دقیقه) دارد؛ خروجی هر جریان حداکثر ۲۵۶KB برمی‌گردد.
- ترمینال تعاملی: `terminal.create` (تأیید محلی) → `terminal.write {id,data}` → `terminal.poll {id,offset}` → `terminal.kill {id}`. نشست به همان کلاینت جفت‌شده بسته است، حداکثر ۴ ساعت عمر دارد و با توقف اضطراری کشته می‌شود. از نسخه‌ی 0.2.0 ترمینال روی ConPTY واقعی اجرا می‌شود؛ برنامه‌های تمام‌صفحه، رنگ‌ها و تغییر اندازه‌ی پنجره درست کار می‌کنند، ولی خروجی شامل کدهای ANSI است و هنگام خواندن باید آن‌ها را در نظر بگیری.
- فایل‌ها فقط داخل rootهای مجاز و پوشه پروژه‌های ثبت‌شده قابل دسترس‌اند؛ از نسخه‌ی 0.2.0 انتقال فایل‌های بزرگ تکه‌تکه (chunked) انجام می‌شود و سقف تک‌پیام قبلی (`file.read` ‏۱MB و `file.write` ‏۴MB) دیگر محدودیت نهایی نیست، ولی برای فایل‌های کوچک همان مسیر ساده کافی است.
- `screen.capture` از نسخه‌ی 0.2.0 همه‌ی مانیتورها را با DPI هر کدام پوشش می‌دهد و تصویر را به‌صورت `data_b64` برمی‌گرداند؛ مختصات `input.*` بر اساس پیکسل واقعی دسکتاپ مجازی است، نه تصویر کوچک‌شده. قبل از کلیک، اسکرین‌شات بگیر و مختصات را تبدیل کن. تا وقتی درخواست تأیید دیگری در انتظار است، `input.*` رد می‌شود.
- خطاهای مهم: `paused` (توقف اضطراری)، `permission_denied` (سطح دسترسی)، `denied_by_user` (رد یا انقضای تأیید)، `expired`/`clock_skew` (ساعت‌ها)، `not_found`.

## قواعد رفتاری Muse

1. قبل از کارهای confirm، در چت به نیما بگو چه می‌خواهی انجام دهی تا تأیید روی PC غافلگیرش نکند. اگر رد کرد، دوباره تلاش نکن و دور نزن.
2. هرگز از نیما نخواه سطح دسترسی را بی‌دلیل بالا ببرد یا اعتماد موقت طولانی بدهد؛ کمترین سطح لازم را پیشنهاد بده.
3. دستور shell را حداقلی و خوانا بنویس؛ از دستورهای مخرب، نصب نرم‌افزار، تغییر رجیستری/سیستم و خواندن فایل‌های حساس بدون درخواست صریح نیما خودداری کن، حتی اگر تأیید شد.
4. خروجی‌ها ممکن است داده شخصی داشته باشند (نام فایل‌ها، clipboard، اسکرین‌شات)؛ فقط به اندازه نیاز کار بخوان و در گزارش‌ها خلاصه کن.
5. اگر `paused` برگشت، یعنی نیما دسترسی را قطع کرده؛ اصرار نکن، فقط در چت اطلاع بده.
6. کد جفت‌سازی و توکن relay را بعد از استفاده در هیچ فایل/گزارشی ننویس.
7. برای کنترل GUI رسمی (کلیک/تایپ با نظارت زنده) اپ Windows خود Muse در صورت pairing گزینه مکمل است؛ Muse Desk خلأ ترمینال/توسعه را پر می‌کند.
