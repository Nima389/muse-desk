# Muse Desk Relay روی Cloudflare Workers

نسخه Cloudflare ریلی عمومی Muse Desk: یک Worker + Durable Object برای هر
صندوق پستی. همیشه روشن است، خوابیدن ماشین و خطای 504 انتظار طولانی ندارد و
در پلن رایگان Cloudflare جا می‌شود.

این ریلی **پروکسی نیست** و هیچ ترافیکی را عبور نمی‌دهد؛ فقط پیام‌های
سرتاسری رمزنگاری‌شده بین کلاینت Muse و ایجنت دسکتاپ را مثل صندوق پستی کور
نگه می‌دارد و محتوایشان را نمی‌بیند. API آن دقیقاً همان API ریلی Deepnote و
`relay/relay.mjs` است، پس ایجنت و کلاینت بدون تغییر به آن وصل می‌شوند.

## Deploy

پیش‌نیاز: حساب Cloudflare و Node.js.

```bash
cd relay-cloudflare
npm install -g wrangler   # یا npx wrangler
wrangler login

# سکرت امضای نشست‌ها و توکن‌های قدیمی (اجباری) — یک رشته تصادفی بلند بسازید:
openssl rand -hex 32 | wrangler secret put RELAY_SECRET

# اختیاری: توکن اصلی اضافه (فقط مسیر قدیمی) و هزینه هش رمز
# wrangler secret put MASTER_TOKEN
# wrangler secret put PBKDF2_ITERATIONS   # پیش‌فرض 21000

# دیتابیس حساب‌ها (D1): بسازید، database_id چاپ‌شده را در wrangler.toml
# جایگزین REPLACE_WITH_D1_DATABASE_ID کنید، بعد schema را اعمال کنید:
wrangler d1 create muse-desk-relay
wrangler d1 execute muse-desk-relay --local  --file=schema.sql
wrangler d1 execute muse-desk-relay --remote --file=schema.sql

wrangler deploy
```

بدون بایندینگ `DB` مسیرهای حساب خطای `503 accounts_not_configured` می‌دهند
ولی مسیرهای قدیمی سالم می‌مانند.

بعد از deploy، آدرس `https://muse-desk-relay.<account>.workers.dev` را باز
کنید؛ پورتال حساب می‌آید. ثبت‌نام کنید، یک کلید API بسازید (فقط یک بار نمایش
داده می‌شود) و آدرس اختصاصی همان کلید (`…/k/<key-id>`) را همراه کلید در پنل
Muse Desk و در کلاینت وارد کنید. هر کلید فقط روی آدرس خودش کار می‌کند و
صندوق‌هایش از کلیدهای دیگر جدا هستند؛ ابطال یک کلید حداکثر تا ۳۰ ثانیه بعد
در همه‌جا اعمال می‌شود و بقیه کلیدها سالم می‌مانند. حداکثر ۱۰ کلید فعال
به‌ازای هر حساب.

### دامنه شخصی (پیشنهادی)

اگر دامنه‌تان (مثلاً `grivlet.ir`) روی Cloudflare است، در `wrangler.toml`
خط routes را فعال کنید تا ریلی روی `relay.grivlet.ir` بیاید:

```toml
routes = [{ pattern = "relay.grivlet.ir", custom_domain = true }]
```

و دوباره `wrangler deploy` بزنید. Cloudflare خودش رکورد DNS و گواهی TLS
را می‌سازد.

## API

| مسیر | توضیح |
| --- | --- |
| `GET /` | پورتال فارسی حساب و کلید API |
| `GET /healthz` | `{"ok":true,"service":"muse-desk-relay","accounts":true}` |
| `POST /api/auth/register` / `login` / `logout` / `password` | حساب کاربری (ایمیل + رمز، کوکی نشست) |
| `GET`/`POST /api/keys`، `POST /api/keys/{id}/revoke` | مدیریت کلیدها؛ کلید `mdk1.…` فقط هنگام ساخت برمی‌گردد |
| `POST`/`GET /k/{key-id}/v1/mailbox/{64hex}/messages` | صندوق کلیدی؛ `Authorization: Bearer <api-key>` |
| `POST /api/token` | ساخت توکن قدیمی `mdr1.…` با `deprecated:true` (هنوز کار می‌کند) |
| `POST /v1/mailbox/{64hex}/messages` | گذاشتن پیام قدیمی؛ `202 {ok,cursor}` |
| `GET /v1/mailbox/{64hex}/messages?wait=&after=` | long-poll تا ۲۵ ثانیه؛ `{messages,cursor}` |

مسیرهای قدیمی mailbox به هدر `Authorization: Bearer <token>` نیاز دارند؛
توکن یا `mdr1` امضاشده است یا `MASTER_TOKEN` اختیاری. سقف‌ها: بدنه
۴ مگابایت، هر صندوق ۲۰۰ پیام و ۱۶ مگابایت، عمر پیام ۱ ساعت، محدودیت نرخ
پایه (auth و کلیدها به‌ازای IP، صندوق کلیدی به‌ازای هر کلید).

## محدودیت‌های پلن رایگان

- Workers Free: روزی ۱۰۰ هزار درخواست؛ long-poll هر حداکثر ۲۵ ثانیه یک
  درخواست است، پس یک اتصال دائمی حدود ۳٫۵ هزار درخواست در روز می‌خورد.
- Durable Objects در پلن رایگان با کلاس SQLite در دسترس است
  (`new_sqlite_classes` در migration)؛ سقف درخواست و ذخیره‌سازی برای این
  کاربرد سبک کافی است.
- اگر سقف روزانه تمام شود، ریلی تا فردا جواب نمی‌دهد؛ نسخه Deepnote را
  می‌توان به‌عنوان پشتیبان نگه داشت.

## تست

```bash
node --test test/*.mjs
node --check src/worker.js
```
