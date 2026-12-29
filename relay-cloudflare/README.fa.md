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

# سکرت امضای توکن‌ها (اجباری) — یک رشته تصادفی بلند بسازید:
openssl rand -hex 32 | wrangler secret put RELAY_SECRET

# اختیاری: توکن اصلی اضافه
# wrangler secret put MASTER_TOKEN

wrangler deploy
```

بعد از deploy، آدرس `https://muse-desk-relay.<account>.workers.dev` را باز
کنید؛ صفحه ساخت توکن می‌آید. آدرس ریلی و توکن را در پنل Muse Desk
(نوع relay: «relay عمومی Cloudflare») و در کلاینت وارد کنید.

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
| `GET /` | صفحه فارسی ساخت توکن |
| `GET /healthz` | `{"ok":true,"service":"muse-desk-relay"}` |
| `POST /api/token` | ساخت توکن `mdr1.…` (امضاشده با HMAC، بدون دیتابیس) |
| `POST /v1/mailbox/{64hex}/messages` | گذاشتن پیام؛ `202 {ok,cursor}` |
| `GET /v1/mailbox/{64hex}/messages?wait=&after=` | long-poll تا ۲۵ ثانیه؛ `{messages,cursor}` |

مسیرهای mailbox به هدر `Authorization: Bearer <token>` نیاز دارند؛ توکن یا
`mdr1` امضاشده است یا `MASTER_TOKEN` اختیاری. سقف‌ها: بدنه ۴ مگابایت،
هر صندوق ۲۰۰ پیام و ۱۶ مگابایت، عمر پیام ۱ ساعت، محدودیت نرخ پایه به‌ازای IP.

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
node --test test/relay-cloudflare.test.mjs
node --check src/worker.js
```
