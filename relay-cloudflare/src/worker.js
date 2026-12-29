// Muse Desk public relay on Cloudflare Workers + Durable Objects.
//
// Blind mailbox relay, same API as relay/relay.mjs and the Deepnote
// relay_public.py. Envelope contents are end-to-end encrypted between the
// Muse client and the desktop agent; this Worker only stores opaque JSON
// under a mailbox id. It is NOT a proxy: it never fetches or forwards
// user traffic anywhere.
//
//   GET  /                                  token-creation page (fa/RTL)
//   GET  /healthz                           -> {ok:true, service}
//   POST /api/token                         -> {ok:true, token}
//   POST /v1/mailbox/{64hex}/messages       -> 202 {ok:true, cursor}
//   GET  /v1/mailbox/{64hex}/messages?wait=&after=
//        long-poll up to `wait` seconds (cap 25)
//                                           -> {messages:[{cursor,envelope}], cursor}
//
// Secrets (wrangler secret put): RELAY_SECRET (required, token signing),
// MASTER_TOKEN (optional extra bearer token). Never hardcode either.

import {
  MAX_BODY_BYTES, MAX_WAIT_SECONDS, MAX_WAITERS_PER_MAILBOX,
  MAILBOX_ROUTE, MAILBOX_ID, RateLimiter,
  mintToken, tokenOk, messagesAfter, appendMessage, pruneExpired,
} from './lib.mjs';

const mailboxLimiter = new RateLimiter(600);
const tokenLimiter = new RateLimiter(10);

function json(status, obj, extra = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra },
  });
}
const fail = (status, error, extra) => json(status, { ok: false, error }, extra);

const SITE = `<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Muse Desk Relay — ساخت توکن</title>
<style>
body{font-family:system-ui,Tahoma,sans-serif;background:#14100d;color:#f3e9dc;margin:0;
display:flex;min-height:100vh;align-items:center;justify-content:center}
main{max-width:560px;width:92%;background:#1f1915;border:1px solid #3a2d22;border-radius:16px;padding:28px}
h1{font-size:22px;margin:0 0 8px}.accent{color:#e07a2f}
p{line-height:1.9;color:#cbb9a3;font-size:15px}
button{background:#e07a2f;color:#fff;border:0;border-radius:10px;padding:12px 22px;
font-size:16px;cursor:pointer;font-family:inherit}
button:hover{background:#c9661f}
label{display:block;margin:18px 0 6px;font-size:13px;color:#cbb9a3}
.row{display:flex;gap:8px}input{flex:1;background:#14100d;color:#f3e9dc;border:1px solid #3a2d22;
border-radius:10px;padding:11px;direction:ltr;text-align:left;font-family:monospace;font-size:13px}
.copy{background:#3a2d22;padding:11px 16px;font-size:14px}
#out{display:none}.warn{font-size:13px;color:#a08b74}
</style></head><body><main>
<h1>Muse Desk <span class="accent">Relay</span></h1>
<p>سرور ریلی عمومی روی Cloudflare برای کسایی که سرور ندارن. یه توکن بساز، آدرس ریلی و توکن رو
توی تنظیمات Muse Desk و کلاینتت بذار. پیام‌ها سرتاسری رمزنگاری‌ان؛ ریلی محتواشون رو نمی‌بینه
و هیچ ترافیکی رو عبور نمی‌ده، فقط صندوق پستی رمزنگاری‌شده‌ست.</p>
<button id="make">ساخت توکن</button>
<div id="out">
<label>آدرس ریلی (Relay URL)</label>
<div class="row"><input id="url" readonly><button class="copy" data-t="url">کپی</button></div>
<label>توکن تو (Relay Token)</label>
<div class="row"><input id="tok" readonly><button class="copy" data-t="tok">کپی</button></div>
<p class="warn">توکن رو مثل رمز نگه دار و به کسی نده. هر وقت خواستی، یه توکن تازه بساز و هر دو طرف رو با هم عوض کن.</p>
</div>
<script>
document.getElementById('make').onclick=async()=>{
  const r=await fetch('/api/token',{method:'POST'});
  const d=await r.json();
  if(!d.ok){alert('خطا: '+(d.error||r.status));return;}
  document.getElementById('url').value=location.origin;
  document.getElementById('tok').value=d.token;
  document.getElementById('out').style.display='block';
};
document.querySelectorAll('.copy').forEach(b=>b.onclick=()=>{
  const i=document.getElementById(b.dataset.t);i.select();
  navigator.clipboard&&navigator.clipboard.writeText(i.value);
  b.textContent='کپی شد';setTimeout(()=>b.textContent='کپی',1500);
});
</script></main></body></html>`;

/**
 * One Durable Object per mailbox id. Messages persist in DO storage
 * (survive hibernation/eviction); long-poll waiters are in-memory
 * promises woken on post. An alarm prunes expired messages and clears
 * storage when the mailbox empties.
 */
export class Mailbox {
  constructor(state) {
    this.state = state;
    this.messages = null; // lazy-loaded [{cursor,envelope,bytes,expiresAt}]
    this.lastCursor = 0;
    this.waiters = new Set();
  }

  async load() {
    if (this.messages === null) {
      this.messages = (await this.state.storage.get('messages')) ?? [];
      this.lastCursor = (await this.state.storage.get('lastCursor')) ?? 0;
      pruneExpired(this.messages);
    }
  }

  async persist() {
    if (this.messages.length === 0) {
      await this.state.storage.deleteAll();
      await this.state.storage.deleteAlarm();
      return;
    }
    await this.state.storage.put('messages', this.messages);
    await this.state.storage.put('lastCursor', this.lastCursor);
    const nextExpiry = Math.min(...this.messages.map((m) => m.expiresAt));
    await this.state.storage.setAlarm(nextExpiry);
  }

  async alarm() {
    await this.load();
    pruneExpired(this.messages);
    await this.persist();
  }

  wake() {
    for (const finish of [...this.waiters]) finish();
  }

  async fetch(request) {
    await this.load();
    const url = new URL(request.url);

    if (request.method === 'POST') {
      const raw = await request.text();
      let envelope;
      try { envelope = JSON.parse(raw); } catch { return fail(400, 'invalid_json'); }
      if (envelope === null || typeof envelope !== 'object' || Array.isArray(envelope)) {
        return fail(400, 'invalid_envelope');
      }
      const bytes = new TextEncoder().encode(raw).length;
      const result = appendMessage(this.messages, envelope, bytes, this.lastCursor);
      if (result.error) return fail(507, result.error);
      this.lastCursor = result.cursor;
      await this.persist();
      this.wake();
      return json(202, { ok: true, cursor: result.cursor });
    }

    if (request.method === 'GET') {
      const after = Number(url.searchParams.get('after') ?? 0);
      const waitParsed = Number(url.searchParams.get('wait') ?? 0);
      if (!Number.isFinite(after) || after < 0 || !Number.isFinite(waitParsed) || waitParsed < 0) {
        return fail(400, 'invalid_query');
      }
      const waitSeconds = Math.min(waitParsed, MAX_WAIT_SECONDS);
      let messages = messagesAfter(this.messages, after);
      if (messages.length === 0 && waitSeconds > 0) {
        if (this.waiters.size >= MAX_WAITERS_PER_MAILBOX) {
          return fail(429, 'too_many_waiters', { 'retry-after': '5' });
        }
        await new Promise((resolve) => {
          const finish = () => { clearTimeout(timer); this.waiters.delete(finish); resolve(); };
          const timer = setTimeout(finish, waitSeconds * 1000);
          this.waiters.add(finish);
        });
        messages = messagesAfter(this.messages, after);
      }
      const cursor = messages.length > 0 ? messages[messages.length - 1].cursor : after;
      return json(200, {
        messages: messages.map((m) => ({ cursor: m.cursor, envelope: m.envelope })),
        cursor,
      });
    }

    return fail(405, 'method_not_allowed');
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ip = request.headers.get('cf-connecting-ip') ?? 'unknown';

    if (url.pathname === '/' || url.pathname === '/index.html') {
      if (request.method !== 'GET') return fail(405, 'method_not_allowed');
      return new Response(SITE, {
        headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
      });
    }
    if (url.pathname === '/healthz') {
      if (request.method !== 'GET') return fail(405, 'method_not_allowed');
      return json(200, { ok: true, service: 'muse-desk-relay' });
    }
    if (url.pathname === '/api/token') {
      if (request.method !== 'POST') return fail(405, 'method_not_allowed');
      if (!env.RELAY_SECRET) return fail(500, 'relay_secret_not_configured');
      if (tokenLimiter.limited(`token:${ip}`)) return fail(429, 'rate_limited', { 'retry-after': '60' });
      return json(200, { ok: true, token: await mintToken(env.RELAY_SECRET) });
    }

    const match = MAILBOX_ROUTE.exec(url.pathname);
    if (!match) return fail(404, 'not_found');
    if (mailboxLimiter.limited(ip)) return fail(429, 'rate_limited', { 'retry-after': '60' });
    if (!(await tokenOk(request.headers.get('authorization'), env.RELAY_SECRET, env.MASTER_TOKEN))) {
      return fail(401, 'unauthorized');
    }
    if (!MAILBOX_ID.test(match[1])) return fail(400, 'invalid_mailbox_id');
    if (request.method === 'POST') {
      const length = Number(request.headers.get('content-length') ?? 0);
      if (length > MAX_BODY_BYTES) return fail(413, 'payload_too_large');
    } else if (request.method !== 'GET') {
      return fail(405, 'method_not_allowed');
    }

    const id = env.MAILBOX.idFromName(match[1].toLowerCase());
    return env.MAILBOX.get(id).fetch(request);
  },
};
