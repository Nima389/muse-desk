var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/lib.mjs
var MAX_BODY_BYTES = 4 * 1024 * 1024;
var MAX_MESSAGES_PER_MAILBOX = 200;
var MESSAGE_TTL_MS = 60 * 60 * 1e3;
var MAX_WAIT_SECONDS = 25;
var MAX_MAILBOX_BYTES = 16 * 1024 * 1024;
var MAX_WAITERS_PER_MAILBOX = 20;
var MAILBOX_ROUTE = /^\/v1\/mailbox\/([^/]+)\/messages$/;
var MAILBOX_ID = /^[0-9a-fA-F]{64}$/;
var TOKEN_RE = /^mdr1\.([0-9a-f]{32})\.([0-9a-f]{64})$/;
var enc = new TextEncoder();
function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
__name(toHex, "toHex");
async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return toHex(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}
__name(hmacHex, "hmacHex");
function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
__name(timingSafeEqualStr, "timingSafeEqualStr");
async function mintToken(secret) {
  const id = toHex(crypto.getRandomValues(new Uint8Array(16)));
  return `mdr1.${id}.${await hmacHex(secret, `mdr1.${id}`)}`;
}
__name(mintToken, "mintToken");
async function tokenOk(header, secret, masterToken) {
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return false;
  const token = header.slice(7).trim();
  if (masterToken && timingSafeEqualStr(token, masterToken)) return true;
  const m = TOKEN_RE.exec(token);
  if (!m || !secret) return false;
  return timingSafeEqualStr(m[2], await hmacHex(secret, `mdr1.${m[1]}`));
}
__name(tokenOk, "tokenOk");
function nextCursor(lastCursor, nowMs = Date.now()) {
  return Math.max(nowMs * 1e3, lastCursor + 1);
}
__name(nextCursor, "nextCursor");
function pruneExpired(messages, nowMs = Date.now()) {
  let drop = 0;
  while (drop < messages.length && messages[drop].expiresAt <= nowMs) drop++;
  if (drop) messages.splice(0, drop);
  return messages.reduce((sum, m) => sum + m.bytes, 0);
}
__name(pruneExpired, "pruneExpired");
function messagesAfter(messages, after, nowMs = Date.now()) {
  pruneExpired(messages, nowMs);
  if (messages.length === 0) return [];
  const latest = messages[messages.length - 1].cursor;
  if (after > latest) return [...messages];
  return messages.filter((m) => m.cursor > after);
}
__name(messagesAfter, "messagesAfter");
function appendMessage(messages, envelope, bytes, lastCursor, nowMs = Date.now()) {
  pruneExpired(messages, nowMs);
  if (bytes > MAX_MAILBOX_BYTES) return { error: "relay_capacity_exceeded" };
  const cursor = nextCursor(lastCursor, nowMs);
  messages.push({ cursor, envelope, bytes, expiresAt: nowMs + MESSAGE_TTL_MS });
  let total = messages.reduce((sum, m) => sum + m.bytes, 0);
  while (messages.length > MAX_MESSAGES_PER_MAILBOX || total > MAX_MAILBOX_BYTES) {
    total -= messages.shift().bytes;
  }
  return { cursor };
}
__name(appendMessage, "appendMessage");
var RateLimiter = class {
  static {
    __name(this, "RateLimiter");
  }
  constructor(limitPerMin) {
    this.limit = limitPerMin;
    this.buckets = /* @__PURE__ */ new Map();
  }
  limited(key, nowMs = Date.now()) {
    let bucket = this.buckets.get(key);
    if (!bucket || bucket.resetAt <= nowMs) {
      bucket = { count: 0, resetAt: nowMs + 6e4 };
      this.buckets.set(key, bucket);
      if (this.buckets.size > 1e4) this.buckets.clear();
    }
    bucket.count += 1;
    return bucket.count > this.limit;
  }
};

// src/worker.js
var mailboxLimiter = new RateLimiter(600);
var tokenLimiter = new RateLimiter(10);
function json(status, obj, extra = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extra }
  });
}
__name(json, "json");
var fail = /* @__PURE__ */ __name((status, error, extra) => json(status, { ok: false, error }, extra), "fail");
var SITE = `<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Muse Desk Relay \u2014 \u0633\u0627\u062E\u062A \u062A\u0648\u06A9\u0646</title>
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
<p>\u0633\u0631\u0648\u0631 \u0631\u06CC\u0644\u06CC \u0639\u0645\u0648\u0645\u06CC \u0631\u0648\u06CC Cloudflare \u0628\u0631\u0627\u06CC \u06A9\u0633\u0627\u06CC\u06CC \u06A9\u0647 \u0633\u0631\u0648\u0631 \u0646\u062F\u0627\u0631\u0646. \u06CC\u0647 \u062A\u0648\u06A9\u0646 \u0628\u0633\u0627\u0632\u060C \u0622\u062F\u0631\u0633 \u0631\u06CC\u0644\u06CC \u0648 \u062A\u0648\u06A9\u0646 \u0631\u0648
\u062A\u0648\u06CC \u062A\u0646\u0638\u06CC\u0645\u0627\u062A Muse Desk \u0648 \u06A9\u0644\u0627\u06CC\u0646\u062A\u062A \u0628\u0630\u0627\u0631. \u067E\u06CC\u0627\u0645\u200C\u0647\u0627 \u0633\u0631\u062A\u0627\u0633\u0631\u06CC \u0631\u0645\u0632\u0646\u06AF\u0627\u0631\u06CC\u200C\u0627\u0646\u061B \u0631\u06CC\u0644\u06CC \u0645\u062D\u062A\u0648\u0627\u0634\u0648\u0646 \u0631\u0648 \u0646\u0645\u06CC\u200C\u0628\u06CC\u0646\u0647
\u0648 \u0647\u06CC\u0686 \u062A\u0631\u0627\u0641\u06CC\u06A9\u06CC \u0631\u0648 \u0639\u0628\u0648\u0631 \u0646\u0645\u06CC\u200C\u062F\u0647\u060C \u0641\u0642\u0637 \u0635\u0646\u062F\u0648\u0642 \u067E\u0633\u062A\u06CC \u0631\u0645\u0632\u0646\u06AF\u0627\u0631\u06CC\u200C\u0634\u062F\u0647\u200C\u0633\u062A.</p>
<button id="make">\u0633\u0627\u062E\u062A \u062A\u0648\u06A9\u0646</button>
<div id="out">
<label>\u0622\u062F\u0631\u0633 \u0631\u06CC\u0644\u06CC (Relay URL)</label>
<div class="row"><input id="url" readonly><button class="copy" data-t="url">\u06A9\u067E\u06CC</button></div>
<label>\u062A\u0648\u06A9\u0646 \u062A\u0648 (Relay Token)</label>
<div class="row"><input id="tok" readonly><button class="copy" data-t="tok">\u06A9\u067E\u06CC</button></div>
<p class="warn">\u062A\u0648\u06A9\u0646 \u0631\u0648 \u0645\u062B\u0644 \u0631\u0645\u0632 \u0646\u06AF\u0647 \u062F\u0627\u0631 \u0648 \u0628\u0647 \u06A9\u0633\u06CC \u0646\u062F\u0647. \u0647\u0631 \u0648\u0642\u062A \u062E\u0648\u0627\u0633\u062A\u06CC\u060C \u06CC\u0647 \u062A\u0648\u06A9\u0646 \u062A\u0627\u0632\u0647 \u0628\u0633\u0627\u0632 \u0648 \u0647\u0631 \u062F\u0648 \u0637\u0631\u0641 \u0631\u0648 \u0628\u0627 \u0647\u0645 \u0639\u0648\u0636 \u06A9\u0646.</p>
</div>
<script>
document.getElementById('make').onclick=async()=>{
  const r=await fetch('/api/token',{method:'POST'});
  const d=await r.json();
  if(!d.ok){alert('\u062E\u0637\u0627: '+(d.error||r.status));return;}
  document.getElementById('url').value=location.origin;
  document.getElementById('tok').value=d.token;
  document.getElementById('out').style.display='block';
};
document.querySelectorAll('.copy').forEach(b=>b.onclick=()=>{
  const i=document.getElementById(b.dataset.t);i.select();
  navigator.clipboard&&navigator.clipboard.writeText(i.value);
  b.textContent='\u06A9\u067E\u06CC \u0634\u062F';setTimeout(()=>b.textContent='\u06A9\u067E\u06CC',1500);
});
<\/script></main></body></html>`;
var Mailbox = class {
  static {
    __name(this, "Mailbox");
  }
  constructor(state) {
    this.state = state;
    this.messages = null;
    this.lastCursor = 0;
    this.waiters = /* @__PURE__ */ new Set();
  }
  async load() {
    if (this.messages === null) {
      this.messages = await this.state.storage.get("messages") ?? [];
      this.lastCursor = await this.state.storage.get("lastCursor") ?? 0;
      pruneExpired(this.messages);
    }
  }
  async persist() {
    if (this.messages.length === 0) {
      await this.state.storage.deleteAll();
      await this.state.storage.deleteAlarm();
      return;
    }
    await this.state.storage.put("messages", this.messages);
    await this.state.storage.put("lastCursor", this.lastCursor);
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
    if (request.method === "POST") {
      const raw = await request.text();
      let envelope;
      try {
        envelope = JSON.parse(raw);
      } catch {
        return fail(400, "invalid_json");
      }
      if (envelope === null || typeof envelope !== "object" || Array.isArray(envelope)) {
        return fail(400, "invalid_envelope");
      }
      const bytes = new TextEncoder().encode(raw).length;
      const result = appendMessage(this.messages, envelope, bytes, this.lastCursor);
      if (result.error) return fail(507, result.error);
      this.lastCursor = result.cursor;
      await this.persist();
      this.wake();
      return json(202, { ok: true, cursor: result.cursor });
    }
    if (request.method === "GET") {
      const after = Number(url.searchParams.get("after") ?? 0);
      const waitParsed = Number(url.searchParams.get("wait") ?? 0);
      if (!Number.isFinite(after) || after < 0 || !Number.isFinite(waitParsed) || waitParsed < 0) {
        return fail(400, "invalid_query");
      }
      const waitSeconds = Math.min(waitParsed, MAX_WAIT_SECONDS);
      let messages = messagesAfter(this.messages, after);
      if (messages.length === 0 && waitSeconds > 0) {
        if (this.waiters.size >= MAX_WAITERS_PER_MAILBOX) {
          return fail(429, "too_many_waiters", { "retry-after": "5" });
        }
        await new Promise((resolve) => {
          const finish = /* @__PURE__ */ __name(() => {
            clearTimeout(timer);
            this.waiters.delete(finish);
            resolve();
          }, "finish");
          const timer = setTimeout(finish, waitSeconds * 1e3);
          this.waiters.add(finish);
        });
        messages = messagesAfter(this.messages, after);
      }
      const cursor = messages.length > 0 ? messages[messages.length - 1].cursor : after;
      return json(200, {
        messages: messages.map((m) => ({ cursor: m.cursor, envelope: m.envelope })),
        cursor
      });
    }
    return fail(405, "method_not_allowed");
  }
};
var worker_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ip = request.headers.get("cf-connecting-ip") ?? "unknown";
    if (url.pathname === "/" || url.pathname === "/index.html") {
      if (request.method !== "GET") return fail(405, "method_not_allowed");
      return new Response(SITE, {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }
      });
    }
    if (url.pathname === "/healthz") {
      if (request.method !== "GET") return fail(405, "method_not_allowed");
      return json(200, { ok: true, service: "muse-desk-relay" });
    }
    if (url.pathname === "/api/token") {
      if (request.method !== "POST") return fail(405, "method_not_allowed");
      if (!env.RELAY_SECRET) return fail(500, "relay_secret_not_configured");
      if (tokenLimiter.limited(`token:${ip}`)) return fail(429, "rate_limited", { "retry-after": "60" });
      return json(200, { ok: true, token: await mintToken(env.RELAY_SECRET) });
    }
    const match = MAILBOX_ROUTE.exec(url.pathname);
    if (!match) return fail(404, "not_found");
    if (mailboxLimiter.limited(ip)) return fail(429, "rate_limited", { "retry-after": "60" });
    if (!await tokenOk(request.headers.get("authorization"), env.RELAY_SECRET, env.MASTER_TOKEN)) {
      return fail(401, "unauthorized");
    }
    if (!MAILBOX_ID.test(match[1])) return fail(400, "invalid_mailbox_id");
    if (request.method === "POST") {
      const length = Number(request.headers.get("content-length") ?? 0);
      if (length > MAX_BODY_BYTES) return fail(413, "payload_too_large");
    } else if (request.method !== "GET") {
      return fail(405, "method_not_allowed");
    }
    const id = env.MAILBOX.idFromName(match[1].toLowerCase());
    return env.MAILBOX.get(id).fetch(request);
  }
};
export {
  Mailbox,
  worker_default as default
};
//# sourceMappingURL=worker.js.map
