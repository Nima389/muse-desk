// Web portal for relay accounts (fa/RTL, single HTML page, no external
// assets), served by the Worker at GET /.
//
// XSS rule: every piece of dynamic data (email, key names, ids, dates,
// the one-time key) is rendered with textContent / input.value only.
// No HTML-string insertion of user data anywhere in the inline script.

export const PORTAL_CSP = [
  "default-src 'none'",
  "script-src 'unsafe-inline'",
  "style-src 'unsafe-inline'",
  "connect-src 'self'",
  "img-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

export const PORTAL_HTML = `<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Muse Desk Relay — حساب و کلید API</title>
<style>
*{box-sizing:border-box}
body{font-family:Vazirmatn,Tahoma,system-ui,sans-serif;background:#14100d;color:#f3e9dc;
margin:0;display:flex;min-height:100vh;align-items:flex-start;justify-content:center;padding:24px 0}
main{max-width:620px;width:94%;background:#1f1915;border:1px solid #3a2d22;border-radius:16px;padding:28px}
h1{font-size:22px;margin:0 0 8px}.accent{color:#e07a2f}
h2{font-size:16px;margin:26px 0 10px}
p{line-height:1.9;color:#cbb9a3;font-size:15px}
button{background:#e07a2f;color:#fff;border:0;border-radius:10px;padding:11px 20px;
font-size:15px;cursor:pointer;font-family:inherit}
button:hover{background:#c9661f}
button.ghost{background:#3a2d22;color:#f3e9dc}
button.danger{background:#8c2f22}
button:disabled{opacity:.5;cursor:default}
label{display:block;margin:16px 0 6px;font-size:13px;color:#cbb9a3}
input{width:100%;background:#14100d;color:#f3e9dc;border:1px solid #3a2d22;
border-radius:10px;padding:11px;font-family:inherit;font-size:15px}
input.ltr{direction:ltr;text-align:left;font-family:monospace;font-size:13px}
.row{display:flex;gap:8px}.row input{flex:1}
.tabs{display:flex;gap:8px;margin:18px 0 4px}
.tabs button{flex:1;background:#3a2d22;color:#cbb9a3}
.tabs button.active{background:#e07a2f;color:#fff}
.hidden{display:none!important}
.msg{border-radius:10px;padding:11px 14px;margin:14px 0;font-size:14px;line-height:1.8}
.msg.err{background:#3d1a14;color:#f0b8a8}
.msg.ok{background:#1d2f1a;color:#b8e0ae}
.key{border:1px solid #3a2d22;border-radius:12px;padding:14px;margin:10px 0;background:#191310}
.key .name{font-weight:bold}
.key .meta{color:#a08b74;font-size:13px;line-height:1.9}
.key .meta .mono{direction:ltr;unicode-bidi:embed;font-family:monospace}
.key.revoked{opacity:.55}
.badge{display:inline-block;border-radius:999px;padding:1px 10px;font-size:12px;
background:#3a2d22;color:#cbb9a3;margin-inline-start:8px}
.badge.rev{background:#8c2f22;color:#fff}
.top{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.email{direction:ltr;unicode-bidi:embed;color:#cbb9a3;font-size:14px}
.warn{font-size:13px;color:#a08b74;line-height:1.9}
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.7);display:flex;
align-items:center;justify-content:center;padding:16px}
.modal{background:#1f1915;border:1px solid #e07a2f;border-radius:16px;padding:24px;
max-width:560px;width:100%}
</style></head><body><main>
<h1>Muse Desk <span class="accent">Relay</span></h1>
<p>سرور ریلی عمومی روی Cloudflare. یک حساب بساز، برای هر دستگاه یک کلید API
جداگانه بگیر و آدرس اختصاصی همان کلید را با خود کلید در تنظیمات Muse Desk و
کلاینتت بگذار. پیام‌ها سرتاسری رمزنگاری‌اند؛ ریلی محتوایشان را نمی‌بیند و هیچ
ترافیکی را عبور نمی‌دهد، فقط صندوق پستی رمزنگاری‌شده است.</p>
<div id="msg" class="msg hidden"></div>

<section id="authBox">
  <div class="tabs">
    <button id="tabLogin" class="active" type="button">ورود</button>
    <button id="tabRegister" type="button">ثبت‌نام</button>
  </div>
  <label for="email">ایمیل</label>
  <input id="email" class="ltr" type="email" autocomplete="email">
  <label for="password">رمز عبور (حداقل ۱۰ کاراکتر)</label>
  <input id="password" class="ltr" type="password" autocomplete="current-password">
  <p><button id="authSubmit" type="button">ورود</button></p>
  <p class="warn">ایمیل فقط شناسه حساب است و تأییدیه‌ای برایش فرستاده نمی‌شود؛
  رمز را جایی امن نگه دار، بازیابی رمز با ایمیل نداریم.</p>
</section>

<section id="accountBox" class="hidden">
  <div class="top">
    <div>حساب: <span class="email" id="accountEmail"></span></div>
    <button id="logout" class="ghost" type="button">خروج</button>
  </div>

  <h2>کلیدهای API</h2>
  <div id="keyList"></div>
  <label for="keyName">نام کلید جدید (مثلاً: لپ‌تاپ)</label>
  <div class="row">
    <input id="keyName" maxlength="60">
    <button id="createKey" type="button">ساخت کلید</button>
  </div>
  <p class="warn">حداکثر ۱۰ کلید فعال. ابطال یک کلید روی بقیه اثری ندارد و
  حداکثر تا ۳۰ ثانیه بعد در همه‌جا اعمال می‌شود.</p>

  <h2>تغییر رمز عبور</h2>
  <label for="curPw">رمز فعلی</label>
  <input id="curPw" class="ltr" type="password" autocomplete="current-password">
  <label for="nextPw">رمز جدید (حداقل ۱۰ کاراکتر)</label>
  <input id="nextPw" class="ltr" type="password" autocomplete="new-password">
  <p><button id="changePw" type="button">تغییر رمز</button></p>
</section>

<p class="warn">توکن‌های قدیمی (mdr1) هنوز کار می‌کنند ولی منسوخ شده‌اند؛
برای دستگاه‌های جدید از کلید API استفاده کن.</p>
</main>

<div id="overlay" class="overlay hidden">
  <div class="modal" role="dialog" aria-modal="true">
    <h2>کلید جدید ساخته شد</h2>
    <p class="warn">این کلید فقط همین یک بار نمایش داده می‌شود و دیگر قابل
    مشاهده نیست. همین حالا هر دو را در تنظیمات Muse Desk و کلاینتت بگذار و
    جای امنی نگه دار.</p>
    <label for="newUrl">آدرس اختصاصی این کلید (Relay URL)</label>
    <div class="row"><input id="newUrl" class="ltr" readonly>
    <button class="ghost" id="copyUrl" type="button">کپی</button></div>
    <label for="newKey">کلید API</label>
    <div class="row"><input id="newKey" class="ltr" readonly>
    <button class="ghost" id="copyKey" type="button">کپی</button></div>
    <p><button id="closeModal" type="button">نگه‌اش داشتم، ببند</button></p>
  </div>
</div>

<script>
'use strict';
var mode = 'login';
var ERRORS = {
  invalid_email: 'ایمیل معتبر نیست.',
  password_length: 'رمز عبور باید بین ۱۰ تا ۱۲۸ کاراکتر باشد.',
  email_taken: 'با این ایمیل قبلاً حساب ساخته شده؛ وارد شو.',
  bad_credentials: 'ایمیل یا رمز عبور درست نیست.',
  account_locked: 'حساب به‌خاطر تلاش‌های ناموفق موقتاً قفل است؛ کمی بعد دوباره امتحان کن.',
  rate_limited: 'درخواست‌ها زیاد شد؛ یک دقیقه صبر کن.',
  invalid_name: 'نام کلید باید بین ۱ تا ۶۰ کاراکتر باشد.',
  key_limit_reached: 'به سقف ۱۰ کلید فعال رسیدی؛ اول یکی را باطل کن.',
  key_not_found: 'این کلید پیدا نشد.',
  unauthorized: 'نشستت تمام شده؛ دوباره وارد شو.',
  accounts_not_configured: 'حساب کاربری روی این ریلی هنوز فعال نشده است.',
  cross_origin: 'درخواست از مبدأ نامعتبر رد شد.'
};
function el(id) { return document.getElementById(id); }
function showMsg(text, ok) {
  var m = el('msg');
  m.textContent = text;
  m.className = 'msg ' + (ok ? 'ok' : 'err');
}
function hideMsg() { el('msg').className = 'msg hidden'; }
function errText(data, status) {
  if (data && ERRORS[data.error]) return ERRORS[data.error];
  return 'خطا (' + status + ')';
}
async function api(path, options) {
  var r = await fetch(path, options || {});
  var data = null;
  try { data = await r.json(); } catch (e) { data = null; }
  return { status: r.status, data: data };
}
function postJson(path, body) {
  return api(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body || {})
  });
}
function setMode(next) {
  mode = next;
  el('tabLogin').className = next === 'login' ? 'active' : '';
  el('tabRegister').className = next === 'register' ? 'active' : '';
  el('authSubmit').textContent = next === 'login' ? 'ورود' : 'ساخت حساب';
  el('password').autocomplete = next === 'login' ? 'current-password' : 'new-password';
  hideMsg();
}
el('tabLogin').onclick = function () { setMode('login'); };
el('tabRegister').onclick = function () { setMode('register'); };

function relTime(sec) {
  if (!sec) return 'هنوز استفاده نشده';
  var diff = Math.floor(Date.now() / 1000) - sec;
  if (diff < 60) return 'همین حالا';
  if (diff < 3600) return Math.floor(diff / 60) + ' دقیقه پیش';
  if (diff < 86400) return Math.floor(diff / 3600) + ' ساعت پیش';
  return Math.floor(diff / 86400) + ' روز پیش';
}
function fmtDate(sec) {
  try { return new Date(sec * 1000).toLocaleString('fa-IR'); }
  catch (e) { return new Date(sec * 1000).toLocaleString(); }
}
function renderKeys(keys) {
  var list = el('keyList');
  list.textContent = '';
  if (!keys.length) {
    var p = document.createElement('p');
    p.className = 'warn';
    p.textContent = 'هنوز کلیدی نداری؛ اولین کلید را پایین بساز.';
    list.appendChild(p);
    return;
  }
  keys.forEach(function (k) {
    var box = document.createElement('div');
    box.className = 'key' + (k.revoked_at ? ' revoked' : '');
    var head = document.createElement('div');
    var name = document.createElement('span');
    name.className = 'name';
    name.textContent = k.name;
    head.appendChild(name);
    var badge = document.createElement('span');
    badge.className = 'badge' + (k.revoked_at ? ' rev' : '');
    badge.textContent = k.revoked_at ? 'باطل‌شده' : 'فعال';
    head.appendChild(badge);
    box.appendChild(head);
    var meta = document.createElement('div');
    meta.className = 'meta';
    var idSpan = document.createElement('span');
    idSpan.className = 'mono';
    idSpan.textContent = k.id.slice(0, 8) + '…';
    meta.appendChild(document.createTextNode('شناسه: '));
    meta.appendChild(idSpan);
    meta.appendChild(document.createElement('br'));
    meta.appendChild(document.createTextNode('ساخته‌شده: ' + fmtDate(k.created_at)));
    meta.appendChild(document.createElement('br'));
    meta.appendChild(document.createTextNode('آخرین استفاده: ' + relTime(k.last_used_at)));
    box.appendChild(meta);
    if (!k.revoked_at) {
      var btn = document.createElement('button');
      btn.className = 'danger';
      btn.type = 'button';
      btn.textContent = 'ابطال کلید';
      btn.onclick = async function () {
        if (!confirm('کلید «' + k.name + '» باطل شود؟ دستگاه‌هایی که با آن وصل‌اند قطع می‌شوند.')) return;
        btn.disabled = true;
        var r = await postJson('/api/keys/' + k.id + '/revoke', {});
        if (r.status === 200) { showMsg('کلید باطل شد.', true); loadAccount(); }
        else { btn.disabled = false; showMsg(errText(r.data, r.status), false); }
      };
      var wrap = document.createElement('p');
      wrap.appendChild(btn);
      box.appendChild(wrap);
    }
    list.appendChild(box);
  });
}
async function loadAccount() {
  var r = await api('/api/keys');
  if (r.status === 200 && r.data && r.data.ok) {
    el('accountEmail').textContent = r.data.email;
    renderKeys(r.data.keys || []);
    el('authBox').className = 'hidden';
    el('accountBox').className = '';
    return true;
  }
  el('accountBox').className = 'hidden';
  el('authBox').className = '';
  if (r.data && r.data.error === 'accounts_not_configured') {
    showMsg(ERRORS.accounts_not_configured, false);
  }
  return false;
}
el('authSubmit').onclick = async function () {
  hideMsg();
  var email = el('email').value;
  var password = el('password').value;
  var path = mode === 'login' ? '/api/auth/login' : '/api/auth/register';
  el('authSubmit').disabled = true;
  try {
    var r = await postJson(path, { email: email, password: password });
    if ((r.status === 200 || r.status === 201) && r.data && r.data.ok) {
      el('password').value = '';
      showMsg(mode === 'login' ? 'وارد شدی.' : 'حسابت ساخته شد.', true);
      await loadAccount();
    } else {
      showMsg(errText(r.data, r.status), false);
    }
  } finally { el('authSubmit').disabled = false; }
};
el('logout').onclick = async function () {
  await postJson('/api/auth/logout', {});
  el('accountBox').className = 'hidden';
  el('authBox').className = '';
  showMsg('خارج شدی.', true);
};
el('createKey').onclick = async function () {
  hideMsg();
  var name = el('keyName').value;
  el('createKey').disabled = true;
  try {
    var r = await postJson('/api/keys', { name: name });
    if (r.status === 201 && r.data && r.data.ok) {
      el('keyName').value = '';
      el('newUrl').value = r.data.url;
      el('newKey').value = r.data.key;
      el('overlay').className = 'overlay';
      await loadAccount();
    } else {
      showMsg(errText(r.data, r.status), false);
    }
  } finally { el('createKey').disabled = false; }
};
function copyFrom(id, btn) {
  var input = el(id);
  input.select();
  if (navigator.clipboard) navigator.clipboard.writeText(input.value);
  var old = btn.textContent;
  btn.textContent = 'کپی شد';
  setTimeout(function () { btn.textContent = old; }, 1500);
}
el('copyUrl').onclick = function () { copyFrom('newUrl', el('copyUrl')); };
el('copyKey').onclick = function () { copyFrom('newKey', el('copyKey')); };
el('closeModal').onclick = function () {
  el('overlay').className = 'overlay hidden';
  el('newKey').value = '';
  el('newUrl').value = '';
};
el('changePw').onclick = async function () {
  hideMsg();
  var r = await postJson('/api/auth/password', {
    current: el('curPw').value, next: el('nextPw').value
  });
  if (r.status === 200 && r.data && r.data.ok) {
    el('curPw').value = '';
    el('nextPw').value = '';
    showMsg('رمز عبور عوض شد.', true);
  } else {
    showMsg(errText(r.data, r.status), false);
  }
};
loadAccount();
</script></body></html>`;
