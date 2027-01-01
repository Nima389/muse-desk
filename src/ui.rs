// Local-only control panel server (127.0.0.1). Serves the Persian RTL UI
// and a token-protected JSON API for pairing, approvals, permissions,
// emergency stop, roots/projects and relay settings.
use crate::crypto::*;
use crate::json::{self, Value};
use crate::state::{env_var, now_ms, ApprovalOutcome, Pairing, Project, Shared, Tier};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

static BOUND_PORT: AtomicU16 = AtomicU16::new(0);

const INDEX_HTML: &str = include_str!("../ui/index.html");

/// Hard cap for a temporary-trust window: 24 hours. The panel enforces
/// the same cap in the UI; this is the authoritative check, so a direct
/// API call cannot grant a longer window either.
pub const MAX_TRUST_MINUTES: u64 = 1440;

fn validate_trust_minutes(minutes: u64) -> Result<(), String> {
    if minutes > MAX_TRUST_MINUTES {
        return Err("بازه اعتماد حداکثر ۲۴ ساعت (۱۴۴۰ دقیقه) است".into());
    }
    Ok(())
}

/// Relay credential from a POST /api/relay body: `api_key` is
/// preferred, `token` remains for compatibility with older panels.
/// The format is deliberately not validated here — the relay decides
/// (an mdk1.* API key, a legacy token, or a self-hosted token). An
/// empty value means "keep the existing credential".
fn relay_credential_from_body(body: &Value) -> String {
    for field in ["api_key", "token"] {
        if let Some(v) = body.get(field).and_then(|v| v.as_str()) {
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    String::new()
}

pub fn ui_port() -> u16 {
    env_var("MUSEDESK_UI_PORT", "2BDESK_UI_PORT")
        .and_then(|v| v.parse().ok())
        .unwrap_or(8765)
}

pub fn ui_url(shared: &Arc<Shared>) -> String {
    let token = {
        let st = shared.inner.lock().unwrap();
        st.ui_token.clone()
    };
    let bound = BOUND_PORT.load(Ordering::SeqCst);
    let port = if bound != 0 { bound } else { ui_port() };
    format!("http://127.0.0.1:{}/?t={}", port, token)
}

pub fn start_ui_server(shared: Arc<Shared>) -> Result<u16, String> {
    let base_port = ui_port();
    let mut listener = None;
    let mut bound_port = base_port;
    for offset in 0..10 {
        let port = base_port + offset;
        match std::net::TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => {
                listener = Some(l);
                bound_port = port;
                break;
            }
            Err(_) => continue,
        }
    }
    let listener = listener.ok_or_else(|| format!("پورت پنل محلی {} آزاد نیست", base_port))?;
    BOUND_PORT.store(bound_port, Ordering::SeqCst);
    // Local trust boundary: the Tauri shell (same user) reads the panel
    // token and the actually-bound panel port from the data dir to open
    // the panel (the port can differ from the 8765 default when that
    // port was taken). The data dir is inside the user's profile; the
    // token never leaves 127.0.0.1.
    {
        let token = shared.inner.lock().unwrap().ui_token.clone();
        for (name, contents) in [
            ("ui-token.txt", token),
            ("panel-port.txt", bound_port.to_string()),
        ] {
            let path = shared.data_dir.join(name);
            if std::fs::write(&path, &contents).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let shared_clone = shared.clone();
            std::thread::spawn(move || handle_connection(shared_clone, stream));
        }
    });
    Ok(bound_port)
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_request(stream: &mut std::net::TcpStream) -> Option<Request> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).ok();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return None;
        }
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }
    if content_length > 1024 * 1024 {
        return None;
    }
    let mut body_bytes = buf[header_end..].to_vec();
    while body_bytes.len() < content_length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&chunk[..n]);
    }
    body_bytes.truncate(content_length);
    Some(Request {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body_bytes).to_string(),
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn respond(stream: &mut std::net::TcpStream, status: u16, content_type: &str, body: &str) {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nConnection: close\r\n\r\n{}",
        status,
        status_text,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
}

fn respond_json(stream: &mut std::net::TcpStream, status: u16, value: &Value) {
    respond(stream, status, "application/json; charset=utf-8", &value.to_string());
}

fn ok_json() -> Value {
    Value::obj(vec![("ok", Value::from(true))])
}

fn error_json(msg: &str) -> Value {
    Value::obj(vec![
        ("ok", Value::from(false)),
        ("error", Value::from(msg)),
    ])
}

fn handle_connection(shared: Arc<Shared>, mut stream: std::net::TcpStream) {
    let Some(req) = read_request(&mut stream) else {
        return;
    };
    // DNS-rebinding / CSRF guard: the Host header must be exactly a
    // loopback name with our bound port (prefix matches would accept
    // 127.0.0.1.evil.example), and a browser Origin, when present, must
    // be this same loopback origin.
    let bound = BOUND_PORT.load(Ordering::SeqCst);
    let port = if bound != 0 { bound } else { ui_port() };
    let host = req.header("host").unwrap_or("");
    let allowed_hosts = [
        format!("127.0.0.1:{}", port),
        format!("localhost:{}", port),
        format!("[::1]:{}", port),
    ];
    if !allowed_hosts.iter().any(|h| h == host) {
        respond_json(&mut stream, 401, &error_json("host نامعتبر"));
        return;
    }
    if let Some(origin) = req.header("origin") {
        let allowed_origins: Vec<String> =
            allowed_hosts.iter().map(|h| format!("http://{}", h)).collect();
        if !allowed_origins.iter().any(|o| o == origin) {
            respond_json(&mut stream, 401, &error_json("origin نامعتبر"));
            return;
        }
    }
    if let Some(site) = req.header("sec-fetch-site") {
        if site != "same-origin" && site != "none" {
            respond_json(&mut stream, 401, &error_json("درخواست cross-site رد شد"));
            return;
        }
    }
    let path_only = req.path.split('?').next().unwrap_or("/").to_string();

    if req.method == "GET" && (path_only == "/" || path_only == "/index.html") {
        respond(&mut stream, 200, "text/html; charset=utf-8", INDEX_HTML);
        return;
    }

    // Unauthenticated identity/health probe for the Tauri shell: it
    // must confirm the process on the panel port really is this agent
    // (not some other local HTTP server) before navigating the webview
    // to it with the panel token. Reveals nothing beyond app name,
    // version and the bound port, and only to loopback callers that
    // already passed the Host/Origin guard above.
    if req.method == "GET" && path_only == "/api/health" {
        respond_json(
            &mut stream,
            200,
            &Value::obj(vec![
                ("ok", Value::from(true)),
                ("app", Value::from("musedesk")),
                ("version", Value::from(env!("CARGO_PKG_VERSION"))),
                ("port", Value::from(port as u64)),
            ]),
        );
        return;
    }

    // Everything else needs the local token (constant-time compare).
    let token_ok = {
        let st = shared.inner.lock().unwrap();
        match req
            .header("x-musedesk-token")
            .or_else(|| req.header("x-2bdesk-token"))
        {
            Some(provided) => {
                let expected = st.ui_token.as_bytes();
                let provided = provided.as_bytes();
                let mut diff = (expected.len() ^ provided.len()) as u8;
                for i in 0..expected.len().max(provided.len()) {
                    let a = expected.get(i).copied().unwrap_or(0);
                    let b = provided.get(i).copied().unwrap_or(0);
                    diff |= a ^ b;
                }
                diff == 0 && !expected.is_empty()
            }
            None => false,
        }
    };
    if !token_ok {
        respond_json(&mut stream, 401, &error_json("توکن پنل نامعتبر است؛ پنل را از آیکن کنار ساعت باز کنید"));
        return;
    }

    if req.method == "GET" && path_only == "/api/state" {
        respond_json(&mut stream, 200, &state_json(&shared));
        return;
    }

    // Chat API (same token + Host/Origin/CSRF guards as every /api/*
    // route above; the token header itself is the CSRF proof):
    //   GET    /api/chat/conversations
    //   POST   /api/chat/conversations              {title?}
    //   GET    /api/chat/conversations/<id>
    //   POST   /api/chat/conversations/<id>/messages {text}
    //   DELETE /api/chat/conversations/<id>
    if let Some(route) = chat_route(&path_only) {
        match req.method.as_str() {
            "GET" => {
                let (status, value) = handle_chat_get(&shared, &route);
                respond_json(&mut stream, status, &value);
                return;
            }
            "DELETE" => {
                let (status, value) = handle_chat_delete(&shared, &route);
                respond_json(&mut stream, status, &value);
                return;
            }
            "POST" => {
                let content_type = req.header("content-type").unwrap_or("");
                if !content_type.to_lowercase().starts_with("application/json") {
                    respond_json(&mut stream, 400, &error_json("content-type باید application/json باشد"));
                    return;
                }
                let body = json::parse(&req.body).unwrap_or(Value::Obj(vec![]));
                let (status, value) = handle_chat_post(&shared, &route, &body);
                respond_json(&mut stream, status, &value);
                return;
            }
            _ => {}
        }
    }

    if req.method == "POST" {
        let content_type = req.header("content-type").unwrap_or("");
        if !content_type.to_lowercase().starts_with("application/json") {
            respond_json(&mut stream, 400, &error_json("content-type باید application/json باشد"));
            return;
        }
        let body = json::parse(&req.body).unwrap_or(Value::Obj(vec![]));
        let result = handle_post(&shared, &path_only, &body);
        match result {
            Ok(value) => respond_json(&mut stream, 200, &value),
            Err(msg) => respond_json(&mut stream, 400, &error_json(&msg)),
        }
        return;
    }

    respond_json(&mut stream, 404, &error_json("یافت نشد"));
}

fn state_json(shared: &Arc<Shared>) -> Value {
    // UI state computation enforces trust expiry first.
    shared.enforce_trust_expiry();
    let st = shared.inner.lock().unwrap();
    let now = now_ms();
    let pairing = match &st.pairing {
        Some(p) if p.expires_at > now => Value::obj(vec![
            ("active", Value::from(true)),
            ("code", Value::from(p.code.clone())),
            ("expires_in", Value::from((p.expires_at - now) / 1000)),
        ]),
        _ => Value::obj(vec![
            ("active", Value::from(false)),
            ("code", Value::Null),
            ("expires_in", Value::from(0u64)),
        ]),
    };
    let clients: Vec<Value> = st
        .clients
        .iter()
        .map(|c| {
            Value::obj(vec![
                ("name", Value::from(c.name.clone())),
                ("fingerprint", Value::from(c.fingerprint.clone())),
                ("tier", Value::from(c.tier.as_str())),
                ("paired_at", Value::from(c.paired_at)),
                ("last_seen", Value::from(c.last_seen)),
                ("proto_version", Value::from(c.proto_version)),
                ("session_active", Value::from(c.session.is_some())),
            ])
        })
        .collect();
    let mut pending: Vec<Value> = st
        .pending
        .values()
        .map(|p| {
            Value::obj(vec![
                ("id", Value::from(p.id.clone())),
                ("method", Value::from(p.method.clone())),
                ("summary", Value::from(p.summary.clone())),
                (
                    "expires_in",
                    Value::from(p.expires_at.saturating_sub(now) / 1000),
                ),
                ("risk_score", Value::from(p.risk_score as u64)),
                ("risk_level", Value::from(p.risk_level.clone())),
                (
                    "risk_reasons",
                    Value::Arr(
                        p.risk_reasons.iter().map(|r| Value::from(r.clone())).collect(),
                    ),
                ),
                ("explanation_fa", Value::from(p.explanation_fa.clone())),
                ("explanation_en", Value::from(p.explanation_en.clone())),
                (
                    "client_fingerprint",
                    p.client_fingerprint
                        .clone()
                        .map(Value::from)
                        .unwrap_or(Value::Null),
                ),
            ])
        })
        .collect();
    pending.sort_by_key(|p| p.get("expires_in").and_then(|v| v.as_u64()).unwrap_or(0));
    Value::obj(vec![
        ("version", Value::from(env!("CARGO_PKG_VERSION"))),
        ("device_name", Value::from(st.device_name.clone())),
        ("paused", Value::from(st.paused)),
        (
            "relay",
            Value::obj(vec![
                ("url", Value::from(st.relay_url.clone())),
                ("connected", Value::from(st.relay_connected)),
                ("last_error", Value::from(st.relay_last_error.clone())),
                ("preset", Value::from(st.relay_preset.clone())),
            ]),
        ),
        ("pairing", pairing),
        ("clients", Value::Arr(clients)),
        ("pending", Value::Arr(pending)),
        (
            "roots",
            Value::Arr(st.roots.iter().map(|r| Value::from(r.clone())).collect()),
        ),
        (
            "projects",
            Value::Arr(
                st.projects
                    .iter()
                    .map(|p| {
                        Value::obj(vec![
                            ("name", Value::from(p.name.clone())),
                            ("path", Value::from(p.path.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "trust_until",
            if st.trust_until > now {
                Value::from(st.trust_until)
            } else {
                Value::Null
            },
        ),
        (
            "trust_remaining_s",
            Value::from(st.trust_until.saturating_sub(now) / 1000),
        ),
        ("trust_fallback", Value::from(st.trust_fallback.as_str())),
        ("language", Value::from(st.language.clone())),
        ("relay_preset", Value::from(st.relay_preset.clone())),
        (
            "audit_tail",
            Value::Arr(
                st.audit_tail
                    .iter()
                    .rev()
                    .take(50)
                    .map(|e| {
                        Value::obj(vec![
                            ("ts", e.get("ts").cloned().unwrap_or(Value::Null)),
                            ("method", e.get("method").cloned().unwrap_or(Value::Null)),
                            ("decision", e.get("decision").cloned().unwrap_or(Value::Null)),
                            ("detail", e.get("detail").cloned().unwrap_or(Value::Null)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

/// Parsed /api/chat/... route. Conversation ids are hex, so no
/// percent-decoding is needed.
#[derive(Debug, PartialEq)]
enum ChatRoute {
    List,
    One(String),
    Messages(String),
}

fn chat_route(path: &str) -> Option<ChatRoute> {
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    match parts.as_slice() {
        ["api", "chat", "conversations"] => Some(ChatRoute::List),
        ["api", "chat", "conversations", id] if !id.is_empty() => {
            Some(ChatRoute::One(id.to_string()))
        }
        ["api", "chat", "conversations", id, "messages"] if !id.is_empty() => {
            Some(ChatRoute::Messages(id.to_string()))
        }
        _ => None,
    }
}

/// Map a chat storage error to (HTTP status, {ok:false,error,code}).
fn chat_error_response(err: (String, String)) -> (u16, Value) {
    let (code, msg) = err;
    let status = match code.as_str() {
        "chat_not_found" => 404,
        "chat_io" => 500,
        _ => 400,
    };
    (
        status,
        Value::obj(vec![
            ("ok", Value::from(false)),
            ("error", Value::from(msg)),
            ("code", Value::from(code)),
        ]),
    )
}

fn handle_chat_get(shared: &Arc<Shared>, route: &ChatRoute) -> (u16, Value) {
    match route {
        ChatRoute::List => (
            200,
            Value::obj(vec![
                ("ok", Value::from(true)),
                ("conversations", shared.chat_list()),
            ]),
        ),
        ChatRoute::One(id) => match shared.chat_get(id) {
            Ok(conversation) => (
                200,
                Value::obj(vec![
                    ("ok", Value::from(true)),
                    ("conversation", conversation),
                ]),
            ),
            Err(e) => chat_error_response(e),
        },
        ChatRoute::Messages(_) => (404, error_json("یافت نشد")),
    }
}

fn handle_chat_delete(shared: &Arc<Shared>, route: &ChatRoute) -> (u16, Value) {
    match route {
        ChatRoute::One(id) => match shared.chat_delete(id) {
            Ok(()) => {
                shared.audit("local.chat", "deleted", id);
                (200, ok_json())
            }
            Err(e) => chat_error_response(e),
        },
        _ => (404, error_json("یافت نشد")),
    }
}

fn handle_chat_post(shared: &Arc<Shared>, route: &ChatRoute, body: &Value) -> (u16, Value) {
    match route {
        ChatRoute::List => {
            // {title?}: absent/null/empty leaves the title empty and
            // the first user message auto-titles the conversation.
            let title = match body.get("title") {
                None | Some(Value::Null) => None,
                Some(Value::Str(s)) => Some(s.as_str()),
                Some(_) => return (400, error_json("title باید متن باشد")),
            };
            match shared.chat_create(title) {
                Ok(conversation) => {
                    let id = conversation
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    shared.audit("local.chat", "created", &id);
                    (
                        200,
                        Value::obj(vec![
                            ("ok", Value::from(true)),
                            ("conversation", conversation),
                        ]),
                    )
                }
                Err(e) => chat_error_response(e),
            }
        }
        ChatRoute::Messages(id) => {
            // {text}: appended as role "user", delivered=false until
            // the paired Muse client collects it via chat.poll.
            let Some(text) = body.get("text").and_then(|v| v.as_str()) else {
                return (400, error_json("text لازم است"));
            };
            match shared.chat_append(id, "user", text) {
                Ok((message, conversation)) => {
                    // Audit the event, never the message text.
                    shared.audit("local.chat", "message", id);
                    (
                        200,
                        Value::obj(vec![
                            ("ok", Value::from(true)),
                            ("message", message),
                            ("conversation", conversation),
                        ]),
                    )
                }
                Err(e) => chat_error_response(e),
            }
        }
        ChatRoute::One(_) => (404, error_json("یافت نشد")),
    }
}

fn handle_post(shared: &Arc<Shared>, path: &str, body: &Value) -> Result<Value, String> {
    match path {
        "/api/pair/start" => {
            let secret = random_vec(16);
            let code = b32_encode_grouped(&secret);
            {
                let mut st = shared.inner.lock().unwrap();
                st.pairing = Some(Pairing {
                    secret,
                    code,
                    expires_at: now_ms() + 10 * 60 * 1000,
                    cursor: 0,
                    cursor_v2: 0,
                });
            }
            shared.audit("local.pairing", "code-created", "کد جفت‌سازی ساخته شد");
            Ok(ok_json())
        }
        "/api/pair/cancel" => {
            let mut st = shared.inner.lock().unwrap();
            st.pairing = None;
            Ok(ok_json())
        }
        "/api/pause" => {
            let paused = body.get("paused").and_then(|v| v.as_bool()).unwrap_or(true);
            if paused {
                shared.emergency_pause();
            } else {
                shared.resume();
            }
            Ok(ok_json())
        }
        "/api/update/check" => {
            // Panel-initiated update check (local user action).
            crate::update::update_check().map_err(|(_, msg)| msg)
        }
        "/api/update/apply" => {
            // Clicking Apply in the local panel IS the user confirmation;
            // hash verification still happens inside update_apply.
            shared.audit("local.update", "apply", "نصب به‌روزرسانی از پنل");
            crate::update::update_apply(shared, body).map_err(|(_, msg)| msg)
        }
        "/api/trust" => {
            // {minutes: N} custom window 1..=1440 (24 hours max);
            // 0 cancels and immediately drops Trusted clients to the
            // fallback tier.
            let minutes = match body.get("minutes") {
                None => 0,
                Some(v) => v.as_u64().ok_or("minutes باید عدد باشد")?,
            };
            validate_trust_minutes(minutes)?;
            if minutes == 0 {
                shared.end_trust("trust-cancelled");
            } else {
                {
                    let mut st = shared.inner.lock().unwrap();
                    st.trust_until = now_ms() + minutes * 60 * 1000;
                }
                shared.save();
                shared.audit("local.trust", "set", &format!("{} دقیقه", minutes));
            }
            let (trust_until, remaining) = {
                let st = shared.inner.lock().unwrap();
                (
                    st.trust_until,
                    st.trust_until.saturating_sub(now_ms()) / 1000,
                )
            };
            Ok(Value::obj(vec![
                ("ok", Value::from(true)),
                (
                    "trust_until",
                    if trust_until > 0 {
                        Value::from(trust_until)
                    } else {
                        Value::Null
                    },
                ),
                ("trust_remaining_s", Value::from(remaining)),
            ]))
        }
        "/api/audit/verify" => {
            // Recompute the hash chain over audit.log.1 (rotated) and
            // audit.log; see verify_audit_chain for the exact rules.
            let result = verify_audit_chain(&shared.data_dir);
            shared.audit(
                "local.audit",
                if result.valid {
                    "verify-ok"
                } else {
                    "verify-failed"
                },
                &format!("{} entries checked", result.entries),
            );
            Ok(Value::obj(vec![
                ("ok", Value::from(true)),
                ("valid", Value::from(result.valid)),
                ("entries", Value::from(result.entries)),
                ("anchored", Value::from(result.anchored)),
                (
                    "broken_file",
                    result.broken_file.map(Value::from).unwrap_or(Value::Null),
                ),
                (
                    "broken_line",
                    result.broken_line.map(Value::from).unwrap_or(Value::Null),
                ),
            ]))
        }
        "/api/settings" => {
            // {trust_fallback?: "observe"|"act", language?: "fa"|"en",
            //  relay_preset?: "custom"|"deepnote"|"cloudflare"}
            {
                let mut st = shared.inner.lock().unwrap();
                if let Some(v) = body.get("trust_fallback") {
                    match v.as_str() {
                        Some("observe") => st.trust_fallback = Tier::Observe,
                        Some("act") => st.trust_fallback = Tier::Act,
                        _ => return Err("trust_fallback باید observe یا act باشد".into()),
                    }
                }
                if let Some(v) = body.get("language") {
                    match v.as_str() {
                        Some("fa") => st.language = "fa".to_string(),
                        Some("en") => st.language = "en".to_string(),
                        _ => return Err("language باید fa یا en باشد".into()),
                    }
                }
                if let Some(v) = body.get("relay_preset") {
                    match v.as_str() {
                        Some("custom") => st.relay_preset = "custom".to_string(),
                        Some("deepnote") => st.relay_preset = "deepnote".to_string(),
                        Some("cloudflare") => st.relay_preset = "cloudflare".to_string(),
                        _ => return Err("relay_preset باید custom یا deepnote یا cloudflare باشد".into()),
                    }
                }
            }
            shared.save();
            let st = shared.inner.lock().unwrap();
            Ok(Value::obj(vec![
                ("ok", Value::from(true)),
                ("trust_fallback", Value::from(st.trust_fallback.as_str())),
                ("language", Value::from(st.language.clone())),
                ("relay_preset", Value::from(st.relay_preset.clone())),
            ]))
        }
        "/api/roots/add" => {
            let path = body.get("path").and_then(|v| v.as_str()).ok_or("مسیر لازم است")?;
            let p = std::path::Path::new(path);
            if !p.is_dir() {
                return Err(format!("پوشه وجود ندارد: {}", path));
            }
            {
                let mut st = shared.inner.lock().unwrap();
                if !st.roots.iter().any(|r| r == path) {
                    st.roots.push(path.to_string());
                }
            }
            shared.save();
            shared.audit("local.roots", "added", path);
            Ok(ok_json())
        }
        "/api/roots/remove" => {
            let path = body.get("path").and_then(|v| v.as_str()).ok_or("مسیر لازم است")?;
            {
                let mut st = shared.inner.lock().unwrap();
                st.roots.retain(|r| r != path);
            }
            shared.save();
            shared.audit("local.roots", "removed", path);
            Ok(ok_json())
        }
        "/api/projects/add" => {
            let name = body.get("name").and_then(|v| v.as_str()).ok_or("نام لازم است")?;
            let path = body.get("path").and_then(|v| v.as_str()).ok_or("مسیر لازم است")?;
            if !std::path::Path::new(path).is_dir() {
                return Err(format!("پوشه پروژه وجود ندارد: {}", path));
            }
            // Optional tasks object {name: command}
            let mut tasks = Vec::new();
            if let Some(Value::Obj(pairs)) = body.get("tasks") {
                for (k, v) in pairs {
                    if let Some(cmd) = v.as_str() {
                        tasks.push((k.clone(), cmd.to_string()));
                    }
                }
            }
            {
                let mut st = shared.inner.lock().unwrap();
                st.projects.retain(|p| p.name != name);
                st.projects.push(Project {
                    name: name.to_string(),
                    path: path.to_string(),
                    tasks,
                });
            }
            shared.save();
            shared.audit("local.projects", "added", &format!("{} -> {}", name, path));
            Ok(ok_json())
        }
        "/api/projects/remove" => {
            let name = body.get("name").and_then(|v| v.as_str()).ok_or("نام لازم است")?;
            {
                let mut st = shared.inner.lock().unwrap();
                st.projects.retain(|p| p.name != name);
            }
            shared.save();
            shared.audit("local.projects", "removed", name);
            Ok(ok_json())
        }
        "/api/relay" => {
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            // api_key preferred, token for compatibility; the value
            // is stored in the existing relay_token field either way
            // (no config migration) and sent as Bearer unchanged.
            let credential = relay_credential_from_body(body);
            if !url.is_empty() {
                crate::net::relay_url_allowed(&url)?;
            }
            let preset = body
                .get("relay_preset")
                .or_else(|| body.get("preset"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let Some(preset) = &preset {
                if preset != "custom" && preset != "deepnote" && preset != "cloudflare" {
                    return Err("relay_preset باید custom یا deepnote یا cloudflare باشد".into());
                }
            }
            {
                let mut st = shared.inner.lock().unwrap();
                if let Some(preset) = preset {
                    st.relay_preset = preset;
                }
                st.relay_url = url.clone();
                st.persisted_relay_url = url.clone();
                if !credential.is_empty() {
                    // empty credential field means "keep existing"
                    st.relay_token = credential.clone();
                    st.persisted_relay_token = credential;
                }
                st.relay_connected = false;
                st.relay_last_error = String::new();
            }
            shared.save();
            // Never audit the credential or the key-id URL path.
            shared.audit("local.relay", "configured", "api-key configured");
            Ok(ok_json())
        }
        _ => {
            // /api/pending/{id}/approve|deny|correction|decide
            // /api/clients/{fp}/revoke|tier
            let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
            if parts.len() == 4 && parts[0] == "api" && parts[1] == "pending" {
                // Backward compatible: /approve and /deny with no body,
                // plus /correction and /decide with
                // {decision: "approve"|"deny"|"correction", feedback}.
                // A body decision wins over the path suffix.
                let decision = body
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or(parts[3]);
                let outcome = match decision {
                    "approve" | "approved" => ApprovalOutcome::Approved,
                    "deny" | "denied" => ApprovalOutcome::Denied,
                    "correction" => {
                        let feedback = body
                            .get("feedback")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if feedback.trim().is_empty() {
                            return Err("برای اصلاح، متن بازخورد لازم است".into());
                        }
                        if feedback.chars().count() > 4000 {
                            return Err("متن بازخورد بیش از حد طولانی است".into());
                        }
                        ApprovalOutcome::Correction(feedback)
                    }
                    _ => return Err("مسیر نامعتبر".into()),
                };
                if shared.resolve_pending(parts[2], outcome) {
                    Ok(ok_json())
                } else {
                    Err("درخواست پیدا نشد یا منقضی شده است".into())
                }
            } else if parts.len() == 4 && parts[0] == "api" && parts[1] == "clients" {
                let fingerprint = parts[2];
                match parts[3] {
                    "revoke" => {
                        shared.deny_pending_for_client(fingerprint);
                        let removed = {
                            let mut st = shared.inner.lock().unwrap();
                            let before = st.clients.len();
                            st.clients.retain(|c| c.fingerprint != fingerprint);
                            before != st.clients.len()
                        };
                        if removed {
                            shared.save();
                            shared.audit("local.clients", "revoked", fingerprint);
                            Ok(ok_json())
                        } else {
                            Err("دستگاه پیدا نشد".into())
                        }
                    }
                    "tier" => {
                        let tier = Tier::parse(body.get("tier").and_then(|v| v.as_str()).unwrap_or("observe"));
                        let found = {
                            let mut st = shared.inner.lock().unwrap();
                            if let Some(c) = st.clients.iter_mut().find(|c| c.fingerprint == fingerprint) {
                                c.tier = tier;
                                true
                            } else {
                                false
                            }
                        };
                        if found {
                            shared.save();
                            shared.audit("local.clients", "tier", &format!("{} -> {}", fingerprint, tier.as_str()));
                            Ok(ok_json())
                        } else {
                            Err("دستگاه پیدا نشد".into())
                        }
                    }
                    _ => Err("مسیر نامعتبر".into()),
                }
            } else {
                Err("مسیر نامعتبر".into())
            }
        }
    }
}

/// Result of re-walking the audit hash chain on disk.
struct AuditVerify {
    valid: bool,
    /// Entries that verified cleanly before any break.
    entries: u64,
    /// True when the first surviving entry chains from the genesis
    /// hash (all-zero prev). False after log rotation has discarded
    /// the oldest segment: the surviving chain is still internally
    /// verified, but its first link points at a rotated-away entry.
    anchored: bool,
    broken_file: Option<&'static str>,
    broken_line: Option<u64>,
}

/// Verify the hash-chained audit log in `data_dir` (`audit.log.1`, the
/// rotated segment, followed by the active `audit.log`). Each entry's
/// hash is recomputed exactly as `Shared::audit` computed it
/// (`prev|ts|method|decision|detail`, SHA-256 hex) and each `prev`
/// must equal the previous entry's hash. A torn final line in the
/// active log (an append in flight while we read) is ignored; any
/// other unparseable or mismatched line is reported as the break.
fn verify_audit_chain(data_dir: &std::path::Path) -> AuditVerify {
    let mut result = AuditVerify {
        valid: true,
        entries: 0,
        anchored: false,
        broken_file: None,
        broken_line: None,
    };
    let mut expected_prev: Option<String> = None;
    for name in ["audit.log.1", "audit.log"] {
        let content = match std::fs::read_to_string(data_dir.join(name)) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                result.valid = false;
                result.broken_file = Some(name);
                return result;
            }
        };
        let lines: Vec<&str> = content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let line_no = idx as u64 + 1;
            if line.trim().is_empty() {
                continue;
            }
            let entry = match json::parse(line) {
                Ok(v) => v,
                Err(_) => {
                    // Tolerate only a torn tail of the active log.
                    let torn_tail =
                        name == "audit.log" && idx + 1 == lines.len() && !content.ends_with('\n');
                    if torn_tail {
                        break;
                    }
                    result.valid = false;
                    result.broken_file = Some(name);
                    result.broken_line = Some(line_no);
                    return result;
                }
            };
            let fields = (
                entry.get("ts").and_then(|v| v.as_u64()),
                entry.get("method").and_then(|v| v.as_str()),
                entry.get("decision").and_then(|v| v.as_str()),
                entry.get("detail").and_then(|v| v.as_str()),
                entry.get("prev").and_then(|v| v.as_str()),
                entry.get("hash").and_then(|v| v.as_str()),
            );
            let (ts, method, decision, detail, prev, hash) = match fields {
                (Some(ts), Some(m), Some(d), Some(detail), Some(p), Some(h)) => {
                    (ts, m, d, detail, p, h)
                }
                _ => {
                    result.valid = false;
                    result.broken_file = Some(name);
                    result.broken_line = Some(line_no);
                    return result;
                }
            };
            match &expected_prev {
                None => {
                    result.anchored = prev == "0".repeat(64);
                }
                Some(expected) if prev != expected => {
                    result.valid = false;
                    result.broken_file = Some(name);
                    result.broken_line = Some(line_no);
                    return result;
                }
                _ => {}
            }
            let recomputed = sha256_hex(
                format!("{}|{}|{}|{}|{}", prev, ts, method, decision, detail).as_bytes(),
            );
            if recomputed != hash {
                result.valid = false;
                result.broken_file = Some(name);
                result.broken_line = Some(line_no);
                return result;
            }
            result.entries += 1;
            expected_prev = Some(hash.to_string());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_credential_prefers_api_key_over_token() {
        let both = json::parse(r#"{"api_key":"mdk1.aaa","token":"legacy"}"#).unwrap();
        assert_eq!(relay_credential_from_body(&both), "mdk1.aaa");
        let legacy_only = json::parse(r#"{"token":"legacy"}"#).unwrap();
        assert_eq!(relay_credential_from_body(&legacy_only), "legacy");
        // Empty api_key (panel "keep existing") falls back to token.
        let empty_key = json::parse(r#"{"api_key":"","token":"legacy"}"#).unwrap();
        assert_eq!(relay_credential_from_body(&empty_key), "legacy");
        let neither = json::parse(r#"{"url":"https://relay.example.com"}"#).unwrap();
        assert_eq!(relay_credential_from_body(&neither), "");
        // Non-string values are ignored, not a panic.
        let wrong_type = json::parse(r#"{"api_key":42,"token":"legacy"}"#).unwrap();
        assert_eq!(relay_credential_from_body(&wrong_type), "legacy");
    }

    #[test]
    fn chat_routes_parse() {
        assert_eq!(
            chat_route("/api/chat/conversations"),
            Some(ChatRoute::List)
        );
        assert_eq!(
            chat_route("/api/chat/conversations/abc123"),
            Some(ChatRoute::One("abc123".into()))
        );
        assert_eq!(
            chat_route("/api/chat/conversations/abc123/messages"),
            Some(ChatRoute::Messages("abc123".into()))
        );
        assert_eq!(chat_route("/api/chat"), None);
        assert_eq!(chat_route("/api/chat/conversations/a/b/c"), None);
        assert_eq!(chat_route("/api/state"), None);
    }

    #[test]
    fn trust_window_capped_at_24h() {
        assert!(validate_trust_minutes(0).is_ok());
        assert!(validate_trust_minutes(480).is_ok());
        assert!(validate_trust_minutes(MAX_TRUST_MINUTES).is_ok());
        assert!(validate_trust_minutes(MAX_TRUST_MINUTES + 1).is_err());
        assert!(validate_trust_minutes(10080).is_err());
    }

    fn audit_line(
        prev: &str,
        ts: u64,
        method: &str,
        decision: &str,
        detail: &str,
    ) -> (String, String) {
        let hash =
            sha256_hex(format!("{}|{}|{}|{}|{}", prev, ts, method, decision, detail).as_bytes());
        let line = Value::obj(vec![
            ("ts", Value::from(ts)),
            ("method", Value::from(method)),
            ("decision", Value::from(decision)),
            ("detail", Value::from(detail)),
            ("prev", Value::from(prev)),
            ("hash", Value::from(hash.clone())),
        ])
        .to_string();
        (line, hash)
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("musedesk-ui-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn audit_chain_verifies_and_detects_tamper() {
        let dir = temp_dir("audit");
        let genesis = "0".repeat(64);
        let (l1, h1) = audit_line(&genesis, 1000, "shell.run", "approved", "echo hi");
        let (l2, h2) = audit_line(&h1, 2000, "file.read", "executed", "a.txt");
        let (l3, _h3) = audit_line(&h2, 3000, "local.pause", "paused", "stop");
        std::fs::write(dir.join("audit.log"), format!("{}\n{}\n{}\n", l1, l2, l3)).unwrap();

        let ok = verify_audit_chain(&dir);
        assert!(ok.valid);
        assert_eq!(ok.entries, 3);
        assert!(ok.anchored);

        // Tamper with the middle entry's detail: its hash no longer
        // recomputes, so the break is reported at that line.
        let tampered = l2.replace("a.txt", "b.txt");
        std::fs::write(
            dir.join("audit.log"),
            format!("{}\n{}\n{}\n", l1, tampered, l3),
        )
        .unwrap();
        let bad = verify_audit_chain(&dir);
        assert!(!bad.valid);
        assert_eq!(bad.entries, 1);
        assert_eq!(bad.broken_file, Some("audit.log"));
        assert_eq!(bad.broken_line, Some(2));

        // Deleting the middle entry breaks the prev link of the third.
        std::fs::write(dir.join("audit.log"), format!("{}\n{}\n", l1, l3)).unwrap();
        let gap = verify_audit_chain(&dir);
        assert!(!gap.valid);
        assert_eq!(gap.broken_line, Some(2));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_chain_missing_log_is_empty_and_valid() {
        let dir = temp_dir("audit-empty");
        let result = verify_audit_chain(&dir);
        assert!(result.valid);
        assert_eq!(result.entries, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
