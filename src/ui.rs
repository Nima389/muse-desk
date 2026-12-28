// Local-only control panel server (127.0.0.1). Serves the Persian RTL UI
// and a token-protected JSON API for pairing, approvals, permissions,
// emergency stop, roots/projects and relay settings.
use crate::crypto::*;
use crate::json::{self, Value};
use crate::state::{now_ms, Pairing, Project, Shared, Tier};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

static BOUND_PORT: AtomicU16 = AtomicU16::new(0);

const INDEX_HTML: &str = include_str!("../ui/index.html");

pub fn ui_port() -> u16 {
    std::env::var("2BDESK_UI_PORT")
        .ok()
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
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if let Ok(stream) = stream {
                let shared_clone = shared.clone();
                std::thread::spawn(move || handle_connection(shared_clone, stream));
            }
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

    // Everything else needs the local token (constant-time compare).
    let token_ok = {
        let st = shared.inner.lock().unwrap();
        match req.header("x-2bdesk-token") {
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

    if req.method == "POST" {
        let content_type = req.header("content-type").unwrap_or("");
        if !content_type.to_lowercase().starts_with("application/json") {
            respond_json(&mut stream, 400, &error_json("content-type باید application/json باشد"));
            return;
        }
        let body = json::parse(&req.body).unwrap_or(Value::Obj(vec![]));
        let result = handle_post(&shared, &path_only, &body);
        match result {
            Ok(()) => respond_json(&mut stream, 200, &ok_json()),
            Err(msg) => respond_json(&mut stream, 400, &error_json(&msg)),
        }
        return;
    }

    respond_json(&mut stream, 404, &error_json("یافت نشد"));
}

fn state_json(shared: &Arc<Shared>) -> Value {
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

fn handle_post(shared: &Arc<Shared>, path: &str, body: &Value) -> Result<(), String> {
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
                });
            }
            shared.audit("local.pairing", "code-created", "کد جفت‌سازی ساخته شد");
            Ok(())
        }
        "/api/pair/cancel" => {
            let mut st = shared.inner.lock().unwrap();
            st.pairing = None;
            Ok(())
        }
        "/api/pause" => {
            let paused = body.get("paused").and_then(|v| v.as_bool()).unwrap_or(true);
            if paused {
                shared.emergency_pause();
            } else {
                shared.resume();
            }
            Ok(())
        }
        "/api/trust" => {
            let minutes = body.get("minutes").and_then(|v| v.as_u64()).unwrap_or(0);
            {
                let mut st = shared.inner.lock().unwrap();
                st.trust_until = if minutes == 0 {
                    0
                } else {
                    now_ms() + minutes.min(240) * 60 * 1000
                };
            }
            shared.audit("local.trust", "set", &format!("{} دقیقه", minutes));
            Ok(())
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
            Ok(())
        }
        "/api/roots/remove" => {
            let path = body.get("path").and_then(|v| v.as_str()).ok_or("مسیر لازم است")?;
            {
                let mut st = shared.inner.lock().unwrap();
                st.roots.retain(|r| r != path);
            }
            shared.save();
            shared.audit("local.roots", "removed", path);
            Ok(())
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
            Ok(())
        }
        "/api/projects/remove" => {
            let name = body.get("name").and_then(|v| v.as_str()).ok_or("نام لازم است")?;
            {
                let mut st = shared.inner.lock().unwrap();
                st.projects.retain(|p| p.name != name);
            }
            shared.save();
            shared.audit("local.projects", "removed", name);
            Ok(())
        }
        "/api/relay" => {
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let token = body.get("token").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !url.is_empty() {
                crate::net::relay_url_allowed(&url)?;
            }
            {
                let mut st = shared.inner.lock().unwrap();
                st.relay_url = url.clone();
                st.persisted_relay_url = url.clone();
                if !token.is_empty() {
                    // empty token field means "keep existing"
                    st.relay_token = token.clone();
                    st.persisted_relay_token = token;
                }
                st.relay_connected = false;
                st.relay_last_error = String::new();
            }
            shared.save();
            shared.audit("local.relay", "configured", &url);
            Ok(())
        }
        _ => {
            // /api/pending/{id}/approve|deny
            // /api/clients/{fp}/revoke|tier
            let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
            if parts.len() == 4 && parts[0] == "api" && parts[1] == "pending" {
                let approved = match parts[3] {
                    "approve" => true,
                    "deny" => false,
                    _ => return Err("مسیر نامعتبر".into()),
                };
                if shared.resolve_pending(parts[2], approved) {
                    Ok(())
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
                            Ok(())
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
                            Ok(())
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
