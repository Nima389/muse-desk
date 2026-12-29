// Outbound relay transport (PC -> relay, so NAT is not a problem),
// end-to-end encrypted envelopes, pairing and per-client command loops.
// The relay only ever sees ciphertext envelopes in hashed mailboxes.
use crate::commands;
use crate::crypto::*;
use crate::json::{self, Value};
use crate::state::{
    derive_session, derive_session_v2, fingerprint_of, negotiate_proto, now_ms,
    ApprovalOutcome, Client, Shared, Tier, AAD_A2C_V1, AAD_A2C_V2,
    AAD_C2A_V1, AAD_C2A_V2, AAD_PAIR_V1, AAD_PAIR_V2,
};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------- tiny HTTP client ----------
struct Url {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Result<Url, String> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) || url.contains('#') {
        return Err("آدرس relay نامعتبر است".into());
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("آدرس relay باید با http:// یا https:// شروع شود: {}", url));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("آدرس relay نباید نام کاربری/رمز داشته باشد".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal: [::1] or [::1]:8787
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| "آدرس IPv6 نامعتبر است".to_string())?;
        let port = if tail.is_empty() {
            if https { 443 } else { 80 }
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "پورت نامعتبر")?
        } else {
            return Err("آدرس relay نامعتبر است".into());
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
                (h.to_string(), p.parse::<u16>().map_err(|_| "پورت نامعتبر")?)
            }
            _ => (authority.to_string(), if https { 443 } else { 80 }),
        }
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err("نام میزبان relay نامعتبر است".into());
    }
    Ok(Url { https, host, port, path: path.to_string() })
}

pub fn relay_url_allowed(url: &str) -> Result<(), String> {
    let parsed = parse_url(url)?;
    if parsed.https {
        return Ok(());
    }
    let local = matches!(parsed.host.as_str(), "localhost" | "127.0.0.1" | "::1");
    // The HTTP escape hatch exists only in debug builds (local tests);
    // a release binary must never send the relay token over plaintext.
    if local || (cfg!(debug_assertions) && crate::state::env_flag("MUSEDESK_ALLOW_HTTP", "2BDESK_ALLOW_HTTP")) {
        return Ok(());
    }
    Err("relay روی اینترنت باید HTTPS باشد (توکن relay روی HTTP لو می‌رود)".into())
}

pub fn http_request(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    body: Option<&str>,
    timeout_s: u64,
) -> Result<(u16, String), String> {
    let (status, _location, bytes) =
        http_request_ex(method, url, bearer, body, timeout_s, 8 * 1024 * 1024, "application/json")?;
    Ok((status, String::from_utf8_lossy(&bytes).to_string()))
}

/// Like http_request with a custom Accept header (GitHub API).
pub fn http_request_accept(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout_s: u64,
    accept: &str,
) -> Result<(u16, String), String> {
    let (status, _location, bytes) =
        http_request_ex(method, url, None, body, timeout_s, 8 * 1024 * 1024, accept)?;
    Ok((status, String::from_utf8_lossy(&bytes).to_string()))
}

/// GET binary content following up to 5 redirects. Every hop (including
/// the first) must be HTTPS (or loopback HTTP for tests) and, when
/// `allowed_hosts` is non-empty, its host must be in the list. This is
/// what keeps an update download from being redirected anywhere else.
pub fn http_get_bytes(
    url: &str,
    max_bytes: usize,
    allowed_hosts: &[&str],
    timeout_s: u64,
) -> Result<(u16, Vec<u8>), String> {
    let mut current = url.to_string();
    for _hop in 0..=5 {
        let parsed = parse_url(&current)?;
        let local = matches!(parsed.host.as_str(), "localhost" | "127.0.0.1" | "::1");
        if !parsed.https && !local {
            return Err("دانلود فقط از HTTPS مجاز است".into());
        }
        if !allowed_hosts.is_empty() && !allowed_hosts.contains(&parsed.host.as_str()) {
            return Err(format!("میزبان دانلود مجاز نیست: {}", parsed.host));
        }
        let (status, location, bytes) = http_request_ex(
            "GET",
            &current,
            None,
            None,
            timeout_s,
            max_bytes,
            "application/octet-stream",
        )?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let location = location.ok_or("پاسخ redirect بدون Location")?;
            current = if location.starts_with("https://") || location.starts_with("http://") {
                location
            } else if let Some(rest) = location.strip_prefix('/') {
                format!(
                    "{}://{}/{}",
                    if parsed.https { "https" } else { "http" },
                    authority_header(&parsed),
                    rest
                )
            } else {
                return Err("Location نامعتبر در redirect".into());
            };
            continue;
        }
        return Ok((status, bytes));
    }
    Err("redirect بیش از حد".into())
}

/// Core request returning (status, Location header, body bytes).
/// Redirects are never followed automatically (WinHTTP policy NEVER;
/// plain HTTP does not follow either) so callers decide.
fn http_request_ex(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    body: Option<&str>,
    timeout_s: u64,
    max_bytes: usize,
    accept: &str,
) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let parsed = parse_url(url)?;
    if parsed.https {
        #[cfg(windows)]
        {
            return winhttp::request(
                method,
                &parsed.host,
                parsed.port,
                &parsed.path,
                bearer,
                body,
                timeout_s,
                max_bytes,
                accept,
            );
        }
        #[cfg(not(windows))]
        {
            let _ = (method, bearer, body, timeout_s, max_bytes, accept);
            return Err("HTTPS در بیلد لینوکسی پشتیبانی نمی‌شود (روی ویندوز با WinHTTP کار می‌کند)".into());
        }
    }
    let addr = format!("{}:{}", parsed.host, parsed.port);
    let socket_addr = std::net::ToSocketAddrs::to_socket_addrs(&addr.as_str())
        .map_err(|e| format!("DNS {}: {}", parsed.host, e))?
        .next()
        .ok_or_else(|| format!("DNS {}: نتیجه‌ای نیست", parsed.host))?;
    let mut stream = std::net::TcpStream::connect_timeout(&socket_addr, Duration::from_secs(timeout_s.min(15)))
        .map_err(|e| format!("اتصال به relay: {}", e))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(timeout_s)))
        .ok();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .ok();
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: {}\r\nUser-Agent: MuseDesk/{}\r\n",
        method,
        parsed.path,
        authority_header(&parsed),
        accept,
        env!("CARGO_PKG_VERSION")
    );
    if let Some(token) = bearer {
        if !token.is_empty() {
            if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err("توکن relay نامعتبر است".into());
            }
            req.push_str(&format!("Authorization: Bearer {}\r\n", token));
        }
    }
    if let Some(body) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    if let Some(body) = body {
        req.push_str(body);
    }
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("ارسال به relay: {}", e))?;
    let mut raw = Vec::new();
    // Cap the response: a hostile/broken server must not exhaust memory.
    stream
        .take((max_bytes + 1024 * 1024) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("خواندن از relay: {}", e))?;
    parse_http_response_bytes(&raw, max_bytes)
}

fn authority_header(url: &Url) -> String {
    let default_port = if url.https { 443 } else { 80 };
    let host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    if url.port == default_port {
        host
    } else {
        format!("{}:{}", host, url.port)
    }
}

fn parse_http_response_bytes(
    raw: &[u8],
    max_bytes: usize,
) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("پاسخ HTTP نامعتبر")?;
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let body = &raw[header_end + 4..];
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("پاسخ HTTP نامعتبر از relay")?;
    let mut chunked = false;
    let mut location = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_lowercase();
            if k == "transfer-encoding" && v.to_lowercase().contains("chunked") {
                chunked = true;
            } else if k == "location" {
                location = Some(v.trim().to_string());
            }
        }
    }
    let body = if chunked {
        decode_chunked_bytes(body)
    } else {
        body.to_vec()
    };
    if body.len() > max_bytes {
        return Err("پاسخ بیش از حد بزرگ است".into());
    }
    Ok((status, location, body))
}

fn decode_chunked_bytes(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let Some(nl) = rest.windows(2).position(|w| w == b"\r\n") else { break };
        let size_str = String::from_utf8_lossy(&rest[..nl]).trim().to_string();
        let Ok(size) = usize::from_str_radix(size_str.split(';').next().unwrap_or(""), 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = nl + 2;
        let end = (start + size).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        rest = &rest[(end + 2).min(rest.len())..];
    }
    out
}

#[cfg(windows)]
mod winhttp {
    use std::ffi::c_void;

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(agent: *const u16, access: u32, proxy: *const u16, bypass: *const u16, flags: u32) -> *mut c_void;
        fn WinHttpConnect(session: *mut c_void, server: *const u16, port: u16, reserved: u32) -> *mut c_void;
        fn WinHttpOpenRequest(
            connect: *mut c_void, verb: *const u16, object: *const u16, version: *const u16,
            referrer: *const u16, accept: *const *const u16, flags: u32,
        ) -> *mut c_void;
        fn WinHttpSetTimeouts(request: *mut c_void, resolve: i32, connect: i32, send: i32, receive: i32) -> i32;
        fn WinHttpSetOption(handle: *mut c_void, option: u32, buffer: *mut c_void, length: u32) -> i32;
        fn WinHttpSendRequest(
            request: *mut c_void, headers: *const u16, headers_len: u32,
            optional: *mut c_void, optional_len: u32, total_len: u32, context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            request: *mut c_void, info_level: u32, name: *const u16, buffer: *mut c_void,
            buffer_len: *mut u32, index: *mut u32,
        ) -> i32;
        fn WinHttpReadData(request: *mut c_void, buffer: *mut c_void, to_read: u32, read: *mut u32) -> i32;
        fn WinHttpCloseHandle(h: *mut c_void) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn request(
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        bearer: Option<&str>,
        body: Option<&str>,
        timeout_s: u64,
        max_bytes: usize,
        accept: &str,
    ) -> Result<(u16, Option<String>, Vec<u8>), String> {
        unsafe {
            let agent = wide(&format!("MuseDesk/{}", env!("CARGO_PKG_VERSION")));
            // WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY = 4
            let session = WinHttpOpen(agent.as_ptr(), 4, std::ptr::null(), std::ptr::null(), 0);
            if session.is_null() {
                return Err(format!("WinHttpOpen failed: {}", GetLastError()));
            }
            let result = (|| {
                let host_w = wide(host);
                let connect = WinHttpConnect(session, host_w.as_ptr(), port, 0);
                if connect.is_null() {
                    return Err(format!("WinHttpConnect failed: {}", GetLastError()));
                }
                let result = (|| {
                    let verb = wide(method);
                    let object = wide(path);
                    // WINHTTP_FLAG_SECURE = 0x00800000
                    let request = WinHttpOpenRequest(
                        connect,
                        verb.as_ptr(),
                        object.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        0x0080_0000,
                    );
                    if request.is_null() {
                        return Err(format!("WinHttpOpenRequest failed: {}", GetLastError()));
                    }
                    let result = (|| {
                        let timeout_ms = (timeout_s * 1000) as i32;
                        WinHttpSetTimeouts(request, 10_000, 10_000, 15_000, timeout_ms);
                        // WINHTTP_OPTION_REDIRECT_POLICY (88) = NEVER (0):
                        // a relay must not redirect us (and our bearer
                        // token) to another origin.
                        let mut redirect_policy: u32 = 0;
                        WinHttpSetOption(
                            request,
                            88,
                            &mut redirect_policy as *mut u32 as *mut c_void,
                            4,
                        );
                        let mut headers = format!("Accept: {}\r\n", accept);
                        if let Some(token) = bearer {
                            if !token.is_empty() {
                                if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
                                    return Err("توکن relay نامعتبر است".into());
                                }
                                headers.push_str(&format!("Authorization: Bearer {}\r\n", token));
                            }
                        }
                        if body.is_some() {
                            headers.push_str("Content-Type: application/json\r\n");
                        }
                        let headers_w = wide(&headers);
                        let body_bytes = body.map(|b| b.as_bytes());
                        let ok = WinHttpSendRequest(
                            request,
                            headers_w.as_ptr(),
                            (headers_w.len() - 1) as u32,
                            body_bytes
                                .map(|b| b.as_ptr() as *mut c_void)
                                .unwrap_or(std::ptr::null_mut()),
                            body_bytes.map(|b| b.len() as u32).unwrap_or(0),
                            body_bytes.map(|b| b.len() as u32).unwrap_or(0),
                            0,
                        );
                        if ok == 0 {
                            return Err(format!("WinHttpSendRequest failed: {}", GetLastError()));
                        }
                        if WinHttpReceiveResponse(request, std::ptr::null_mut()) == 0 {
                            return Err(format!("WinHttpReceiveResponse failed: {}", GetLastError()));
                        }
                        let mut status: u32 = 0;
                        let mut status_len = 4u32;
                        let mut index = 0u32;
                        // WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER
                        WinHttpQueryHeaders(
                            request,
                            19 | 0x2000_0000,
                            std::ptr::null(),
                            &mut status as *mut u32 as *mut c_void,
                            &mut status_len,
                            &mut index,
                        );
                        // Location header (WINHTTP_QUERY_LOCATION = 33),
                        // for manual redirect handling by the caller.
                        let location = {
                            let mut buf = vec![0u16; 4096];
                            let mut len = (buf.len() * 2) as u32;
                            let mut idx = 0u32;
                            let ok = WinHttpQueryHeaders(
                                request,
                                33,
                                std::ptr::null(),
                                buf.as_mut_ptr() as *mut c_void,
                                &mut len,
                                &mut idx,
                            );
                            if ok != 0 && len >= 2 {
                                let units = (len as usize / 2).min(buf.len());
                                let end = buf[..units]
                                    .iter()
                                    .position(|&c| c == 0)
                                    .unwrap_or(units);
                                Some(String::from_utf16_lossy(&buf[..end]))
                            } else {
                                None
                            }
                        };
                        let mut data = Vec::new();
                        loop {
                            let mut buf = [0u8; 16384];
                            let mut read: u32 = 0;
                            if WinHttpReadData(
                                request,
                                buf.as_mut_ptr() as *mut c_void,
                                buf.len() as u32,
                                &mut read,
                            ) == 0
                            {
                                return Err(format!("WinHttpReadData failed: {}", GetLastError()));
                            }
                            if read == 0 {
                                break;
                            }
                            data.extend_from_slice(&buf[..read as usize]);
                            if data.len() > max_bytes {
                                return Err("پاسخ بیش از حد بزرگ است".into());
                            }
                        }
                        Ok((status as u16, location, data))
                    })();
                    WinHttpCloseHandle(request);
                    result
                })();
                WinHttpCloseHandle(connect);
                result
            })();
            WinHttpCloseHandle(session);
            result
        }
    }
}

// ---------- relay mailbox helpers ----------
fn relay_config(shared: &Arc<Shared>) -> (String, String) {
    let st = shared.inner.lock().unwrap();
    (st.relay_url.trim_end_matches('/').to_string(), st.relay_token.clone())
}

fn set_relay_status(shared: &Arc<Shared>, connected: bool, error: &str) {
    let mut st = shared.inner.lock().unwrap();
    st.relay_connected = connected;
    st.relay_last_error = error.to_string();
}

/// Relay failure. `transient` = gateway/network hiccup (502/503/504,
/// connection errors): retry with backoff and don't flap the panel's
/// connected state or show raw gateway HTML.
#[derive(Debug)]
struct RelayError {
    message: String,
    transient: bool,
}
impl RelayError {
    fn hard(message: String) -> Self { Self { message, transient: false } }
    fn transient(message: String) -> Self { Self { message, transient: true } }
}
impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

fn is_transient_status(status: u16) -> bool {
    matches!(status, 502 | 503 | 504)
}

/// Short panel-friendly error; never leaks raw HTML bodies.
fn relay_http_error(shared: &Arc<Shared>, method: &str, status: u16, body: &str) -> RelayError {
    if is_transient_status(status) {
        let lang = shared.inner.lock().unwrap().language.clone();
        let msg = if lang == "en" {
            format!("Relay temporarily unavailable (HTTP {}); retrying automatically.", status)
        } else {
            format!("ریلی موقتاً در دسترس نیست (خطای {})؛ خودکار دوباره تلاش می‌شود.", status)
        };
        return RelayError::transient(msg);
    }
    let trimmed = body.trim_start();
    if trimmed.starts_with('<') || trimmed.is_empty() {
        RelayError::hard(format!("relay {} {}", method, status))
    } else {
        RelayError::hard(format!(
            "relay {} {}: {}",
            method,
            status,
            body.chars().take(200).collect::<String>()
        ))
    }
}

fn relay_is_deepnote(shared: &Arc<Shared>) -> bool {
    let st = shared.inner.lock().unwrap();
    st.relay_preset == "deepnote" || st.relay_url.contains("deepnoteproject.com")
}

/// Deepnote's gateway 504s on long polls; cap its wait at 5s.
fn poll_wait_s(has_session: bool, deepnote: bool) -> u64 {
    if has_session { 2 } else if deepnote { 5 } else { 20 }
}

/// Backoff for consecutive transient failures: 2,4,8,16,30,30...
fn transient_backoff_s(consecutive: u32) -> u64 {
    (2u64 << consecutive.min(4)).min(30)
}

/// Record a relay error without flapping connected state on transient
/// failures. Returns sleep seconds before retrying.
fn note_relay_error(shared: &Arc<Shared>, e: &RelayError, consecutive: &mut u32) -> u64 {
    if e.transient {
        let wait = transient_backoff_s(*consecutive);
        *consecutive = consecutive.saturating_add(1);
        let mut st = shared.inner.lock().unwrap();
        st.relay_last_error = e.message.clone();
        wait
    } else {
        *consecutive = 0;
        set_relay_status(shared, false, &e.message);
        3
    }
}

fn relay_post(shared: &Arc<Shared>, mailbox: &str, envelope: &Value) -> Result<(), RelayError> {
    let (base, token) = relay_config(shared);
    if base.is_empty() {
        return Err(RelayError::hard("آدرس relay تنظیم نشده است".into()));
    }
    relay_url_allowed(&base).map_err(RelayError::hard)?;
    let url = format!("{}/v1/mailbox/{}/messages", base, mailbox);
    let (status, body) = http_request("POST", &url, Some(&token), Some(&envelope.to_string()), 20)
        .map_err(RelayError::transient)?;
    if status >= 300 {
        return Err(relay_http_error(shared, "POST", status, &body));
    }
    Ok(())
}

fn relay_poll(
    shared: &Arc<Shared>,
    mailbox: &str,
    after: u64,
    wait_s: u64,
) -> Result<Vec<(u64, Value)>, RelayError> {
    let (base, token) = relay_config(shared);
    if base.is_empty() {
        return Err(RelayError::hard("آدرس relay تنظیم نشده است".into()));
    }
    relay_url_allowed(&base).map_err(RelayError::hard)?;
    let url = format!(
        "{}/v1/mailbox/{}/messages?wait={}&after={}",
        base, mailbox, wait_s, after
    );
    let (status, body) = http_request("GET", &url, Some(&token), None, wait_s + 15)
        .map_err(RelayError::transient)?;
    if status >= 300 {
        return Err(relay_http_error(shared, "GET", status, &body));
    }
    let parsed = json::parse(&body)
        .map_err(|e| RelayError::transient(format!("پاسخ relay نامعتبر: {}", e)))?;
    let mut out = Vec::new();
    if let Some(messages) = parsed.get("messages").and_then(|v| v.as_arr()) {
        for m in messages {
            let cursor = m.get("cursor").and_then(|v| v.as_u64()).unwrap_or(0);
            if let Some(envelope) = m.get("envelope") {
                out.push((cursor, envelope.clone()));
            }
        }
    }
    Ok(out)
}

fn nonce_for_seq(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

#[cfg(test)]
fn envelope(from: &str, seq: u64, nonce: &[u8; 12], ct: &[u8]) -> Value {
    envelope_v(from, seq, nonce, ct, 1)
}

fn envelope_v(from: &str, seq: u64, nonce: &[u8; 12], ct: &[u8], version: u64) -> Value {
    Value::obj(vec![
        ("v", Value::from(version)),
        ("from", Value::from(from)),
        ("seq", Value::from(seq)),
        ("nonce", Value::from(b64_encode(nonce))),
        ("ct", Value::from(b64_encode(ct))),
    ])
}

/// Decrypt and authenticate an envelope. The envelope metadata (v, from,
/// seq, nonce) is NOT covered by the AEAD tag, so it is validated here:
/// for session traffic the nonce must be exactly the deterministic
/// seq-derived nonce, which binds seq to the ciphertext. Without this a
/// relay could replay an old command with a bumped seq and the agent
/// would execute it again.
///
/// `aads` are tried in order: v2 musedesk labels first, then the legacy
/// 2bdesk labels, so an old client still talks to a new agent.
fn decrypt_envelope_ex(
    key: &[u8; 32],
    aads: &[&[u8]],
    envelope: &Value,
    expected_from: &str,
    session_seq_nonce: bool,
    expected_versions: &[u64],
) -> Option<(u64, Value)> {
    let version = envelope.get("v").and_then(|v| v.as_u64())?;
    if !expected_versions.contains(&version) {
        return None;
    }
    if envelope.get("from").and_then(|v| v.as_str()) != Some(expected_from) {
        return None;
    }
    let seq = envelope.get("seq").and_then(|v| v.as_u64())?;
    let nonce_bytes = b64_decode(envelope.get("nonce").and_then(|v| v.as_str())?)?;
    if nonce_bytes.len() != 12 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_bytes);
    if session_seq_nonce {
        if nonce != nonce_for_seq(seq) {
            return None;
        }
    } else if seq != 0 {
        // Pairing envelopes use a random nonce and seq 0.
        return None;
    }
    let ct = b64_decode(envelope.get("ct").and_then(|v| v.as_str())?)?;
    if ct.len() > 4 * 1024 * 1024 {
        return None;
    }
    for aad in aads {
        if let Some(pt) = aead_decrypt(key, &nonce, aad, &ct) {
            let value = json::parse(std::str::from_utf8(&pt).ok()?).ok()?;
            return Some((seq, value));
        }
    }
    None
}

#[cfg(test)]
fn decrypt_envelope(
    key: &[u8; 32],
    aad: &[u8],
    envelope: &Value,
    expected_from: &str,
    session_seq_nonce: bool,
) -> Option<(u64, Value)> {
    decrypt_envelope_ex(key, &[aad], envelope, expected_from, session_seq_nonce, &[1])
}

/// How a message arrived, so the reply goes back the same way. Sending
/// uses v2 labels/keys only when the peer negotiated v2 (hello or v2
/// pairing); otherwise legacy v1 labels keep the old client working.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Transport {
    /// Legacy static keys + 2bdesk labels, envelope v=1.
    V1,
    /// Static keys but musedesk v2 labels, envelope v=2 (peer sent v2
    /// envelope without an ephemeral session).
    V2Static,
    /// Ephemeral session keys + musedesk v2 labels, envelope v=2.
    V2Session,
}

// ---------- pairing loop ----------
/// Pairing label set: v1 keeps a v0.1 client able to pair; v2 is the
/// MuseDesk rename. The agent polls both pairing mailboxes and replies
/// with the same label set the hello arrived on.
struct PairLabels {
    version: u64,
    mailbox_prefix: &'static [u8],
    key_info: &'static [u8],
    aad: &'static [u8],
}

const PAIR_V1: PairLabels = PairLabels {
    version: 1,
    mailbox_prefix: b"2bdesk/pair-mailbox/v1",
    key_info: b"2bdesk/pair-key/v1",
    aad: AAD_PAIR_V1,
};
const PAIR_V2: PairLabels = PairLabels {
    version: 2,
    mailbox_prefix: b"musedesk/pair-mailbox/v2",
    key_info: b"musedesk/pair-key/v2",
    aad: AAD_PAIR_V2,
};

fn pair_mailbox(secret: &[u8], labels: &PairLabels) -> String {
    let mut input = labels.mailbox_prefix.to_vec();
    input.extend_from_slice(secret);
    sha256_hex(&input)
}

fn pair_key(secret: &[u8], labels: &PairLabels) -> [u8; 32] {
    let v = hkdf_sha256(secret, &[], labels.key_info, 32);
    let mut key = [0u8; 32];
    key.copy_from_slice(&v);
    key
}

pub fn start_pairing_loop(shared: Arc<Shared>) {
    std::thread::spawn(move || loop {
        let pairing = {
            let st = shared.inner.lock().unwrap();
            st.pairing
                .as_ref()
                .map(|p| (p.secret.clone(), p.expires_at, p.cursor, p.cursor_v2))
        };
        let Some((secret, expires_at, cursor, cursor_v2)) = pairing else {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        };
        if now_ms() > expires_at {
            let mut st = shared.inner.lock().unwrap();
            st.pairing = None;
            drop(st);
            shared.audit("pairing", "expired", "کد جفت‌سازی منقضی شد");
            continue;
        }
        // Poll the v2 mailbox first, then the legacy v1 mailbox, so both
        // new and old clients can pair with the same code.
        let mut handled = false;
        for (labels, cur) in [(&PAIR_V2, cursor_v2), (&PAIR_V1, cursor)] {
            if handled {
                break;
            }
            let mailbox = pair_mailbox(&secret, labels);
            let key = pair_key(&secret, labels);
            match relay_poll(&shared, &mailbox, cur, 5) {
                Ok(messages) => {
                    set_relay_status(&shared, true, "");
                    for (msg_cursor, env) in messages {
                        {
                            let mut st = shared.inner.lock().unwrap();
                            if let Some(p) = st.pairing.as_mut() {
                                if labels.version == 2 {
                                    p.cursor_v2 = msg_cursor;
                                } else {
                                    p.cursor = msg_cursor;
                                }
                            }
                        }
                        if env.get("from").and_then(|v| v.as_str()) != Some("client") {
                            continue;
                        }
                        let Some((_, hello)) = decrypt_envelope_ex(
                            &key,
                            &[labels.aad],
                            &env,
                            "client",
                            false,
                            &[labels.version],
                        ) else {
                            continue;
                        };
                        if hello.get("type").and_then(|v| v.as_str()) != Some("pair_hello") {
                            continue;
                        }
                        handle_pair_hello(&shared, &key, &mailbox, &hello, labels);
                        handled = true;
                        break;
                    }
                }
                Err(e) => {
                    if e.transient {
                        let mut st = shared.inner.lock().unwrap();
                        st.relay_last_error = e.message.clone();
                    } else {
                        set_relay_status(&shared, false, &e.message);
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    });
}

fn handle_pair_hello(
    shared: &Arc<Shared>,
    pair_key: &[u8; 32],
    mailbox: &str,
    hello: &Value,
    labels: &PairLabels,
) {
    let client_name = hello
        .get("client_name")
        .and_then(|v| v.as_str())
        .unwrap_or("Muse")
        .chars()
        .take(64)
        .collect::<String>();
    let Some(client_pub_bytes) = hello
        .get("client_pub")
        .and_then(|v| v.as_str())
        .and_then(b64_decode)
        .filter(|b| b.len() == 32)
    else {
        return;
    };
    let client_nonce = hello
        .get("nonce")
        .and_then(|v| v.as_str())
        .and_then(b64_decode)
        .unwrap_or_default();
    if client_nonce.len() != 16 {
        shared.audit("pairing", "rejected-bad-nonce", &client_name);
        return;
    }
    // Freshness: hello ts is unix seconds (tolerate milliseconds).
    let ts_raw = hello.get("ts").and_then(|v| v.as_u64()).unwrap_or(0);
    let ts_ms = if ts_raw > 1_000_000_000_000 { ts_raw } else { ts_raw * 1000 };
    if ts_ms == 0 || now_ms().abs_diff(ts_ms) > 10 * 60 * 1000 {
        shared.audit("pairing", "rejected-stale-hello", &client_name);
        return;
    }
    let mut client_pub = [0u8; 32];
    client_pub.copy_from_slice(&client_pub_bytes);
    // Reject low-order public keys before bothering the user: the shared
    // secret must not be all zero.
    {
        let device_priv = shared.inner.lock().unwrap().device_priv;
        if is_zero(&x25519(&device_priv, &client_pub)) {
            shared.audit("pairing", "rejected-bad-key", &client_name);
            return;
        }
    }
    let fingerprint = fingerprint_of(&client_pub);
    // Protocol negotiation: explicit proto=2 opts into the ephemeral
    // session; anything else stays on v1 static keys + legacy labels.
    let proto = negotiate_proto(hello.get("proto").and_then(|v| v.as_u64()));
    let client_eph_pub = hello
        .get("eph_pub")
        .and_then(|v| v.as_str())
        .and_then(b64_decode)
        .filter(|b| b.len() == 32)
        .map(|b| {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b);
            k
        });

    let summary = format!(
        "جفت‌سازی دستگاه «{}» (اثر انگشت {}، پروتکل v{}) با سطح دسترسی «فقط مشاهده»",
        client_name, fingerprint, proto
    );
    let risk = crate::risk::assess("pairing", &Value::Obj(vec![]));
    let outcome = shared.request_approval("pairing", &summary, None, &risk);
    let approved = outcome == ApprovalOutcome::Approved;

    let device_nonce = random_vec(16);
    let (device_priv, device_name) = {
        let st = shared.inner.lock().unwrap();
        (st.device_priv, st.device_name.clone())
    };
    let device_pub = x25519_public(&device_priv);

    let reply = if approved {
        let (k_c2a, k_a2c, mb_agent, mb_client) =
            derive_session(&device_priv, &client_pub, &client_nonce, &device_nonce);
        // v2 client that sent an ephemeral key gets a session right
        // away; otherwise it can hello after pairing.
        let mut agent_eph_pub: Option<[u8; 32]> = None;
        let session = if proto == 2 {
            client_eph_pub.and_then(|eph| {
                let mut agent_eph_priv = [0u8; 32];
                random_bytes(&mut agent_eph_priv);
                let derived = derive_session_v2(
                    &device_priv,
                    &client_pub,
                    &agent_eph_priv,
                    &eph,
                    &client_nonce,
                    &device_nonce,
                );
                if derived.is_some() {
                    agent_eph_pub = Some(x25519_public(&agent_eph_priv));
                }
                derived
            })
        } else {
            None
        };
        let session_active = session.is_some();
        {
            let mut st = shared.inner.lock().unwrap();
            st.clients.retain(|c| c.fingerprint != fingerprint);
            st.clients.push(Client {
                name: client_name.clone(),
                pubkey: client_pub,
                fingerprint: fingerprint.clone(),
                tier: Tier::Observe,
                paired_at: now_ms(),
                last_seen: now_ms(),
                client_nonce: client_nonce.clone(),
                device_nonce: device_nonce.clone(),
                seq_in: 0,
                seq_out: 0,
                cursor: 0,
                k_c2a,
                k_a2c,
                mb_agent,
                mb_client,
                proto_version: proto,
                session,
            });
            st.pairing = None;
        }
        shared.save();
        shared.audit("pairing", "paired", &summary);
        crate::platform::notify("Muse Desk", &format!("دستگاه {} جفت شد", client_name));
        let mut pairs = vec![
            ("type", Value::from("pair_accept")),
            ("device_pub", Value::from(b64_encode(&device_pub))),
            ("device_name", Value::from(device_name)),
            ("nonce", Value::from(b64_encode(&device_nonce))),
            ("proto", Value::from(proto)),
            ("version", Value::from(env!("CARGO_PKG_VERSION"))),
            ("session", Value::from(session_active)),
            (
                "capabilities",
                Value::Arr(
                    [
                        "correction",
                        "chunked-files",
                        "conpty",
                        "multi-monitor",
                        "session-v2",
                        "update",
                        "risk",
                    ]
                    .iter()
                    .map(|c| Value::from(*c))
                    .collect(),
                ),
            ),
        ];
        if let Some(eph) = agent_eph_pub {
            pairs.push(("eph_pub", Value::from(b64_encode(&eph))));
        }
        Value::obj(pairs)
    } else {
        {
            let mut st = shared.inner.lock().unwrap();
            st.pairing = None;
        }
        shared.audit("pairing", "rejected", &summary);
        Value::obj(vec![("type", Value::from("pair_reject"))])
    };

    let mut nonce = [0u8; 12];
    random_bytes(&mut nonce);
    let ct = aead_encrypt(pair_key, &nonce, labels.aad, reply.to_string().as_bytes());
    let env = envelope_v("agent", 0, &nonce, &ct, labels.version);
    if let Err(e) = relay_post(shared, mailbox, &env) {
        set_relay_status(shared, false, &e.message);
    }
}

// ---------- per-client command loops ----------
static RUNNING_CLIENTS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

pub fn start_client_manager(shared: Arc<Shared>) {
    std::thread::spawn(move || loop {
        let fingerprints: Vec<String> = {
            let st = shared.inner.lock().unwrap();
            st.clients.iter().map(|c| c.fingerprint.clone()).collect()
        };
        for fp in fingerprints {
            let should_spawn = {
                let mut guard = RUNNING_CLIENTS.lock().unwrap();
                let set = guard.get_or_insert_with(HashSet::new);
                set.insert(fp.clone())
            };
            if should_spawn {
                let shared_clone = shared.clone();
                std::thread::spawn(move || client_loop(shared_clone, fp));
            }
        }
        std::thread::sleep(Duration::from_secs(3));
    });
}

fn get_client(shared: &Arc<Shared>, fingerprint: &str) -> Option<Client> {
    let st = shared.inner.lock().unwrap();
    st.clients.iter().find(|c| c.fingerprint == fingerprint).cloned()
}

/// Drop an expired v2 session (1 hour) so the client re-handshakes;
/// commands then fall back to the v1 mailbox until a new hello.
fn expire_session_if_stale(shared: &Arc<Shared>, fingerprint: &str) {
    let expired = {
        let mut st = shared.inner.lock().unwrap();
        match st.clients.iter_mut().find(|c| c.fingerprint == fingerprint) {
            Some(c) => match &c.session {
                Some(s) if !s.is_fresh(now_ms()) => {
                    c.session = None;
                    true
                }
                _ => false,
            },
            None => false,
        }
    };
    if expired {
        shared.save();
        shared.audit("session", "session-expired", fingerprint);
    }
}

fn client_loop(shared: Arc<Shared>, fingerprint: String) {
    let mut transient_failures: u32 = 0;
    loop {
        let Some(client) = get_client(&shared, &fingerprint) else {
            // revoked
            let mut guard = RUNNING_CLIENTS.lock().unwrap();
            if let Some(set) = guard.as_mut() {
                set.remove(&fingerprint);
            }
            return;
        };
        let (relay_url, _) = relay_config(&shared);
        if relay_url.is_empty() {
            set_relay_status(&shared, false, "آدرس relay تنظیم نشده است");
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }
        expire_session_if_stale(&shared, &fingerprint);
        let client = get_client(&shared, &fingerprint).unwrap_or(client);
        let has_session = client.session.is_some();
        // With a live v2 session we alternate short polls on the v1 and
        // v2 mailboxes; without one, long-poll the v1 mailbox only.
        let wait_s = poll_wait_s(has_session, relay_is_deepnote(&shared));
        match relay_poll(&shared, &client.mb_agent, client.cursor, wait_s) {
            Ok(messages) => {
                transient_failures = 0;
                set_relay_status(&shared, true, "");
                for (cursor, env) in messages {
                    {
                        let mut st = shared.inner.lock().unwrap();
                        if let Some(c) = st.clients.iter_mut().find(|c| c.fingerprint == fingerprint) {
                            c.cursor = cursor;
                            c.last_seen = now_ms();
                        }
                    }
                    if env.get("from").and_then(|v| v.as_str()) != Some("client") {
                        continue;
                    }
                    // Static-key mailbox: accept v2 labels (renamed
                    // client without a session) and legacy v1 labels.
                    let env_version = env.get("v").and_then(|v| v.as_u64()).unwrap_or(1);
                    let transport = if env_version == 2 {
                        Transport::V2Static
                    } else {
                        Transport::V1
                    };
                    let aads: &[&[u8]] = if env_version == 2 {
                        &[AAD_C2A_V2, AAD_C2A_V1]
                    } else {
                        &[AAD_C2A_V1, AAD_C2A_V2]
                    };
                    match decrypt_envelope_ex(&client.k_c2a, aads, &env, "client", true, &[1, 2]) {
                        Some((seq, command)) => {
                            process_message(&shared, &fingerprint, seq, command, transport)
                        }
                        None => {
                            shared.audit("relay", "decrypt-failed", "پیام نامعتبر رد شد");
                        }
                    }
                }
                shared.save();
            }
            Err(e) => {
                let wait = note_relay_error(&shared, &e, &mut transient_failures);
                std::thread::sleep(Duration::from_secs(wait));
                continue;
            }
        }
        // v2 session mailbox.
        let Some(client) = get_client(&shared, &fingerprint) else {
            continue;
        };
        let Some(session) = client.session.clone() else {
            continue;
        };
        match relay_poll(&shared, &session.mb_agent, session.cursor, 2) {
            Ok(messages) => {
                transient_failures = 0;
                set_relay_status(&shared, true, "");
                for (cursor, env) in messages {
                    {
                        let mut st = shared.inner.lock().unwrap();
                        if let Some(c) = st.clients.iter_mut().find(|c| c.fingerprint == fingerprint) {
                            if let Some(s) = c.session.as_mut() {
                                s.cursor = cursor;
                            }
                            c.last_seen = now_ms();
                        }
                    }
                    if env.get("from").and_then(|v| v.as_str()) != Some("client") {
                        continue;
                    }
                    let Some(seq) = env.get("seq").and_then(|v| v.as_u64()) else {
                        continue;
                    };
                    let key = session.key_for("c2a", seq);
                    match decrypt_envelope_ex(
                        &key,
                        &[AAD_C2A_V2, AAD_C2A_V1],
                        &env,
                        "client",
                        true,
                        &[1, 2],
                    ) {
                        Some((seq, command)) => process_message(
                            &shared,
                            &fingerprint,
                            seq,
                            command,
                            Transport::V2Session,
                        ),
                        None => {
                            shared.audit("relay", "decrypt-failed-v2", "پیام نامعتبر رد شد");
                        }
                    }
                }
                shared.save();
            }
            Err(e) => {
                let wait = note_relay_error(&shared, &e, &mut transient_failures);
                std::thread::sleep(Duration::from_secs(wait));
            }
        }
    }
}

/// Anti-replay gate + dispatch. `seq` is global across v1/v2 transports
/// and sessions, so replay protection survives re-handshakes.
fn process_message(
    shared: &Arc<Shared>,
    fingerprint: &str,
    seq: u64,
    command: Value,
    transport: Transport,
) {
    let accepted = {
        let mut st = shared.inner.lock().unwrap();
        if let Some(c) = st.clients.iter_mut().find(|c| c.fingerprint == fingerprint) {
            // Strictly increasing, with a sane jump cap so a single
            // message cannot poison seq_in forever.
            if seq > c.seq_in && seq <= c.seq_in.saturating_add(1_000_000) {
                c.seq_in = seq;
                true
            } else {
                false
            }
        } else {
            false
        }
    };
    if !accepted {
        shared.audit("relay", "replay-rejected", &format!("seq={}", seq));
        return;
    }
    shared.save();
    if command.get("type").and_then(|v| v.as_str()) == Some("hello") {
        handle_hello(shared, fingerprint, &command, transport);
        return;
    }
    let shared_clone = shared.clone();
    let fp_clone = fingerprint.to_string();
    std::thread::spawn(move || {
        handle_command(&shared_clone, &fp_clone, seq, &command, transport);
    });
}

/// v2 session handshake over the static-key mailbox:
/// client -> {"type":"hello","proto":2,"eph_pub":b64,"nonce":b64(16),
///            "ts":ms,"seq":n}   (encrypted with v1 static key/labels,
///            or v2 labels if the client already renamed)
/// agent  -> {"type":"hello_ack","proto":2,"eph_pub":b64,
///            "nonce":b64(16),"version":...,"epoch_messages":100,
///            "session_max_age_s":3600}  (same static transport)
/// Afterwards commands use the session mailboxes/keys (see
/// state::derive_session_v2 for the exact derivation).
fn handle_hello(shared: &Arc<Shared>, fingerprint: &str, hello: &Value, transport: Transport) {
    // Correlation echo: after an outage, acks for hellos queued in the
    // relay sit ahead of the current hello's ack in the client mailbox.
    // The client matches hello_seq + client_nonce to skip stale acks
    // instead of deriving a session from the wrong ephemeral keys.
    let hello_seq = hello.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let client_nonce_b64 = hello
        .get("nonce")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let reject = |shared: &Arc<Shared>, reason: &str| {
        shared.audit("session", "hello-rejected", reason);
        let reply = Value::obj(vec![
            ("type", Value::from("hello_reject")),
            ("reason", Value::from(reason)),
            ("hello_seq", Value::from(hello_seq)),
            ("client_nonce", Value::from(client_nonce_b64.clone())),
        ]);
        send_payload(shared, fingerprint, transport, reply);
    };
    if transport == Transport::V2Session {
        reject(shared, "hello must arrive on the static mailbox");
        return;
    }
    if negotiate_proto(hello.get("proto").and_then(|v| v.as_u64())) != 2 {
        reject(shared, "unsupported proto");
        return;
    }
    let Some(client_eph_pub) = hello
        .get("eph_pub")
        .and_then(|v| v.as_str())
        .and_then(b64_decode)
        .filter(|b| b.len() == 32)
        .map(|b| {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b);
            k
        })
    else {
        reject(shared, "bad eph_pub");
        return;
    };
    let client_nonce = hello
        .get("nonce")
        .and_then(|v| v.as_str())
        .and_then(b64_decode)
        .unwrap_or_default();
    if client_nonce.len() != 16 {
        reject(shared, "bad nonce");
        return;
    }
    let ts = hello.get("ts").and_then(|v| v.as_u64()).unwrap_or(0);
    let ts_ms = if ts > 1_000_000_000_000 { ts } else { ts * 1000 };
    // A hello queued in the relay during an outage is useless once the
    // client's hello wait (<=15s) has passed: establishing that session
    // only replaces the live one and leaves a stale ack in the client
    // mailbox. Reject hellos older than 60s; tolerate future clock skew.
    let now = now_ms();
    if ts_ms == 0 || now.saturating_sub(ts_ms) > 60 * 1000 || ts_ms.saturating_sub(now) > 5 * 60 * 1000 {
        reject(shared, "stale hello");
        return;
    }
    let Some(client) = get_client(shared, fingerprint) else {
        return;
    };
    let device_priv = shared.inner.lock().unwrap().device_priv;
    let mut agent_eph_priv = [0u8; 32];
    random_bytes(&mut agent_eph_priv);
    let agent_nonce = random_vec(16);
    let Some(session) = derive_session_v2(
        &device_priv,
        &client.pubkey,
        &agent_eph_priv,
        &client_eph_pub,
        &client_nonce,
        &agent_nonce,
    ) else {
        reject(shared, "bad ephemeral key");
        return;
    };
    let agent_eph_pub = x25519_public(&agent_eph_priv);
    {
        let mut st = shared.inner.lock().unwrap();
        if let Some(c) = st.clients.iter_mut().find(|c| c.fingerprint == fingerprint) {
            c.session = Some(session);
            c.proto_version = 2;
            c.last_seen = now_ms();
        }
    }
    shared.save();
    shared.audit("session", "session-v2-established", fingerprint);
    let reply = Value::obj(vec![
        ("type", Value::from("hello_ack")),
        ("proto", Value::from(2u64)),
        ("eph_pub", Value::from(b64_encode(&agent_eph_pub))),
        ("nonce", Value::from(b64_encode(&agent_nonce))),
        ("version", Value::from(env!("CARGO_PKG_VERSION"))),
        (
            "epoch_messages",
            Value::from(crate::state::SESSION_EPOCH_MESSAGES),
        ),
        (
            "session_max_age_s",
            Value::from(crate::state::SESSION_MAX_AGE_MS / 1000),
        ),
        ("hello_seq", Value::from(hello_seq)),
        ("client_nonce", Value::from(client_nonce_b64)),
    ]);
    send_payload(shared, fingerprint, transport, reply);
}

fn handle_command(
    shared: &Arc<Shared>,
    fingerprint: &str,
    envelope_seq: u64,
    command: &Value,
    transport: Transport,
) {
    if command.get("type").and_then(|v| v.as_str()) != Some("command") {
        return;
    }
    let id = command.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let method = command.get("method").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let params = command.get("params").cloned().unwrap_or(Value::Obj(vec![]));
    let exp = command.get("exp").and_then(|v| v.as_u64()).unwrap_or(0);
    let ts = command.get("ts").and_then(|v| v.as_u64()).unwrap_or(0);
    let inner_seq = command.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let now = now_ms();
    // ts/exp are mandatory and bounded; inner seq must match the envelope
    // seq that anti-replay already consumed.
    let result = if inner_seq != envelope_seq {
        Err(("bad_seq".to_string(), "شماره ترتیب فرمان با envelope یکی نیست".to_string()))
    } else if id.len() < 8 || id.len() > 64 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        Err(("bad_id".to_string(), "شناسه فرمان نامعتبر است".to_string()))
    } else if ts == 0 || exp == 0 || exp <= ts || exp - ts > 20 * 60 * 1000 {
        Err(("bad_expiry".to_string(), "مهلت فرمان نامعتبر است".to_string()))
    } else if now > exp {
        Err(("expired".to_string(), "فرمان منقضی شده است".to_string()))
    } else if now.abs_diff(ts) > 5 * 60 * 1000 {
        Err(("clock_skew".to_string(), "ساعت دو دستگاه بیش از ۵ دقیقه اختلاف دارد".to_string()))
    } else {
        let result = commands::execute(shared, fingerprint, &method, &params);
        // A command approved after its expiry must not execute late.
        if result.is_ok() && now_ms() > exp && method != "shell.exec" && method != "project.task" {
            // Long-running shell/task commands legitimately finish after
            // exp; their start was inside the window. Everything else is
            // expected to be quick.
            shared.audit(&method, "completed-after-expiry", &id);
        }
        result
    };
    let response = match result {
        Ok(value) => Value::obj(vec![
            ("type", Value::from("response")),
            ("id", Value::from(id)),
            ("ok", Value::from(true)),
            ("result", value),
        ]),
        Err((code, message)) => Value::obj(vec![
            ("type", Value::from("response")),
            ("id", Value::from(id)),
            ("ok", Value::from(false)),
            (
                "error",
                Value::obj(vec![
                    ("code", Value::from(code)),
                    ("message", Value::from(message)),
                ]),
            ),
        ]),
    };
    send_payload(shared, fingerprint, transport, response);
}

/// Allocate the next seq_out and send one payload on the given
/// transport. A V2Session reply whose session has since expired or been
/// replaced falls back to the v1 static mailbox so the client (which
/// keeps polling it for hello_ack) can still read it.
fn send_payload(shared: &Arc<Shared>, fingerprint: &str, transport: Transport, payload: Value) {
    let allocated = {
        let mut st = shared.inner.lock().unwrap();
        st.clients
            .iter_mut()
            .find(|c| c.fingerprint == fingerprint)
            .map(|c| {
                c.seq_out += 1;
                let seq = c.seq_out;
                let (key, mailbox, aad, version): ([u8; 32], String, &'static [u8], u64) =
                    match transport {
                        Transport::V2Session => match &c.session {
                            Some(session) => (
                                session.key_for("a2c", seq),
                                session.mb_client.clone(),
                                AAD_A2C_V2,
                                2,
                            ),
                            None => (c.k_a2c, c.mb_client.clone(), AAD_A2C_V1, 1),
                        },
                        Transport::V2Static => (c.k_a2c, c.mb_client.clone(), AAD_A2C_V2, 2),
                        Transport::V1 => (c.k_a2c, c.mb_client.clone(), AAD_A2C_V1, 1),
                    };
                (seq, key, mailbox, aad, version)
            })
    };
    let Some((seq, key, mailbox, aad, version)) = allocated else {
        return;
    };
    shared.save();
    let mut payload = payload;
    payload.set("seq", Value::from(seq));
    let nonce = nonce_for_seq(seq);
    let ct = aead_encrypt(&key, &nonce, aad, payload.to_string().as_bytes());
    let env = envelope_v("agent", seq, &nonce, &ct, version);
    for attempt in 0..3 {
        match relay_post(shared, &mailbox, &env) {
            Ok(()) => return,
            Err(e) => {
                set_relay_status(shared, false, &e.message);
                if attempt < 2 {
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_url_rules() {
        assert!(relay_url_allowed("https://relay.example.com").is_ok());
        assert!(relay_url_allowed("http://127.0.0.1:8787").is_ok());
        assert!(relay_url_allowed("http://[::1]:8787").is_ok());
        assert!(relay_url_allowed("http://relay.example.com").is_err());
        assert!(relay_url_allowed("https://user:pass@relay.example.com").is_err());
        assert!(relay_url_allowed("https://relay.example.com/#frag").is_err());
    }

    #[test]
    fn deepnote_poll_wait_and_transient_classification() {
        assert_eq!(poll_wait_s(false, true), 5);
        assert_eq!(poll_wait_s(false, false), 20);
        assert_eq!(poll_wait_s(true, true), 2);
        assert!(is_transient_status(502) && is_transient_status(503) && is_transient_status(504));
        assert!(!is_transient_status(401) && !is_transient_status(404));
        assert_eq!(transient_backoff_s(0), 2);
        assert_eq!(transient_backoff_s(3), 16);
        assert_eq!(transient_backoff_s(99), 30);
    }

    #[test]
    fn envelope_seq_is_bound_to_nonce() {
        let key = [7u8; 32];
        let command = Value::obj(vec![
            ("type", Value::from("command")),
            ("seq", Value::from(5u64)),
        ]);
        let nonce = nonce_for_seq(5);
        let ct = aead_encrypt(&key, &nonce, b"2bdesk/v1/c2a", command.to_string().as_bytes());
        let env = envelope("client", 5, &nonce, &ct);
        assert!(decrypt_envelope(&key, b"2bdesk/v1/c2a", &env, "client", true).is_some());
        // Relay replay attack: same ciphertext, bumped envelope seq.
        let mut replayed = env.clone();
        replayed.set("seq", Value::from(999u64));
        assert!(decrypt_envelope(&key, b"2bdesk/v1/c2a", &replayed, "client", true).is_none());
        // Wrong direction.
        assert!(decrypt_envelope(&key, b"2bdesk/v1/c2a", &env, "agent", true).is_none());
    }
    #[test]
    fn label_fallback_accepts_old_and_new() {
        let key = [9u8; 32];
        let command = Value::obj(vec![("type", Value::from("command")), ("seq", Value::from(3u64))]);
        let nonce = nonce_for_seq(3);
        // Old client: v1 envelope + legacy AAD.
        let ct_old = aead_encrypt(&key, &nonce, AAD_C2A_V1, command.to_string().as_bytes());
        let env_old = envelope_v("client", 3, &nonce, &ct_old, 1);
        assert!(decrypt_envelope_ex(&key, &[AAD_C2A_V2, AAD_C2A_V1], &env_old, "client", true, &[1, 2]).is_some());
        // New client: v2 envelope + musedesk AAD.
        let ct_new = aead_encrypt(&key, &nonce, AAD_C2A_V2, command.to_string().as_bytes());
        let env_new = envelope_v("client", 3, &nonce, &ct_new, 2);
        assert!(decrypt_envelope_ex(&key, &[AAD_C2A_V2, AAD_C2A_V1], &env_new, "client", true, &[1, 2]).is_some());
        // Wrong-direction AAD never decrypts.
        assert!(decrypt_envelope_ex(&key, &[AAD_A2C_V2, AAD_A2C_V1], &env_new, "client", true, &[1, 2]).is_none());
        // Pairing label sets are distinct.
        assert_ne!(pair_mailbox(b"secret", &PAIR_V1), pair_mailbox(b"secret", &PAIR_V2));
        assert_ne!(pair_key(b"secret", &PAIR_V1), pair_key(b"secret", &PAIR_V2));
    }

}
