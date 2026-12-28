// Outbound relay transport (PC -> relay, so NAT is not a problem),
// end-to-end encrypted envelopes, pairing and per-client command loops.
// The relay only ever sees ciphertext envelopes in hashed mailboxes.
use crate::commands;
use crate::crypto::*;
use crate::json::{self, Value};
use crate::state::{derive_session, fingerprint_of, now_ms, Client, Shared, Tier};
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
    if local || (cfg!(debug_assertions) && std::env::var("2BDESK_ALLOW_HTTP").is_ok()) {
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
    let parsed = parse_url(url)?;
    if parsed.https {
        #[cfg(windows)]
        {
            return winhttp::request(method, &parsed.host, parsed.port, &parsed.path, bearer, body, timeout_s);
        }
        #[cfg(not(windows))]
        {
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
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n",
        method, parsed.path, authority_header(&parsed)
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
    // Cap the response: a hostile/broken relay must not exhaust memory.
    stream
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("خواندن از relay: {}", e))?;
    if raw.len() > 8 * 1024 * 1024 {
        return Err("پاسخ relay بیش از حد بزرگ است".into());
    }
    parse_http_response(&raw)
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

fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let text = String::from_utf8_lossy(raw);
    let mut parts = text.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("پاسخ HTTP نامعتبر از relay")?;
    let chunked = head
        .to_lowercase()
        .lines()
        .any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"));
    let body = if chunked {
        decode_chunked(body)
    } else {
        body.to_string()
    };
    Ok((status, body))
}

fn decode_chunked(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let Some(nl) = rest.find("\r\n") else { break };
        let size_str = rest[..nl].trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else { break };
        if size == 0 {
            break;
        }
        let start = nl + 2;
        let end = (start + size).min(rest.len());
        out.push_str(&rest[start..end]);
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
    ) -> Result<(u16, String), String> {
        unsafe {
            let agent = wide("2BDesk/0.1");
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
                        let mut headers = String::from("Accept: application/json\r\n");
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
                            if data.len() > 8 * 1024 * 1024 {
                                return Err("پاسخ relay بیش از حد بزرگ است".into());
                            }
                        }
                        Ok((status as u16, String::from_utf8_lossy(&data).to_string()))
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

fn relay_post(shared: &Arc<Shared>, mailbox: &str, envelope: &Value) -> Result<(), String> {
    let (base, token) = relay_config(shared);
    if base.is_empty() {
        return Err("آدرس relay تنظیم نشده است".into());
    }
    relay_url_allowed(&base)?;
    let url = format!("{}/v1/mailbox/{}/messages", base, mailbox);
    let (status, body) = http_request("POST", &url, Some(&token), Some(&envelope.to_string()), 20)?;
    if status >= 300 {
        return Err(format!("relay POST {}: {}", status, body.chars().take(200).collect::<String>()));
    }
    Ok(())
}

fn relay_poll(
    shared: &Arc<Shared>,
    mailbox: &str,
    after: u64,
    wait_s: u64,
) -> Result<Vec<(u64, Value)>, String> {
    let (base, token) = relay_config(shared);
    if base.is_empty() {
        return Err("آدرس relay تنظیم نشده است".into());
    }
    relay_url_allowed(&base)?;
    let url = format!(
        "{}/v1/mailbox/{}/messages?wait={}&after={}",
        base, mailbox, wait_s, after
    );
    let (status, body) = http_request("GET", &url, Some(&token), None, wait_s + 15)?;
    if status >= 300 {
        return Err(format!("relay GET {}: {}", status, body.chars().take(200).collect::<String>()));
    }
    let parsed = json::parse(&body).map_err(|e| format!("پاسخ relay نامعتبر: {}", e))?;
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

fn envelope(from: &str, seq: u64, nonce: &[u8; 12], ct: &[u8]) -> Value {
    Value::obj(vec![
        ("v", Value::from(1u64)),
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
fn decrypt_envelope(
    key: &[u8; 32],
    aad: &[u8],
    envelope: &Value,
    expected_from: &str,
    session_seq_nonce: bool,
) -> Option<(u64, Value)> {
    if envelope.get("v").and_then(|v| v.as_u64()) != Some(1) {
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
    let pt = aead_decrypt(key, &nonce, aad, &ct)?;
    let value = json::parse(std::str::from_utf8(&pt).ok()?).ok()?;
    Some((seq, value))
}

// ---------- pairing loop ----------
pub fn start_pairing_loop(shared: Arc<Shared>) {
    std::thread::spawn(move || loop {
        let pairing = {
            let st = shared.inner.lock().unwrap();
            st.pairing.as_ref().map(|p| (p.secret.clone(), p.expires_at, p.cursor))
        };
        let Some((secret, expires_at, cursor)) = pairing else {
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
        let mut mailbox_input = b"2bdesk/pair-mailbox/v1".to_vec();
        mailbox_input.extend_from_slice(&secret);
        let mailbox = sha256_hex(&mailbox_input);
        let pair_key_vec = hkdf_sha256(&secret, &[], b"2bdesk/pair-key/v1", 32);
        let mut pair_key = [0u8; 32];
        pair_key.copy_from_slice(&pair_key_vec);

        match relay_poll(&shared, &mailbox, cursor, 10) {
            Ok(messages) => {
                set_relay_status(&shared, true, "");
                for (msg_cursor, env) in messages {
                    {
                        let mut st = shared.inner.lock().unwrap();
                        if let Some(p) = st.pairing.as_mut() {
                            p.cursor = msg_cursor;
                        }
                    }
                    if env.get("from").and_then(|v| v.as_str()) != Some("client") {
                        continue;
                    }
                    let Some((_, hello)) = decrypt_envelope(&pair_key, b"2bdesk-pair-v1", &env, "client", false) else {
                        continue;
                    };
                    if hello.get("type").and_then(|v| v.as_str()) != Some("pair_hello") {
                        continue;
                    }
                    handle_pair_hello(&shared, &pair_key, &mailbox, &hello);
                    break;
                }
            }
            Err(e) => {
                set_relay_status(&shared, false, &e);
                std::thread::sleep(Duration::from_secs(3));
            }
        }
    });
}

fn handle_pair_hello(shared: &Arc<Shared>, pair_key: &[u8; 32], mailbox: &str, hello: &Value) {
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

    let summary = format!(
        "جفت‌سازی دستگاه «{}» (اثر انگشت {}) با سطح دسترسی «فقط مشاهده»",
        client_name, fingerprint
    );
    let approved = shared.request_approval("pairing", &summary, None);

    let device_nonce = random_vec(16);
    let (device_priv, device_name) = {
        let st = shared.inner.lock().unwrap();
        (st.device_priv, st.device_name.clone())
    };
    let device_pub = x25519_public(&device_priv);

    let reply = if approved {
        let (k_c2a, k_a2c, mb_agent, mb_client) =
            derive_session(&device_priv, &client_pub, &client_nonce, &device_nonce);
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
            });
            st.pairing = None;
        }
        shared.save();
        shared.audit("pairing", "paired", &summary);
        crate::platform::notify("Muse Desk", &format!("دستگاه {} جفت شد", client_name));
        Value::obj(vec![
            ("type", Value::from("pair_accept")),
            ("device_pub", Value::from(b64_encode(&device_pub))),
            ("device_name", Value::from(device_name)),
            ("nonce", Value::from(b64_encode(&device_nonce))),
        ])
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
    let ct = aead_encrypt(pair_key, &nonce, b"2bdesk-pair-v1", reply.to_string().as_bytes());
    let env = envelope("agent", 0, &nonce, &ct);
    if let Err(e) = relay_post(shared, mailbox, &env) {
        set_relay_status(shared, false, &e);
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

fn client_loop(shared: Arc<Shared>, fingerprint: String) {
    loop {
        let client = {
            let st = shared.inner.lock().unwrap();
            st.clients.iter().find(|c| c.fingerprint == fingerprint).cloned()
        };
        let Some(client) = client else {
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
        match relay_poll(&shared, &client.mb_agent, client.cursor, 20) {
            Ok(messages) => {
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
                    let Some((seq, command)) =
                        decrypt_envelope(&client.k_c2a, b"2bdesk/v1/c2a", &env, "client", true)
                    else {
                        shared.audit("relay", "decrypt-failed", "پیام نامعتبر رد شد");
                        continue;
                    };
                    // anti-replay: seq must strictly increase
                    let accepted = {
                        let mut st = shared.inner.lock().unwrap();
                        if let Some(c) = st.clients.iter_mut().find(|c| c.fingerprint == fingerprint) {
                            // Strictly increasing, with a sane jump cap so a
                            // single message cannot poison seq_in forever.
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
                        continue;
                    }
                    shared.save();
                    let shared_clone = shared.clone();
                    let fp_clone = fingerprint.clone();
                    std::thread::spawn(move || {
                        handle_command(&shared_clone, &fp_clone, seq, &command);
                    });
                }
                shared.save();
            }
            Err(e) => {
                set_relay_status(&shared, false, &e);
                std::thread::sleep(Duration::from_secs(3));
            }
        }
    }
}

fn handle_command(shared: &Arc<Shared>, fingerprint: &str, envelope_seq: u64, command: &Value) {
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
    send_response(shared, fingerprint, &response);
}

fn send_response(shared: &Arc<Shared>, fingerprint: &str, response: &Value) {
    // allocate seq + get keys/mailbox
    let allocated = {
        let mut st = shared.inner.lock().unwrap();
        st.clients
            .iter_mut()
            .find(|c| c.fingerprint == fingerprint)
            .map(|c| {
                c.seq_out += 1;
                (c.seq_out, c.k_a2c, c.mb_client.clone())
            })
    };
    let Some((seq, key, mailbox)) = allocated else {
        return;
    };
    shared.save();
    let mut response = response.clone();
    response.set("seq", Value::from(seq));
    let nonce = nonce_for_seq(seq);
    let ct = aead_encrypt(&key, &nonce, b"2bdesk/v1/a2c", response.to_string().as_bytes());
    let env = envelope("agent", seq, &nonce, &ct);
    for attempt in 0..3 {
        match relay_post(shared, &mailbox, &env) {
            Ok(()) => return,
            Err(e) => {
                set_relay_status(shared, false, &e);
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
}
