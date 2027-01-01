// Command dispatch with permission tiers and local confirmation.
// Tiers: observe (read-only) < act (everyday actions) < trusted.
// Dangerous methods always need local approval unless a temporary
// trust window is active. Paused state denies everything except ping.
use crate::crypto::*;
use crate::json::Value;
use crate::platform;
use crate::state::{now_ms, ApprovalOutcome, Shared, TerminalSession, Tier};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub type CmdResult = Result<Value, (String, String)>;

fn err(code: &str, msg: impl Into<String>) -> (String, String) {
    (code.to_string(), msg.into())
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Class {
    Observe,
    Act,
    Confirm,
}

fn classify(method: &str) -> Option<Class> {
    Some(match method {
        // Observe is deliberately narrow: no file contents, no audit log,
        // no terminal output. Those need Act or higher.
        "ping" | "agent.status" | "system.info" | "process.list" | "window.list"
        | "ports.list" | "project.list"
        // Chat with the local panel user: no PC effect beyond the
        // agent's own chats.json, so a paired client at any tier may
        // list/poll/reply. Still audited (see execute).
        | "chat.list" | "chat.poll" | "chat.reply" | "chat.history" | "chat.send_user" => Class::Observe,
        "app.open" | "url.open" | "notify.send" | "clipboard.write" | "project.open"
        | "window.focus" | "terminal.write" | "terminal.kill" | "terminal.list"
        | "terminal.poll" | "file.list" | "file.read" | "file.hash" | "file.sha256"
        | "file.read_chunk" | "screen.monitors" | "update.check" | "audit.tail" => {
            Class::Act
        }
        // file.open and project.task can both lead to code execution
        // (shortcuts/handlers, build scripts), so they always confirm.
        "shell.exec" | "terminal.create" | "process.kill" | "file.write" | "file.delete"
        | "file.write_chunk" | "file.mkdir" | "file.open" | "project.task"
        | "clipboard.read" | "screen.capture" | "input.click" | "input.move"
        | "input.type" | "input.key" | "input.scroll" | "system.power"
        | "update.apply" => Class::Confirm,
        _ => return None,
    })
}

fn summary(method: &str, params: &Value) -> String {
    let s = |k: &str| params.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    match method {
        // The full command is shown: truncating it would let a long command
        // hide its tail from the person approving it. (The audit log still
        // truncates its own copy.)
        "shell.exec" => {
            let shell = s("shell");
            let cwd = s("cwd");
            format!(
                "اجرای دستور در ترمینال (shell: {}, cwd: {}):\n{}",
                if shell.is_empty() { default_shell() } else { &shell },
                if cwd.is_empty() { "(پوشه پیش‌فرض)" } else { &cwd },
                s("command")
            )
        }
        "terminal.create" => {
            let shell = s("shell");
            let cwd = s("cwd");
            format!(
                "باز کردن ترمینال شخصی (shell: {}, cwd: {}) — نوشتن در این ترمینال تا پایان نشست یا توقف اضطراری بدون تأیید جداگانه انجام می‌شود",
                if shell.is_empty() { default_shell() } else { &shell },
                if cwd.is_empty() { "(پوشه پیش‌فرض)" } else { &cwd }
            )
        }
        "process.kill" => {
            let pid = params.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
            let name = platform::process_list()
                .iter()
                .find(|p| p.get("pid").and_then(|v| v.as_u64()) == Some(pid))
                .and_then(|p| p.get("name").and_then(|v| v.as_str()).map(|n| n.to_string()))
                .unwrap_or_else(|| "نامشخص".to_string());
            format!("بستن اجباری فرایند {} (PID {}) و فرزندانش", name, pid)
        }
        "file.write" => {
            let size = if let Some(t) = params.get("text").and_then(|v| v.as_str()) {
                t.len()
            } else if let Some(b) = params.get("data_b64").and_then(|v| v.as_str()) {
                b.len() * 3 / 4
            } else {
                0
            };
            format!(
                "نوشتن فایل: {} ({} بایت{})",
                s("path"),
                size,
                if params.get("append").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "، افزودن به انتهای فایل"
                } else {
                    "، بازنویسی"
                }
            )
        }
        "file.delete" => format!("حذف فایل: {}", s("path")),
        "file.mkdir" => format!("ساخت پوشه: {}", s("path")),
        "terminal.write" => {
            // Audit must show what was typed into an approved terminal:
            // truncated text plus a hash of the full input, so a long
            // paste is identifiable without flooding the audit log.
            let data = s("data");
            let truncated: String = data.chars().take(120).collect();
            format!(
                "نوشتن در ترمینال {} ({} بایت، sha256={}): {:?}{}",
                s("id"),
                data.len(),
                sha256_hex(data.as_bytes()),
                truncated,
                if data.chars().count() > 120 { "…" } else { "" }
            )
        }
        "terminal.poll" | "terminal.kill" => {
            format!("{} ترمینال {}", method, s("id"))
        }
        "file.open" => format!("باز کردن فایل با برنامه پیش‌فرض ویندوز: {}", s("path")),
        "project.task" => format!("اجرای تسک پروژه «{}» / «{}»", s("name"), s("task")),
        "clipboard.read" => "خواندن محتوای کلیپ‌بورد".to_string(),
        "screen.capture" => {
            let monitor = match params.get("monitor") {
                Some(Value::Str(m)) if m == "all" => "همه مانیتورها".to_string(),
                Some(Value::Num(n)) => format!("مانیتور {}", *n as i64),
                _ => "مانیتور اصلی".to_string(),
            };
            format!("گرفتن اسکرین‌شات از صفحه ({})", monitor)
        }
        "input.click" => format!(
            "کلیک موس در ({}, {}) (مختصات دسکتاپ مجازی)",
            params.get("x").and_then(|v| v.as_i64()).unwrap_or(0),
            params.get("y").and_then(|v| v.as_i64()).unwrap_or(0)
        ),
        "input.move" => format!(
            "حرکت موس به ({}, {}) (مختصات دسکتاپ مجازی)",
            params.get("x").and_then(|v| v.as_i64()).unwrap_or(0),
            params.get("y").and_then(|v| v.as_i64()).unwrap_or(0)
        ),
        "input.type" => format!("تایپ متن:\n{}", s("text")),
        "input.key" => format!("فشردن کلید: {}", s("key")),
        "input.scroll" => "اسکرول موس".to_string(),
        "system.power" => format!("اقدام سیستمی: {}", s("action")),
        "file.write_chunk" => {
            let size = params
                .get("data_b64")
                .and_then(|v| v.as_str())
                .map(|b| b.len() * 3 / 4)
                .unwrap_or(0);
            format!(
                "نوشتن تکه‌ای فایل: {} (offset {}، حدود {} بایت{})",
                s("path"),
                params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0),
                size,
                if params.get("truncate").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "، با بریدن فایل در این offset"
                } else {
                    ""
                }
            )
        }
        "file.read_chunk" => format!("خواندن تکه‌ای فایل: {}", s("path")),
        "screen.monitors" => "فهرست مانیتورها".to_string(),
        "update.check" => "بررسی نسخه تازه Muse Desk در گیت‌هاب".to_string(),
        "update.apply" => {
            "دانلود، تأیید هش و نصب نسخه تازه Muse Desk از گیت‌هاب و ری‌استارت آن".to_string()
        }
        // Chat audit summaries carry ids/counts only, never message text.
        "chat.list" => "فهرست گفتگوهای چت پنل".to_string(),
        "chat.poll" => format!(
            "دریافت پیام‌های خوانده‌نشده چت (since_ts: {})",
            params
                .get("since_ts")
                .and_then(|v| v.as_u64())
                .map(|ts| ts.to_string())
                .unwrap_or_else(|| "-".to_string())
        ),
        "chat.reply" => format!(
            "پاسخ چت در گفتگوی {} ({} نویسه)",
            s("conv_id"),
            s("text").chars().count()
        ),
        "chat.history" => format!("تاریخچه گفتگوی چت {}", s("conv_id")),
        "chat.send_user" => format!(
            "پیام کاربر در چت ({} نویسه)",
            s("text").chars().count()
        ),
        _ => method.to_string(),
    }
}

/// Approval summary enriched with data the params alone do not carry
/// (project task command text) and the requesting client's identity.
fn approval_summary(shared: &Arc<Shared>, fingerprint: &str, method: &str, params: &Value) -> String {
    let mut text = summary(method, params);
    if method == "project.task" {
        let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let task = params.get("task").and_then(|v| v.as_str()).unwrap_or("");
        let command = {
            let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.projects
                .iter()
                .find(|p| p.name == name)
                .and_then(|p| p.tasks.iter().find(|(k, _)| k == task).map(|(_, v)| v.clone()))
        };
        if let Some(command) = command {
            text = format!("{}\nدستور تسک:\n{}", text, command);
        }
    }
    let client_label = {
        let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.clients
            .iter()
            .find(|c| c.fingerprint == fingerprint)
            .map(|c| format!("{} ({})", c.name, c.fingerprint))
            .unwrap_or_else(|| fingerprint.to_string())
    };
    format!("[درخواست از {}]\n{}", client_label, text)
}

pub fn execute(shared: &Arc<Shared>, fingerprint: &str, method: &str, params: &Value) -> CmdResult {
    // Trust expiry is enforced whenever a command/status is computed:
    // an ended window drops Trusted clients to the fallback tier first.
    shared.enforce_trust_expiry();
    let class = classify(method).ok_or_else(|| err("unknown_method", format!("متد ناشناخته: {}", method)))?;
    let (tier, paused, trust_active) = {
        let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let tier = st
            .clients
            .iter()
            .find(|c| c.fingerprint == fingerprint)
            .map(|c| c.tier)
            .ok_or_else(|| err("not_paired", "دستگاه جفت نشده است"))?;
        (tier, st.paused, st.trust_until > now_ms())
    };
    if paused && method != "ping" {
        shared.audit(method, "denied-paused", &summary(method, params));
        return Err(err("paused", "دسترسی Muse توسط کاربر متوقف شده است"));
    }
    // Muse Desk's own processes (agent, panel, popup, children) can
    // never be killed through process.kill; refuse before bothering
    // the user with an approval popup for it.
    if method == "process.kill" {
        if let Some(pid) = params.get("pid").and_then(|v| v.as_u64()) {
            if pid <= 4 || platform::is_protected_process(pid as u32) {
                shared.audit(method, "denied-protected", &summary(method, params));
                return Err(err(
                    "permission_denied",
                    "بستن فرایندهای خود Muse Desk (پنل/پاپ‌آپ/فرزندانش) مجاز نیست",
                ));
            }
        }
    }
    match class {
        Class::Observe => {}
        Class::Act => {
            if tier == Tier::Observe {
                shared.audit(method, "denied-tier", &summary(method, params));
                return Err(err(
                    "permission_denied",
                    "سطح دسترسی این دستگاه فقط مشاهده است؛ از پنل Muse Desk آن را ارتقا دهید",
                ));
            }
        }
        Class::Confirm => {
            if tier == Tier::Observe {
                shared.audit(method, "denied-tier", &summary(method, params));
                return Err(err(
                    "permission_denied",
                    "سطح دسترسی این دستگاه فقط مشاهده است؛ از پنل Muse Desk آن را ارتقا دهید",
                ));
            }
            let auto = trust_active && tier == Tier::Trusted;
            // Chunked upload: one approval covers the whole file. If a
            // previous write_chunk to the same path was approved within
            // 10 minutes, skip per-chunk confirmation (audited below).
            let chunk_window = if method == "file.write_chunk" && !auto {
                let path = params.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let now = now_ms();
                let mut st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                st.write_windows.retain(|(_, _, exp)| *exp > now);
                st.write_windows
                    .iter()
                    .any(|(fp, p, _)| fp == fingerprint && p == path)
            } else {
                false
            };
            if chunk_window {
                shared.audit(method, "chunk-window", &summary(method, params));
            }
            if !auto && !chunk_window {
                // Counted before the pending entry exists (and before
                // the summary/risk work) so a concurrent input.* can
                // never slip through and click this approval. The
                // guard drops at the end of this block, before dispatch.
                let _confirm_guard = shared.begin_confirm();
                let text = approval_summary(shared, fingerprint, method, params);
                // Risk assessment over params; project.task gets its
                // real command injected so shell patterns are scored.
                let mut risk_params = params.clone();
                if method == "project.task" {
                    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let task = params.get("task").and_then(|v| v.as_str()).unwrap_or("");
                    let command = {
                        let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                        st.projects
                            .iter()
                            .find(|p| p.name == name)
                            .and_then(|p| {
                                p.tasks.iter().find(|(k, _)| k == task).map(|(_, v)| v.clone())
                            })
                    };
                    if let Some(command) = command {
                        risk_params.set("_command", Value::from(command));
                    }
                }
                let risk = crate::risk::assess(method, &risk_params);
                match shared.request_approval(method, &text, Some(fingerprint), &risk) {
                    ApprovalOutcome::Approved => {
                        if method == "file.write_chunk" {
                            let path = params
                                .get("path")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let mut st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                            st.write_windows
                                .retain(|(fp, p, _)| !(fp == fingerprint && *p == path));
                            st.write_windows.push((
                                fingerprint.to_string(),
                                path,
                                now_ms() + 10 * 60 * 1000,
                            ));
                        }
                    }
                    ApprovalOutcome::Denied => {
                        return Err(err(
                            "denied_by_user",
                            "کاربر این درخواست را رد کرد یا مهلت تأیید تمام شد",
                        ));
                    }
                    ApprovalOutcome::Correction(feedback) => {
                        return Err(err(
                            "correction_requested",
                            format!("کاربر درخواست اصلاح کرد: {}", feedback),
                        ));
                    }
                }
            } else {
                shared.audit(method, "trusted-auto", &summary(method, params));
            }
            // Re-validate after the (possibly long) approval wait: emergency
            // stop, revoke or a tier downgrade during the wait must win.
            let (tier_now, paused_now) = {
                let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                let tier_now = st
                    .clients
                    .iter()
                    .find(|c| c.fingerprint == fingerprint)
                    .map(|c| c.tier);
                (tier_now, st.paused)
            };
            match tier_now {
                None => {
                    shared.audit(method, "denied-revoked", &summary(method, params));
                    return Err(err("not_paired", "دسترسی این دستگاه لغو شده است"));
                }
                Some(Tier::Observe) => {
                    shared.audit(method, "denied-tier", &summary(method, params));
                    return Err(err("permission_denied", "سطح دسترسی این دستگاه پایین آمده است"));
                }
                _ => {}
            }
            if paused_now {
                shared.audit(method, "denied-paused", &summary(method, params));
                return Err(err("paused", "دسترسی Muse توسط کاربر متوقف شده است"));
            }
        }
    }
    let result = dispatch(shared, fingerprint, method, params);
    match &result {
        Ok(value) => {
            // Observe reads are not audited, except chat.*: listing,
            // collecting or answering the user's panel messages is
            // logged. An empty chat.poll is the one exception — a
            // polling client would otherwise flood the audit log.
            let empty_poll = method == "chat.poll"
                && value
                    .get("messages")
                    .and_then(|m| m.as_arr())
                    .map(|m| m.is_empty())
                    .unwrap_or(true);
            if (class != Class::Observe || method.starts_with("chat.")) && !empty_poll {
                shared.audit(method, "executed", &summary(method, params));
            }
        }
        Err((code, msg)) => {
            shared.audit(method, "error", &format!("{}: {}", code, msg));
        }
    }
    result
}

fn param_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, (String, String)> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("bad_params", format!("پارامتر {} لازم است", key)))
}

fn dispatch(shared: &Arc<Shared>, fingerprint: &str, method: &str, params: &Value) -> CmdResult {
    match method {
        "ping" => {
            let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            Ok(Value::obj(vec![
                ("pong", Value::from(true)),
                ("paused", Value::from(st.paused)),
                ("version", Value::from(env!("CARGO_PKG_VERSION"))),
                ("device_name", Value::from(st.device_name.clone())),
                ("time", Value::from(now_ms())),
            ]))
        }
        "agent.status" => {
            let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            Ok(Value::obj(vec![
                ("paused", Value::from(st.paused)),
                ("version", Value::from(env!("CARGO_PKG_VERSION"))),
                ("device_name", Value::from(st.device_name.clone())),
                ("uptime_s", Value::from((now_ms() - st.started_at) / 1000)),
                ("clients", Value::from(st.clients.len() as u64)),
                ("pending_approvals", Value::from(st.pending.len() as u64)),
                ("terminals", Value::from(st.terminals.len() as u64)),
                ("trust_until", Value::from(st.trust_until)),
                (
                    "trust_remaining_s",
                    Value::from(st.trust_until.saturating_sub(now_ms()) / 1000),
                ),
                ("trust_fallback", Value::from(st.trust_fallback.as_str())),
                ("language", Value::from(st.language.clone())),
                ("relay_preset", Value::from(st.relay_preset.clone())),
                (
                    "roots",
                    Value::Arr(st.roots.iter().map(|r| Value::from(r.clone())).collect()),
                ),
            ]))
        }
        "system.info" => Ok(platform::system_info()),
        "process.list" => {
            let mut list = platform::process_list();
            if let Some(filter) = params.get("filter").and_then(|v| v.as_str()) {
                let f = filter.to_lowercase();
                list.retain(|p| {
                    p.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| n.to_lowercase().contains(&f))
                        .unwrap_or(false)
                });
            }
            let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(500) as usize;
            list.truncate(limit.min(2000));
            Ok(Value::obj(vec![("processes", Value::Arr(list))]))
        }
        "process.kill" => {
            let pid = params
                .get("pid")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| err("bad_params", "pid لازم است"))? as u32;
            if pid <= 4 || platform::is_protected_process(pid) {
                return Err(err(
                    "permission_denied",
                    "بستن فرایندهای خود Muse Desk (پنل/پاپ‌آپ/فرزندانش) مجاز نیست",
                ));
            }
            platform::kill_process_tree(pid);
            Ok(Value::obj(vec![("killed", Value::from(pid as u64))]))
        }
        "window.list" => {
            let list = platform::window_list().map_err(|e| err("unsupported", e))?;
            Ok(Value::obj(vec![("windows", Value::Arr(list))]))
        }
        "window.focus" => {
            let hwnd = params
                .get("hwnd")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| err("bad_params", "hwnd لازم است"))?;
            platform::window_focus(hwnd).map_err(|e| err("focus_failed", e))?;
            Ok(Value::obj(vec![("focused", Value::from(hwnd))]))
        }
        "ports.list" => Ok(Value::obj(vec![(
            "ports",
            Value::Arr(platform::listening_ports()),
        )])),
        "app.open" => {
            let app = param_str(params, "app")?;
            open_app(app)?;
            Ok(Value::obj(vec![("opened", Value::from(app))]))
        }
        "url.open" => {
            let url = param_str(params, "url")?;
            validate_url(url)?;
            platform::open_target(url).map_err(|e| err("open_failed", e))?;
            Ok(Value::obj(vec![("opened", Value::from(url))]))
        }
        "file.open" => {
            let path = resolve_path(shared, param_str(params, "path")?, true)?;
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            // Allowlist, not blocklist: .lnk/.url/.hta/.reg/.html/.svg and
            // friends can all lead to code execution through handlers.
            const SAFE_EXTS: &[&str] = &[
                "txt", "md", "log", "csv", "json", "pdf", "png", "jpg", "jpeg", "gif",
                "webp", "bmp", "docx", "xlsx", "pptx", "odt", "ods", "odp",
            ];
            if !SAFE_EXTS.contains(&ext.as_str()) {
                return Err(err(
                    "permission_denied",
                    format!("باز کردن فایل با پسوند .{} مجاز نیست", ext),
                ));
            }
            platform::open_target(&path.to_string_lossy()).map_err(|e| err("open_failed", e))?;
            Ok(Value::obj(vec![("opened", Value::from(path.to_string_lossy().to_string()))]))
        }
        "notify.send" => {
            // B4: fixed sender label so a client cannot impersonate system
            // notifications (e.g. "Windows Update"); length caps on both.
            let client_name = {
                let cfg = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                cfg.clients
                    .iter()
                    .find(|c| c.fingerprint == fingerprint)
                    .map(|c| c.name.clone())
                    .unwrap_or_else(|| fingerprint.to_string())
            };
            let raw_title = params.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let title: String = format!("[Muse — {}] {}", client_name, raw_title)
                .chars()
                .take(120)
                .collect();
            let body_raw = param_str(params, "body")?;
            let body: String = body_raw.chars().take(500).collect();
            let delivered = platform::notify(&title, &body);
            Ok(Value::obj(vec![("delivered", Value::from(delivered))]))
        }
        "clipboard.read" => {
            let text = platform::clipboard_read().map_err(|e| err("unsupported", e))?;
            Ok(Value::obj(vec![("text", Value::from(text))]))
        }
        "clipboard.write" => {
            let text = param_str(params, "text")?;
            if text.len() > 100_000 {
                return Err(err("bad_params", "متن کلیپ‌بورد بیش از حد بزرگ است"));
            }
            platform::clipboard_write(text).map_err(|e| err("unsupported", e))?;
            Ok(Value::obj(vec![("written", Value::from(text.len() as u64))]))
        }
        "screen.monitors" => Ok(Value::obj(vec![(
            "monitors",
            Value::Arr(platform::monitors().iter().map(|m| m.to_json()).collect()),
        )])),
        "screen.capture" => {
            let target = match params.get("monitor") {
                None | Some(Value::Null) => platform::CaptureTarget::Primary,
                Some(Value::Str(m)) if m == "all" => platform::CaptureTarget::All,
                Some(Value::Str(m)) if m == "primary" => platform::CaptureTarget::Primary,
                Some(Value::Num(n)) => platform::CaptureTarget::Monitor(*n as i64),
                _ => {
                    return Err(err(
                        "bad_params",
                        "monitor باید شماره مانیتور، \"all\" یا خالی (اصلی) باشد",
                    ))
                }
            };
            let (bmp, w, h, geometry) =
                platform::screenshot_target(target).map_err(|e| err("capture_failed", e))?;
            Ok(Value::obj(vec![
                ("format", Value::from("bmp")),
                ("width", Value::from(w as u64)),
                ("height", Value::from(h as u64)),
                ("data_b64", Value::from(b64_encode(&bmp))),
                ("monitor", geometry.to_json()),
                ("monitor_index", Value::from(geometry.index)),
            ]))
        }
        "input.move" | "input.click" | "input.type" | "input.key" | "input.scroll"
            if shared.confirm_in_flight() > 0
                || shared.inner.lock().unwrap_or_else(|e| e.into_inner()).pending.len() > 0 =>
        {
            // Synthetic input must not be usable to click "approve" on
            // another pending request.
            Err(err(
                "permission_denied",
                "تا وقتی درخواست تأیید دیگری در انتظار است، ورودی مصنوعی مجاز نیست",
            ))
        }
        "input.move" => {
            let x = params.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let y = params.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            platform::input_move(x, y).map_err(|e| err("input_failed", e))?;
            Ok(Value::obj(vec![("moved", Value::from(true))]))
        }
        "input.click" => {
            let x = params.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let y = params.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let button = params.get("button").and_then(|v| v.as_str()).unwrap_or("left");
            let double = params.get("double").and_then(|v| v.as_bool()).unwrap_or(false);
            platform::input_click(x, y, button, double).map_err(|e| err("input_failed", e))?;
            Ok(Value::obj(vec![("clicked", Value::from(true))]))
        }
        "input.type" => {
            let text = param_str(params, "text")?;
            if text.chars().count() > 5000 {
                return Err(err("bad_params", "متن بیش از حد طولانی است"));
            }
            platform::input_type(text).map_err(|e| err("input_failed", e))?;
            Ok(Value::obj(vec![("typed", Value::from(text.chars().count() as u64))]))
        }
        "input.key" => {
            let key = param_str(params, "key")?;
            platform::input_key(key).map_err(|e| err("input_failed", e))?;
            Ok(Value::obj(vec![("pressed", Value::from(key))]))
        }
        "input.scroll" => {
            let dy = params.get("dy").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            platform::input_scroll(dy.clamp(-50, 50)).map_err(|e| err("input_failed", e))?;
            Ok(Value::obj(vec![("scrolled", Value::from(dy as i64))]))
        }
        "system.power" => {
            let action = param_str(params, "action")?;
            platform::power_action(action).map_err(|e| err("power_failed", e))?;
            Ok(Value::obj(vec![("action", Value::from(action))]))
        }
        "shell.exec" => shell_exec(shared, params),
        "terminal.create" => terminal_create(shared, fingerprint, params),
        "terminal.write" => terminal_write(shared, fingerprint, params),
        "terminal.poll" => terminal_poll(shared, fingerprint, params),
        "terminal.kill" => terminal_kill(shared, fingerprint, params),
        "terminal.list" => {
            let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let list: Vec<Value> = st
                .terminals
                .values()
                .filter(|t| t.owner_fingerprint == fingerprint && t.expires_at > now_ms())
                .map(|t| {
                    Value::obj(vec![
                        ("id", Value::from(t.id.clone())),
                        ("shell", Value::from(t.shell.clone())),
                        ("cwd", Value::from(t.cwd.clone())),
                        ("started_at", Value::from(t.started_at)),
                        ("pty", Value::from(t.pty)),
                    ])
                })
                .collect();
            Ok(Value::obj(vec![("terminals", Value::Arr(list))]))
        }
        "file.list" => file_list(shared, params),
        "file.read" => file_read(shared, params),
        "file.write" => file_write(shared, params),
        "file.delete" => {
            let path = resolve_path(shared, param_str(params, "path")?, true)?;
            if path.is_dir() {
                return Err(err("permission_denied", "حذف پوشه مجاز نیست؛ فقط فایل"));
            }
            std::fs::remove_file(&path).map_err(|e| err("delete_failed", e.to_string()))?;
            Ok(Value::obj(vec![("deleted", Value::from(path.to_string_lossy().to_string()))]))
        }
        "file.mkdir" => {
            let path = resolve_path(shared, param_str(params, "path")?, false)?;
            std::fs::create_dir_all(&path).map_err(|e| err("mkdir_failed", e.to_string()))?;
            Ok(Value::obj(vec![("created", Value::from(path.to_string_lossy().to_string()))]))
        }
        "file.hash" | "file.sha256" => {
            let path = resolve_path(shared, param_str(params, "path")?, true)?;
            let (hash, size) = hash_file_streaming(&path)?;
            Ok(Value::obj(vec![
                ("path", Value::from(path.to_string_lossy().to_string())),
                ("sha256", Value::from(hash)),
                ("size", Value::from(size)),
            ]))
        }
        "file.read_chunk" => file_read_chunk(shared, params),
        "file.write_chunk" => file_write_chunk(shared, params),
        "update.check" => crate::update::update_check(),
        "update.apply" => crate::update::update_apply(shared, params),
        "project.list" => {
            let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let list: Vec<Value> = st
                .projects
                .iter()
                .map(|p| {
                    Value::obj(vec![
                        ("name", Value::from(p.name.clone())),
                        ("path", Value::from(p.path.clone())),
                        (
                            "tasks",
                            Value::Arr(p.tasks.iter().map(|(k, _)| Value::from(k.clone())).collect()),
                        ),
                    ])
                })
                .collect();
            Ok(Value::obj(vec![("projects", Value::Arr(list))]))
        }
        "project.open" => {
            let name = param_str(params, "name")?;
            let editor = params.get("editor").and_then(|v| v.as_str()).unwrap_or("code");
            let project = {
                let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                st.projects.iter().find(|p| p.name == name).cloned()
            }
            .ok_or_else(|| err("not_found", format!("پروژه {} ثبت نشده است", name)))?;
            // Editor is an allowlist: a free-form program name here would
            // be an arbitrary-execution bypass around shell confirmation.
            match editor {
                "explorer" => {
                    platform::open_target(&project.path).map_err(|e| err("open_failed", e))?
                }
                "code" | "notepad" | "devenv" => {
                    platform::open_with(editor, Path::new(&project.path))
                        .map_err(|e| err("open_failed", e))?
                }
                _ => {
                    return Err(err(
                        "permission_denied",
                        format!("ویرایشگر {} در فهرست مجاز نیست (code, explorer, notepad, devenv)", editor),
                    ))
                }
            }
            Ok(Value::obj(vec![("opened", Value::from(project.path))]))
        }
        "project.task" => {
            let name = param_str(params, "name")?;
            let task = param_str(params, "task")?;
            let project = {
                let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                st.projects.iter().find(|p| p.name == name).cloned()
            }
            .ok_or_else(|| err("not_found", format!("پروژه {} ثبت نشده است", name)))?;
            let command = project
                .tasks
                .iter()
                .find(|(k, _)| k == task)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| err("not_found", format!("تسک {} برای این پروژه تعریف نشده است", task)))?;
            let timeout = params.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(120_000);
            run_shell(&command, default_shell(), Path::new(&project.path), timeout)
        }
        // ---- chat with the local panel user (Observe, audited) ----
        "chat.list" => Ok(Value::obj(vec![(
            "conversations",
            shared.chat_list(),
        )])),
        "chat.poll" => {
            // {since_ts?, limit?}: undelivered user messages across
            // conversations, oldest first, marked delivered as they
            // are collected. since_ts (epoch ms, exclusive) skips
            // older pending messages without marking them. limit is
            // clamped to 1..=100; has_more means poll again.
            let since_ts = match params.get("since_ts") {
                None | Some(Value::Null) => None,
                Some(v) => Some(
                    v.as_u64()
                        .ok_or_else(|| err("bad_params", "since_ts باید عدد باشد"))?,
                ),
            };
            let limit = match params.get("limit") {
                None | Some(Value::Null) => crate::state::CHAT_POLL_MAX_BATCH,
                Some(v) => v
                    .as_u64()
                    .ok_or_else(|| err("bad_params", "limit باید عدد باشد"))?
                    as usize,
            };
            shared.chat_poll(since_ts, limit)
        }
        "chat.reply" => {
            // {conv_id, text}: appends role "muse". Unknown
            // conversation -> chat_not_found.
            let conv_id = params
                .get("conv_id")
                .or_else(|| params.get("conversation_id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| err("bad_params", "پارامتر conv_id لازم است"))?;
            let text = param_str(params, "text")?;
            let (message, conversation) = shared.chat_append(conv_id, "muse", text)?;
            Ok(Value::obj(vec![
                ("message", message),
                ("conversation", conversation),
            ]))
        }
        "chat.history" => {
            // {conv_id}: full conversation; does NOT mark delivered
            // (phone app reading history must not steal Muse's poll).
            let conv_id = params
                .get("conv_id")
                .or_else(|| params.get("conversation_id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| err("bad_params", "پارامتر conv_id لازم است"))?;
            let conversation = shared.chat_get(conv_id)?;
            Ok(Value::obj(vec![("conversation", conversation)]))
        }
        "chat.send_user" => {
            // {conv_id|null, text}: appends role "user" (phone app);
            // null/absent conv_id creates a new conversation.
            let text = param_str(params, "text")?;
            let conv_id = match params.get("conv_id").and_then(|v| v.as_str()) {
                Some(id) if !id.is_empty() => id.to_string(),
                _ => {
                    let conv = shared.chat_create(None)?;
                    conv.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string()
                }
            };
            let (message, conversation) = shared.chat_append(&conv_id, "user", text)?;
            Ok(Value::obj(vec![
                ("conv_id", Value::Str(conv_id)),
                ("message", message),
                ("conversation", conversation),
            ]))
        }
        "audit.tail" => {
            let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
            let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let tail: Vec<Value> = st
                .audit_tail
                .iter()
                .rev()
                .take(limit.min(100))
                .cloned()
                .collect();
            Ok(Value::obj(vec![("entries", Value::Arr(tail))]))
        }
        _ => Err(err("unknown_method", method.to_string())),
    }
}

const ALLOWED_APPS: &[&str] = &[
    "code", "notepad", "explorer", "calc", "mspaint", "chrome", "msedge", "firefox",
    "winword", "excel", "powerpnt", "spotify", "telegram", "discord", "obs64", "devenv",
];

fn validate_url(url: &str) -> Result<(), (String, String)> {
    if url.len() > 4096
        || url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '`')
    {
        return Err(err("bad_params", "آدرس URL نامعتبر است"));
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| err("bad_params", "فقط آدرس http/https مجاز است"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(err("bad_params", "آدرس URL نامعتبر است"));
    }
    Ok(())
}

fn open_app(app: &str) -> Result<(), (String, String)> {
    let name = app.trim().to_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name).to_string();
    if !ALLOWED_APPS.contains(&name.as_str()) {
        return Err(err(
            "permission_denied",
            format!(
                "برنامه {} در فهرست مجاز نیست. مجازها: {}",
                app,
                ALLOWED_APPS.join(", ")
            ),
        ));
    }
    #[cfg(windows)]
    {
        let exe = format!("{}.exe", name);
        platform::open_target(&exe).map_err(|e| err("open_failed", e))
    }
    #[cfg(not(windows))]
    {
        platform::open_target(&name).map_err(|e| err("open_failed", e))
    }
}

pub fn default_shell() -> &'static str {
    #[cfg(windows)]
    {
        "powershell"
    }
    #[cfg(not(windows))]
    {
        "sh"
    }
}

fn shell_command(shell: &str, command: &str) -> std::process::Command {
    match shell {
        "cmd" => {
            let mut c = std::process::Command::new("cmd.exe");
            c.args(["/C", command]);
            c
        }
        "powershell" | "pwsh" => {
            let exe = if shell == "pwsh" { "pwsh.exe" } else { "powershell.exe" };
            let mut c = std::process::Command::new(exe);
            c.args(["-NoProfile", "-NonInteractive", "-Command", command]);
            c
        }
        _ => {
            let mut c = std::process::Command::new("sh");
            c.args(["-c", command]);
            c
        }
    }
}

fn shell_exec(shared: &Arc<Shared>, params: &Value) -> CmdResult {
    let command = param_str(params, "command")?;
    if command.len() > 32_000 {
        return Err(err("bad_params", "دستور بیش از حد طولانی است"));
    }
    let shell = params.get("shell").and_then(|v| v.as_str()).unwrap_or(default_shell());
    if !["powershell", "pwsh", "cmd", "sh"].contains(&shell) {
        return Err(err("bad_params", format!("شل ناشناخته: {}", shell)));
    }
    let cwd = match params.get("cwd").and_then(|v| v.as_str()) {
        Some(p) => resolve_path(shared, p, true)?,
        None => {
            let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            PathBuf::from(st.roots.first().cloned().unwrap_or_else(|| ".".into()))
        }
    };
    if !cwd.is_dir() {
        return Err(err("bad_params", "cwd باید یک پوشه باشد"));
    }
    let timeout = params.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(60_000);
    run_shell(command, shell, &cwd, timeout)
}

/// Child-process environment: MuseDesk marker (plus legacy 2BDESK for
/// scripts that check it), relay secrets and auto-approve removed.
fn apply_child_env(cmd: &mut std::process::Command) {
    cmd.env("MUSEDESK", "1")
        .env("2BDESK", "1")
        .env_remove("MUSEDESK_RELAY_TOKEN")
        .env_remove("2BDESK_RELAY_TOKEN")
        .env_remove("MUSEDESK_AUTO_APPROVE")
        .env_remove("2BDESK_AUTO_APPROVE");
}

pub fn run_shell(command: &str, shell: &str, cwd: &Path, timeout_ms: u64) -> CmdResult {
    let timeout_ms = timeout_ms.clamp(100, 600_000);
    let mut cmd = shell_command(shell, command);
    cmd.current_dir(cwd);
    apply_child_env(&mut cmd);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| err("spawn_failed", e.to_string()))?;
    let mut stdout_pipe = child.stdout.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let out_thread = std::thread::spawn(move || read_capped_stream(&mut stdout_pipe, 256 * 1024));
    let err_thread = std::thread::spawn(move || read_capped_stream(&mut stderr_pipe, 256 * 1024));
    // (bytes, truncated) per stream; see read_capped_stream.
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed().as_millis() as u64 > timeout_ms {
                    platform::kill_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => return Err(err("wait_failed", e.to_string())),
        }
    };
    let (stdout, stdout_truncated) = out_thread.join().unwrap_or_default();
    let (stderr, stderr_truncated) = err_thread.join().unwrap_or_default();
    Ok(Value::obj(vec![
        ("exit_code", status.and_then(|s| s.code()).map(|c| Value::from(c as i64)).unwrap_or(Value::Null)),
        ("timed_out", Value::from(status.is_none())),
        ("stdout", Value::from(String::from_utf8_lossy(&stdout).to_string())),
        ("stderr", Value::from(String::from_utf8_lossy(&stderr).to_string())),
        // True when output hit the 256 KiB cap and was cut; the caller
        // must not treat stdout/stderr as complete.
        ("truncated", Value::from(stdout_truncated || stderr_truncated)),
        ("stdout_truncated", Value::from(stdout_truncated)),
        ("stderr_truncated", Value::from(stderr_truncated)),
        ("duration_ms", Value::from(started.elapsed().as_millis() as u64)),
    ]))
}

/// Read a stream keeping at most `cap` bytes. Returns the kept bytes
/// and whether anything was dropped (total output exceeded the cap).
fn read_capped_stream<R: Read>(reader: &mut R, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
                // keep draining so the child does not block on a full pipe
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn terminal_create(shared: &Arc<Shared>, fingerprint: &str, params: &Value) -> CmdResult {
    let shell = params.get("shell").and_then(|v| v.as_str()).unwrap_or(default_shell());
    if !["powershell", "pwsh", "cmd", "sh"].contains(&shell) {
        return Err(err("bad_params", format!("شل ناشناخته: {}", shell)));
    }
    let cwd = match params.get("cwd").and_then(|v| v.as_str()) {
        Some(p) => resolve_path(shared, p, true)?,
        None => {
            let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            PathBuf::from(st.roots.first().cloned().unwrap_or_else(|| ".".into()))
        }
    };
    if !cwd.is_dir() {
        return Err(err("bad_params", "cwd باید یک پوشه باشد"));
    }
    // Interactive shell command line (also used for ConPTY).
    let (program, args): (&str, &[&str]) = match shell {
        "cmd" => ("cmd.exe", &["/Q"]),
        "powershell" => ("powershell.exe", &["-NoProfile", "-NoLogo"]),
        "pwsh" => ("pwsh.exe", &["-NoProfile", "-NoLogo"]),
        _ => ("sh", &[]),
    };

    // Prefer a real ConPTY on Windows (proper line editing, colors,
    // Ctrl+C); fall back to plain pipes when unavailable. The caller
    // can opt out with {"pty": false}.
    let want_pty = params.get("pty").and_then(|v| v.as_bool()).unwrap_or(true);
    let mut pty_session: Option<(
        crate::platform::ConPty,
        u32,
        Box<dyn Write + Send>,
        Vec<Box<dyn Read + Send>>,
    )> = None;
    if want_pty {
        let command_line = if args.is_empty() {
            program.to_string()
        } else {
            format!("{} {}", program, args.join(" "))
        };
        match platform::spawn_conpty(&command_line, &cwd) {
            Ok((conpty, pid, stdin, stdout)) => {
                pty_session = Some((conpty, pid, stdin, vec![stdout]));
            }
            Err(e) => {
                shared.audit("terminal.create", "conpty-fallback", &e);
            }
        }
    }

    let (pid, pty, child, conpty, stdin, pipes): (
        u32,
        bool,
        Option<std::process::Child>,
        Option<crate::platform::ConPty>,
        Option<Box<dyn Write + Send>>,
        Vec<Box<dyn Read + Send>>,
    ) = if let Some((conpty, pid, stdin, pipes)) = pty_session {
        (pid, true, None, Some(conpty), Some(stdin), pipes)
    } else {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        cmd.current_dir(&cwd);
        apply_child_env(&mut cmd);
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|e| err("spawn_failed", e.to_string()))?;
        let pid = child.id();
        let stdin: Option<Box<dyn Write + Send>> = child
            .stdin
            .take()
            .map(|s| Box::new(s) as Box<dyn Write + Send>);
        let stdout_pipe = child.stdout.take().unwrap();
        let stderr_pipe = child.stderr.take().unwrap();
        (
            pid,
            false,
            Some(child),
            None,
            stdin,
            vec![
                Box::new(stdout_pipe) as Box<dyn Read + Send>,
                Box::new(stderr_pipe),
            ],
        )
    };

    let id = hex_encode(&random_vec(6));
    let session = Arc::new(TerminalSession {
        id: id.clone(),
        owner_fingerprint: fingerprint.to_string(),
        shell: shell.to_string(),
        cwd: cwd.to_string_lossy().to_string(),
        expires_at: now_ms() + 4 * 60 * 60 * 1000,
        pid,
        pty,
        child: std::sync::Mutex::new(child),
        conpty: std::sync::Mutex::new(conpty),
        stdin: std::sync::Mutex::new(stdin),
        buffer: std::sync::Mutex::new((0, Vec::new())),
        started_at: now_ms(),
        last_activity: std::sync::atomic::AtomicU64::new(now_ms()),
    });
    for mut pipe in pipes {
        let session_clone = session.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        session_clone.touch();
                        let mut guard = session_clone.buffer.lock().unwrap_or_else(|e| e.into_inner());
                        guard.1.extend_from_slice(&buf[..n]);
                        if guard.1.len() > 1024 * 1024 {
                            let drop = guard.1.len() - 1024 * 1024;
                            guard.1.drain(0..drop);
                            guard.0 += drop as u64;
                        }
                    }
                }
            }
        });
    }
    {
        let mut st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.terminals.insert(id.clone(), session);
    }
    Ok(Value::obj(vec![
        ("id", Value::from(id)),
        ("shell", Value::from(shell)),
        ("cwd", Value::from(cwd.to_string_lossy().to_string())),
        ("pty", Value::from(pty)),
        ("pid", Value::from(pid as u64)),
    ]))
}

fn get_terminal(
    shared: &Arc<Shared>,
    fingerprint: &str,
    params: &Value,
) -> Result<Arc<TerminalSession>, (String, String)> {
    let id = param_str(params, "id")?;
    let session = {
        let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.terminals.get(id).cloned()
    }
    .ok_or_else(|| err("not_found", format!("ترمینال {} وجود ندارد", id)))?;
    // A terminal is bound to the client whose creation was approved;
    // another paired client must not read or inject into it.
    if session.owner_fingerprint != fingerprint {
        return Err(err("permission_denied", "این ترمینال متعلق به دستگاه دیگری است"));
    }
    if session.expires_at <= now_ms() {
        let removed = {
            let mut st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.terminals.remove(id)
        };
        if let Some(session) = removed {
            session.shutdown();
        }
        return Err(err("expired", "نشست ترمینال منقضی شده است؛ ترمینال تازه باز کنید"));
    }
    Ok(session)
}

fn terminal_write(shared: &Arc<Shared>, fingerprint: &str, params: &Value) -> CmdResult {
    let session = get_terminal(shared, fingerprint, params)?;
    session.touch();
    let data = param_str(params, "data")?;
    if data.len() > 64_000 {
        return Err(err("bad_params", "داده بیش از حد بزرگ است"));
    }
    let mut stdin_guard = session.stdin.lock().unwrap_or_else(|e| e.into_inner());
    match stdin_guard.as_mut() {
        Some(stdin) => {
            stdin
                .write_all(data.as_bytes())
                .and_then(|_| stdin.flush())
                .map_err(|e| err("write_failed", e.to_string()))?;
            Ok(Value::obj(vec![("written", Value::from(data.len() as u64))]))
        }
        None => Err(err("closed", "stdin ترمینال بسته است")),
    }
}

fn terminal_poll(shared: &Arc<Shared>, fingerprint: &str, params: &Value) -> CmdResult {
    let session = get_terminal(shared, fingerprint, params)?;
    session.touch();
    let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
    let (data, next_offset) = {
        let guard = session.buffer.lock().unwrap_or_else(|e| e.into_inner());
        let (base, bytes) = &*guard;
        let start = if offset <= *base {
            0
        } else {
            ((offset - base) as usize).min(bytes.len())
        };
        let slice = &bytes[start..];
        let capped = &slice[..slice.len().min(256 * 1024)];
        (
            String::from_utf8_lossy(capped).to_string(),
            base + (start + capped.len()) as u64,
        )
    };
    let (running, code) = session.status();
    let exit_code = code.map(Value::from).unwrap_or(Value::Null);
    Ok(Value::obj(vec![
        ("data", Value::from(data)),
        ("next_offset", Value::from(next_offset)),
        ("running", Value::from(running)),
        ("exit_code", exit_code),
        ("pty", Value::from(session.pty)),
    ]))
}

fn terminal_kill(shared: &Arc<Shared>, fingerprint: &str, params: &Value) -> CmdResult {
    let id = param_str(params, "id")?.to_string();
    let session = get_terminal(shared, fingerprint, params)?;
    {
        let mut st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.terminals.remove(&id);
    }
    session.shutdown();
    Ok(Value::obj(vec![("killed", Value::from(id))]))
}

// ---------- files ----------
fn allowed_bases(shared: &Arc<Shared>) -> Vec<PathBuf> {
    let st = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
    let mut bases: Vec<PathBuf> = st.roots.iter().map(PathBuf::from).collect();
    for p in &st.projects {
        bases.push(PathBuf::from(&p.path));
    }
    bases
}

/// Resolve a user-supplied path and ensure it stays inside an allowed
/// root/project directory. Defends against `..` and symlink escapes by
/// canonicalizing the deepest existing ancestor.
pub fn resolve_path(shared: &Arc<Shared>, raw: &str, must_exist: bool) -> Result<PathBuf, (String, String)> {
    let bases = allowed_bases(shared);
    if bases.is_empty() {
        return Err(err("permission_denied", "هیچ پوشه مجازی تعریف نشده است"));
    }
    if raw.contains('\0') {
        return Err(err("bad_params", "مسیر نامعتبر است"));
    }
    // Windows-specific component tricks: NTFS alternate data streams
    // (file.txt:stream), trailing dots/spaces (stripped by Win32) and
    // reserved device names.
    for component in Path::new(raw).components() {
        if let std::path::Component::Normal(part) = component {
            let part = part.to_string_lossy();
            let stem = part.split('.').next().unwrap_or("").to_uppercase();
            if part.contains(':')
                || part.ends_with('.')
                || part.ends_with(' ')
                || matches!(
                    stem.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4"
                        | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2"
                        | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
                )
            {
                return Err(err("permission_denied", format!("نام مسیر مجاز نیست: {}", part)));
            }
        }
    }
    let candidate = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        bases[0].join(raw)
    };
    // Deepest ancestor that exists *as a directory entry* (symlink_metadata
    // also sees broken symlinks, which Path::exists follows and misses).
    // A broken symlink inside a root pointing outside must not become a
    // write target outside the root.
    let mut existing = candidate.clone();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if existing.symlink_metadata().is_ok() {
            break;
        }
        match existing.file_name() {
            Some(name) => {
                rest.push(name.to_os_string());
                existing = existing.parent().map(|p| p.to_path_buf()).unwrap_or_default();
                if existing.as_os_str().is_empty() {
                    return Err(err("bad_params", format!("مسیر نامعتبر: {}", raw)));
                }
            }
            None => return Err(err("bad_params", format!("مسیر نامعتبر: {}", raw))),
        }
    }
    if must_exist && !rest.is_empty() {
        return Err(err("not_found", format!("مسیر وجود ندارد: {}", raw)));
    }
    let existing_meta = existing
        .symlink_metadata()
        .map_err(|e| err("bad_params", e.to_string()))?;
    let mut resolved = match existing.canonicalize() {
        Ok(path) => path,
        Err(_) if existing_meta.file_type().is_symlink() => {
            return Err(err(
                "permission_denied",
                "مسیر شامل پیوند نمادین خراب (broken symlink) است",
            ));
        }
        Err(e) => return Err(err("bad_params", e.to_string())),
    };
    for part in rest.iter().rev() {
        if part == ".." || part == "." {
            return Err(err("permission_denied", "مسیر نسبی .. مجاز نیست"));
        }
        resolved.push(part);
    }
    for base in &bases {
        if let Ok(canon_base) = base.canonicalize() {
            if resolved == canon_base || resolved.starts_with(&canon_base) {
                return Ok(resolved);
            }
        }
    }
    Err(err(
        "permission_denied",
        format!(
            "مسیر {} خارج از پوشه‌های مجاز است. مجازها: {}",
            raw,
            bases
                .iter()
                .map(|b| b.to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("، ")
        ),
    ))
}

fn read_capped(path: &Path, cap: usize) -> Result<Vec<u8>, (String, String)> {
    let meta = std::fs::metadata(path).map_err(|e| err("read_failed", e.to_string()))?;
    if !meta.is_file() {
        return Err(err("bad_params", "مسیر یک فایل معمولی نیست"));
    }
    if meta.len() > cap as u64 {
        return Err(err(
            "too_large",
            format!("فایل {} بایت است و سقف {} بایت را رد می‌کند", meta.len(), cap),
        ));
    }
    // Stream with a hard cap so a file growing between metadata and read
    // cannot exhaust memory.
    let file = std::fs::File::open(path).map_err(|e| err("read_failed", e.to_string()))?;
    let mut data = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| err("read_failed", e.to_string()))?;
    if data.len() > cap {
        return Err(err("too_large", "فایل از سقف مجاز بزرگ‌تر است"));
    }
    Ok(data)
}

fn file_list(shared: &Arc<Shared>, params: &Value) -> CmdResult {
    let raw = params.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let path = if raw == "." {
        let bases = allowed_bases(shared);
        bases
            .first()
            .cloned()
            .ok_or_else(|| err("permission_denied", "پوشه مجازی تعریف نشده"))?
    } else {
        resolve_path(shared, raw, true)?
    };
    let mut entries = Vec::new();
    let read_dir = std::fs::read_dir(&path).map_err(|e| err("list_failed", e.to_string()))?;
    for entry in read_dir.flatten().take(1000) {
        let meta = entry.metadata().ok();
        entries.push(Value::obj(vec![
            ("name", Value::from(entry.file_name().to_string_lossy().to_string())),
            (
                "path",
                Value::from(entry.path().to_string_lossy().to_string()),
            ),
            ("is_dir", Value::from(meta.as_ref().map(|m| m.is_dir()).unwrap_or(false))),
            ("size", Value::from(meta.as_ref().map(|m| m.len()).unwrap_or(0))),
        ]));
    }
    entries.sort_by(|a, b| {
        let an = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let bn = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
        an.cmp(bn)
    });
    Ok(Value::obj(vec![
        ("path", Value::from(path.to_string_lossy().to_string())),
        ("entries", Value::Arr(entries)),
    ]))
}

fn file_read(shared: &Arc<Shared>, params: &Value) -> CmdResult {
    let path = resolve_path(shared, param_str(params, "path")?, true)?;
    if path.is_dir() {
        return Err(err("bad_params", "مسیر یک پوشه است؛ از file.list استفاده کنید"));
    }
    let data = read_capped(&path, 1024 * 1024)?;
    let binary = params.get("binary").and_then(|v| v.as_bool()).unwrap_or(false);
    if binary {
        Ok(Value::obj(vec![
            ("path", Value::from(path.to_string_lossy().to_string())),
            ("size", Value::from(data.len() as u64)),
            ("data_b64", Value::from(b64_encode(&data))),
        ]))
    } else {
        Ok(Value::obj(vec![
            ("path", Value::from(path.to_string_lossy().to_string())),
            ("size", Value::from(data.len() as u64)),
            ("text", Value::from(String::from_utf8_lossy(&data).to_string())),
        ]))
    }
}

fn file_write(shared: &Arc<Shared>, params: &Value) -> CmdResult {
    let path = resolve_path(shared, param_str(params, "path")?, false)?;
    let data: Vec<u8> = if let Some(text) = params.get("text").and_then(|v| v.as_str()) {
        text.as_bytes().to_vec()
    } else if let Some(b64) = params.get("data_b64").and_then(|v| v.as_str()) {
        b64_decode(b64).ok_or_else(|| err("bad_params", "data_b64 نامعتبر است"))?
    } else {
        return Err(err("bad_params", "text یا data_b64 لازم است"));
    };
    if data.len() > 4 * 1024 * 1024 {
        return Err(err("too_large", "سقف نوشتن فایل ۴ مگابایت است"));
    }
    let append = params.get("append").and_then(|v| v.as_bool()).unwrap_or(false);
    if path.is_dir() {
        return Err(err("bad_params", "مسیر یک پوشه است"));
    }
    let path = if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| err("write_failed", e.to_string()))?;
        // Re-validate after creating parents (symlink race guard, best
        // effort) and write to the revalidated path, not the stale one.
        resolve_path(shared, &path.to_string_lossy(), false)?
    } else {
        path
    };
    if append {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| err("write_failed", e.to_string()))?;
        f.write_all(&data).map_err(|e| err("write_failed", e.to_string()))?;
    } else {
        std::fs::write(&path, &data).map_err(|e| err("write_failed", e.to_string()))?;
    }
    Ok(Value::obj(vec![
        ("path", Value::from(path.to_string_lossy().to_string())),
        ("written", Value::from(data.len() as u64)),
        ("sha256", Value::from(sha256_hex(&data))),
    ]))
}

// ---------- chunked file transfer + streaming hash ----------
pub const MAX_CHUNK_BYTES: u64 = 512 * 1024;

/// Pure read-chunk bounds: (start, end, next_offset, eof) for a file of
/// `size`, reading at most MAX_CHUNK_BYTES from `offset`.
pub fn chunk_bounds(size: u64, offset: u64, length: u64) -> (u64, u64, u64, bool) {
    let length = length.min(MAX_CHUNK_BYTES);
    if offset >= size {
        return (size, size, size, true);
    }
    let end = offset.saturating_add(length).min(size);
    (offset, end, end, end >= size)
}

/// Pure write-offset validation: writing past EOF (creating a sparse
/// hole) is refused; appending exactly at EOF is fine.
pub fn validate_write_offset(size: u64, offset: u64) -> Result<(), String> {
    if offset > size {
        Err(format!(
            "offset {} beyond end of file (size {})",
            offset, size
        ))
    } else {
        Ok(())
    }
}

fn file_read_chunk(shared: &Arc<Shared>, params: &Value) -> CmdResult {
    use std::io::{Seek, SeekFrom};
    let path = resolve_path(shared, param_str(params, "path")?, true)?;
    if path.is_dir() {
        return Err(err("bad_params", "مسیر یک پوشه است؛ از file.list استفاده کنید"));
    }
    let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
    let length = params
        .get("length")
        .and_then(|v| v.as_u64())
        .filter(|l| *l > 0)
        .unwrap_or(MAX_CHUNK_BYTES);
    let size = std::fs::metadata(&path)
        .map_err(|e| err("read_failed", e.to_string()))?
        .len();
    let (start, end, next_offset, eof) = chunk_bounds(size, offset, length);
    let mut data = vec![0u8; (end - start) as usize];
    if !data.is_empty() {
        let mut file = std::fs::File::open(&path).map_err(|e| err("read_failed", e.to_string()))?;
        file.seek(SeekFrom::Start(start))
            .map_err(|e| err("read_failed", e.to_string()))?;
        file.read_exact(&mut data)
            .map_err(|e| err("read_failed", e.to_string()))?;
    }
    Ok(Value::obj(vec![
        ("path", Value::from(path.to_string_lossy().to_string())),
        ("offset", Value::from(offset)),
        ("next_offset", Value::from(next_offset)),
        ("eof", Value::from(eof)),
        ("size", Value::from(size)),
        ("data_b64", Value::from(b64_encode(&data))),
    ]))
}

fn file_write_chunk(shared: &Arc<Shared>, params: &Value) -> CmdResult {
    use std::io::{Seek, SeekFrom};
    let path = resolve_path(shared, param_str(params, "path")?, false)?;
    let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
    let data_b64 = param_str(params, "data_b64")?;
    // Reject oversized payloads before decoding (base64 inflates ~4/3).
    if data_b64.len() as u64 > (MAX_CHUNK_BYTES / 3 + 2) * 4 {
        return Err(err("too_large", "سقف هر تکه ۵۱۲ کیلوبایت است"));
    }
    let data = b64_decode(data_b64).ok_or_else(|| err("bad_params", "data_b64 نامعتبر است"))?;
    if data.len() as u64 > MAX_CHUNK_BYTES {
        return Err(err("too_large", "سقف هر تکه ۵۱۲ کیلوبایت است"));
    }
    let truncate = params.get("truncate").and_then(|v| v.as_bool()).unwrap_or(false);
    if path.is_dir() {
        return Err(err("bad_params", "مسیر یک پوشه است"));
    }
    let path = if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| err("write_failed", e.to_string()))?;
        // Re-validate after creating parents (symlink race guard).
        resolve_path(shared, &path.to_string_lossy(), false)?
    } else {
        path
    };
    let size_before = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    validate_write_offset(size_before, offset).map_err(|e| err("bad_params", e))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .open(&path)
        .map_err(|e| err("write_failed", e.to_string()))?;
    if truncate {
        // Truncate at the write offset first (fresh upload at 0, or
        // final chunk trimming a longer old file).
        file.set_len(offset)
            .map_err(|e| err("write_failed", e.to_string()))?;
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| err("write_failed", e.to_string()))?;
    file.write_all(&data)
        .map_err(|e| err("write_failed", e.to_string()))?;
    file.sync_all().ok();
    let size = file
        .metadata()
        .map(|m| m.len())
        .unwrap_or(offset + data.len() as u64);
    Ok(Value::obj(vec![
        ("path", Value::from(path.to_string_lossy().to_string())),
        ("offset", Value::from(offset)),
        ("written", Value::from(data.len() as u64)),
        ("next_offset", Value::from(offset + data.len() as u64)),
        ("size", Value::from(size)),
    ]))
}

/// Streaming SHA-256 (64 KiB blocks): works for arbitrarily large files
/// without loading them into memory.
fn hash_file_streaming(path: &Path) -> Result<(String, u64), (String, String)> {
    let meta = std::fs::metadata(path).map_err(|e| err("read_failed", e.to_string()))?;
    if !meta.is_file() {
        return Err(err("bad_params", "مسیر یک فایل معمولی نیست"));
    }
    let mut file = std::fs::File::open(path).map_err(|e| err("read_failed", e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| err("read_failed", e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex_encode(&hasher.finalize()), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_is_fail_closed() {
        // File contents / audit / terminal output are not Observe.
        for method in [
            "file.read", "file.list", "file.hash", "file.sha256", "file.read_chunk",
            "screen.monitors", "update.check", "audit.tail", "terminal.poll",
        ] {
            assert_eq!(classify(method), Some(Class::Act), "{}", method);
        }
        // Code-execution-adjacent actions always confirm.
        for method in [
            "file.open", "project.task", "shell.exec", "terminal.create",
            "file.write_chunk", "update.apply",
        ] {
            assert_eq!(classify(method), Some(Class::Confirm), "{}", method);
        }
        // Panel chat is Observe (paired client only, no PC effect).
        for method in ["chat.list", "chat.poll", "chat.reply", "chat.history", "chat.send_user"] {
            assert_eq!(classify(method), Some(Class::Observe), "{}", method);
        }
        assert_eq!(classify("chat.delete"), None);
        assert_eq!(classify("nope"), None);
    }

    #[test]
    fn url_validation() {
        assert!(validate_url("https://example.com/path?q=1").is_ok());
        assert!(validate_url("http://127.0.0.1:8080/").is_ok());
        assert!(validate_url("file:///etc/passwd").is_err());
        assert!(validate_url("https://user:pass@example.com/").is_err());
        assert!(validate_url("https://example.com/a b").is_err());
        assert!(validate_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn shell_summary_shows_full_command() {
        let long = format!("echo {}; echo TAIL-MARKER", "x".repeat(500));
        let params = Value::obj(vec![("command", Value::from(long))]);
        let text = summary("shell.exec", &params);
        assert!(text.contains("TAIL-MARKER"), "approval summary truncated the command");
    }
    #[test]
    fn chunk_bounds_logic() {
        // Normal middle chunk.
        assert_eq!(chunk_bounds(1000, 0, 400), (0, 400, 400, false));
        assert_eq!(chunk_bounds(1000, 400, 400), (400, 800, 800, false));
        // Final partial chunk hits EOF.
        assert_eq!(chunk_bounds(1000, 800, 400), (800, 1000, 1000, true));
        // Offset at/past EOF: empty, eof.
        assert_eq!(chunk_bounds(1000, 1000, 400), (1000, 1000, 1000, true));
        assert_eq!(chunk_bounds(1000, 5000, 400), (1000, 1000, 1000, true));
        // Length is capped at 512 KiB.
        let (start, end, next, eof) = chunk_bounds(10_000_000, 0, 10_000_000);
        assert_eq!((start, end, next, eof), (0, MAX_CHUNK_BYTES, MAX_CHUNK_BYTES, false));
        // Empty file.
        assert_eq!(chunk_bounds(0, 0, 100), (0, 0, 0, true));
    }

    #[test]
    fn write_offset_validation() {
        assert!(validate_write_offset(100, 0).is_ok());
        assert!(validate_write_offset(100, 100).is_ok()); // append at EOF
        assert!(validate_write_offset(100, 101).is_err()); // sparse hole
        assert!(validate_write_offset(0, 0).is_ok());
        assert!(validate_write_offset(0, 1).is_err());
    }


    #[test]
    fn terminal_write_summary_audits_truncated_text_and_hash() {
        let params = Value::obj(vec![
            ("id", Value::from("abc123")),
            ("data", Value::from("echo hello\n")),
        ]);
        let text = summary("terminal.write", &params);
        assert!(text.contains("echo hello"), "audit summary missing typed text: {}", text);
        assert!(text.contains(&sha256_hex(b"echo hello\n")));
        // Long input is truncated in the summary but hash covers all of it.
        let long = "x".repeat(500);
        let params = Value::obj(vec![
            ("id", Value::from("abc123")),
            ("data", Value::from(long.clone())),
        ]);
        let text = summary("terminal.write", &params);
        assert!(text.len() < 400, "summary not truncated: {} chars", text.len());
        assert!(text.contains(&sha256_hex(long.as_bytes())));
    }

    #[test]
    fn capped_stream_reports_truncation() {
        let data = vec![b'a'; 1000];
        let (out, truncated) = read_capped_stream(&mut &data[..], 100);
        assert_eq!(out.len(), 100);
        assert!(truncated);
        let (out, truncated) = read_capped_stream(&mut &data[..], 2000);
        assert_eq!(out.len(), 1000);
        assert!(!truncated);
        // Exactly at the cap is not truncated.
        let (out, truncated) = read_capped_stream(&mut &data[..], 1000);
        assert_eq!(out.len(), 1000);
        assert!(!truncated);
    }
}
