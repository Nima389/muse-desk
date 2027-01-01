// Persistent state, pairing/client registry, pending approvals, audit log.
use crate::crypto::*;
use crate::json::Value;
use crate::risk::RiskAssessment;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Environment lookup with MuseDesk rename: MUSEDESK_* wins, the old
/// 2BDESK_* name is still accepted so existing setups keep working.
pub fn env_var(new_name: &str, old_name: &str) -> Option<String> {
    std::env::var(new_name).ok().or_else(|| std::env::var(old_name).ok())
}

pub fn env_flag(new_name: &str, old_name: &str) -> bool {
    env_var(new_name, old_name).is_some()
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    Observe,
    Act,
    Trusted,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Observe => "observe",
            Tier::Act => "act",
            Tier::Trusted => "trusted",
        }
    }
    pub fn parse(s: &str) -> Tier {
        match s {
            "act" => Tier::Act,
            "trusted" => Tier::Trusted,
            _ => Tier::Observe,
        }
    }
    /// Trust fallback may only be observe/act: falling back to Trusted
    /// would make trust expiry a no-op.
    pub fn parse_fallback(s: &str) -> Tier {
        match s {
            "act" => Tier::Act,
            _ => Tier::Observe,
        }
    }
}

/// Pure trust-expiry logic (unit-tested): if a trust window was set and
/// has ended at `now`, every Trusted client drops to `fallback` and the
/// window is cleared. Returns true when an expiry was applied.
pub fn apply_trust_expiry(
    trust_until: &mut u64,
    now: u64,
    fallback: Tier,
    tiers: &mut [Tier],
) -> bool {
    if *trust_until == 0 || *trust_until > now {
        return false;
    }
    for tier in tiers.iter_mut() {
        if *tier == Tier::Trusted {
            *tier = fallback;
        }
    }
    *trust_until = 0;
    true
}

/// Hard cap on a trust window: 24 hours (B2). The panel API validates
/// minutes too, but the agent never honours a longer window than this,
/// including one persisted by an older build.
pub const MAX_TRUST_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
#[allow(dead_code)] // for the panel API in ui.rs
pub const MAX_TRUST_MINUTES: u64 = MAX_TRUST_WINDOW_MS / 60_000;

/// Clamp a persisted trust deadline to at most now + 24h.
pub fn clamp_trust_until(trust_until: u64, now: u64) -> u64 {
    trust_until.min(now.saturating_add(MAX_TRUST_WINDOW_MS))
}

/// Deadline for a trust window of `minutes` starting at `now`, or None
/// when the request is outside 1..=1440 minutes. Panel code should use
/// this instead of open-coding the arithmetic.
#[allow(dead_code)] // for the panel API in ui.rs
pub fn trust_until_for_minutes(minutes: u64, now: u64) -> Option<u64> {
    if minutes == 0 || minutes > MAX_TRUST_MINUTES {
        return None;
    }
    Some(now.saturating_add(minutes * 60_000))
}

/// Outcome of a local approval request. Correction carries the user's
/// feedback text verbatim back to the requesting client.
#[derive(Clone, Debug, PartialEq)]
pub enum ApprovalOutcome {
    Approved,
    Denied,
    Correction(String),
}

#[derive(Clone)]
pub struct Client {
    pub name: String,
    pub pubkey: [u8; 32],
    pub fingerprint: String,
    pub tier: Tier,
    pub paired_at: u64,
    pub last_seen: u64,
    pub client_nonce: Vec<u8>,
    pub device_nonce: Vec<u8>,
    pub seq_in: u64,
    pub seq_out: u64,
    pub cursor: u64,
    // derived session material (not persisted directly)
    pub k_c2a: [u8; 32],
    pub k_a2c: [u8; 32],
    pub mb_agent: String,
    pub mb_client: String,
    /// Negotiated protocol version (1 = legacy static keys, 2 =
    /// ephemeral session). Persisted as a capability hint only; the
    /// ephemeral session itself is never persisted.
    pub proto_version: u64,
    /// Live v2 ephemeral session, if a hello handshake completed.
    pub session: Option<SessionState>,
}

/// Ephemeral v2 session material (forward secrecy). `root` is derived
/// from static DH || ephemeral DH; per-epoch message keys are derived
/// from it (ratchet-lite: new epoch every 100 messages; the whole
/// session expires after 1 hour and must be re-handshaken).
#[derive(Clone)]
pub struct SessionState {
    pub root: [u8; 32],
    pub transcript: [u8; 32],
    pub mb_agent: String,
    pub mb_client: String,
    pub established_at: u64,
    pub cursor: u64,
}

pub const SESSION_MAX_AGE_MS: u64 = 60 * 60 * 1000;
pub const SESSION_EPOCH_MESSAGES: u64 = 100;

impl SessionState {
    pub fn is_fresh(&self, now: u64) -> bool {
        now.saturating_sub(self.established_at) <= SESSION_MAX_AGE_MS
    }
    /// Epoch for a message seq: rekey every SESSION_EPOCH_MESSAGES.
    pub fn epoch_for_seq(seq: u64) -> u64 {
        seq.saturating_sub(1) / SESSION_EPOCH_MESSAGES
    }
    pub fn key_for(&self, direction: &str, seq: u64) -> [u8; 32] {
        session_epoch_key(&self.root, &self.transcript, direction, Self::epoch_for_seq(seq))
    }
}

#[derive(Clone)]
pub struct Project {
    pub name: String,
    pub path: String,
    pub tasks: Vec<(String, String)>,
}

// ---- agent chat (panel <-> paired Muse client) ----
//
// Conversations live in their own chats.json in the data dir (not in
// config.json, which is rewritten for pairing/settings and must stay
// small): a JSON array of
//   {id, title, created_at, updated_at,
//    messages: [{id, role: "user"|"muse", text, ts, delivered}]}
// Timestamps are epoch milliseconds. `delivered` is only meaningful
// for role "user": it flips to true when a paired client collects the
// message via chat.poll. Muse replies are stored delivered=true (they
// are never polled). Caps are enforced by rejecting, never by silently
// deleting history or truncating message text.

pub const CHAT_MAX_CONVERSATIONS: usize = 100;
pub const CHAT_MAX_MESSAGES: usize = 500;
pub const CHAT_MAX_TEXT_CHARS: usize = 8000;
/// Auto-title length (chars) taken from the first user message.
pub const CHAT_AUTO_TITLE_CHARS: usize = 60;
/// Explicit titles are truncated to this many chars.
pub const CHAT_MAX_TITLE_CHARS: usize = 120;
/// last_preview length (chars) in conversation metadata.
pub const CHAT_PREVIEW_CHARS: usize = 120;
/// Max undelivered messages returned by one chat.poll (envelope size);
/// `has_more` in the result tells the client to poll again.
pub const CHAT_POLL_MAX_BATCH: usize = 100;

#[derive(Clone, Debug, PartialEq)]
pub struct ChatMessage {
    pub id: String,
    /// "user" (typed in the local panel) or "muse" (paired client).
    pub role: String,
    pub text: String,
    pub ts: u64,
    pub delivered: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChatConversation {
    pub id: String,
    /// May be empty until the first user message auto-titles it.
    pub title: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub messages: Vec<ChatMessage>,
}

/// (code, message) — the same error shape commands.rs returns, so the
/// envelope layer can pass codes through unchanged.
pub type ChatError = (String, String);

fn chat_err(code: &str, msg: impl Into<String>) -> ChatError {
    (code.to_string(), msg.into())
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Title derived from a user message: its first non-empty line,
/// whitespace-collapsed, truncated to CHAT_AUTO_TITLE_CHARS.
pub fn chat_auto_title(text: &str) -> String {
    let first_line = text
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    truncate_chars(&first_line, CHAT_AUTO_TITLE_CHARS)
}

/// Validate message text. The text is stored exactly as given (no
/// trimming); only empty/whitespace-only and over-cap text is rejected.
pub fn validate_chat_text(text: &str) -> Result<(), ChatError> {
    if text.trim().is_empty() {
        return Err(chat_err("bad_params", "متن پیام خالی است"));
    }
    if text.chars().count() > CHAT_MAX_TEXT_CHARS {
        return Err(chat_err(
            "chat_text_too_long",
            format!("متن پیام حداکثر {} نویسه است", CHAT_MAX_TEXT_CHARS),
        ));
    }
    Ok(())
}

fn new_chat_id(existing: &[ChatConversation]) -> String {
    loop {
        let id = hex_encode(&random_vec(12));
        if !existing.iter().any(|c| c.id == id) {
            return id;
        }
    }
}

/// Create a conversation. `title` None/empty leaves the title empty;
/// the first user message then auto-titles it (see append_chat_message).
pub fn create_chat_conversation(
    chats: &mut Vec<ChatConversation>,
    title: Option<&str>,
    now: u64,
) -> Result<ChatConversation, ChatError> {
    if chats.len() >= CHAT_MAX_CONVERSATIONS {
        return Err(chat_err(
            "chat_conversation_limit",
            format!(
                "حداکثر {} گفتگو نگه داشته می‌شود؛ اول یکی را حذف کنید",
                CHAT_MAX_CONVERSATIONS
            ),
        ));
    }
    let title = title
        .map(|t| truncate_chars(t.trim(), CHAT_MAX_TITLE_CHARS))
        .unwrap_or_default();
    let conv = ChatConversation {
        id: new_chat_id(chats),
        title,
        created_at: now,
        updated_at: now,
        messages: Vec::new(),
    };
    chats.push(conv.clone());
    Ok(conv)
}

/// Append a message (`role` "user" or "muse") to a conversation.
/// Auto-titles from the first user message while the title is empty.
pub fn append_chat_message(
    chats: &mut [ChatConversation],
    conv_id: &str,
    role: &str,
    text: &str,
    now: u64,
) -> Result<ChatMessage, ChatError> {
    if role != "user" && role != "muse" {
        return Err(chat_err("bad_params", "role باید user یا muse باشد"));
    }
    validate_chat_text(text)?;
    let conv = chats
        .iter_mut()
        .find(|c| c.id == conv_id)
        .ok_or_else(|| chat_err("chat_not_found", "گفتگو پیدا نشد"))?;
    if conv.messages.len() >= CHAT_MAX_MESSAGES {
        return Err(chat_err(
            "chat_message_limit",
            format!(
                "این گفتگو به سقف {} پیام رسیده است؛ گفتگوی تازه‌ای شروع کنید",
                CHAT_MAX_MESSAGES
            ),
        ));
    }
    let message = ChatMessage {
        id: hex_encode(&random_vec(12)),
        role: role.to_string(),
        text: text.to_string(),
        ts: now,
        // Only user messages wait for collection by the paired client.
        delivered: role == "muse",
    };
    if role == "user" && conv.title.is_empty() {
        conv.title = chat_auto_title(text);
    }
    conv.updated_at = now;
    conv.messages.push(message.clone());
    Ok(message)
}

pub fn delete_chat_conversation(
    chats: &mut Vec<ChatConversation>,
    conv_id: &str,
) -> Result<(), ChatError> {
    let before = chats.len();
    chats.retain(|c| c.id != conv_id);
    if chats.len() == before {
        return Err(chat_err("chat_not_found", "گفتگو پیدا نشد"));
    }
    Ok(())
}

/// Collect undelivered user messages across all conversations, oldest
/// first, marking each returned message delivered. `since_ts`, when
/// given, only collects messages with ts > since_ts (older undelivered
/// messages stay pending for a later unfiltered poll). At most `limit`
/// messages are returned; the bool reports whether more remain.
pub fn poll_undelivered_chat(
    chats: &mut [ChatConversation],
    since_ts: Option<u64>,
    limit: usize,
) -> (Vec<(String, ChatMessage)>, bool) {
    let mut pending: Vec<(u64, usize, usize)> = Vec::new();
    for (ci, conv) in chats.iter().enumerate() {
        for (mi, msg) in conv.messages.iter().enumerate() {
            if msg.role == "user"
                && !msg.delivered
                && since_ts.map(|since| msg.ts > since).unwrap_or(true)
            {
                pending.push((msg.ts, ci, mi));
            }
        }
    }
    // Stable sort: equal timestamps keep conversation/message order.
    pending.sort_by_key(|(ts, _, _)| *ts);
    let has_more = pending.len() > limit;
    let mut out = Vec::new();
    for (_, ci, mi) in pending.into_iter().take(limit) {
        let conv = &mut chats[ci];
        conv.messages[mi].delivered = true;
        out.push((conv.id.clone(), conv.messages[mi].clone()));
    }
    (out, has_more)
}

pub fn chat_message_json(msg: &ChatMessage) -> Value {
    Value::obj(vec![
        ("id", Value::from(msg.id.clone())),
        ("role", Value::from(msg.role.clone())),
        ("text", Value::from(msg.text.clone())),
        ("ts", Value::from(msg.ts)),
        ("delivered", Value::from(msg.delivered)),
    ])
}

/// Conversation metadata (no messages): the list shape shared by the
/// panel API and chat.list.
pub fn chat_conversation_meta_json(conv: &ChatConversation) -> Value {
    let last_preview = conv
        .messages
        .last()
        .map(|m| {
            truncate_chars(
                &m.text.split_whitespace().collect::<Vec<_>>().join(" "),
                CHAT_PREVIEW_CHARS,
            )
        })
        .unwrap_or_default();
    let undelivered_count = conv
        .messages
        .iter()
        .filter(|m| m.role == "user" && !m.delivered)
        .count();
    Value::obj(vec![
        ("id", Value::from(conv.id.clone())),
        ("title", Value::from(conv.title.clone())),
        ("created_at", Value::from(conv.created_at)),
        ("updated_at", Value::from(conv.updated_at)),
        ("message_count", Value::from(conv.messages.len())),
        ("last_preview", Value::from(last_preview)),
        ("undelivered_count", Value::from(undelivered_count)),
    ])
}

/// Full conversation including messages (panel GET-one / create shape).
pub fn chat_conversation_json(conv: &ChatConversation) -> Value {
    let mut value = chat_conversation_meta_json(conv);
    value.set(
        "messages",
        Value::Arr(conv.messages.iter().map(chat_message_json).collect()),
    );
    value
}

/// Metadata list, most recently updated first.
pub fn chat_conversations_meta_json(chats: &[ChatConversation]) -> Value {
    let mut sorted: Vec<&ChatConversation> = chats.iter().collect();
    sorted.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    Value::Arr(sorted.iter().map(|c| chat_conversation_meta_json(c)).collect())
}

fn chats_to_json(chats: &[ChatConversation]) -> Value {
    Value::Arr(
        chats
            .iter()
            .map(|conv| {
                Value::obj(vec![
                    ("id", Value::from(conv.id.clone())),
                    ("title", Value::from(conv.title.clone())),
                    ("created_at", Value::from(conv.created_at)),
                    ("updated_at", Value::from(conv.updated_at)),
                    (
                        "messages",
                        Value::Arr(conv.messages.iter().map(chat_message_json).collect()),
                    ),
                ])
            })
            .collect(),
    )
}

/// Parse + sanitize a chats.json value: unknown roles / id-less entries
/// are dropped, text and titles are capped, and the conversation /
/// message caps keep the most recent entries. Anything that is not a
/// JSON array is an error (the caller quarantines the file).
fn chats_from_json(value: &Value) -> Result<Vec<ChatConversation>, String> {
    let items = value.as_arr().ok_or("chats.json is not an array")?;
    let mut chats: Vec<ChatConversation> = Vec::new();
    for item in items {
        let Some(id) = item.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            continue;
        };
        if chats.iter().any(|c: &ChatConversation| c.id == id) {
            continue;
        }
        let mut messages: Vec<ChatMessage> = Vec::new();
        if let Some(msgs) = item.get("messages").and_then(|v| v.as_arr()) {
            for m in msgs {
                let (Some(mid), Some(role), Some(text)) = (
                    m.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()),
                    m.get("role").and_then(|v| v.as_str()),
                    m.get("text").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                if role != "user" && role != "muse" {
                    continue;
                }
                messages.push(ChatMessage {
                    id: mid.to_string(),
                    role: role.to_string(),
                    text: text.chars().take(CHAT_MAX_TEXT_CHARS).collect(),
                    ts: m.get("ts").and_then(|v| v.as_u64()).unwrap_or(0),
                    delivered: m
                        .get("delivered")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(role == "muse"),
                });
            }
        }
        if messages.len() > CHAT_MAX_MESSAGES {
            messages.drain(0..messages.len() - CHAT_MAX_MESSAGES);
        }
        chats.push(ChatConversation {
            id: id.to_string(),
            title: truncate_chars(
                item.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                CHAT_MAX_TITLE_CHARS,
            ),
            created_at: item.get("created_at").and_then(|v| v.as_u64()).unwrap_or(0),
            updated_at: item.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0),
            messages,
        });
    }
    if chats.len() > CHAT_MAX_CONVERSATIONS {
        chats.drain(0..chats.len() - CHAT_MAX_CONVERSATIONS);
    }
    Ok(chats)
}

/// Load chats.json from the data dir. A missing file is an empty list.
/// A corrupt/oversized file is renamed aside (chats.json.corrupt-<ts>,
/// only when `quarantine` is set — a second launch must not move files
/// under the running instance) so the next save cannot silently
/// overwrite the only copy of the history.
pub fn load_chats(dir: &Path, quarantine: bool) -> Vec<ChatConversation> {
    let path = dir.join("chats.json");
    let parsed = std::fs::metadata(&path)
        .ok()
        .filter(|m| m.len() <= 128 * 1024 * 1024)
        .and_then(|_| std::fs::read_to_string(&path).ok())
        .and_then(|s| crate::json::parse(&s).ok())
        .and_then(|v| chats_from_json(&v).ok());
    match parsed {
        Some(chats) => chats,
        None => {
            if quarantine && path.exists() {
                let aside = dir.join(format!("chats.json.corrupt-{}", now_ms()));
                let _ = std::fs::rename(&path, &aside);
            }
            Vec::new()
        }
    }
}

/// Atomically persist chats.json (tmp + sync + rename, like config).
pub fn save_chats_to(dir: &Path, chats: &[ChatConversation]) -> std::io::Result<()> {
    let tmp = dir.join(format!("chats.json.tmp-{}", hex_encode(&random_vec(6))));
    let target = dir.join("chats.json");
    let write_result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(chats_to_json(chats).to_string().as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &target)
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result
}

pub struct Pending {
    pub id: String,
    pub method: String,
    pub summary: String,
    pub client_fingerprint: Option<String>,
    pub expires_at: u64,
    pub risk_score: u8,
    pub risk_level: String,
    pub risk_reasons: Vec<String>,
    pub explanation_fa: String,
    pub explanation_en: String,
    pub tx: mpsc::Sender<ApprovalOutcome>,
}

pub struct Pairing {
    pub secret: Vec<u8>,
    pub code: String,
    pub expires_at: u64,
    pub cursor: u64,
    /// Cursor on the v2 pairing mailbox (musedesk labels).
    pub cursor_v2: u64,
}

pub struct TerminalSession {
    pub id: String,
    pub owner_fingerprint: String,
    pub shell: String,
    pub cwd: String,
    pub expires_at: u64,
    pub pid: u32,
    /// True when backed by a Windows ConPTY pseudo-console.
    pub pty: bool,
    /// Pipe-backed child (None for ConPTY sessions).
    pub child: Mutex<Option<std::process::Child>>,
    /// ConPTY process handle wrapper (Windows only; None otherwise).
    pub conpty: Mutex<Option<crate::platform::ConPty>>,
    pub stdin: Mutex<Option<Box<dyn Write + Send>>>,
    /// (base_offset, bytes) ring buffer capped at 1 MiB
    pub buffer: Mutex<(u64, Vec<u8>)>,
    pub started_at: u64,
    /// Last write/poll/output time; the sweeper kills idle terminals.
    pub last_activity: AtomicU64,
}

/// Idle terminals are killed after this long without write/poll/output.
pub const TERMINAL_IDLE_TIMEOUT_MS: u64 = 30 * 60 * 1000;

/// Why a terminal should be swept at `now`, if at all (pure, tested).
pub fn terminal_sweep_reason(expires_at: u64, last_activity: u64, now: u64) -> Option<&'static str> {
    if expires_at <= now {
        Some("expired")
    } else if now.saturating_sub(last_activity) > TERMINAL_IDLE_TIMEOUT_MS {
        Some("idle")
    } else {
        None
    }
}

impl TerminalSession {
    pub fn touch(&self) {
        self.last_activity.store(now_ms(), Ordering::SeqCst);
    }

    /// (running, exit_code)
    pub fn status(&self) -> (bool, Option<i64>) {
        {
            let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(child) = guard.as_mut() {
                return match child.try_wait() {
                    Ok(Some(status)) => (false, status.code().map(|c| c as i64)),
                    _ => (true, None),
                };
            }
        }
        {
            let guard = self.conpty.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pty) = guard.as_ref() {
                return match pty.exit_code() {
                    Some(code) => (false, Some(code as i64)),
                    None => (true, None),
                };
            }
        }
        (false, None)
    }

    /// Close stdin and kill the process tree (emergency stop, expiry,
    /// terminal.kill). Idempotent.
    pub fn shutdown(&self) {
        {
            let mut stdin = self.stdin.lock().unwrap_or_else(|e| e.into_inner());
            *stdin = None;
        }
        crate::platform::kill_process_tree(self.pid);
        {
            let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(child) = guard.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        {
            let mut guard = self.conpty.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pty) = guard.as_mut() {
                pty.terminate();
            }
            *guard = None;
        }
    }
}

pub struct State {
    pub device_name: String,
    pub device_priv: [u8; 32],
    pub relay_url: String,
    pub relay_token: String,
    // Values persisted to config.json. Environment overrides change only
    // relay_url/relay_token at runtime and are never written back.
    pub persisted_relay_url: String,
    pub persisted_relay_token: String,
    pub ui_token: String,
    pub paused: bool,
    pub trust_until: u64,
    /// Tier Trusted clients fall back to when the trust window ends
    /// (Observe or Act only; persisted).
    pub trust_fallback: Tier,
    /// Panel language: "fa" (default) or "en" (persisted).
    pub language: String,
    /// Relay preset chosen in the panel: "custom", "deepnote" or "cloudflare"
    /// (persisted; the preset only guides panel URL/token entry, the
    /// agent stores no preset token).
    pub relay_preset: String,
    pub roots: Vec<String>,
    pub projects: Vec<Project>,
    /// Panel <-> Muse chat conversations (persisted to chats.json on
    /// every mutation; see the chat section above).
    pub chats: Vec<ChatConversation>,
    pub clients: Vec<Client>,
    pub pending: HashMap<String, Pending>,
    pub pairing: Option<Pairing>,
    pub terminals: HashMap<String, Arc<TerminalSession>>,
    /// Approved chunked-upload windows: (client fingerprint, canonical
    /// path, expires_at_ms). Memory-only; one approval covers a whole
    /// upload to the same path for 10 minutes.
    pub write_windows: Vec<(String, String, u64)>,
    pub audit_tail: Vec<Value>,
    pub relay_connected: bool,
    pub relay_last_error: String,
    pub started_at: u64,
}

pub struct Shared {
    pub inner: Mutex<State>,
    pub data_dir: PathBuf,
    audit: Mutex<AuditLog>,
    /// Debounced config save: seq/cursor/last-seen updates set this
    /// instead of rewriting config.json; a flusher thread persists it
    /// periodically. Pairing/tier/settings changes still save at once.
    config_dirty: AtomicBool,
    /// Confirmations that are being prepared or are pending. Synthetic
    /// input is blocked while this is > 0, closing the race where an
    /// input command slips in before the pending entry exists and then
    /// clicks "approve" on the popup that appears a moment later.
    confirm_in_flight: Arc<AtomicUsize>,
    /// Serializes seq-state.json snapshot+write so a slower writer can
    /// never regress the persisted seq high-water marks.
    seq_state_lock: Mutex<()>,
}

/// RAII guard for an in-flight confirmation (see Shared::begin_confirm).
pub struct ConfirmGuard {
    counter: Arc<AtomicUsize>,
}

impl ConfirmGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        ConfirmGuard { counter }
    }
}

impl Drop for ConfirmGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Rotate `path` to `path.1` (e.g. audit.log -> audit.log.1). The
/// destination is deleted first: on Windows rename fails when the
/// destination already exists, which previously made rotation a
/// silent no-op after the first rotation and let logs grow unbounded.
pub fn rotate_log_file(path: &Path) -> std::io::Result<()> {
    let rotated = path.with_extension("log.1");
    if rotated.exists() {
        std::fs::remove_file(&rotated)?;
    }
    std::fs::rename(path, &rotated)
}

struct AuditLog {
    path: PathBuf,
    last_hash: String,
}

fn new_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("MuseDesk");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/musedesk")
}

fn old_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("2BDesk");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/2bdesk")
}

/// Copy every file that exists under `old` but not under `new`
/// (recursively). Never overwrites, never deletes the old tree.
/// Returns Err if any copy or size verification fails.
pub fn copy_missing_files(old: &Path, new: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(new)?;
    for entry in std::fs::read_dir(old)? {
        let entry = entry?;
        let src = entry.path();
        let dst = new.join(entry.file_name());
        let meta = entry.metadata()?;
        if meta.is_dir() {
            copy_missing_files(&src, &dst)?;
        } else if meta.is_file() && !dst.exists() {
            std::fs::copy(&src, &dst)?;
            let copied = std::fs::metadata(&dst)?.len();
            if copied != meta.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("migration copy size mismatch for {}", src.display()),
                ));
            }
        }
    }
    Ok(())
}

pub fn data_dir() -> PathBuf {
    if let Some(d) = env_var("MUSEDESK_DATA", "2BDESK_DATA") {
        return PathBuf::from(d);
    }
    let new = new_data_dir();
    let old = old_data_dir();
    // Rename migration: if the new dir has no config yet but the old
    // 2BDesk dir does, copy its contents over (pairing/config survive).
    // The old dir is left untouched. If the copy fails, keep using the
    // old dir rather than starting unpaired.
    if !new.join("config.json").exists() && old.join("config.json").exists() {
        match copy_missing_files(&old, &new) {
            Ok(()) if new.join("config.json").exists() => return new,
            _ => return old,
        }
    }
    new
}

fn home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into()))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
    }
}

fn default_root() -> PathBuf {
    if let Some(r) = env_var("MUSEDESK_ROOT", "2BDESK_ROOT") {
        return PathBuf::from(r);
    }
    home_dir().join("MuseDeskFiles")
}

fn old_default_root() -> PathBuf {
    home_dir().join("2BDeskFiles")
}

pub fn fingerprint_of(pubkey: &[u8; 32]) -> String {
    sha256_hex(pubkey)[..16].to_string()
}

// ---- protocol labels ----
// v1 (legacy, still accepted on receive so a v0.1 client keeps working):
pub const AAD_C2A_V1: &[u8] = b"2bdesk/v1/c2a";
pub const AAD_A2C_V1: &[u8] = b"2bdesk/v1/a2c";
pub const AAD_PAIR_V1: &[u8] = b"2bdesk-pair-v1";
// v2 (MuseDesk rename + ephemeral session; used only after negotiation):
pub const AAD_C2A_V2: &[u8] = b"musedesk/v2/c2a";
pub const AAD_A2C_V2: &[u8] = b"musedesk/v2/a2c";
pub const AAD_PAIR_V2: &[u8] = b"musedesk-pair-v2";

/// Which protocol version to speak given what the peer announced.
/// Anything other than an explicit 2 stays on v1 (fail-safe downgrade
/// only for peers that never offered v2).
pub fn negotiate_proto(peer_proto: Option<u64>) -> u64 {
    match peer_proto {
        Some(2) => 2,
        _ => 1,
    }
}

/// Legacy v1 static session derivation (unchanged labels: existing
/// pairings must keep deriving identical keys/mailboxes).
pub fn derive_session(
    device_priv: &[u8; 32],
    client_pub: &[u8; 32],
    client_nonce: &[u8],
    device_nonce: &[u8],
) -> ([u8; 32], [u8; 32], String, String) {
    let shared = x25519(device_priv, client_pub);
    let device_pub = x25519_public(device_priv);
    let mut transcript_data = Vec::new();
    transcript_data.extend_from_slice(client_pub);
    transcript_data.extend_from_slice(&device_pub);
    transcript_data.extend_from_slice(client_nonce);
    transcript_data.extend_from_slice(device_nonce);
    let transcript = sha256(&transcript_data);
    let k_c2a_v = hkdf_sha256(&shared, &transcript, b"2bdesk/c2a/v1", 32);
    let k_a2c_v = hkdf_sha256(&shared, &transcript, b"2bdesk/a2c/v1", 32);
    let mb_agent = hex_encode(&hkdf_sha256(&shared, &transcript, b"2bdesk/mailbox/agent", 32));
    let mb_client = hex_encode(&hkdf_sha256(&shared, &transcript, b"2bdesk/mailbox/client", 32));
    let mut k_c2a = [0u8; 32];
    let mut k_a2c = [0u8; 32];
    k_c2a.copy_from_slice(&k_c2a_v);
    k_a2c.copy_from_slice(&k_a2c_v);
    (k_c2a, k_a2c, mb_agent, mb_client)
}

/// v2 ephemeral session derivation (forward secrecy).
///
/// transcript = SHA256("musedesk/transcript/v2" || client_pub ||
///   device_pub || client_eph_pub || agent_eph_pub || client_nonce ||
///   agent_nonce)
/// root = HKDF-SHA256(ikm = static_dh || ephemeral_dh,
///   salt = transcript, info = "musedesk/session-root/v2", 32)
/// epoch key(dir, epoch) = HKDF(ikm = root, salt = transcript,
///   info = "musedesk/{dir}/v2/epoch/{epoch}", 32), dir = c2a|a2c,
///   epoch = (seq-1)/100 (ratchet-lite rekey every 100 messages).
/// mailboxes = hex(HKDF(root, transcript,
///   "musedesk/mailbox/{agent|client}/v2", 32))
///
/// Both DH secrets feed the root, so compromising the long-term keys
/// later does not decrypt a past session whose ephemeral keys are gone,
/// and a man-in-the-middle without the static keys cannot forge one.
pub fn derive_session_v2(
    device_priv: &[u8; 32],
    client_pub: &[u8; 32],
    agent_eph_priv: &[u8; 32],
    client_eph_pub: &[u8; 32],
    client_nonce: &[u8],
    agent_nonce: &[u8],
) -> Option<SessionState> {
    let static_dh = x25519(device_priv, client_pub);
    let ephemeral_dh = x25519(agent_eph_priv, client_eph_pub);
    if is_zero(&static_dh) || is_zero(&ephemeral_dh) {
        return None;
    }
    let device_pub = x25519_public(device_priv);
    let agent_eph_pub = x25519_public(agent_eph_priv);
    let mut transcript_data = Vec::new();
    transcript_data.extend_from_slice(b"musedesk/transcript/v2");
    transcript_data.extend_from_slice(client_pub);
    transcript_data.extend_from_slice(&device_pub);
    transcript_data.extend_from_slice(client_eph_pub);
    transcript_data.extend_from_slice(&agent_eph_pub);
    transcript_data.extend_from_slice(client_nonce);
    transcript_data.extend_from_slice(agent_nonce);
    let transcript = sha256(&transcript_data);
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(&static_dh);
    ikm.extend_from_slice(&ephemeral_dh);
    let root_v = hkdf_sha256(&ikm, &transcript, b"musedesk/session-root/v2", 32);
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_v);
    let mb_agent = hex_encode(&hkdf_sha256(&root, &transcript, b"musedesk/mailbox/agent/v2", 32));
    let mb_client = hex_encode(&hkdf_sha256(&root, &transcript, b"musedesk/mailbox/client/v2", 32));
    Some(SessionState {
        root,
        transcript,
        mb_agent,
        mb_client,
        established_at: now_ms(),
        cursor: 0,
    })
}

pub fn session_epoch_key(
    root: &[u8; 32],
    transcript: &[u8; 32],
    direction: &str,
    epoch: u64,
) -> [u8; 32] {
    let info = format!("musedesk/{}/v2/epoch/{}", direction, epoch);
    let v = hkdf_sha256(root, transcript, info.as_bytes(), 32);
    let mut key = [0u8; 32];
    key.copy_from_slice(&v);
    key
}

#[cfg(windows)]
mod dpapi {
    use std::ffi::c_void;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            description: *const u16,
            optional_entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt_struct: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            description: *mut *mut u16,
            optional_entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt_struct: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    fn entropy(label: &str) -> Vec<u8> {
        // New MuseDesk label for everything we protect from now on.
        format!("musedesk/config/v2/{}", label).into_bytes()
    }

    fn entropy_legacy(label: &str) -> Vec<u8> {
        format!("2bdesk/config/v1/{}", label).into_bytes()
    }

    pub fn protect(label: &str, data: &[u8]) -> Option<Vec<u8>> {
        let entropy = entropy(label);
        let data_in = DataBlob {
            cb_data: data.len() as u32,
            pb_data: data.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };
        let ok = unsafe {
            CryptProtectData(
                &data_in,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pb_data.is_null() {
            return None;
        }
        let out = unsafe {
            std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize).to_vec()
        };
        unsafe { LocalFree(data_out.pb_data as *mut c_void) };
        Some(out)
    }

    pub fn unprotect(label: &str, data: &[u8]) -> Option<Vec<u8>> {
        // Try the new label first, then the legacy 2BDesk label so
        // secrets protected by v0.1 still decrypt (they are re-protected
        // under the new label on the next save).
        unprotect_with(&entropy(label), data)
            .or_else(|| unprotect_with(&entropy_legacy(label), data))
    }

    fn unprotect_with(entropy: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let entropy = entropy.to_vec();
        let data_in = DataBlob {
            cb_data: data.len() as u32,
            pb_data: data.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };
        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pb_data.is_null() {
            return None;
        }
        let out = unsafe {
            std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize).to_vec()
        };
        unsafe { LocalFree(data_out.pb_data as *mut c_void) };
        Some(out)
    }
}

fn secret_from_config(cfg: &Value, plain_key: &str, dpapi_key: &str, label: &str) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        if let Some(encoded) = cfg.get(dpapi_key).and_then(|v| v.as_str()) {
            let blob = b64_decode(encoded)?;
            return dpapi::unprotect(label, &blob);
        }
    }
    let _ = (dpapi_key, label);
    cfg.get(plain_key).and_then(|v| v.as_str()).map(|s| s.as_bytes().to_vec())
}

fn secret_fields(
    pairs: &mut Vec<(&'static str, Value)>,
    plain_key: &'static str,
    dpapi_key: &'static str,
    label: &str,
    data: &[u8],
    plain_value: String,
) {
    #[cfg(windows)]
    {
        if let Some(blob) = dpapi::protect(label, data) {
            pairs.push((dpapi_key, Value::from(b64_encode(&blob))));
            return;
        }
    }
    let _ = (dpapi_key, label, data);
    pairs.push((plain_key, Value::from(plain_value)));
}

impl Shared {
    pub fn load_with_save(save_on_load: bool) -> Arc<Shared> {
        let dir = data_dir();
        let _ = std::fs::create_dir_all(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let config_path = dir.join("config.json");
        let existing = std::fs::metadata(&config_path)
            .ok()
            .filter(|m| m.len() <= 1024 * 1024)
            .and_then(|_| std::fs::read_to_string(&config_path).ok())
            .and_then(|s| crate::json::parse(&s).ok());

        let mut state = State {
            device_name: crate::platform::hostname(),
            device_priv: [0u8; 32],
            relay_url: String::new(),
            relay_token: String::new(),
            persisted_relay_url: String::new(),
            persisted_relay_token: String::new(),
            ui_token: String::new(),
            paused: false,
            trust_until: 0,
            trust_fallback: Tier::Observe,
            language: "fa".to_string(),
            relay_preset: "custom".to_string(),
            roots: Vec::new(),
            projects: Vec::new(),
            chats: Vec::new(),
            clients: Vec::new(),
            pending: HashMap::new(),
            pairing: None,
            terminals: HashMap::new(),
            write_windows: Vec::new(),
            audit_tail: Vec::new(),
            relay_connected: false,
            relay_last_error: String::new(),
            started_at: now_ms(),
        };

        if let Some(cfg) = &existing {
            if let Some(s) = cfg.get("device_name").and_then(|v| v.as_str()) {
                state.device_name = s.to_string();
            }
            if let Some(bytes) = secret_from_config(&cfg, "device_priv", "device_priv_dpapi", "device_priv") {
                // DPAPI stores raw key bytes; legacy/plaintext config stores base64.
                let raw = if bytes.len() == 32 {
                    Some(bytes)
                } else {
                    std::str::from_utf8(&bytes).ok().and_then(b64_decode)
                };
                if let Some(raw) = raw.filter(|b| b.len() == 32) {
                    state.device_priv.copy_from_slice(&raw);
                }
            }
            state.relay_url = cfg.get("relay_url").and_then(|v| v.as_str()).unwrap_or("").to_string();
            state.relay_token = secret_from_config(&cfg, "relay_token", "relay_token_dpapi", "relay_token")
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            state.persisted_relay_url = state.relay_url.clone();
            state.persisted_relay_token = state.relay_token.clone();
            state.ui_token = secret_from_config(&cfg, "ui_token", "ui_token_dpapi", "ui_token")
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            state.paused = cfg.get("paused").and_then(|v| v.as_bool()).unwrap_or(false);
            state.trust_until = clamp_trust_until(
                cfg.get("trust_until").and_then(|v| v.as_u64()).unwrap_or(0),
                now_ms(),
            );
            state.trust_fallback = Tier::parse_fallback(
                cfg.get("trust_fallback").and_then(|v| v.as_str()).unwrap_or("observe"),
            );
            state.language = match cfg.get("language").and_then(|v| v.as_str()) {
                Some("en") => "en".to_string(),
                _ => "fa".to_string(),
            };
            state.relay_preset = match cfg.get("relay_preset").and_then(|v| v.as_str()) {
                Some("deepnote") => "deepnote".to_string(),
                Some("cloudflare") => "cloudflare".to_string(),
                _ => "custom".to_string(),
            };
            if let Some(roots) = cfg.get("roots").and_then(|v| v.as_arr()) {
                state.roots = roots.iter().filter_map(|r| r.as_str().map(|s| s.to_string())).collect();
            }
            if let Some(projects) = cfg.get("projects").and_then(|v| v.as_arr()) {
                for p in projects {
                    let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let path = p.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let mut tasks = Vec::new();
                    if let Some(Value::Obj(task_pairs)) = p.get("tasks") {
                        for (k, v) in task_pairs {
                            if let Some(cmd) = v.as_str() {
                                tasks.push((k.clone(), cmd.to_string()));
                            }
                        }
                    }
                    if !name.is_empty() && !path.is_empty() {
                        state.projects.push(Project { name, path, tasks });
                    }
                }
            }
        }

        let device_priv_was_valid = !is_zero(&state.device_priv);
        if !device_priv_was_valid {
            random_bytes(&mut state.device_priv);
        }
        if state.ui_token.len() < 32 {
            state.ui_token = hex_encode(&random_vec(24));
        }
        // Clients are only meaningful with the device key they paired with.
        // If that key was missing/corrupt/undecryptable, do not resurrect
        // sessions derived from a zero or replacement key.
        if device_priv_was_valid {
            if let Some(cfg) = &existing {
                if let Some(clients) = cfg.get("clients").and_then(|v| v.as_arr()) {
                    for c in clients {
                        let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("Muse").to_string();
                        let pub_b64 = c.get("client_pub").and_then(|v| v.as_str()).unwrap_or("");
                        let client_nonce = c
                            .get("client_nonce")
                            .and_then(|v| v.as_str())
                            .and_then(b64_decode)
                            .unwrap_or_default();
                        let device_nonce = c
                            .get("device_nonce")
                            .and_then(|v| v.as_str())
                            .and_then(b64_decode)
                            .unwrap_or_default();
                        if let Some(pub_bytes) = b64_decode(pub_b64) {
                            if pub_bytes.len() == 32 {
                                let mut pubkey = [0u8; 32];
                                pubkey.copy_from_slice(&pub_bytes);
                                let (k_c2a, k_a2c, mb_agent, mb_client) = derive_session(
                                    &state.device_priv,
                                    &pubkey,
                                    &client_nonce,
                                    &device_nonce,
                                );
                                state.clients.push(Client {
                                    name,
                                    pubkey,
                                    fingerprint: fingerprint_of(&pubkey),
                                    tier: Tier::parse(c.get("tier").and_then(|v| v.as_str()).unwrap_or("observe")),
                                    client_nonce: client_nonce.clone(),
                                    device_nonce: device_nonce.clone(),
                                    paired_at: c.get("paired_at").and_then(|v| v.as_u64()).unwrap_or(0),
                                    last_seen: c.get("last_seen").and_then(|v| v.as_u64()).unwrap_or(0),
                                    seq_in: c.get("seq_in").and_then(|v| v.as_u64()).unwrap_or(0),
                                    seq_out: c.get("seq_out").and_then(|v| v.as_u64()).unwrap_or(0),
                                    cursor: c.get("cursor").and_then(|v| v.as_u64()).unwrap_or(0),
                                    k_c2a,
                                    k_a2c,
                                    mb_agent,
                                    mb_client,
                                    proto_version: negotiate_proto(
                                        c.get("proto_version").and_then(|v| v.as_u64()),
                                    ),
                                    session: None,
                                });
                            }
                        }
                    }
                }
            }
        }
        // Lightweight seq/cursor persistence: seq-state.json holds the
        // per-client seq_in/seq_out/cursor high-water marks, written
        // synchronously on seq changes (see persist_seq_state) so the
        // full config save can be debounced without risking AEAD nonce
        // reuse (seq_out) or replay (seq_in) after a crash. Merge by
        // max so neither file can regress the other.
        if !state.clients.is_empty() {
            if let Some(seq_state) = std::fs::read_to_string(dir.join("seq-state.json"))
                .ok()
                .and_then(|text| crate::json::parse(&text).ok())
            {
                for client in state.clients.iter_mut() {
                    if let Some(entry) = seq_state.get(&client.fingerprint) {
                        if let Some(v) = entry.get("seq_in").and_then(|v| v.as_u64()) {
                            client.seq_in = client.seq_in.max(v);
                        }
                        if let Some(v) = entry.get("seq_out").and_then(|v| v.as_u64()) {
                            client.seq_out = client.seq_out.max(v);
                        }
                        if let Some(v) = entry.get("cursor").and_then(|v| v.as_u64()) {
                            client.cursor = client.cursor.max(v);
                        }
                    }
                }
            }
        }
        if existing.is_none() {
            let root = default_root();
            let _ = std::fs::create_dir_all(&root);
            state.roots.push(root.to_string_lossy().to_string());
            // Keep the old 2BDeskFiles folder allowed too if it exists.
            let old_root = old_default_root();
            if old_root.is_dir()
                && old_root != root
                && !state.roots.iter().any(|r| r == &old_root.to_string_lossy().to_string())
            {
                state.roots.push(old_root.to_string_lossy().to_string());
            }
        } else {
            // Rename migration for the default folder: an existing config
            // that allowed ~/2BDeskFiles also gets ~/MuseDeskFiles (the
            // old root stays allowed). If the user removed both, respect
            // that and add nothing.
            let old_root = old_default_root().to_string_lossy().to_string();
            let new_root = default_root();
            let new_root_s = new_root.to_string_lossy().to_string();
            if state.roots.iter().any(|r| r == &old_root)
                && !state.roots.iter().any(|r| r == &new_root_s)
            {
                let _ = std::fs::create_dir_all(&new_root);
                state.roots.push(new_root_s);
            }
        }
        // Environment overrides (used by tests and headless setups)
        if let Some(url) = env_var("MUSEDESK_RELAY", "2BDESK_RELAY") {
            state.relay_url = url;
        }
        if let Some(token) = env_var("MUSEDESK_RELAY_TOKEN", "2BDESK_RELAY_TOKEN") {
            state.relay_token = token;
        }

        // Chat conversations (own file; quarantines a corrupt copy
        // only on the owning launch, like the config save).
        state.chats = load_chats(&dir, save_on_load);

        // Audit log: load tail + last hash
        let audit_path = dir.join("audit.log");
        let mut last_hash = "0".repeat(64);
        let audit_content = (|| -> Option<String> {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = std::fs::File::open(&audit_path).ok()?;
            let len = file.metadata().ok()?.len();
            let start = len.saturating_sub(256 * 1024);
            file.seek(SeekFrom::Start(start)).ok()?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).ok()?;
            Some(String::from_utf8_lossy(&bytes).to_string())
        })();
        if let Some(content) = audit_content {
            let lines: Vec<&str> = content.lines().collect();
            for line in lines.iter().rev().take(100) {
                if let Ok(v) = crate::json::parse(line) {
                    if state.audit_tail.is_empty() {
                        if let Some(h) = v.get("hash").and_then(|x| x.as_str()) {
                            last_hash = h.to_string();
                        }
                    }
                    state.audit_tail.push(v);
                }
            }
            state.audit_tail.reverse();
        }

        let shared = Arc::new(Shared {
            inner: Mutex::new(state),
            data_dir: dir,
            audit: Mutex::new(AuditLog { path: audit_path, last_hash }),
            config_dirty: AtomicBool::new(false),
            confirm_in_flight: Arc::new(AtomicUsize::new(0)),
            seq_state_lock: Mutex::new(()),
        });
        if save_on_load {
            // A trust window that expired while the agent was off still
            // downgrades Trusted clients to the fallback tier.
            shared.enforce_trust_expiry();
            shared.save();
        }
        shared
    }

    /// If the trust window has ended, downgrade every Trusted client to
    /// the configured fallback tier, clear the window, audit and save.
    /// Called whenever status/execute/UI state is computed.
    pub fn enforce_trust_expiry(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let fallback = st.trust_fallback;
            let mut tiers: Vec<Tier> = st.clients.iter().map(|c| c.tier).collect();
            let changed =
                apply_trust_expiry(&mut st.trust_until, now_ms(), fallback, &mut tiers);
            if changed {
                for (client, tier) in st.clients.iter_mut().zip(tiers.iter()) {
                    client.tier = *tier;
                }
            }
            changed
        };
        if changed {
            self.audit(
                "local.trust",
                "trust-expired",
                "پنجره اعتماد تمام شد؛ سطح Trusted به سطح جایگزین برگشت",
            );
            self.save();
        }
        changed
    }

    /// End the trust window now (panel cancel): Trusted clients drop to
    /// the fallback tier immediately.
    pub fn end_trust(&self, decision: &str) {
        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let fallback = st.trust_fallback;
            st.trust_until = 0;
            for client in st.clients.iter_mut() {
                if client.tier == Tier::Trusted {
                    client.tier = fallback;
                }
            }
        }
        self.audit("local.trust", decision, "پنجره اعتماد بسته شد");
        self.save();
    }

    /// Immediate full config save. Used for pairing, tier, trust and
    /// settings changes, which must never wait for the debounce flush.
    pub fn save(&self) {
        // Clear dirty before snapshotting: a mark that lands during the
        // save then correctly schedules one more flush.
        self.config_dirty.store(false, Ordering::SeqCst);
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.save_locked(&st);
    }

    /// Mark config as needing a (debounced) save. For high-frequency,
    /// low-stakes updates: relay cursor, last_seen, session expiry.
    /// Seq high-water marks go through persist_seq_state instead.
    pub fn mark_config_dirty(&self) {
        self.config_dirty.store(true, Ordering::SeqCst);
    }

    /// Persist config if a debounced update is pending.
    pub fn flush_config_if_dirty(&self) -> bool {
        if self.config_dirty.swap(false, Ordering::SeqCst) {
            self.save();
            true
        } else {
            false
        }
    }

    /// Synchronously persist per-client seq_in/seq_out/cursor to the
    /// small seq-state.json. Called before a response is posted
    /// (seq_out: nonce reuse if lost) and when a command seq is
    /// accepted (seq_in: replay if lost). Snapshot+write are serialized
    /// so the file can never regress.
    pub fn persist_seq_state(&self) {
        let _serialize = self.seq_state_lock.lock().unwrap_or_else(|e| e.into_inner());
        let pairs: Vec<(String, Value)> = {
            let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.clients
                .iter()
                .map(|c| {
                    (
                        c.fingerprint.clone(),
                        Value::obj(vec![
                            ("seq_in", Value::from(c.seq_in)),
                            ("seq_out", Value::from(c.seq_out)),
                            ("cursor", Value::from(c.cursor)),
                        ]),
                    )
                })
                .collect()
        };
        let tmp = self
            .data_dir
            .join(format!("seq-state.json.tmp-{}", hex_encode(&random_vec(6))));
        let target = self.data_dir.join("seq-state.json");
        let write_result = (|| -> std::io::Result<()> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp)?;
            file.write_all(Value::Obj(pairs).to_string().as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, &target)
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Begin preparing a confirmation. The counter is incremented
    /// before any pending entry exists and decremented when the guard
    /// drops (after the outcome), so input.* stays blocked for the
    /// whole window in which an approval popup may appear.
    pub fn begin_confirm(&self) -> ConfirmGuard {
        ConfirmGuard::new(self.confirm_in_flight.clone())
    }

    pub fn confirm_in_flight(&self) -> usize {
        self.confirm_in_flight.load(Ordering::SeqCst)
    }

    /// Kill and forget expired/idle terminals. Returns how many were
    /// swept. Shutdown happens outside the state lock.
    pub fn sweep_terminals(&self, now: u64) -> usize {
        let swept: Vec<(String, Arc<TerminalSession>, &'static str)> = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<String> = st
                .terminals
                .iter()
                .filter_map(|(id, t)| {
                    terminal_sweep_reason(
                        t.expires_at,
                        t.last_activity.load(Ordering::SeqCst),
                        now,
                    )
                    .map(|reason| (id.clone(), reason))
                })
                .map(|(id, _)| id)
                .collect();
            ids.into_iter()
                .filter_map(|id| {
                    let reason = st.terminals.get(&id).and_then(|t| {
                        terminal_sweep_reason(
                            t.expires_at,
                            t.last_activity.load(Ordering::SeqCst),
                            now,
                        )
                    })?;
                    st.terminals.remove(&id).map(|t| (id, t, reason))
                })
                .collect()
        };
        let count = swept.len();
        for (id, session, reason) in swept {
            session.shutdown();
            self.audit(
                "terminal",
                &format!("swept-{}", reason),
                &format!("terminal {} ({})", id, session.shell),
            );
        }
        count
    }

    /// Graceful exit (tray Quit): deny every pending approval, shut
    /// down agent terminals, audit the stop and save state. The caller
    /// exits the process right after.
    pub fn shutdown_for_exit(&self) {
        let (terminals, senders): (
            Vec<Arc<TerminalSession>>,
            Vec<mpsc::Sender<ApprovalOutcome>>,
        ) = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.terminals.drain().map(|(_, t)| t).collect(),
                st.pending.values().map(|p| p.tx.clone()).collect(),
            )
        };
        for tx in senders {
            let _ = tx.send(ApprovalOutcome::Denied);
        }
        for t in terminals {
            t.shutdown();
        }
        self.audit("agent", "stopped", "Muse Desk stopped from the tray");
        self.persist_seq_state();
        self.save();
    }

    pub fn save_locked(&self, st: &State) {
        let clients: Vec<Value> = st
            .clients
            .iter()
            .map(|c| {
                let cn = b64_encode(&c.client_nonce);
                let dn = b64_encode(&c.device_nonce);
                Value::obj(vec![
                    ("name", Value::from(c.name.clone())),
                    ("client_pub", Value::from(b64_encode(&c.pubkey))),
                    ("client_nonce", Value::from(cn)),
                    ("device_nonce", Value::from(dn)),
                    ("tier", Value::from(c.tier.as_str())),
                    ("paired_at", Value::from(c.paired_at)),
                    ("last_seen", Value::from(c.last_seen)),
                    ("seq_in", Value::from(c.seq_in)),
                    ("seq_out", Value::from(c.seq_out)),
                    ("cursor", Value::from(c.cursor)),
                    ("proto_version", Value::from(c.proto_version)),
                ])
            })
            .collect();
        let projects: Vec<Value> = st
            .projects
            .iter()
            .map(|p| {
                Value::obj(vec![
                    ("name", Value::from(p.name.clone())),
                    ("path", Value::from(p.path.clone())),
                    (
                        "tasks",
                        Value::Obj(
                            p.tasks
                                .iter()
                                .map(|(k, v)| (k.clone(), Value::from(v.clone())))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let mut pairs: Vec<(&'static str, Value)> = vec![
            ("device_name", Value::from(st.device_name.clone())),
            ("relay_url", Value::from(st.persisted_relay_url.clone())),
        ];
        secret_fields(
            &mut pairs,
            "device_priv",
            "device_priv_dpapi",
            "device_priv",
            &st.device_priv,
            b64_encode(&st.device_priv),
        );
        secret_fields(
            &mut pairs,
            "relay_token",
            "relay_token_dpapi",
            "relay_token",
            st.persisted_relay_token.as_bytes(),
            st.persisted_relay_token.clone(),
        );
        secret_fields(
            &mut pairs,
            "ui_token",
            "ui_token_dpapi",
            "ui_token",
            st.ui_token.as_bytes(),
            st.ui_token.clone(),
        );
        pairs.push(("paused", Value::from(st.paused)));
        pairs.push(("trust_until", Value::from(st.trust_until)));
        pairs.push(("trust_fallback", Value::from(st.trust_fallback.as_str())));
        pairs.push(("language", Value::from(st.language.clone())));
        pairs.push(("relay_preset", Value::from(st.relay_preset.clone())));
        pairs.push((
            "roots",
            Value::Arr(st.roots.iter().map(|r| Value::from(r.clone())).collect()),
        ));
        pairs.push(("projects", Value::Arr(projects)));
        pairs.push(("clients", Value::Arr(clients)));
        let cfg = Value::obj(pairs);
        let tmp = self
            .data_dir
            .join(format!("config.json.tmp-{}", hex_encode(&random_vec(6))));
        let target = self.data_dir.join("config.json");
        let write_result = (|| -> std::io::Result<()> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp)?;
            file.write_all(cfg.to_string().as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, &target)
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    pub fn audit(&self, method: &str, decision: &str, detail: &str) {
        let ts = now_ms();
        let detail_trunc: String = detail.chars().take(300).collect();
        let mut log = self.audit.lock().unwrap_or_else(|e| e.into_inner());
        let hash_input = format!("{}|{}|{}|{}|{}", log.last_hash, ts, method, decision, detail_trunc);
        let hash = sha256_hex(hash_input.as_bytes());
        let entry = Value::obj(vec![
            ("ts", Value::from(ts)),
            ("method", Value::from(method)),
            ("decision", Value::from(decision)),
            ("detail", Value::from(detail_trunc)),
            ("prev", Value::from(log.last_hash.clone())),
            ("hash", Value::from(hash.clone())),
        ]);
        if std::fs::metadata(&log.path).map(|m| m.len() > 5 * 1024 * 1024).unwrap_or(false) {
            let _ = rotate_log_file(&log.path);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log.path) {
            let _ = writeln!(f, "{}", entry.to_string());
        }
        log.last_hash = hash;
        drop(log);
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.audit_tail.push(entry);
        if st.audit_tail.len() > 100 {
            let excess = st.audit_tail.len() - 100;
            st.audit_tail.drain(0..excess);
        }
    }

    // ---- chat (panel API + envelope commands share these) ----

    /// Run a chat mutation transactionally: mutate a clone, persist it
    /// to chats.json, and only then swap it in — a failed write leaves
    /// the in-memory state untouched and surfaces as an error instead
    /// of a message that vanishes on restart.
    fn chat_mutate<T>(
        &self,
        mutate: impl FnOnce(&mut Vec<ChatConversation>) -> Result<T, ChatError>,
    ) -> Result<T, ChatError> {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = st.chats.clone();
        let out = mutate(&mut next)?;
        save_chats_to(&self.data_dir, &next)
            .map_err(|e| chat_err("chat_io", format!("ذخیره گفتگوها ناموفق بود: {}", e)))?;
        st.chats = next;
        Ok(out)
    }

    /// Conversation metadata list (most recently updated first).
    pub fn chat_list(&self) -> Value {
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        chat_conversations_meta_json(&st.chats)
    }

    /// Full conversation (with messages) by id.
    pub fn chat_get(&self, conv_id: &str) -> Result<Value, ChatError> {
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.chats
            .iter()
            .find(|c| c.id == conv_id)
            .map(chat_conversation_json)
            .ok_or_else(|| chat_err("chat_not_found", "گفتگو پیدا نشد"))
    }

    /// Create a conversation; returns the full conversation JSON
    /// (messages: []).
    pub fn chat_create(&self, title: Option<&str>) -> Result<Value, ChatError> {
        let conv = self.chat_mutate(|chats| create_chat_conversation(chats, title, now_ms()))?;
        Ok(chat_conversation_json(&conv))
    }

    /// Append a user (panel) or muse (paired client) message; returns
    /// (message JSON, updated conversation metadata JSON) so callers
    /// can refresh the auto-title/preview without a second fetch.
    pub fn chat_append(
        &self,
        conv_id: &str,
        role: &str,
        text: &str,
    ) -> Result<(Value, Value), ChatError> {
        self.chat_mutate(|chats| {
            let message = append_chat_message(chats, conv_id, role, text, now_ms())?;
            let meta = chats
                .iter()
                .find(|c| c.id == conv_id)
                .map(chat_conversation_meta_json)
                .unwrap_or(Value::Null);
            Ok((chat_message_json(&message), meta))
        })
    }

    pub fn chat_delete(&self, conv_id: &str) -> Result<(), ChatError> {
        self.chat_mutate(|chats| delete_chat_conversation(chats, conv_id))
    }

    /// Collect undelivered user messages for the paired client and
    /// mark them delivered (persisted before returning, so a restart
    /// does not redeliver them). Result:
    /// {messages: [{conv_id, message}], has_more, server_time}.
    pub fn chat_poll(
        &self,
        since_ts: Option<u64>,
        limit: usize,
    ) -> Result<Value, ChatError> {
        let limit = limit.clamp(1, CHAT_POLL_MAX_BATCH);
        // Polling is frequent: an empty poll must not rewrite
        // chats.json (or clone the whole history) every time.
        let any_pending = {
            let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.chats.iter().any(|conv| {
                conv.messages.iter().any(|msg| {
                    msg.role == "user"
                        && !msg.delivered
                        && since_ts.map(|since| msg.ts > since).unwrap_or(true)
                })
            })
        };
        let (collected, has_more) = if any_pending {
            self.chat_mutate(|chats| Ok(poll_undelivered_chat(chats, since_ts, limit)))?
        } else {
            (Vec::new(), false)
        };
        Ok(Value::obj(vec![
            (
                "messages",
                Value::Arr(
                    collected
                        .iter()
                        .map(|(conv_id, msg)| {
                            Value::obj(vec![
                                ("conv_id", Value::from(conv_id.clone())),
                                ("message", chat_message_json(msg)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("has_more", Value::from(has_more)),
            ("server_time", Value::from(now_ms())),
        ]))
    }

    /// Register a pending approval and block until the user decides or
    /// it expires (90s). The risk assessment is shown in the panel.
    pub fn request_approval(
        &self,
        method: &str,
        summary: &str,
        client_fingerprint: Option<&str>,
        risk: &RiskAssessment,
    ) -> ApprovalOutcome {
        #[cfg(debug_assertions)]
        if env_flag("MUSEDESK_AUTO_APPROVE", "2BDESK_AUTO_APPROVE") {
            self.audit(method, "auto-approved-test", summary);
            return ApprovalOutcome::Approved;
        }
        // Counted before the pending entry is created so synthetic
        // input is blocked for the entire confirmation window.
        let _confirm_guard = self.begin_confirm();
        let id = hex_encode(&random_vec(8));
        let (tx, rx) = mpsc::channel::<ApprovalOutcome>();
        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let per_client = client_fingerprint
                .map(|fp| {
                    st.pending
                        .values()
                        .filter(|p| p.client_fingerprint.as_deref() == Some(fp))
                        .count()
                })
                .unwrap_or(0);
            if st.pending.len() >= 5 || per_client >= 2 {
                drop(st);
                self.audit(method, "approval-rate-limited", summary);
                return ApprovalOutcome::Denied;
            }
            st.pending.insert(
                id.clone(),
                Pending {
                    id: id.clone(),
                    method: method.to_string(),
                    summary: summary.to_string(),
                    client_fingerprint: client_fingerprint.map(|s| s.to_string()),
                    expires_at: now_ms() + 90_000,
                    risk_score: risk.score,
                    risk_level: risk.level.to_string(),
                    risk_reasons: risk.reasons.clone(),
                    explanation_fa: risk.explanation_fa.clone(),
                    explanation_en: risk.explanation_en.clone(),
                    tx,
                },
            );
        }
        crate::platform::notify("Muse Desk — درخواست تأیید", summary);
        self.audit(method, "approval-requested", summary);
        let outcome = rx
            .recv_timeout(std::time::Duration::from_secs(90))
            .unwrap_or(ApprovalOutcome::Denied);
        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.pending.remove(&id);
        }
        match &outcome {
            ApprovalOutcome::Approved => self.audit(method, "approved", summary),
            ApprovalOutcome::Denied => self.audit(method, "denied", summary),
            ApprovalOutcome::Correction(feedback) => {
                // Feedback first so audit truncation keeps it.
                self.audit(
                    method,
                    "correction",
                    &format!("feedback: {}\n{}", feedback, summary),
                )
            }
        }
        outcome
    }

    pub fn deny_pending_for_client(&self, fingerprint: &str) {
        let senders: Vec<mpsc::Sender<ApprovalOutcome>> = {
            let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.pending
                .values()
                .filter(|p| p.client_fingerprint.as_deref() == Some(fingerprint))
                .map(|p| p.tx.clone())
                .collect()
        };
        for tx in senders {
            let _ = tx.send(ApprovalOutcome::Denied);
        }
    }

    /// Emergency stop: deny every pending approval, clear trust (and
    /// drop Trusted clients to the fallback tier), and kill agent-owned
    /// terminals. Used by panel, tray and hotkey alike.
    pub fn emergency_pause(&self) {
        let (terminals, senders): (
            Vec<Arc<TerminalSession>>,
            Vec<mpsc::Sender<ApprovalOutcome>>,
        ) = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.paused = true;
            st.trust_until = 0;
            st.write_windows.clear();
            let fallback = st.trust_fallback;
            for client in st.clients.iter_mut() {
                if client.tier == Tier::Trusted {
                    client.tier = fallback;
                }
            }
            (
                st.terminals.drain().map(|(_, t)| t).collect(),
                st.pending.values().map(|p| p.tx.clone()).collect(),
            )
        };
        for tx in senders {
            let _ = tx.send(ApprovalOutcome::Denied);
        }
        for t in terminals {
            t.shutdown();
        }
        self.save();
        self.audit("local.pause", "paused", "توقف اضطراری فعال شد");
    }

    pub fn resume(&self) {
        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.paused = false;
        }
        self.save();
        self.audit("local.pause", "resumed", "دسترسی دوباره فعال شد");
    }

    pub fn resolve_pending(&self, id: &str, outcome: ApprovalOutcome) -> bool {
        let tx = {
            let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.pending.get(id).map(|p| p.tx.clone())
        };
        match tx {
            Some(tx) => tx.send(outcome).is_ok(),
            None => false,
        }
    }
}


/// Terminal sweeper thread: every minute, kill expired/idle terminals.
pub fn start_terminal_sweeper(shared: Arc<Shared>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
        let shared_clone = shared.clone();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            shared_clone.sweep_terminals(now_ms());
        }));
    });
}

/// Debounced config flusher: persists dirty config (cursor/last-seen
/// updates) every few seconds instead of on every relay message.
pub fn start_config_flusher(shared: Arc<Shared>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        let shared_clone = shared.clone();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            shared_clone.flush_config_if_dirty();
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_expiry_downgrades_to_fallback() {
        let mut tiers = vec![Tier::Trusted, Tier::Act, Tier::Trusted, Tier::Observe];
        let mut until = 1_000u64;
        // Not yet expired.
        assert!(!apply_trust_expiry(&mut until, 999, Tier::Act, &mut tiers));
        assert_eq!(tiers[0], Tier::Trusted);
        assert_eq!(until, 1_000);
        // Expired at exactly trust_until.
        assert!(apply_trust_expiry(&mut until, 1_000, Tier::Act, &mut tiers));
        assert_eq!(tiers, vec![Tier::Act, Tier::Act, Tier::Act, Tier::Observe]);
        assert_eq!(until, 0);
        // No window set: Trusted without a timer is left alone by the
        // pure fn (commands still confirm because no window is active),
        // and a second call is a no-op.
        let mut tiers2 = vec![Tier::Trusted];
        let mut until2 = 0u64;
        assert!(!apply_trust_expiry(&mut until2, 5_000, Tier::Observe, &mut tiers2));
        assert_eq!(tiers2[0], Tier::Trusted);
    }

    #[test]
    fn trust_fallback_never_trusted() {
        assert_eq!(Tier::parse_fallback("act"), Tier::Act);
        assert_eq!(Tier::parse_fallback("trusted"), Tier::Observe);
        assert_eq!(Tier::parse_fallback("observe"), Tier::Observe);
        assert_eq!(Tier::parse_fallback("garbage"), Tier::Observe);
    }

    #[test]
    fn negotiate_proto_fallback() {
        assert_eq!(negotiate_proto(Some(2)), 2);
        assert_eq!(negotiate_proto(Some(1)), 1);
        assert_eq!(negotiate_proto(None), 1);
        assert_eq!(negotiate_proto(Some(99)), 1);
    }

    #[test]
    fn session_v2_derivation_both_sides_agree() {
        // Agent side uses derive_session_v2; client side recomputes the
        // same root from its private keys (mirrors the documented
        // formula the client implements).
        let device_priv = [3u8; 32];
        let client_priv = [5u8; 32];
        let client_pub = x25519_public(&client_priv);
        let agent_eph_priv = [7u8; 32];
        let client_eph_priv = [11u8; 32];
        let client_eph_pub = x25519_public(&client_eph_priv);
        let agent_eph_pub = x25519_public(&agent_eph_priv);
        let session = derive_session_v2(
            &device_priv,
            &client_pub,
            &agent_eph_priv,
            &client_eph_pub,
            b"client-nonce-123",
            b"agent-nonce-4567",
        )
        .unwrap();

        let device_pub = x25519_public(&device_priv);
        let static_dh = x25519(&client_priv, &device_pub);
        let ephemeral_dh = x25519(&client_eph_priv, &agent_eph_pub);
        let mut td = Vec::new();
        td.extend_from_slice(b"musedesk/transcript/v2");
        td.extend_from_slice(&client_pub);
        td.extend_from_slice(&device_pub);
        td.extend_from_slice(&client_eph_pub);
        td.extend_from_slice(&agent_eph_pub);
        td.extend_from_slice(b"client-nonce-123");
        td.extend_from_slice(b"agent-nonce-4567");
        let transcript = sha256(&td);
        let mut ikm = Vec::new();
        ikm.extend_from_slice(&static_dh);
        ikm.extend_from_slice(&ephemeral_dh);
        let root = hkdf_sha256(&ikm, &transcript, b"musedesk/session-root/v2", 32);
        assert_eq!(&session.root[..], &root[..]);
        assert_eq!(session.transcript, transcript);
        assert_eq!(
            session.mb_agent,
            hex_encode(&hkdf_sha256(&root, &transcript, b"musedesk/mailbox/agent/v2", 32))
        );
        // Mailboxes differ from v1 and from each other.
        let (_, _, mb_a1, _) = derive_session(&device_priv, &client_pub, b"client-nonce-123", b"agent-nonce-4567");
        assert_ne!(session.mb_agent, mb_a1);
        assert_ne!(session.mb_agent, session.mb_client);
    }

    #[test]
    fn session_v2_ephemeral_changes_keys_and_epochs_rekey() {
        let device_priv = [3u8; 32];
        let client_pub = x25519_public(&[5u8; 32]);
        let s1 = derive_session_v2(&device_priv, &client_pub, &[7u8; 32], &x25519_public(&[11u8; 32]), b"n1-n1-n1-n1-n1-n1", b"n2-n2-n2-n2-n2-n2").unwrap();
        let s2 = derive_session_v2(&device_priv, &client_pub, &[13u8; 32], &x25519_public(&[11u8; 32]), b"n1-n1-n1-n1-n1-n1", b"n2-n2-n2-n2-n2-n2").unwrap();
        // Forward secrecy: a fresh ephemeral changes every key/mailbox.
        assert_ne!(s1.root, s2.root);
        assert_ne!(s1.mb_agent, s2.mb_agent);
        // Epoch ratchet: seq 1..=100 epoch 0, 101.. epoch 1, keys differ
        // per epoch and per direction.
        assert_eq!(SessionState::epoch_for_seq(1), 0);
        assert_eq!(SessionState::epoch_for_seq(100), 0);
        assert_eq!(SessionState::epoch_for_seq(101), 1);
        assert_eq!(s1.key_for("c2a", 1), s1.key_for("c2a", 100));
        assert_ne!(s1.key_for("c2a", 100), s1.key_for("c2a", 101));
        assert_ne!(s1.key_for("c2a", 1), s1.key_for("a2c", 1));
        // Low-order ephemeral public key is rejected.
        assert!(derive_session_v2(&device_priv, &client_pub, &[7u8; 32], &[0u8; 32], b"n1-n1-n1-n1-n1-n1", b"n2-n2-n2-n2-n2-n2").is_none());
    }

    #[test]
    fn copy_missing_files_migrates_without_overwrite_or_delete() {
        let base = std::env::temp_dir().join(format!(
            "musedesk-mig-test-{}",
            hex_encode(&random_vec(6))
        ));
        let old = base.join("2BDesk");
        let new = base.join("MuseDesk");
        std::fs::create_dir_all(old.join("sub")).unwrap();
        std::fs::write(old.join("config.json"), b"{\"paired\":true}").unwrap();
        std::fs::write(old.join("audit.log"), b"line\n").unwrap();
        std::fs::write(old.join("sub").join("x.txt"), b"x").unwrap();
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("agent.log"), b"new-log").unwrap();
        copy_missing_files(&old, &new).unwrap();
        assert_eq!(std::fs::read(new.join("config.json")).unwrap(), b"{\"paired\":true}");
        assert_eq!(std::fs::read(new.join("sub").join("x.txt")).unwrap(), b"x");
        assert_eq!(std::fs::read(new.join("agent.log")).unwrap(), b"new-log");
        // Old tree untouched.
        assert!(old.join("config.json").exists());
        // Second run never overwrites a changed new config.
        std::fs::write(new.join("config.json"), b"{\"paired\":\"new\"}").unwrap();
        copy_missing_files(&old, &new).unwrap();
        assert_eq!(std::fs::read(new.join("config.json")).unwrap(), b"{\"paired\":\"new\"}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn trust_window_capped_at_24h() {
        let now = 1_000_000u64;
        assert_eq!(trust_until_for_minutes(60, now), Some(now + 3_600_000));
        assert_eq!(trust_until_for_minutes(1440, now), Some(now + MAX_TRUST_WINDOW_MS));
        assert_eq!(trust_until_for_minutes(1441, now), None);
        assert_eq!(trust_until_for_minutes(10080, now), None);
        assert_eq!(trust_until_for_minutes(0, now), None);
        // A persisted 7-day window clamps to 24h from load time.
        assert_eq!(
            clamp_trust_until(now + 7 * 24 * 3600 * 1000, now),
            now + MAX_TRUST_WINDOW_MS
        );
        assert_eq!(clamp_trust_until(now + 1000, now), now + 1000);
        assert_eq!(clamp_trust_until(0, now), 0);
    }

    #[test]
    fn terminal_sweep_reasons() {
        let now = 10_000_000u64;
        assert_eq!(terminal_sweep_reason(now - 1, now, now), Some("expired"));
        assert_eq!(terminal_sweep_reason(now, now, now), Some("expired"));
        assert_eq!(
            terminal_sweep_reason(now + 1000, now - TERMINAL_IDLE_TIMEOUT_MS - 1, now),
            Some("idle")
        );
        assert_eq!(terminal_sweep_reason(now + 1000, now, now), None);
        assert_eq!(
            terminal_sweep_reason(now + 1000, now - TERMINAL_IDLE_TIMEOUT_MS, now),
            None
        );
    }

    #[test]
    fn rotate_log_file_replaces_existing_destination() {
        let base = std::env::temp_dir().join(format!(
            "musedesk-rotate-test-{}",
            hex_encode(&random_vec(6))
        ));
        std::fs::create_dir_all(&base).unwrap();
        let log = base.join("audit.log");
        let rotated = base.join("audit.log.1");
        std::fs::write(&log, b"new").unwrap();
        std::fs::write(&rotated, b"old").unwrap();
        // Second rotation: destination already exists (Windows rename
        // would fail without the delete-first step).
        rotate_log_file(&log).unwrap();
        assert!(!log.exists());
        assert_eq!(std::fs::read(&rotated).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn chat_create_append_auto_title_and_meta() {
        let mut chats: Vec<ChatConversation> = Vec::new();
        let conv = create_chat_conversation(&mut chats, None, 1_000).unwrap();
        assert_eq!(conv.title, "");
        assert_eq!(conv.created_at, 1_000);

        let msg = append_chat_message(
            &mut chats,
            &conv.id,
            "user",
            "  سلام   دنیا\nخط دوم",
            2_000,
        )
        .unwrap();
        assert_eq!(msg.role, "user");
        assert!(!msg.delivered);
        // Auto-title from the first user message, first line only.
        assert_eq!(chats[0].title, "سلام دنیا");
        assert_eq!(chats[0].updated_at, 2_000);

        let reply = append_chat_message(&mut chats, &conv.id, "muse", "سلام!", 3_000).unwrap();
        assert!(reply.delivered);
        // A later user message does not retitle.
        append_chat_message(&mut chats, &conv.id, "user", "موضوع تازه", 4_000).unwrap();
        assert_eq!(chats[0].title, "سلام دنیا");

        let meta = chat_conversation_meta_json(&chats[0]);
        assert_eq!(meta.get("message_count").unwrap().as_u64(), Some(3));
        assert_eq!(meta.get("last_preview").unwrap().as_str(), Some("موضوع تازه"));
        assert_eq!(meta.get("undelivered_count").unwrap().as_u64(), Some(2));

        // Explicit title wins and is trimmed/capped.
        let titled = create_chat_conversation(&mut chats, Some("  عنوان من  "), 5_000).unwrap();
        assert_eq!(titled.title, "عنوان من");
        append_chat_message(&mut chats, &titled.id, "user", "پیام", 6_000).unwrap();
        assert_eq!(chats[1].title, "عنوان من");
        // List is most-recently-updated first.
        let list = chat_conversations_meta_json(&chats);
        assert_eq!(
            list.as_arr().unwrap()[0].get("id").unwrap().as_str(),
            Some(titled.id.as_str())
        );
    }

    #[test]
    fn chat_caps_and_validation() {
        let mut chats: Vec<ChatConversation> = Vec::new();
        let conv = create_chat_conversation(&mut chats, None, 1).unwrap();

        // Empty / whitespace-only and over-cap text are rejected, and
        // exactly-at-cap text is accepted.
        assert_eq!(
            append_chat_message(&mut chats, &conv.id, "user", "   ", 2)
                .unwrap_err()
                .0,
            "bad_params"
        );
        let too_long = "x".repeat(CHAT_MAX_TEXT_CHARS + 1);
        assert_eq!(
            append_chat_message(&mut chats, &conv.id, "user", &too_long, 2)
                .unwrap_err()
                .0,
            "chat_text_too_long"
        );
        let at_cap = "x".repeat(CHAT_MAX_TEXT_CHARS);
        assert!(append_chat_message(&mut chats, &conv.id, "user", &at_cap, 2).is_ok());

        // Unknown conversation / bad role.
        assert_eq!(
            append_chat_message(&mut chats, "nope", "user", "hi", 3)
                .unwrap_err()
                .0,
            "chat_not_found"
        );
        assert_eq!(
            append_chat_message(&mut chats, &conv.id, "system", "hi", 3)
                .unwrap_err()
                .0,
            "bad_params"
        );
        assert_eq!(
            delete_chat_conversation(&mut chats, "nope").unwrap_err().0,
            "chat_not_found"
        );

        // Message cap: fill to the cap, next append is rejected and
        // history is not silently dropped.
        while chats[0].messages.len() < CHAT_MAX_MESSAGES {
            let n = chats[0].messages.len();
            chats[0].messages.push(ChatMessage {
                id: format!("m{}", n),
                role: "user".into(),
                text: "x".into(),
                ts: n as u64,
                delivered: true,
            });
        }
        assert_eq!(
            append_chat_message(&mut chats, &conv.id, "muse", "hi", 9)
                .unwrap_err()
                .0,
            "chat_message_limit"
        );
        assert_eq!(chats[0].messages.len(), CHAT_MAX_MESSAGES);

        // Conversation cap.
        let mut many: Vec<ChatConversation> = Vec::new();
        for i in 0..CHAT_MAX_CONVERSATIONS {
            create_chat_conversation(&mut many, None, i as u64).unwrap();
        }
        assert_eq!(
            create_chat_conversation(&mut many, None, 999).unwrap_err().0,
            "chat_conversation_limit"
        );
        // Deleting frees a slot.
        let first = many[0].id.clone();
        delete_chat_conversation(&mut many, &first).unwrap();
        assert!(create_chat_conversation(&mut many, None, 1000).is_ok());
    }

    #[test]
    fn chat_poll_marks_delivered_and_honours_since_and_limit() {
        let mut chats: Vec<ChatConversation> = Vec::new();
        let a = create_chat_conversation(&mut chats, None, 100).unwrap();
        let b = create_chat_conversation(&mut chats, None, 100).unwrap();
        append_chat_message(&mut chats, &a.id, "user", "a1", 1_000).unwrap();
        append_chat_message(&mut chats, &b.id, "user", "b1", 2_000).unwrap();
        append_chat_message(&mut chats, &a.id, "muse", "reply", 3_000).unwrap();
        append_chat_message(&mut chats, &a.id, "user", "a2", 4_000).unwrap();

        // since_ts is exclusive and leaves older messages pending.
        let (got, has_more) = poll_undelivered_chat(&mut chats, Some(2_000), 100);
        assert!(!has_more);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, a.id);
        assert_eq!(got[0].1.text, "a2");
        assert!(got[0].1.delivered);

        // Unfiltered poll returns the rest oldest-first (muse replies
        // are never polled), then nothing is left.
        let (got, _) = poll_undelivered_chat(&mut chats, None, 100);
        assert_eq!(
            got.iter().map(|(_, m)| m.text.as_str()).collect::<Vec<_>>(),
            vec!["a1", "b1"]
        );
        let (got, has_more) = poll_undelivered_chat(&mut chats, None, 100);
        assert!(got.is_empty() && !has_more);

        // Limit batches and reports has_more.
        for i in 0..5 {
            append_chat_message(&mut chats, &b.id, "user", &format!("n{}", i), 5_000 + i)
                .unwrap();
        }
        let (got, has_more) = poll_undelivered_chat(&mut chats, None, 2);
        assert_eq!(got.len(), 2);
        assert!(has_more);
        let (got, has_more) = poll_undelivered_chat(&mut chats, None, 100);
        assert_eq!(got.len(), 3);
        assert!(!has_more);
    }

    #[test]
    fn chat_persistence_roundtrip_and_corrupt_quarantine() {
        let dir = std::env::temp_dir().join(format!(
            "musedesk-chat-test-{}",
            hex_encode(&random_vec(6))
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Missing file -> empty.
        assert!(load_chats(&dir, true).is_empty());

        let mut chats: Vec<ChatConversation> = Vec::new();
        let conv = create_chat_conversation(&mut chats, None, 1_000).unwrap();
        append_chat_message(&mut chats, &conv.id, "user", "سلام «دنیا»", 2_000).unwrap();
        append_chat_message(&mut chats, &conv.id, "muse", "پاسخ", 3_000).unwrap();
        save_chats_to(&dir, &chats).unwrap();
        let loaded = load_chats(&dir, true);
        assert_eq!(loaded, chats);
        // On-disk shape is the documented array.
        let raw = std::fs::read_to_string(dir.join("chats.json")).unwrap();
        let value = crate::json::parse(&raw).unwrap();
        let first = &value.as_arr().unwrap()[0];
        assert_eq!(first.get("title").unwrap().as_str(), Some("سلام «دنیا»"));
        assert_eq!(
            first.get("messages").unwrap().as_arr().unwrap()[0]
                .get("delivered")
                .unwrap()
                .as_bool(),
            Some(false)
        );

        // Corrupt file: quarantined aside, empty list, original kept.
        std::fs::write(dir.join("chats.json"), b"{not json").unwrap();
        assert!(load_chats(&dir, true).is_empty());
        assert!(!dir.join("chats.json").exists());
        let quarantined = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with("chats.json.corrupt-"));
        assert!(quarantined);

        // Without quarantine (second launch) the file is left alone.
        std::fs::write(dir.join("chats.json"), b"[{\"id\":1}]").unwrap();
        // id is not a string -> entry dropped, file itself parses.
        assert!(load_chats(&dir, false).is_empty());
        assert!(dir.join("chats.json").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirm_guard_counts_in_flight() {
        let counter = Arc::new(AtomicUsize::new(0));
        {
            let _g1 = ConfirmGuard::new(counter.clone());
            let _g2 = ConfirmGuard::new(counter.clone());
            assert_eq!(counter.load(Ordering::SeqCst), 2);
        }
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }
}
