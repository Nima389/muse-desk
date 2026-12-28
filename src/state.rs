// Persistent state, pairing/client registry, pending approvals, audit log.
use crate::crypto::*;
use crate::json::Value;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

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
}

#[derive(Clone)]
pub struct Project {
    pub name: String,
    pub path: String,
    pub tasks: Vec<(String, String)>,
}

pub struct Pending {
    pub id: String,
    pub method: String,
    pub summary: String,
    pub client_fingerprint: Option<String>,
    pub expires_at: u64,
    pub tx: mpsc::Sender<bool>,
}

pub struct Pairing {
    pub secret: Vec<u8>,
    pub code: String,
    pub expires_at: u64,
    pub cursor: u64,
}

pub struct TerminalSession {
    pub id: String,
    pub owner_fingerprint: String,
    pub shell: String,
    pub cwd: String,
    pub expires_at: u64,
    pub child: Mutex<std::process::Child>,
    pub stdin: Mutex<Option<std::process::ChildStdin>>,
    /// (base_offset, bytes) ring buffer capped at 1 MiB
    pub buffer: Mutex<(u64, Vec<u8>)>,
    pub started_at: u64,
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
    pub roots: Vec<String>,
    pub projects: Vec<Project>,
    pub clients: Vec<Client>,
    pub pending: HashMap<String, Pending>,
    pub pairing: Option<Pairing>,
    pub terminals: HashMap<String, Arc<TerminalSession>>,
    pub audit_tail: Vec<Value>,
    pub relay_connected: bool,
    pub relay_last_error: String,
    pub started_at: u64,
}

pub struct Shared {
    pub inner: Mutex<State>,
    pub data_dir: PathBuf,
    audit: Mutex<AuditLog>,
}

struct AuditLog {
    path: PathBuf,
    last_hash: String,
}

pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("2BDESK_DATA") {
        return PathBuf::from(d);
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("2BDesk");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/2bdesk")
}

fn default_root() -> PathBuf {
    if let Ok(r) = std::env::var("2BDESK_ROOT") {
        return PathBuf::from(r);
    }
    #[cfg(windows)]
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
    #[cfg(not(windows))]
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("2BDeskFiles")
}

pub fn fingerprint_of(pubkey: &[u8; 32]) -> String {
    sha256_hex(pubkey)[..16].to_string()
}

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
            roots: Vec::new(),
            projects: Vec::new(),
            clients: Vec::new(),
            pending: HashMap::new(),
            pairing: None,
            terminals: HashMap::new(),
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
                                });
                            }
                        }
                    }
                }
            }
        }
        if existing.is_none() {
            let root = default_root();
            let _ = std::fs::create_dir_all(&root);
            state.roots.push(root.to_string_lossy().to_string());
        }
        // Environment overrides (used by tests and headless setups)
        if let Ok(url) = std::env::var("2BDESK_RELAY") {
            state.relay_url = url;
        }
        if let Ok(token) = std::env::var("2BDESK_RELAY_TOKEN") {
            state.relay_token = token;
        }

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
        });
        if save_on_load {
            shared.save();
        }
        shared
    }

    pub fn save(&self) {
        let st = self.inner.lock().unwrap();
        self.save_locked(&st);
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
        let mut log = self.audit.lock().unwrap();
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
            let rotated = log.path.with_extension("log.1");
            let _ = std::fs::rename(&log.path, rotated);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log.path) {
            let _ = writeln!(f, "{}", entry.to_string());
        }
        log.last_hash = hash;
        drop(log);
        let mut st = self.inner.lock().unwrap();
        st.audit_tail.push(entry);
        if st.audit_tail.len() > 100 {
            let excess = st.audit_tail.len() - 100;
            st.audit_tail.drain(0..excess);
        }
    }

    /// Register a pending approval and block until the user decides or it
    /// expires (90s). Returns true if approved.
    pub fn request_approval(
        &self,
        method: &str,
        summary: &str,
        client_fingerprint: Option<&str>,
    ) -> bool {
        #[cfg(debug_assertions)]
        if std::env::var("2BDESK_AUTO_APPROVE").is_ok() {
            self.audit(method, "auto-approved-test", summary);
            return true;
        }
        let id = hex_encode(&random_vec(8));
        let (tx, rx) = mpsc::channel::<bool>();
        {
            let mut st = self.inner.lock().unwrap();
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
                return false;
            }
            st.pending.insert(
                id.clone(),
                Pending {
                    id: id.clone(),
                    method: method.to_string(),
                    summary: summary.to_string(),
                    client_fingerprint: client_fingerprint.map(|s| s.to_string()),
                    expires_at: now_ms() + 90_000,
                    tx,
                },
            );
        }
        crate::platform::notify("Muse Desk — درخواست تأیید", summary);
        self.audit(method, "approval-requested", summary);
        let approved = rx
            .recv_timeout(std::time::Duration::from_secs(90))
            .unwrap_or(false);
        {
            let mut st = self.inner.lock().unwrap();
            st.pending.remove(&id);
        }
        self.audit(
            method,
            if approved { "approved" } else { "denied" },
            summary,
        );
        approved
    }

    pub fn deny_pending_for_client(&self, fingerprint: &str) {
        let senders: Vec<mpsc::Sender<bool>> = {
            let st = self.inner.lock().unwrap();
            st.pending
                .values()
                .filter(|p| p.client_fingerprint.as_deref() == Some(fingerprint))
                .map(|p| p.tx.clone())
                .collect()
        };
        for tx in senders {
            let _ = tx.send(false);
        }
    }

    /// Emergency stop: deny every pending approval, clear trust, and kill
    /// agent-owned terminals. Used by panel, tray and hotkey alike.
    pub fn emergency_pause(&self) {
        let (terminals, senders): (Vec<Arc<TerminalSession>>, Vec<mpsc::Sender<bool>>) = {
            let mut st = self.inner.lock().unwrap();
            st.paused = true;
            st.trust_until = 0;
            (
                st.terminals.drain().map(|(_, t)| t).collect(),
                st.pending.values().map(|p| p.tx.clone()).collect(),
            )
        };
        for tx in senders {
            let _ = tx.send(false);
        }
        for t in terminals {
            if let Ok(mut stdin) = t.stdin.lock() {
                *stdin = None;
            }
            if let Ok(mut child) = t.child.lock() {
                crate::platform::kill_process_tree(child.id());
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.save();
        self.audit("local.pause", "paused", "توقف اضطراری فعال شد");
    }

    pub fn resume(&self) {
        {
            let mut st = self.inner.lock().unwrap();
            st.paused = false;
        }
        self.save();
        self.audit("local.pause", "resumed", "دسترسی دوباره فعال شد");
    }

    pub fn resolve_pending(&self, id: &str, approved: bool) -> bool {
        let tx = {
            let st = self.inner.lock().unwrap();
            st.pending.get(id).map(|p| p.tx.clone())
        };
        match tx {
            Some(tx) => tx.send(approved).is_ok(),
            None => false,
        }
    }
}

