// Platform layer: process/window enumeration, system info, clipboard,
// screenshot, synthetic input, notifications, opening apps/URLs.
// Windows uses direct Win32 FFI (no crates). Linux provides real
// implementations where std allows (used for local testing) and honest
// "unsupported" errors elsewhere.

use crate::json::Value;
use std::path::Path;

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| {
            std::fs::read_to_string("/etc/hostname")
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".into())
        })
}

pub fn primary_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip().to_string())
}

pub fn open_target(target: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::shell_execute(target, None)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        // In tests/headless Linux we do not actually launch anything.
        if cfg!(debug_assertions) && crate::state::env_flag("MUSEDESK_TEST_MODE", "2BDESK_TEST_MODE") {
            return Ok(());
        }
        std::process::Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}


/// How the panel was opened: the Tauri desktop app when present,
/// otherwise the default browser (fallback only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelOpen {
    TauriApp,
    Browser,
}

/// Candidate locations for the Tauri panel app, most specific first:
/// next to the agent exe, then the per-user install folder.
pub fn panel_app_candidates() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("MuseDeskPanel.exe"));
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        out.push(
            std::path::PathBuf::from(local)
                .join("MuseDesk")
                .join("MuseDeskPanel.exe"),
        );
    }
    out
}

/// Pure preference logic (unit-tested): first existing candidate wins.
pub fn choose_panel_app(
    candidates: &[std::path::PathBuf],
    exists: impl Fn(&std::path::Path) -> bool,
) -> Option<std::path::PathBuf> {
    candidates.iter().find(|c| exists(c)).cloned()
}

/// Open the local panel. Prefers the Tauri app (MuseDeskPanel.exe);
/// the panel URL (with UI token) is passed via the MUSEDESK_PANEL_URL
/// environment variable, never on the command line and never logged.
/// Falls back to the browser only when the Tauri app is absent or
/// fails to start.
pub fn open_panel(url: &str) -> Result<PanelOpen, String> {
    let candidates = panel_app_candidates();
    if let Some(app) = choose_panel_app(&candidates, |c| c.is_file()) {
        let spawned = std::process::Command::new(&app)
            .env("MUSEDESK_PANEL_URL", url)
            .current_dir(app.parent().unwrap_or_else(|| std::path::Path::new(".")))
            .spawn();
        match spawned {
            Ok(_) => return Ok(PanelOpen::TauriApp),
            Err(_) => {
                // Fall through to the browser; do not leak the URL
                // (it carries the UI token) into errors/logs.
            }
        }
    }
    open_target(url).map(|_| PanelOpen::Browser)
}

pub fn open_with(program: &str, arg: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::shell_execute(program, Some(&arg.to_string_lossy()))
    }
    #[cfg(not(windows))]
    {
        let _ = (program, arg);
        if cfg!(debug_assertions) && crate::state::env_flag("MUSEDESK_TEST_MODE", "2BDESK_TEST_MODE") {
            return Ok(());
        }
        std::process::Command::new(program)
            .arg(arg)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

pub fn process_list() -> Vec<Value> {
    #[cfg(windows)]
    {
        win::process_list()
    }
    #[cfg(not(windows))]
    {
        linux::process_list()
    }
}

/// Process names that belong to Muse Desk itself: the agent, the
/// Tauri panel and the popup companion (in-process today, but protected
/// by name too in case it ever becomes a separate process).
fn is_musedesk_process_name(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(stem, "musedesk" | "musedeskpanel" | "musedesk-popup" | "musedeskpopup")
}

/// Pure protection check (unit-tested). `processes` is
/// (pid, name, parent_pid). A pid is protected when it is the agent
/// itself, a Muse Desk process by name, or a descendant of the agent
/// or of a Muse Desk process (panel webview children, terminal/shell
/// children) — killing any of those through process.kill would let a
/// client take out the panel/popup or bypass terminal.kill.
pub fn is_protected_pid(pid: u32, own_pid: u32, processes: &[(u32, String, u32)]) -> bool {
    if pid == own_pid {
        return true;
    }
    let find = |target: u32| processes.iter().find(|(p, _, _)| *p == target);
    if let Some((_, name, _)) = find(pid) {
        if is_musedesk_process_name(name) {
            return true;
        }
    }
    // Walk the ancestor chain (bounded; parent pids can cycle after
    // pid reuse).
    let mut current = pid;
    for _ in 0..64 {
        let Some((_, _, parent)) = find(current) else { break };
        let parent = *parent;
        if parent == 0 || parent == current {
            break;
        }
        if parent == own_pid {
            return true;
        }
        if let Some((_, name, _)) = find(parent) {
            if is_musedesk_process_name(name) {
                return true;
            }
        }
        current = parent;
    }
    false
}

/// Live version of is_protected_pid over the current process list.
pub fn is_protected_process(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    let processes: Vec<(u32, String, u32)> = process_list()
        .iter()
        .filter_map(|p| {
            Some((
                p.get("pid").and_then(|v| v.as_u64())? as u32,
                p.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                p.get("parent_pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            ))
        })
        .collect();
    is_protected_pid(pid, std::process::id(), &processes)
}

#[allow(dead_code)]
pub fn kill_process(pid: u32) -> Result<(), String> {
    if pid == std::process::id() {
        return Err("نمی‌توان خود Muse Desk را بست".into());
    }
    #[cfg(windows)]
    {
        win::kill_process(pid)
    }
    #[cfg(not(windows))]
    {
        let status = std::process::Command::new("kill")
            .arg(pid.to_string())
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("kill failed for pid {}", pid))
        }
    }
}

/// Best-effort kill of a process and its descendants. Used for shell
/// timeouts, terminal kill and emergency stop so grandchildren (dev
/// servers, build tools) do not survive their parent.
pub fn kill_process_tree(pid: u32) {
    if pid == std::process::id() || pid <= 4 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        // Negative pid targets the process group (shells are spawned as
        // group leaders on Unix). Fall back to the single process.
        let group = format!("-{}", pid);
        let ok = std::process::Command::new("kill")
            .args(["-TERM", &group])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if !ok {
            let _ = kill_process(pid);
        }
    }
}

pub fn window_list() -> Result<Vec<Value>, String> {
    #[cfg(windows)]
    {
        Ok(win::window_list())
    }
    #[cfg(not(windows))]
    {
        Err("فهرست پنجره‌ها فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

pub fn window_focus(hwnd: u64) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::window_focus(hwnd)
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        Err("فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

pub fn system_info() -> Value {
    #[cfg(windows)]
    {
        win::system_info()
    }
    #[cfg(not(windows))]
    {
        linux::system_info()
    }
}

pub fn clipboard_read() -> Result<String, String> {
    #[cfg(windows)]
    {
        win::clipboard_read()
    }
    #[cfg(not(windows))]
    {
        Err("clipboard فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

pub fn clipboard_write(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::clipboard_write(text)
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        if cfg!(debug_assertions) && crate::state::env_flag("MUSEDESK_TEST_MODE", "2BDESK_TEST_MODE") {
            return Ok(());
        }
        Err("clipboard فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

/// Tray menu / tooltip / balloon strings, following the panel language.
pub struct TrayTexts {
    pub open_panel: &'static str,
    pub toggle_popup: &'static str,
    pub emergency_stop: &'static str,
    pub resume: &'static str,
    pub exit: &'static str,
    pub tooltip: &'static str,
    pub running_balloon: &'static str,
    pub resumed_balloon: &'static str,
    pub stopped_balloon: &'static str,
}

pub fn tray_texts(language: &str) -> TrayTexts {
    if language == "en" {
        TrayTexts {
            open_panel: "Open Muse Desk panel",
            toggle_popup: "Show/hide popup window",
            emergency_stop: "Emergency stop access",
            resume: "Resume Muse access",
            exit: "Exit",
            tooltip: "Muse Desk — Muse access",
            running_balloon: "Muse Desk is running in the system tray. Click its icon to open the panel.",
            resumed_balloon: "Muse access resumed",
            stopped_balloon: "Muse access stopped",
        }
    } else {
        TrayTexts {
            open_panel: "باز کردن پنل Muse Desk",
            toggle_popup: "نمایش/پنهان کردن پنجره شناور",
            emergency_stop: "توقف اضطراری دسترسی",
            resume: "فعال‌سازی دسترسی Muse",
            exit: "خروج",
            tooltip: "Muse Desk — دسترسی Muse",
            running_balloon: "Muse Desk در سینی سیستم در حال اجراست. برای باز کردن پنل روی آیکن آن کلیک کنید.",
            resumed_balloon: "دسترسی Muse فعال شد",
            stopped_balloon: "دسترسی Muse متوقف شد",
        }
    }
}

/// (command id, label) pairs for the tray menu in the given language.
pub fn tray_labels(language: &str, paused: bool) -> [(usize, &'static str); 4] {
    let t = tray_texts(language);
    [
        (1, t.open_panel),
        (4, t.toggle_popup),
        (2, if paused { t.resume } else { t.emergency_stop }),
        (3, t.exit),
    ]
}

pub fn notify(title: &str, body: &str) -> bool {
    #[cfg(windows)]
    {
        win::tray_notify(title, body)
    }
    #[cfg(not(windows))]
    {
        eprintln!("[notify] {}: {}", title, body);
        false
    }
}

/// One display in virtual-desktop coordinates (the same coordinate
/// space synthetic input uses; origins can be negative).
#[derive(Clone, Debug)]
pub struct Monitor {
    pub index: i64,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub primary: bool,
}

impl Monitor {
    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("index", Value::from(self.index)),
            ("name", Value::from(self.name.clone())),
            ("x", Value::from(self.x as i64)),
            ("y", Value::from(self.y as i64)),
            ("width", Value::from(self.width as i64)),
            ("height", Value::from(self.height as i64)),
            ("primary", Value::from(self.primary)),
        ])
    }
}

pub fn monitors() -> Vec<Monitor> {
    #[cfg(windows)]
    {
        win::monitors()
    }
    #[cfg(not(windows))]
    {
        vec![Monitor {
            index: 0,
            name: "primary".to_string(),
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            primary: true,
        }]
    }
}

/// Which display to capture: primary (default), one monitor by index,
/// or the whole virtual desktop ("all", index -1 in the result).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum CaptureTarget {
    Primary,
    Monitor(i64),
    All,
}

/// Returns (bmp_bytes, image_width, image_height, captured_geometry).
/// Image size may be downscaled; geometry is the real desktop region.
pub fn screenshot_target(
    target: CaptureTarget,
) -> Result<(Vec<u8>, u32, u32, Monitor), String> {
    #[cfg(windows)]
    {
        win::screenshot_target(target)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Err("screenshot فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

/// Returns (bmp_bytes, width, height) of the primary display.
#[allow(dead_code)]
pub fn screenshot() -> Result<(Vec<u8>, u32, u32), String> {
    screenshot_target(CaptureTarget::Primary).map(|(b, w, h, _)| (b, w, h))
}

pub fn input_move(x: i32, y: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::input_move(x, y)
    }
    #[cfg(not(windows))]
    {
        let _ = (x, y);
        Err("ورودی مصنوعی فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

pub fn input_click(x: i32, y: i32, button: &str, double: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::input_click(x, y, button, double)
    }
    #[cfg(not(windows))]
    {
        let _ = (x, y, button, double);
        Err("ورودی مصنوعی فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

pub fn input_type(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::input_type(text)
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        Err("ورودی مصنوعی فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

pub fn input_key(key: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::input_key(key)
    }
    #[cfg(not(windows))]
    {
        let _ = key;
        Err("ورودی مصنوعی فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

pub fn input_scroll(dy: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::input_scroll(dy)
    }
    #[cfg(not(windows))]
    {
        let _ = dy;
        Err("ورودی مصنوعی فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

pub fn power_action(action: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::power_action(action)
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        Err("فقط روی ویندوز پشتیبانی می‌شود".into())
    }
}

/// Windows ConPTY pseudo-console session. On non-Windows this is an
/// empty stub (terminals always use pipes there).
pub struct ConPty {
    #[cfg(windows)]
    inner: win::ConPtyInner,
}

impl ConPty {
    pub fn exit_code(&self) -> Option<u32> {
        #[cfg(windows)]
        {
            self.inner.exit_code()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }
    pub fn terminate(&mut self) {
        #[cfg(windows)]
        {
            self.inner.terminate();
        }
    }
}

/// Spawn `command_line` attached to a fresh ConPTY (120x30) in `cwd`
/// with the MuseDesk child markers set and relay secrets removed.
/// Returns (pty, pid, stdin writer, merged stdout reader).
/// Err on non-Windows or when ConPTY is unavailable (caller falls back
/// to plain pipes).
pub fn spawn_conpty(
    command_line: &str,
    cwd: &Path,
) -> Result<
    (
        ConPty,
        u32,
        Box<dyn std::io::Write + Send>,
        Box<dyn std::io::Read + Send>,
    ),
    String,
> {
    #[cfg(windows)]
    {
        let (inner, pid, stdin, stdout) = win::spawn_conpty(command_line, cwd)?;
        Ok((ConPty { inner }, pid, stdin, stdout))
    }
    #[cfg(not(windows))]
    {
        let _ = (command_line, cwd);
        Err("ConPTY فقط روی ویندوز است".into())
    }
}

pub fn listening_ports() -> Vec<Value> {
    #[cfg(windows)]
    {
        parse_netstat()
    }
    #[cfg(not(windows))]
    {
        parse_ss()
    }
}

#[cfg(windows)]
fn parse_netstat() -> Vec<Value> {
    let out = std::process::Command::new("netstat")
        .args(["-ano", "-p", "TCP"])
        .output();
    let mut result = Vec::new();
    if let Ok(out) = out {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 5 && parts[0] == "TCP" && parts[3] == "LISTENING" {
                if let Some(port) = parts[1].rsplit(':').next().and_then(|p| p.parse::<u64>().ok()) {
                    result.push(Value::obj(vec![
                        ("proto", Value::from("tcp")),
                        ("local", Value::from(parts[1])),
                        ("port", Value::from(port)),
                        ("pid", Value::from(parts[4].parse::<u64>().unwrap_or(0))),
                    ]));
                }
            }
        }
    }
    result
}

#[cfg(not(windows))]
fn parse_ss() -> Vec<Value> {
    let out = std::process::Command::new("ss").args(["-tlnp"]).output();
    let mut result = Vec::new();
    if let Ok(out) = out {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                if let Some(port) = parts[3].rsplit(':').next().and_then(|p| p.parse::<u64>().ok()) {
                    result.push(Value::obj(vec![
                        ("proto", Value::from("tcp")),
                        ("local", Value::from(parts[3])),
                        ("port", Value::from(port)),
                    ]));
                }
            }
        }
    }
    result
}

#[cfg(not(windows))]
mod linux {
    use crate::json::Value;

    pub fn process_list() -> Vec<Value> {
        let mut result = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Ok(pid) = name.parse::<u64>() {
                    let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    let rss_kb = std::fs::read_to_string(format!("/proc/{}/status", pid))
                        .ok()
                        .and_then(|s| {
                            s.lines()
                                .find(|l| l.starts_with("VmRSS:"))
                                .and_then(|l| l.split_whitespace().nth(1))
                                .and_then(|v| v.parse::<u64>().ok())
                        })
                        .unwrap_or(0);
                    // /proc/<pid>/stat: pid (comm) state ppid ...;
                    // comm may contain spaces/parens, so parse after
                    // the last ')'.
                    let parent_pid = std::fs::read_to_string(format!("/proc/{}/stat", pid))
                        .ok()
                        .and_then(|stat| {
                            let after = stat.rsplit(')').next()?.trim().to_string();
                            after
                                .split_whitespace()
                                .nth(1)
                                .and_then(|v| v.parse::<u64>().ok())
                        })
                        .unwrap_or(0);
                    result.push(Value::obj(vec![
                        ("pid", Value::from(pid)),
                        ("name", Value::from(comm)),
                        ("parent_pid", Value::from(parent_pid)),
                        ("mem_bytes", Value::from(rss_kb * 1024)),
                    ]));
                }
            }
        }
        result.sort_by_key(|v| v.get("pid").and_then(|p| p.as_u64()).unwrap_or(0));
        result
    }

    pub fn system_info() -> Value {
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let get_kb = |key: &str| -> u64 {
            meminfo
                .lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
                * 1024
        };
        let total = get_kb("MemTotal:");
        let avail = get_kb("MemAvailable:");
        let uptime = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
            .unwrap_or(0.0);
        let cpu_count = std::fs::read_to_string("/proc/cpuinfo")
            .map(|s| s.matches("processor").count())
            .unwrap_or(0);
        let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        let load1 = load
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0);
        Value::obj(vec![
            ("hostname", Value::from(super::hostname())),
            ("os", Value::from("linux")),
            ("cpu_count", Value::from(cpu_count as u64)),
            ("load1", Value::from(load1)),
            ("ram_total", Value::from(total)),
            ("ram_used", Value::from(total.saturating_sub(avail))),
            ("uptime_s", Value::from(uptime as u64)),
            (
                "primary_ip",
                super::primary_ip().map(Value::from).unwrap_or(Value::Null),
            ),
        ])
    }
}

#[cfg(windows)]
pub mod win {
    use crate::json::Value;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicIsize, Ordering};

    pub type Hwnd = *mut c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Process32FirstW(snap: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snap: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn TerminateProcess(h: *mut c_void, code: u32) -> i32;
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
        fn GetDiskFreeSpaceExW(
            path: *const u16,
            free_avail: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
        fn GetTickCount64() -> u64;
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        fn GlobalSize(h: *mut c_void) -> usize;
        fn GlobalLock(h: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h: *mut c_void) -> i32;
        fn GlobalFree(h: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
        fn CreateMutexW(attrs: *mut c_void, initial: i32, name: *const u16) -> *mut c_void;
        fn Sleep(ms: u32);
        // ConPTY + process creation
        fn CreatePipe(read: *mut *mut c_void, write: *mut *mut c_void, attrs: *mut SecurityAttributes, size: u32) -> i32;
        fn CreatePseudoConsole(size: Coord, input: *mut c_void, output: *mut c_void, flags: u32, console: *mut *mut c_void) -> i32;
        fn ClosePseudoConsole(console: *mut c_void);
        fn InitializeProcThreadAttributeList(list: *mut c_void, count: u32, flags: u32, size: *mut usize) -> i32;
        fn UpdateProcThreadAttribute(list: *mut c_void, flags: u32, attribute: usize, value: *mut c_void, size: usize, prev: *mut c_void, ret_size: *mut usize) -> i32;
        fn DeleteProcThreadAttributeList(list: *mut c_void);
        fn CreateProcessW(
            app: *const u16, cmdline: *mut u16, proc_attrs: *mut c_void, thread_attrs: *mut c_void,
            inherit: i32, flags: u32, env: *mut c_void, cwd: *const u16,
            startup: *mut StartupInfoExW, info: *mut ProcessInformation,
        ) -> i32;
        fn GetExitCodeProcess(process: *mut c_void, code: *mut u32) -> i32;
        fn ReadFile(handle: *mut c_void, buf: *mut u8, to_read: u32, read: *mut u32, overlapped: *mut c_void) -> i32;
        fn WriteFile(handle: *mut c_void, buf: *const u8, to_write: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(cb: extern "system" fn(Hwnd, isize) -> i32, param: isize) -> i32;
        fn IsWindowVisible(h: Hwnd) -> i32;
        fn GetWindowTextLengthW(h: Hwnd) -> i32;
        fn GetWindowTextW(h: Hwnd, buf: *mut u16, max: i32) -> i32;
        fn GetWindowThreadProcessId(h: Hwnd, pid: *mut u32) -> u32;
        fn SetForegroundWindow(h: Hwnd) -> i32;
        fn ShowWindow(h: Hwnd, cmd: i32) -> i32;
        fn IsIconic(h: Hwnd) -> i32;
        fn GetForegroundWindow() -> Hwnd;
        fn OpenClipboard(h: Hwnd) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(format: u32) -> *mut c_void;
        fn SetClipboardData(format: u32, h: *mut c_void) -> *mut c_void;
        fn EmptyClipboard() -> i32;
        fn GetDC(h: Hwnd) -> *mut c_void;
        fn ReleaseDC(h: Hwnd, dc: *mut c_void) -> i32;
        fn GetSystemMetrics(i: i32) -> i32;
        fn SendInput(count: u32, inputs: *mut Input, size: i32) -> u32;
        fn SetCursorPos(x: i32, y: i32) -> i32;
        fn RegisterClassW(cls: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: u32, class: *const u16, title: *const u16, style: u32,
            x: i32, y: i32, w: i32, h: i32, parent: Hwnd, menu: *mut c_void,
            instance: *mut c_void, param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(h: Hwnd, msg: u32, w: usize, l: isize) -> isize;
        fn GetMessageW(msg: *mut Msg, h: Hwnd, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostQuitMessage(code: i32);
        fn CreatePopupMenu() -> *mut c_void;
        fn AppendMenuW(menu: *mut c_void, flags: u32, id: usize, text: *const u16) -> i32;
        fn TrackPopupMenu(menu: *mut c_void, flags: u32, x: i32, y: i32, reserved: i32, h: Hwnd, rect: *mut c_void) -> i32;
        fn DestroyMenu(menu: *mut c_void) -> i32;
        fn GetCursorPos(p: *mut Point) -> i32;
        fn RegisterHotKey(h: Hwnd, id: i32, mods: u32, vk: u32) -> i32;
        fn LoadIconW(instance: *mut c_void, name: *const u16) -> *mut c_void;
        fn LockWorkStation() -> i32;
        fn MessageBoxW(h: Hwnd, text: *const u16, caption: *const u16, kind: u32) -> i32;
        fn EnumDisplayMonitors(
            dc: *mut c_void, clip: *mut Rect,
            cb: extern "system" fn(*mut c_void, *mut c_void, *mut Rect, isize) -> i32,
            param: isize,
        ) -> i32;
        fn GetMonitorInfoW(monitor: *mut c_void, info: *mut MonitorInfoW) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(dc: *mut c_void) -> *mut c_void;
        fn CreateCompatibleBitmap(dc: *mut c_void, w: i32, h: i32) -> *mut c_void;
        fn SelectObject(dc: *mut c_void, obj: *mut c_void) -> *mut c_void;
        fn BitBlt(dst: *mut c_void, x: i32, y: i32, w: i32, h: i32, src: *mut c_void, sx: i32, sy: i32, rop: u32) -> i32;
        fn GetDIBits(dc: *mut c_void, bmp: *mut c_void, start: u32, lines: u32, bits: *mut u8, info: *mut BitmapInfo, usage: u32) -> i32;
        fn DeleteObject(obj: *mut c_void) -> i32;
        fn DeleteDC(dc: *mut c_void) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            h: Hwnd, op: *const u16, file: *const u16, params: *const u16,
            dir: *const u16, show: i32,
        ) -> *mut c_void;
        fn Shell_NotifyIconW(msg: u32, data: *mut NotifyIconDataW) -> i32;
    }

    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(h: *mut c_void, counters: *mut ProcessMemoryCounters, size: u32) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(h: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn LookupPrivilegeValueW(sys: *const u16, name: *const u16, luid: *mut Luid) -> i32;
        fn AdjustTokenPrivileges(
            token: *mut c_void, disable_all: i32, new_state: *mut TokenPrivileges,
            len: u32, prev: *mut c_void, ret_len: *mut u32,
        ) -> i32;
        fn InitiateSystemShutdownExW(
            machine: *const u16, msg: *const u16, timeout: u32, force: i32,
            reboot: i32, reason: u32,
        ) -> i32;
    }

    #[link(name = "powrprof")]
    extern "system" {
        fn SetSuspendState(hibernate: i32, force: i32, wakeup_disabled: i32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    }

    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        pid: u32,
        heap_id: usize,
        module_id: u32,
        threads: u32,
        parent_pid: u32,
        pri_class_base: i32,
        flags: u32,
        exe_file: [u16; 260],
    }

    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_ext_virtual: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime {
        lo: u32,
        hi: u32,
    }

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set: usize,
        working_set: usize,
        quota_peak_paged: usize,
        quota_paged: usize,
        quota_peak_nonpaged: usize,
        quota_nonpaged: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[repr(C)]
    struct SystemPowerStatus {
        ac_line: u8,
        battery_flag: u8,
        battery_percent: u8,
        system_status: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bit_count: u16,
        compression: u32,
        size_image: u32,
        x_pels: i32,
        y_pels: i32,
        clr_used: u32,
        clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        header: BitmapInfoHeader,
        colors: [u32; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Input {
        kind: u32,
        // MOUSEINPUT / KEYBDINPUT union, sized generously
        data: [u64; 4],
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        wnd_proc: Option<extern "system" fn(Hwnd, u32, usize, isize) -> isize>,
        cls_extra: i32,
        wnd_extra: i32,
        instance: *mut c_void,
        icon: *mut c_void,
        cursor: *mut c_void,
        background: *mut c_void,
        menu_name: *const u16,
        class_name: *const u16,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: Point,
        private: u32,
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        hwnd: Hwnd,
        id: u32,
        flags: u32,
        callback_message: u32,
        icon: *mut c_void,
        tip: [u16; 128],
        state: u32,
        state_mask: u32,
        info: [u16; 256],
        timeout_or_version: u32,
        info_title: [u16; 64],
        info_flags: u32,
        guid: [u8; 16],
        balloon_icon: *mut c_void,
    }

    #[repr(C)]
    struct Luid {
        lo: u32,
        hi: i32,
    }

    #[repr(C)]
    struct TokenPrivileges {
        count: u32,
        luid: Luid,
        attrs: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct MonitorInfoW {
        cb_size: u32,
        rc_monitor: Rect,
        rc_work: Rect,
        flags: u32,
        device: [u16; 32],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit_handle: i32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count_chars: u32,
        y_count_chars: u32,
        fill_attribute: u32,
        flags: u32,
        show_window: u16,
        reserved2_count: u16,
        reserved2: *mut u8,
        std_input: *mut c_void,
        std_output: *mut c_void,
        std_error: *mut c_void,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup: StartupInfoW,
        attribute_list: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        process: *mut c_void,
        thread: *mut c_void,
        process_id: u32,
        thread_id: u32,
    }

    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn from_wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    pub fn shell_execute(target: &str, params: Option<&str>) -> Result<(), String> {
        unsafe {
            let op = wide("open");
            let file = wide(target);
            let params_w = params.map(wide);
            let result = ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                params_w.as_ref().map(|p| p.as_ptr()).unwrap_or(std::ptr::null()),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            );
            if (result as isize) > 32 {
                Ok(())
            } else {
                Err(format!("ShellExecute failed ({})", result as isize))
            }
        }
    }

    pub fn process_list() -> Vec<Value> {
        let mut result = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(0x2, 0); // TH32CS_SNAPPROCESS
            if snap.is_null() || snap as isize == -1 {
                return result;
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.size = std::mem::size_of::<ProcessEntry32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut entry);
            while ok != 0 {
                let name = from_wide(&entry.exe_file);
                let mut mem: u64 = 0;
                let proc = OpenProcess(0x1000, 0, entry.pid); // PROCESS_QUERY_LIMITED_INFORMATION
                if !proc.is_null() {
                    let mut counters: ProcessMemoryCounters = std::mem::zeroed();
                    counters.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
                    if GetProcessMemoryInfo(proc, &mut counters, counters.cb) != 0 {
                        mem = counters.working_set as u64;
                    }
                    CloseHandle(proc);
                }
                result.push(Value::obj(vec![
                    ("pid", Value::from(entry.pid as u64)),
                    ("name", Value::from(name)),
                    ("parent_pid", Value::from(entry.parent_pid as u64)),
                    ("threads", Value::from(entry.threads as u64)),
                    ("mem_bytes", Value::from(mem)),
                ]));
                ok = Process32NextW(snap, &mut entry);
            }
            CloseHandle(snap);
        }
        result
    }

    #[allow(dead_code)]
    pub fn kill_process(pid: u32) -> Result<(), String> {
        if pid <= 4 {
            return Err("بستن فرایند سیستمی مجاز نیست".into());
        }
        unsafe {
            let proc = OpenProcess(0x0001, 0, pid); // PROCESS_TERMINATE
            if proc.is_null() {
                return Err(format!("OpenProcess failed: {}", GetLastError()));
            }
            let ok = TerminateProcess(proc, 1);
            CloseHandle(proc);
            if ok != 0 {
                Ok(())
            } else {
                Err(format!("TerminateProcess failed: {}", GetLastError()))
            }
        }
    }

    struct WindowCollect {
        list: Vec<Value>,
        foreground: usize,
    }

    extern "system" fn enum_cb(hwnd: Hwnd, param: isize) -> i32 {
        unsafe {
            let collect = &mut *(param as *mut WindowCollect);
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let len = GetWindowTextLengthW(hwnd);
            if len == 0 {
                return 1;
            }
            let mut buf = vec![0u16; (len + 1) as usize];
            GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
            let title = from_wide(&buf);
            if title.trim().is_empty() {
                return 1;
            }
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            collect.list.push(Value::obj(vec![
                ("hwnd", Value::from(hwnd as u64)),
                ("title", Value::from(title)),
                ("pid", Value::from(pid as u64)),
                ("foreground", Value::from(hwnd as usize == collect.foreground)),
            ]));
            1
        }
    }

    pub fn window_list() -> Vec<Value> {
        unsafe {
            let fg = GetForegroundWindow();
            let mut collect = WindowCollect { list: Vec::new(), foreground: fg as usize };
            EnumWindows(enum_cb, &mut collect as *mut _ as isize);
            collect.list
        }
    }

    pub fn window_focus(hwnd: u64) -> Result<(), String> {
        unsafe {
            let h = hwnd as Hwnd;
            if IsIconic(h) != 0 {
                ShowWindow(h, 9); // SW_RESTORE
            }
            if SetForegroundWindow(h) != 0 {
                Ok(())
            } else {
                Err("SetForegroundWindow failed".into())
            }
        }
    }

    fn filetime_u64(ft: &FileTime) -> u64 {
        ((ft.hi as u64) << 32) | ft.lo as u64
    }

    fn cpu_percent() -> f64 {
        unsafe {
            let (mut i1, mut k1, mut u1) = (
                FileTime { lo: 0, hi: 0 },
                FileTime { lo: 0, hi: 0 },
                FileTime { lo: 0, hi: 0 },
            );
            if GetSystemTimes(&mut i1, &mut k1, &mut u1) == 0 {
                return 0.0;
            }
            Sleep(200);
            let (mut i2, mut k2, mut u2) = (
                FileTime { lo: 0, hi: 0 },
                FileTime { lo: 0, hi: 0 },
                FileTime { lo: 0, hi: 0 },
            );
            if GetSystemTimes(&mut i2, &mut k2, &mut u2) == 0 {
                return 0.0;
            }
            let idle = filetime_u64(&i2).saturating_sub(filetime_u64(&i1)) as f64;
            let total = (filetime_u64(&k2).saturating_sub(filetime_u64(&k1))
                + filetime_u64(&u2).saturating_sub(filetime_u64(&u1))) as f64;
            if total <= 0.0 {
                0.0
            } else {
                ((1.0 - idle / total) * 100.0).clamp(0.0, 100.0)
            }
        }
    }

    pub fn system_info() -> Value {
        unsafe {
            let mut mem: MemoryStatusEx = std::mem::zeroed();
            mem.length = std::mem::size_of::<MemoryStatusEx>() as u32;
            GlobalMemoryStatusEx(&mut mem);
            let mut disks = Vec::new();
            for letter in b'C'..=b'Z' {
                let path = format!("{}:\\", letter as char);
                let wpath = wide(&path);
                let (mut free_avail, mut total, mut total_free) = (0u64, 0u64, 0u64);
                if GetDiskFreeSpaceExW(wpath.as_ptr(), &mut free_avail, &mut total, &mut total_free) != 0
                    && total > 0
                {
                    disks.push(Value::obj(vec![
                        ("path", Value::from(path)),
                        ("total", Value::from(total)),
                        ("free", Value::from(free_avail)),
                    ]));
                }
            }
            let mut power: SystemPowerStatus = std::mem::zeroed();
            let has_power = GetSystemPowerStatus(&mut power) != 0;
            let cpu_count = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
            let mut pairs = vec![
                ("hostname", Value::from(super::hostname())),
                ("os", Value::from("windows")),
                ("cpu_count", Value::from(cpu_count as u64)),
                ("cpu_percent", Value::from((cpu_percent() * 10.0).round() / 10.0)),
                ("ram_total", Value::from(mem.total_phys)),
                ("ram_used", Value::from(mem.total_phys.saturating_sub(mem.avail_phys))),
                ("uptime_s", Value::from(GetTickCount64() / 1000)),
                ("disks", Value::Arr(disks)),
                (
                    "primary_ip",
                    super::primary_ip().map(Value::from).unwrap_or(Value::Null),
                ),
            ];
            if has_power && power.battery_percent != 255 {
                pairs.push(("battery_percent", Value::from(power.battery_percent as u64)));
                pairs.push(("ac_power", Value::from(power.ac_line == 1)));
            }
            Value::obj(pairs)
        }
    }

    pub fn clipboard_read() -> Result<String, String> {
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err("OpenClipboard failed".into());
            }
            let handle = GetClipboardData(13); // CF_UNICODETEXT
            if handle.is_null() {
                CloseClipboard();
                return Ok(String::new());
            }
            let ptr = GlobalLock(handle) as *const u16;
            if ptr.is_null() {
                CloseClipboard();
                return Err("GlobalLock failed".into());
            }
            let max_units = (GlobalSize(handle) / 2).min(1_000_000);
            let mut len = 0usize;
            while len < max_units && *ptr.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            GlobalUnlock(handle);
            CloseClipboard();
            Ok(text)
        }
    }

    pub fn clipboard_write(text: &str) -> Result<(), String> {
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err("OpenClipboard failed".into());
            }
            EmptyClipboard();
            let wide_text = wide(text);
            let bytes = wide_text.len() * 2;
            let handle = GlobalAlloc(0x0002, bytes); // GMEM_MOVEABLE
            if handle.is_null() {
                CloseClipboard();
                return Err("GlobalAlloc failed".into());
            }
            let ptr = GlobalLock(handle) as *mut u16;
            std::ptr::copy_nonoverlapping(wide_text.as_ptr(), ptr, wide_text.len());
            GlobalUnlock(handle);
            if SetClipboardData(13, handle).is_null() {
                GlobalFree(handle);
                CloseClipboard();
                return Err("SetClipboardData failed".into());
            }
            CloseClipboard();
            Ok(())
        }
    }

    extern "system" fn monitor_cb(
        monitor: *mut c_void,
        _dc: *mut c_void,
        _rect: *mut Rect,
        param: isize,
    ) -> i32 {
        unsafe {
            let list = &mut *(param as *mut Vec<super::Monitor>);
            let mut info: MonitorInfoW = std::mem::zeroed();
            info.cb_size = std::mem::size_of::<MonitorInfoW>() as u32;
            if GetMonitorInfoW(monitor, &mut info) != 0 {
                let r = info.rc_monitor;
                list.push(super::Monitor {
                    index: list.len() as i64,
                    name: from_wide(&info.device),
                    x: r.left,
                    y: r.top,
                    width: r.right - r.left,
                    height: r.bottom - r.top,
                    primary: info.flags & 1 != 0, // MONITORINFOF_PRIMARY
                });
            }
            1
        }
    }

    pub fn monitors() -> Vec<super::Monitor> {
        unsafe {
            let mut list: Vec<super::Monitor> = Vec::new();
            EnumDisplayMonitors(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                monitor_cb,
                &mut list as *mut _ as isize,
            );
            if list.is_empty() {
                // Fallback: primary screen metrics.
                let width = GetSystemMetrics(0);
                let height = GetSystemMetrics(1);
                list.push(super::Monitor {
                    index: 0,
                    name: "primary".to_string(),
                    x: 0,
                    y: 0,
                    width,
                    height,
                    primary: true,
                });
            }
            list
        }
    }

    pub fn screenshot_target(
        target: super::CaptureTarget,
    ) -> Result<(Vec<u8>, u32, u32, super::Monitor), String> {
        let geometry = match target {
            super::CaptureTarget::Primary => monitors()
                .into_iter()
                .find(|m| m.primary)
                .or_else(|| monitors().into_iter().next())
                .ok_or("no monitor found")?,
            super::CaptureTarget::Monitor(index) => monitors()
                .into_iter()
                .find(|m| m.index == index)
                .ok_or_else(|| format!("monitor {} not found", index))?,
            super::CaptureTarget::All => unsafe {
                // Virtual desktop bounding box (SM_*VIRTUALSCREEN).
                super::Monitor {
                    index: -1,
                    name: "all".to_string(),
                    x: GetSystemMetrics(76),
                    y: GetSystemMetrics(77),
                    width: GetSystemMetrics(78),
                    height: GetSystemMetrics(79),
                    primary: false,
                }
            },
        };
        let (bmp, w, h) = screenshot_region(geometry.x, geometry.y, geometry.width, geometry.height)?;
        Ok((bmp, w, h, geometry))
    }

    /// Capture a virtual-desktop region as a downscaled 24bpp BMP.
    fn screenshot_region(
        src_x: i32,
        src_y: i32,
        width: i32,
        height: i32,
    ) -> Result<(Vec<u8>, u32, u32), String> {
        unsafe {
            if width <= 0 || height <= 0 {
                return Err("screen size unavailable".into());
            }
            let screen_dc = GetDC(std::ptr::null_mut());
            if screen_dc.is_null() {
                return Err("GetDC failed".into());
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            let bmp = CreateCompatibleBitmap(screen_dc, width, height);
            let old = SelectObject(mem_dc, bmp);
            // CAPTUREBLT (0x40000000) so layered windows are included.
            let ok = BitBlt(mem_dc, 0, 0, width, height, screen_dc, src_x, src_y, 0x00CC0020 | 0x40000000);
            if ok == 0 {
                SelectObject(mem_dc, old);
                DeleteObject(bmp);
                DeleteDC(mem_dc);
                ReleaseDC(std::ptr::null_mut(), screen_dc);
                return Err("BitBlt failed".into());
            }
            // 32bpp top-down DIB
            let mut info: BitmapInfo = std::mem::zeroed();
            info.header.size = std::mem::size_of::<BitmapInfoHeader>() as u32;
            info.header.width = width;
            info.header.height = -height;
            info.header.planes = 1;
            info.header.bit_count = 32;
            info.header.compression = 0; // BI_RGB
            let mut pixels = vec![0u8; (width * height * 4) as usize];
            let lines = GetDIBits(
                mem_dc, bmp, 0, height as u32, pixels.as_mut_ptr(), &mut info, 0,
            );
            SelectObject(mem_dc, old);
            DeleteObject(bmp);
            DeleteDC(mem_dc);
            ReleaseDC(std::ptr::null_mut(), screen_dc);
            if lines == 0 {
                return Err("GetDIBits failed".into());
            }
            // Downscale so width <= 1280 (keeps BMP+base64 well under the
            // relay envelope cap even on 4K displays), BGRA -> BGR BMP.
            let scale: i32 = ((width + 1279) / 1280).max(1);
            let out_w = width / scale;
            let out_h = height / scale;
            let row_bytes = ((out_w * 3 + 3) / 4) * 4;
            let image_size = row_bytes * out_h;
            let file_size = 54 + image_size;
            let mut bmp_bytes = Vec::with_capacity(file_size as usize);
            bmp_bytes.extend_from_slice(b"BM");
            bmp_bytes.extend_from_slice(&(file_size as u32).to_le_bytes());
            bmp_bytes.extend_from_slice(&[0, 0, 0, 0]);
            bmp_bytes.extend_from_slice(&54u32.to_le_bytes());
            bmp_bytes.extend_from_slice(&40u32.to_le_bytes());
            bmp_bytes.extend_from_slice(&out_w.to_le_bytes());
            bmp_bytes.extend_from_slice(&(-out_h).to_le_bytes()); // top-down
            bmp_bytes.extend_from_slice(&1u16.to_le_bytes());
            bmp_bytes.extend_from_slice(&24u16.to_le_bytes());
            bmp_bytes.extend_from_slice(&0u32.to_le_bytes());
            bmp_bytes.extend_from_slice(&(image_size as u32).to_le_bytes());
            bmp_bytes.extend_from_slice(&[0u8; 16]);
            for y in 0..out_h {
                let row_src_y = y * scale;
                let mut row = Vec::with_capacity(row_bytes as usize);
                for x in 0..out_w {
                    let col_src_x = x * scale;
                    let idx = ((row_src_y * width + col_src_x) * 4) as usize;
                    row.extend_from_slice(&pixels[idx..idx + 3]); // B,G,R
                }
                while (row.len() as i32) < row_bytes {
                    row.push(0);
                }
                bmp_bytes.extend_from_slice(&row);
            }
            Ok((bmp_bytes, out_w as u32, out_h as u32))
        }
    }

    fn send_mouse(flags: u32, dx: i32, dy: i32, data: u32) -> Result<(), String> {
        unsafe {
            let mut input: Input = std::mem::zeroed();
            input.kind = 0; // INPUT_MOUSE
            // MOUSEINPUT { dx:i32, dy:i32, mouseData:u32, dwFlags:u32, time:u32, extra:usize }
            let words = &mut input.data;
            words[0] = ((dy as u32 as u64) << 32) | (dx as u32 as u64);
            words[1] = ((flags as u64) << 32) | (data as u64);
            words[2] = 0;
            words[3] = 0;
            let sent = SendInput(1, &mut input, std::mem::size_of::<Input>() as i32);
            if sent == 1 {
                Ok(())
            } else {
                Err(format!("SendInput failed: {}", GetLastError()))
            }
        }
    }

    pub fn input_move(x: i32, y: i32) -> Result<(), String> {
        unsafe {
            if SetCursorPos(x, y) != 0 {
                Ok(())
            } else {
                Err("SetCursorPos failed".into())
            }
        }
    }

    pub fn input_click(x: i32, y: i32, button: &str, double: bool) -> Result<(), String> {
        input_move(x, y)?;
        let (down, up) = match button {
            "right" => (0x0008, 0x0010),
            "middle" => (0x0020, 0x0040),
            _ => (0x0002, 0x0004),
        };
        let times = if double { 2 } else { 1 };
        for _ in 0..times {
            send_mouse(down, 0, 0, 0)?;
            send_mouse(up, 0, 0, 0)?;
        }
        Ok(())
    }

    pub fn input_scroll(dy: i32) -> Result<(), String> {
        // WHEEL_DELTA = 120 per notch
        send_mouse(0x0800, 0, 0, (dy * 120) as u32)
    }

    fn send_key(vk: u16, scan: u16, flags: u32) -> Result<(), String> {
        unsafe {
            let mut input: Input = std::mem::zeroed();
            input.kind = 1; // INPUT_KEYBOARD
            // KEYBDINPUT { wVk:u16, wScan:u16, dwFlags:u32, time:u32, extra:usize }
            input.data[0] = (vk as u64) | ((scan as u64) << 16) | ((flags as u64) << 32);
            input.data[1] = 0;
            let sent = SendInput(1, &mut input, std::mem::size_of::<Input>() as i32);
            if sent == 1 {
                Ok(())
            } else {
                Err(format!("SendInput key failed: {}", GetLastError()))
            }
        }
    }

    pub fn input_type(text: &str) -> Result<(), String> {
        for unit in text.encode_utf16() {
            // KEYEVENTF_UNICODE = 0x0004, KEYEVENTF_KEYUP = 0x0002
            send_key(0, unit, 0x0004)?;
            send_key(0, unit, 0x0004 | 0x0002)?;
        }
        Ok(())
    }

    pub fn input_key(key: &str) -> Result<(), String> {
        let vk: u16 = match key.to_lowercase().as_str() {
            "enter" => 0x0D,
            "tab" => 0x09,
            "esc" | "escape" => 0x1B,
            "space" => 0x20,
            "backspace" => 0x08,
            "delete" | "del" => 0x2E,
            "home" => 0x24,
            "end" => 0x23,
            "pageup" => 0x21,
            "pagedown" => 0x22,
            "left" => 0x25,
            "up" => 0x26,
            "right" => 0x27,
            "down" => 0x28,
            "ctrl" | "control" => 0x11,
            "alt" => 0x12,
            "shift" => 0x10,
            "win" => 0x5B,
            "f1" => 0x70, "f2" => 0x71, "f3" => 0x72, "f4" => 0x73,
            "f5" => 0x74, "f6" => 0x75, "f7" => 0x76, "f8" => 0x77,
            "f9" => 0x78, "f10" => 0x79, "f11" => 0x7A, "f12" => 0x7B,
            other if other.chars().count() == 1 => {
                let c = other.chars().next().unwrap().to_ascii_uppercase();
                if c.is_ascii_alphanumeric() {
                    c as u16
                } else {
                    return Err(format!("کلید ناشناخته: {}", key));
                }
            }
            _ => return Err(format!("کلید ناشناخته: {}", key)),
        };
        send_key(vk, 0, 0)?;
        send_key(vk, 0, 0x0002)
    }

    pub fn power_action(action: &str) -> Result<(), String> {
        unsafe {
            match action {
                "lock" => {
                    if LockWorkStation() != 0 {
                        Ok(())
                    } else {
                        Err("LockWorkStation failed".into())
                    }
                }
                "sleep" => {
                    if SetSuspendState(0, 0, 0) != 0 {
                        Ok(())
                    } else {
                        Err("SetSuspendState failed".into())
                    }
                }
                "shutdown" | "restart" => {
                    // enable SeShutdownPrivilege
                    let mut token: *mut c_void = std::ptr::null_mut();
                    if OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, &mut token) == 0 {
                        return Err("OpenProcessToken failed".into());
                    }
                    let name = wide("SeShutdownPrivilege");
                    let mut luid = Luid { lo: 0, hi: 0 };
                    if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) == 0 {
                        CloseHandle(token);
                        return Err("LookupPrivilegeValue failed".into());
                    }
                    let mut tp = TokenPrivileges { count: 1, luid, attrs: 0x00000002 };
                    AdjustTokenPrivileges(token, 0, &mut tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
                    CloseHandle(token);
                    let msg = wide("Muse Desk: shutdown requested by Muse with local approval");
                    let ok = InitiateSystemShutdownExW(
                        std::ptr::null(),
                        msg.as_ptr(),
                        10,
                        0,
                        if action == "restart" { 1 } else { 0 },
                        0,
                    );
                    if ok != 0 {
                        Ok(())
                    } else {
                        Err(format!("InitiateSystemShutdown failed: {}", GetLastError()))
                    }
                }
                _ => Err(format!("اقدام ناشناخته: {}", action)),
            }
        }
    }


    // ----- ConPTY terminal -----
    /// Raw handle wrapper for pipe ends (Read/Write via ReadFile/WriteFile).
    pub struct PipeHandle(pub *mut c_void);
    // Handles are only used from the owning reader/writer thread.
    unsafe impl Send for PipeHandle {}

    impl std::io::Read for PipeHandle {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.0,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                // ERROR_BROKEN_PIPE (109) is EOF for our purposes.
                if unsafe { GetLastError() } == 109 {
                    return Ok(0);
                }
                return Err(std::io::Error::last_os_error());
            }
            Ok(read as usize)
        }
    }

    impl std::io::Write for PipeHandle {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.0,
                    buf.as_ptr(),
                    buf.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(written as usize)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Drop for PipeHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
                self.0 = std::ptr::null_mut();
            }
        }
    }

    pub struct ConPtyInner {
        console: *mut c_void,
        process: *mut c_void,
        thread: *mut c_void,
    }
    unsafe impl Send for ConPtyInner {}

    impl ConPtyInner {
        pub fn exit_code(&self) -> Option<u32> {
            let mut code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(self.process, &mut code) };
            if ok == 0 || code == 259 {
                // STILL_ACTIVE
                None
            } else {
                Some(code)
            }
        }
        pub fn terminate(&mut self) {
            unsafe {
                if !self.process.is_null() {
                    TerminateProcess(self.process, 1);
                }
                if !self.console.is_null() {
                    ClosePseudoConsole(self.console);
                    self.console = std::ptr::null_mut();
                }
            }
        }
    }

    impl Drop for ConPtyInner {
        fn drop(&mut self) {
            unsafe {
                if !self.console.is_null() {
                    ClosePseudoConsole(self.console);
                }
                if !self.thread.is_null() {
                    CloseHandle(self.thread);
                }
                if !self.process.is_null() {
                    CloseHandle(self.process);
                }
            }
        }
    }

    /// Environment block for terminal children: inherited env minus relay
    /// secrets/auto-approve, plus MUSEDESK=1 and legacy 2BDESK=1.
    fn child_env_block() -> Vec<u16> {
        let mut block: Vec<u16> = Vec::new();
        for (key, value) in std::env::vars_os() {
            let k = key.to_string_lossy().to_uppercase();
            if matches!(
                k.as_str(),
                "MUSEDESK_RELAY_TOKEN" | "2BDESK_RELAY_TOKEN" | "MUSEDESK_AUTO_APPROVE"
                    | "2BDESK_AUTO_APPROVE" | "MUSEDESK" | "2BDESK"
            ) {
                continue;
            }
            let entry = format!("{}={}", key.to_string_lossy(), value.to_string_lossy());
            block.extend(entry.encode_utf16());
            block.push(0);
        }
        for marker in ["MUSEDESK=1", "2BDESK=1"] {
            block.extend(marker.encode_utf16());
            block.push(0);
        }
        block.push(0);
        block
    }

    pub fn spawn_conpty(
        command_line: &str,
        cwd: &std::path::Path,
    ) -> Result<
        (
            ConPtyInner,
            u32,
            Box<dyn std::io::Write + Send>,
            Box<dyn std::io::Read + Send>,
        ),
        String,
    > {
        unsafe {
            let mut attrs = SecurityAttributes {
                length: std::mem::size_of::<SecurityAttributes>() as u32,
                descriptor: std::ptr::null_mut(),
                inherit_handle: 0,
            };
            let (mut in_read, mut in_write) = (std::ptr::null_mut(), std::ptr::null_mut());
            let (mut out_read, mut out_write) = (std::ptr::null_mut(), std::ptr::null_mut());
            if CreatePipe(&mut in_read, &mut in_write, &mut attrs, 0) == 0 {
                return Err(format!("CreatePipe(input) failed: {}", GetLastError()));
            }
            if CreatePipe(&mut out_read, &mut out_write, &mut attrs, 0) == 0 {
                let e = GetLastError();
                CloseHandle(in_read);
                CloseHandle(in_write);
                return Err(format!("CreatePipe(output) failed: {}", e));
            }
            let size = Coord { x: 120, y: 30 };
            let mut console: *mut c_void = std::ptr::null_mut();
            let hr = CreatePseudoConsole(size, in_read, out_write, 0, &mut console);
            // The pseudo-console owns its ends now.
            CloseHandle(in_read);
            CloseHandle(out_write);
            if hr != 0 || console.is_null() {
                CloseHandle(in_write);
                CloseHandle(out_read);
                return Err(format!("CreatePseudoConsole failed: {:#x}", hr as u32));
            }
            // Attribute list carrying the pseudoconsole handle.
            let mut attr_size: usize = 0;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
            // usize backing store for pointer alignment.
            let mut attr_buf = vec![0usize; attr_size.div_ceil(std::mem::size_of::<usize>())];
            let attr_list = attr_buf.as_mut_ptr() as *mut c_void;
            let cleanup = |console: *mut c_void, in_write: *mut c_void, out_read: *mut c_void| {
                ClosePseudoConsole(console);
                CloseHandle(in_write);
                CloseHandle(out_read);
            };
            if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
                let e = GetLastError();
                cleanup(console, in_write, out_read);
                return Err(format!("InitializeProcThreadAttributeList failed: {}", e));
            }
            // PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
            if UpdateProcThreadAttribute(
                attr_list,
                0,
                0x0002_0016,
                console,
                std::mem::size_of::<*mut c_void>(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) == 0
            {
                let e = GetLastError();
                DeleteProcThreadAttributeList(attr_list);
                cleanup(console, in_write, out_read);
                return Err(format!("UpdateProcThreadAttribute failed: {}", e));
            }
            let mut startup: StartupInfoExW = std::mem::zeroed();
            startup.startup.cb = std::mem::size_of::<StartupInfoExW>() as u32;
            startup.attribute_list = attr_list;
            let mut info: ProcessInformation = std::mem::zeroed();
            let mut cmdline = wide(command_line);
            let cwd_w = wide(&cwd.to_string_lossy());
            let mut env = child_env_block();
            // EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
            let flags = 0x0008_0000 | 0x0000_0400;
            let ok = CreateProcessW(
                std::ptr::null(),
                cmdline.as_mut_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                flags,
                env.as_mut_ptr() as *mut c_void,
                cwd_w.as_ptr(),
                &mut startup,
                &mut info,
            );
            DeleteProcThreadAttributeList(attr_list);
            if ok == 0 {
                let e = GetLastError();
                cleanup(console, in_write, out_read);
                return Err(format!("CreateProcessW(ConPTY) failed: {}", e));
            }
            Ok((
                ConPtyInner {
                    console,
                    process: info.process,
                    thread: info.thread,
                },
                info.process_id,
                Box::new(PipeHandle(in_write)),
                Box::new(PipeHandle(out_read)),
            ))
        }
    }

    // ----- tray -----
    static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
    pub static TRAY_CALLBACKS: std::sync::Mutex<Option<TrayCallbacks>> =
        std::sync::Mutex::new(None);

    pub struct TrayCallbacks {
        pub on_open_ui: Box<dyn Fn() + Send>,
        pub on_toggle_pause: Box<dyn Fn() + Send>,
        pub on_toggle_popup: Box<dyn Fn() + Send>,
        pub on_quit: Box<dyn Fn() + Send>,
        pub is_paused: Box<dyn Fn() -> bool + Send>,
        /// Current panel language ("fa"/"en"); read each time the menu
        /// is shown so language changes apply without a restart.
        pub language: Box<dyn Fn() -> String + Send>,
    }

    const WM_TRAY: u32 = 0x0400 + 1; // WM_APP+1
    const WM_HOTKEY: u32 = 0x0312;

    extern "system" fn tray_wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
        unsafe {
            match msg {
                WM_TRAY => {
                    let event = (lparam & 0xffff) as u32;
                    if event == 0x0205 || event == 0x0202 {
                        // WM_RBUTTONUP / WM_LBUTTONUP -> menu (right) or open (left double handled below)
                        if event == 0x0202 {
                            {
                                let guard = TRAY_CALLBACKS
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                if let Some(cb) = guard.as_ref() {
                                    (cb.on_open_ui)();
                                }
                            }
                        } else {
                            show_tray_menu(hwnd);
                        }
                    }
                    0
                }
                WM_HOTKEY => {
                    {
                        let guard = TRAY_CALLBACKS
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if let Some(cb) = guard.as_ref() {
                            (cb.on_toggle_pause)();
                        }
                    }
                    0
                }
                0x0111 => {
                    // WM_COMMAND
                    let id = wparam & 0xffff;
                    {
                        let guard = TRAY_CALLBACKS
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if let Some(cb) = guard.as_ref() {
                            match id {
                                1 => (cb.on_open_ui)(),
                                2 => (cb.on_toggle_pause)(),
                                3 => (cb.on_quit)(),
                                4 => (cb.on_toggle_popup)(),
                                _ => {}
                            }
                        }
                    }
                    0
                }
                0x0002 => {
                    // WM_DESTROY
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }
    }

    unsafe fn show_tray_menu(hwnd: Hwnd) {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let (paused, language) = {
            let guard = TRAY_CALLBACKS.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .map(|cb| ((cb.is_paused)(), (cb.language)()))
                .unwrap_or((false, "fa".to_string()))
        };
        let items = super::tray_labels(&language, paused);
        for (id, text) in items {
            let w = wide(text);
            AppendMenuW(menu, 0, id, w.as_ptr());
        }
        let mut pt = Point { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(menu, 0x0002, pt.x, pt.y, 0, hwnd, std::ptr::null_mut());
        DestroyMenu(menu);
    }

    fn notify_data(hwnd: Hwnd) -> NotifyIconDataW {
        let mut data: NotifyIconDataW = unsafe { std::mem::zeroed() };
        data.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
        data.hwnd = hwnd;
        data.id = 1;
        data
    }

    pub fn tray_notify(title: &str, body: &str) -> bool {
        let hwnd = TRAY_HWND.load(Ordering::SeqCst) as Hwnd;
        if hwnd.is_null() {
            return false;
        }
        unsafe {
            let mut data = notify_data(hwnd);
            data.flags = 0x00000010; // NIF_INFO
            let title_w: Vec<u16> = title.encode_utf16().take(63).collect();
            data.info_title[..title_w.len()].copy_from_slice(&title_w);
            let body_w: Vec<u16> = body.encode_utf16().take(255).collect();
            data.info[..body_w.len()].copy_from_slice(&body_w);
            data.info_flags = 0x00000001; // NIIF_INFO
            Shell_NotifyIconW(1, &mut data) != 0 // NIM_MODIFY
        }
    }

    pub fn message_box(title: &str, body: &str) {
        unsafe {
            let title_w = wide(title);
            let body_w = wide(body);
            // MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND
            MessageBoxW(std::ptr::null_mut(), body_w.as_ptr(), title_w.as_ptr(), 0x0000_1040);
        }
    }

    /// Runs the tray message loop on the calling thread (blocks).
    /// Returns false if the tray window/icon could not be created.
    pub fn run_tray(callbacks: TrayCallbacks) -> bool {
        unsafe {
            {
                let mut guard = TRAY_CALLBACKS.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(callbacks);
            }
            let class_name = wide("MuseDeskTrayWindow");
            let mut cls: WndClassW = std::mem::zeroed();
            cls.wnd_proc = Some(tray_wnd_proc);
            cls.class_name = class_name.as_ptr();
            RegisterClassW(&cls);
            let title = wide("Muse Desk");
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0, 0, 0, 0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if hwnd.is_null() {
                return false;
            }
            TRAY_HWND.store(hwnd as isize, Ordering::SeqCst);
            let mut data = notify_data(hwnd);
            data.flags = 0x00000001 | 0x00000002 | 0x00000004; // MESSAGE|ICON|TIP
            data.callback_message = WM_TRAY;
            // Embedded Muse Desk icon (resource id 1); system fallback.
            let embedded = LoadIconW(GetModuleHandleW(std::ptr::null()), 1usize as *const u16);
            data.icon = if embedded.is_null() {
                LoadIconW(std::ptr::null_mut(), 32512usize as *const u16)
            } else {
                embedded
            };
            let language = {
                let guard = TRAY_CALLBACKS.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .as_ref()
                    .map(|cb| (cb.language)())
                    .unwrap_or_else(|| "fa".to_string())
            };
            let texts = super::tray_texts(&language);
            let tip: Vec<u16> = texts.tooltip.encode_utf16().take(127).collect();
            data.tip[..tip.len()].copy_from_slice(&tip);
            if Shell_NotifyIconW(0, &mut data) == 0 {
                // NIM_ADD failed: no tray icon would ever appear, so the
                // caller falls back to a visible message instead of the
                // app looking like it did nothing.
                return false;
            }
            tray_notify("Muse Desk", texts.running_balloon);
            // Ctrl+Alt+P emergency pause toggle
            RegisterHotKey(hwnd, 1, 0x0002 | 0x0001, 0x50);
            let mut msg: Msg = std::mem::zeroed();
            loop {
                let ret = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
                if ret <= 0 {
                    break;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let mut data = notify_data(hwnd);
            data.flags = 0;
            Shell_NotifyIconW(2, &mut data); // NIM_DELETE
            true
        }
    }

    /// Returns true if another instance already holds the mutex.
    /// Both the new MuseDesk mutex and the legacy 2BDesk mutex are
    /// checked (and held for the process lifetime) so an old v0.1
    /// instance and a new one never run side by side during upgrade.
    pub fn single_instance_already_running() -> bool {
        unsafe {
            let mut already = false;
            for name in ["Local\\2BDeskSingleInstance", "Local\\MuseDeskSingleInstance"] {
                let name_w = wide(name);
                let handle = CreateMutexW(std::ptr::null_mut(), 0, name_w.as_ptr());
                if !handle.is_null() && GetLastError() == 183 {
                    // ERROR_ALREADY_EXISTS
                    already = true;
                }
                // Handles intentionally leaked: held until process exit.
            }
            already
        }
    }
}

#[cfg(test)]
mod panel_open_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn prefers_first_existing_panel_app() {
        let cands = vec![
            PathBuf::from("C:/install/MuseDeskPanel.exe"),
            PathBuf::from("C:/local/MuseDesk/MuseDeskPanel.exe"),
        ];
        assert_eq!(
            choose_panel_app(&cands, |_| true),
            Some(cands[0].clone())
        );
        assert_eq!(
            choose_panel_app(&cands, |p| p == cands[1].as_path()),
            Some(cands[1].clone())
        );
        assert_eq!(choose_panel_app(&cands, |_| false), None);
        assert_eq!(choose_panel_app(&[], |_| true), None);
    }

    #[test]
    fn tray_labels_follow_language() {
        let en = tray_labels("en", false);
        assert_eq!(en[0], (1, "Open Muse Desk panel"));
        assert_eq!(en[2], (2, "Emergency stop access"));
        assert_eq!(en[3], (3, "Exit"));
        assert_eq!(tray_labels("en", true)[2].1, "Resume Muse access");
        let fa = tray_labels("fa", false);
        assert_eq!(fa[0].1, "باز کردن پنل Muse Desk");
        assert_eq!(fa[3].1, "خروج");
        assert_eq!(tray_labels("fa", true)[2].1, "فعال‌سازی دسترسی Muse");
        // Unknown language falls back to Persian, like the popup.
        assert_eq!(tray_labels("xx", false)[3].1, "خروج");
        assert!(tray_texts("en").tooltip.contains("Muse access"));
    }

    #[test]
    fn protected_pids_cover_panel_popup_and_children() {
        // agent=100, panel=200 (child of agent), webview=201 (child of
        // panel), shell=300 (child of agent), other=400, otherchild=401.
        let procs: Vec<(u32, String, u32)> = vec![
            (100, "MuseDesk.exe".into(), 1),
            (200, "MuseDeskPanel.exe".into(), 100),
            (201, "msedgewebview2.exe".into(), 200),
            (300, "powershell.exe".into(), 100),
            (400, "notepad.exe".into(), 1),
            (401, "conhost.exe".into(), 400),
            // Panel relaunched by someone else: protected by name.
            (500, "musedeskpanel.exe".into(), 1),
            (501, "MuseDeskPopup.exe".into(), 1),
        ];
        assert!(is_protected_pid(100, 100, &procs));
        assert!(is_protected_pid(200, 100, &procs));
        assert!(is_protected_pid(201, 100, &procs));
        assert!(is_protected_pid(300, 100, &procs));
        assert!(is_protected_pid(500, 100, &procs));
        assert!(is_protected_pid(501, 100, &procs));
        assert!(!is_protected_pid(400, 100, &procs));
        assert!(!is_protected_pid(401, 100, &procs));
        assert!(!is_protected_pid(999, 100, &procs));
    }
}
