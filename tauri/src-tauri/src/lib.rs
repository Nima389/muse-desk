//! Muse Desk panel window (Tauri v2).
//!
//! This is only a shell: the real panel is served by the MuseDesk agent
//! on loopback. The agent normally binds `127.0.0.1:8765`, but falls
//! back to the next free port when 8765 is taken, so on startup the
//! shell
//!   1. reads the actually-bound port from
//!      `%APPDATA%\MuseDesk\panel-port.txt` (written by the agent next
//!      to `ui-token.txt`), falling back to 8765,
//!   2. validates that the process answering there really is the
//!      Muse Desk agent via its `GET /api/health` identity response
//!      (never navigates the webview — with the panel token — to some
//!      other local HTTP server that happens to hold the port),
//!   3. if no healthy agent answers, tries to launch `MuseDesk.exe`
//!      from the install folder (`%LOCALAPPDATA%\MuseDesk`, falling
//!      back to the pre-0.2.0 `%LOCALAPPDATA%\2BDesk\2BDesk.exe`, or an
//!      exe sitting next to this one) and polls again, re-reading
//!      `panel-port.txt` each time,
//!   4. navigates the webview to the panel once the agent is up.
//!
//! The panel itself is token-protected. If the agent has written a UI
//! token file into its data folder (`%APPDATA%\MuseDesk\ui-token.txt`
//! or `panel-token.txt`), the shell appends it as `?t=...`.
//! `MUSEDESK_PANEL_URL` / `--panel-url=` override the whole URL; a
//! loopback override is health-validated the same way before
//! navigating. Without a token the panel page explains that it must be
//! opened from the agent's tray icon; the shell never invents or
//! bypasses credentials.
//!
//! Closing the window hides it to the tray; Quit lives in the tray menu.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, WindowEvent};

const PANEL_HOST: &str = "127.0.0.1";
const DEFAULT_PANEL_PORT: u16 = 8765;

/// The agent's data folder (`%APPDATA%\MuseDesk` on Windows), where it
/// leaves `ui-token.txt` and `panel-port.txt` for this shell.
fn agent_data_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|appdata| PathBuf::from(appdata).join("MuseDesk"))
}

/// Port recorded by the agent in `panel-port.txt`, if present and sane.
fn panel_port_from_file() -> Option<u16> {
    let path = agent_data_dir()?.join("panel-port.txt");
    let text = std::fs::read_to_string(path).ok()?;
    text.trim().parse::<u16>().ok().filter(|port| *port != 0)
}

/// Ports worth probing, best first: the agent-recorded port, then the
/// 8765 default (covers a stale/missing port file and older agents).
fn candidate_ports() -> Vec<u16> {
    let mut ports = Vec::new();
    if let Some(port) = panel_port_from_file() {
        ports.push(port);
    }
    if !ports.contains(&DEFAULT_PANEL_PORT) {
        ports.push(DEFAULT_PANEL_PORT);
    }
    ports
}

/// True only if the Muse Desk agent itself answers on `port`: an
/// HTTP 200 from `GET /api/health` whose JSON identifies the app.
/// Any other local server holding the port fails this check, so the
/// panel token is never sent to it.
fn agent_healthy(port: u16) -> bool {
    let Ok(mut addrs) = (PANEL_HOST, port).to_socket_addrs() else {
        return false;
    };
    let Some(addr) = addrs.next() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(600)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    // The agent's Host guard requires the exact loopback host:port.
    let request = format!(
        "GET /api/health HTTP/1.0\r\nHost: {PANEL_HOST}:{port}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                if response.len() > 8192 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&response);
    let status_ok = text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200");
    status_ok && text.contains("\"ok\":true") && text.contains("\"app\":\"musedesk\"")
}

/// First candidate port where the agent passes the health check.
fn healthy_port() -> Option<u16> {
    candidate_ports()
        .into_iter()
        .find(|port| agent_healthy(*port))
}

/// Candidate locations for the agent executable, newest first.
fn agent_exe_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local).join("MuseDesk").join("MuseDesk.exe"));
        candidates.push(PathBuf::from(&local).join("2BDesk").join("2BDesk.exe"));
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            candidates.push(dir.join("MuseDesk.exe"));
        }
    }
    candidates
}

fn launch_agent() -> Result<PathBuf, String> {
    for exe in agent_exe_candidates() {
        if exe.is_file() {
            std::process::Command::new(&exe)
                .current_dir(exe.parent().unwrap_or_else(|| std::path::Path::new(".")))
                .spawn()
                .map_err(|e| format!("could not start {}: {e}", exe.display()))?;
            return Ok(exe);
        }
    }
    Err("MuseDesk.exe was not found. Install Muse Desk first \
         (expected in %LOCALAPPDATA%\\MuseDesk)."
        .to_string())
}

/// Explicit panel URL override (`--panel-url=` arg, which the agent
/// passes via environment in practice, or `MUSEDESK_PANEL_URL`).
fn override_panel_url() -> Option<String> {
    // Agent passes the URL (with UI token) via environment, never on
    // the command line; --panel-url= is accepted for manual launches.
    for arg in std::env::args() {
        if let Some(url) = arg.strip_prefix("--panel-url=") {
            if url.starts_with("http://127.0.0.1") {
                return Some(url.to_string());
            }
        }
    }
    if let Ok(url) = std::env::var("MUSEDESK_PANEL_URL") {
        if !url.trim().is_empty() {
            return Some(url);
        }
    }
    None
}

/// Port of a loopback override URL, for health validation. `None` for
/// non-loopback overrides (explicitly user-configured; navigated as-is).
fn loopback_override_port(url: &str) -> Option<u16> {
    let rest = url.strip_prefix("http://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()?),
        None => (authority, 80),
    };
    if host == PANEL_HOST || host == "localhost" {
        Some(port)
    } else {
        None
    }
}

/// The panel URL on a health-validated port, including the UI token if
/// the agent left one in its data folder.
fn panel_url(port: u16) -> String {
    let base = format!("http://{PANEL_HOST}:{port}/");
    if let Some(dir) = agent_data_dir() {
        for name in ["ui-token.txt", "panel-token.txt"] {
            if let Ok(token) = std::fs::read_to_string(dir.join(name)) {
                let token = token.trim();
                if !token.is_empty()
                    && token
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
                {
                    return format!("{base}?t={token}");
                }
            }
        }
    }
    base
}

/// Wait (launching the agent first if needed) until `check` reports a
/// healthy agent, polling for a few seconds. `check` re-reads
/// `panel-port.txt` on every poll, so an agent that had to move off
/// the default port is found as soon as it writes the file.
fn wait_for_agent(check: impl Fn() -> Option<u16>) -> Option<u16> {
    if let Some(port) = check() {
        return Some(port);
    }
    launch_agent().ok()?;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(400));
        if let Some(port) = check() {
            return Some(port);
        }
    }
    None
}

/// Make sure the agent is up (launching it if needed), health-validate
/// it, then navigate the main window to the panel. Returns a status
/// string for the UI.
fn ensure_agent_and_open(app: &AppHandle) -> Result<String, String> {
    let url = if let Some(override_url) = override_panel_url() {
        if let Some(port) = loopback_override_port(&override_url) {
            // Loopback override: the process there must still prove it
            // is the agent before we navigate to it with a token.
            wait_for_agent(|| agent_healthy(port).then_some(port)).ok_or_else(|| {
                format!(
                    "The Muse Desk agent did not answer its health check on \
                     127.0.0.1:{port}. If an older agent is running, quit it \
                     from the tray and try again; otherwise check the agent \
                     log in %APPDATA%\\MuseDesk."
                )
            })?;
        }
        override_url
    } else {
        let tried = candidate_ports()
            .iter()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let port = wait_for_agent(healthy_port).ok_or_else(|| {
            format!(
                "MuseDesk.exe was started but the panel did not pass its \
                 health check on 127.0.0.1 (tried port(s): {tried}). If an \
                 older agent is running, quit it from the tray and try \
                 again; otherwise check the agent log in %APPDATA%\\MuseDesk."
            )
        })?;
        panel_url(port)
    };
    let url: tauri::Url = url.parse().map_err(|e| format!("invalid panel URL: {e}"))?;
    if let Some(window) = app.get_webview_window("main") {
        window
            .navigate(url)
            .map_err(|e| format!("could not open the panel: {e}"))?;
        let _ = window.show();
        let _ = window.set_focus();
    }
    Ok("panel-open".to_string())
}

#[tauri::command]
fn agent_status() -> bool {
    healthy_port().is_some()
}

#[tauri::command]
async fn open_panel(app: AppHandle) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || ensure_agent_and_open(&app))
        .await
        .map_err(|e| e.to_string())?
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    // Re-check the agent in the background (it may have been quit).
    let handle = app.clone();
    std::thread::spawn(move || {
        let _ = ensure_agent_and_open(&handle);
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            // Second launch (e.g. agent opening the panel again):
            // focus the existing window and re-check the agent.
            show_main_window(app);
        }))
        .invoke_handler(tauri::generate_handler![agent_status, open_panel])
        .setup(|app| {
            // The "main" window comes from tauri.conf.json and starts on
            // the local loading page (../src/index.html);
            // ensure_agent_and_open navigates it to the panel as soon as
            // the agent answers.
            let open_item = MenuItem::with_id(app, "open", "Open panel", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &quit_item])?;

            let mut tray = TrayIconBuilder::with_id("main")
                .tooltip("Muse Desk")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let tauri::tray::TrayIconEvent::Click {
                        button: tauri::tray::MouseButton::Left,
                        button_state: tauri::tray::MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;

            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let _ = ensure_agent_and_open(&handle);
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // Close button hides to the tray instead of quitting, like
            // the agent itself; Quit is in the tray menu.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running Muse Desk panel window");
}
