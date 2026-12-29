//! Muse Desk panel window (Tauri v2).
//!
//! This is only a shell: the real panel is served by the MuseDesk agent
//! on `http://127.0.0.1:8765`. On startup the shell
//!   1. checks whether the agent answers on 127.0.0.1:8765,
//!   2. if not, tries to launch `MuseDesk.exe` from the install folder
//!      (`%LOCALAPPDATA%\MuseDesk`, falling back to the pre-0.2.0
//!      `%LOCALAPPDATA%\2BDesk\2BDesk.exe`, or an exe sitting next to
//!      this one),
//!   3. navigates the webview to the panel once the agent is up.
//!
//! The panel itself is token-protected. If the agent has written a UI
//! token file into its data folder (`%APPDATA%\MuseDesk\ui-token.txt`
//! or `panel-token.txt`), the shell appends it as `?t=...`.
//! `MUSEDESK_PANEL_URL` overrides the whole URL. Without a token the
//! panel page explains that it must be opened from the agent's tray
//! icon; the shell never invents or bypasses credentials.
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
const PANEL_PORT: u16 = 8765;

/// True if something answers HTTP on the panel port.
fn agent_running() -> bool {
    let Ok(mut addrs) = (PANEL_HOST, PANEL_PORT).to_socket_addrs() else {
        return false;
    };
    let Some(addr) = addrs.next() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(600)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.write_all(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => buf[..n].starts_with(b"HTTP/"),
        _ => false,
    }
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
    Err(
        "MuseDesk.exe was not found. Install Muse Desk first \
         (expected in %LOCALAPPDATA%\\MuseDesk)."
            .to_string(),
    )
}

/// The URL to open in the webview, including the UI token if the agent
/// left one in its data folder.
fn panel_url() -> String {
    // Agent passes the URL (with UI token) via environment, never on
    // the command line; --panel-url= is accepted for manual launches.
    for arg in std::env::args() {
        if let Some(url) = arg.strip_prefix("--panel-url=") {
            if url.starts_with("http://127.0.0.1") {
                return url.to_string();
            }
        }
    }
    if let Ok(url) = std::env::var("MUSEDESK_PANEL_URL") {
        if !url.trim().is_empty() {
            return url;
        }
    }
    let base = format!("http://{PANEL_HOST}:{PANEL_PORT}/");
    if let Ok(appdata) = std::env::var("APPDATA") {
        for name in ["ui-token.txt", "panel-token.txt"] {
            let path = PathBuf::from(&appdata).join("MuseDesk").join(name);
            if let Ok(token) = std::fs::read_to_string(&path) {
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

/// Make sure the agent is up (launching it if needed), then navigate
/// the main window to the panel. Returns a status string for the UI.
fn ensure_agent_and_open(app: &AppHandle) -> Result<String, String> {
    if !agent_running() {
        launch_agent()?;
        // Give the agent a few seconds to bind the panel port.
        let mut up = false;
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(400));
            if agent_running() {
                up = true;
                break;
            }
        }
        if !up {
            return Err(
                "MuseDesk.exe was started but the panel did not answer on \
                 127.0.0.1:8765. Check the agent log in %APPDATA%\\MuseDesk."
                    .to_string(),
            );
        }
    }
    let url: tauri::Url = panel_url()
        .parse()
        .map_err(|e| format!("invalid panel URL: {e}"))?;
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
    agent_running()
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
            let open_item =
                MenuItem::with_id(app, "open", "Open panel", true, None::<&str>)?;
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
