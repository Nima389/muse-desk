// Muse Desk — secure desktop companion agent.
// Lets Muse work on this PC through a blind relay with end-to-end
// encryption, local approval for dangerous actions, and an emergency stop.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod commands;
mod crypto;
mod json;
mod net;
mod platform;
mod popup;
mod risk;
mod state;
mod update;
mod ui;

use std::io::Write;
use std::sync::Arc;

fn early_log(msg: &str) {
    // Log from the very first line of main(), before any state loading,
    // so a startup crash on Windows always leaves a trace in agent.log.
    let dir = state::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("agent.log");
    if std::fs::metadata(&path).map(|m| m.len() > 2 * 1024 * 1024).unwrap_or(false) {
        // Deletes agent.log.1 first: Windows rename cannot replace it.
        let _ = state::rotate_log_file(&path);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "[{}] {}", state::now_ms(), msg);
    }
    eprintln!("{}", msg);
}

fn log_line(_shared: &Arc<state::Shared>, msg: &str) {
    early_log(msg);
}

fn main() {
    std::panic::set_hook(Box::new(|info| {
        early_log(&format!("PANIC: {}", info));
    }));
    early_log(&format!(
        "Muse Desk {} starting (pid {})",
        env!("CARGO_PKG_VERSION"),
        std::process::id()
    ));
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("MuseDesk {}", env!("CARGO_PKG_VERSION"));
        early_log("version printed; exiting");
        return;
    }

    #[cfg(windows)]
    let already_running = platform::win::single_instance_already_running();
    #[cfg(not(windows))]
    let already_running = false;
    early_log(&format!("single-instance check: already_running={}", already_running));

    // A second launch must not rewrite config.json under the running
    // instance; it only reads the panel token and opens the panel.
    let shared = state::Shared::load_with_save(!already_running);
    early_log("state loaded");
    if already_running {
        let _ = platform::open_panel(&ui::ui_url(&shared));
        early_log("second launch: panel opened; exiting");
        return;
    }

    match ui::start_ui_server(shared.clone()) {
        Ok(port) => {
            // Next to ui-token.txt, so the Tauri shell can find the
            // actually-bound port (it may differ from the default
            // when 8765 was taken) instead of assuming one.
            let _ = std::fs::write(
                shared.data_dir.join("panel-port.txt"),
                port.to_string(),
            );
            log_line(&shared, &format!("Muse Desk panel: http://127.0.0.1:{}", port))
        }
        Err(e) => {
            // No bound port: remove any stale file from a prior run.
            let _ = std::fs::remove_file(shared.data_dir.join("panel-port.txt"));
            log_line(&shared, &format!("UI server failed: {}", e))
        }
    }

    net::start_pairing_loop(shared.clone());
    net::start_client_manager(shared.clone());
    state::start_terminal_sweeper(shared.clone());
    state::start_config_flusher(shared.clone());
    shared.audit("agent", "started", &format!("version {}", env!("CARGO_PKG_VERSION")));

    #[cfg(windows)]
    {
        // Open the panel on every manual launch so starting the app is
        // never invisible: it has no main window, only a tray icon that
        // Windows may hide in the overflow area.
        match platform::open_panel(&ui::ui_url(&shared)) {
            Ok(platform::PanelOpen::TauriApp) => {
                log_line(&shared, "panel opened in Muse Desk app")
            }
            Ok(platform::PanelOpen::Browser) => {
                log_line(&shared, "panel opened in browser (MuseDeskPanel.exe not found)")
            }
            Err(e) => log_line(&shared, &format!("opening panel failed: {}", e)),
        }
        popup::start(shared.clone());
        log_line(&shared, "popup companion started; entering tray message loop");
        let shared_open = shared.clone();
        let shared_pause = shared.clone();
        let shared_paused = shared.clone();
        let shared_lang = shared.clone();
        let shared_quit = shared.clone();
        let tray_ok = platform::win::run_tray(platform::win::TrayCallbacks {
            on_open_ui: Box::new(move || {
                let _ = platform::open_panel(&ui::ui_url(&shared_open));
            }),
            on_toggle_pause: Box::new(move || {
                let was_paused = shared_pause
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .paused;
                if was_paused {
                    shared_pause.resume();
                } else {
                    // Same emergency stop as the panel: deny pending
                    // approvals and kill agent terminals, not just a flag.
                    shared_pause.emergency_pause();
                }
                let language = shared_pause
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .language
                    .clone();
                let texts = platform::tray_texts(&language);
                platform::notify(
                    "Muse Desk",
                    if was_paused {
                        texts.resumed_balloon
                    } else {
                        texts.stopped_balloon
                    },
                );
            }),
            on_toggle_popup: Box::new(|| {
                popup::toggle();
            }),
            on_quit: Box::new(move || {
                // Graceful exit: deny pending approvals, shut down
                // terminals, audit "stopped", save state, then exit.
                shared_quit.shutdown_for_exit();
                std::process::exit(0);
            }),
            is_paused: Box::new(move || {
                shared_paused
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .paused
            }),
            language: Box::new(move || {
                shared_lang
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .language
                    .clone()
            }),
        });
        if !tray_ok {
            log_line(&shared, "tray icon could not be created; agent keeps running without it");
            platform::win::message_box(
                "Muse Desk",
                "Muse Desk is running and its panel was opened, \
                 but the system-tray icon could not be created. \
                 The agent stays active; close it from Task Manager if needed.",
            );
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    }

    #[cfg(not(windows))]
    {
        // Headless/Linux (development & tests): print panel URL and park.
        println!("Muse Desk (headless) panel: {}", ui::ui_url(&shared));
        println!("data dir: {}", shared.data_dir.display());
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
}
