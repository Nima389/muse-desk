# Muse Desk panel app (Tauri)

A small [Tauri v2](https://tauri.app) desktop window for the Muse Desk
panel, so you do not need a browser tab for it. It is a shell only —
the panel itself is still served by the `MuseDesk.exe` agent on
`http://127.0.0.1:8765`, with all the same local approval rules.

What it does:

1. Checks whether the agent answers on `127.0.0.1:8765`.
2. If not, launches `MuseDesk.exe` from `%LOCALAPPDATA%\MuseDesk`
   (falling back to the pre-0.2.0 `%LOCALAPPDATA%\2BDesk\2BDesk.exe`,
   or an exe next to this app) and waits for the panel port.
3. Opens the panel in its webview. If the agent left a UI token in
   `%APPDATA%\MuseDesk\ui-token.txt` (or `panel-token.txt`), it is
   appended as `?token=...`; `MUSEDESK_PANEL_URL` overrides the URL
   entirely. Without a token, the panel page itself explains that it
   must be opened from the agent's tray icon — this shell never
   bypasses the panel's token check.
4. Lives in the system tray: **Open panel** shows/focuses the window
   (and restarts the agent if it was quit), **Quit** exits the shell.
   Closing the window hides it to the tray. Quitting the shell does
   **not** stop the agent — use the agent's own tray menu / emergency
   stop for that.

## Build (Windows)

Prerequisites: Rust (stable, MSVC), Node.js >= 20, and the
[Tauri Windows prerequisites](https://tauri.app/start/prerequisites/)
(WebView2 runtime is preinstalled on Windows 11; the NSIS bundler is
fetched by the Tauri CLI).

```powershell
cd tauri
npm install
npm run build
```

The NSIS installer lands in
`src-tauri/target/release/bundle/nsis/`. For development:

```powershell
npm run dev
```

## Build in CI

`.github/workflows/tauri-windows.yml` builds the installer on
`windows-latest` and uploads it as a workflow artifact (and attaches
it to the GitHub release on version tags).

## Notes

- Identifier: `dev.nima389.musedesk`; product name: Muse Desk.
- Per-user install (`currentUser` NSIS mode), no administrator rights.
- The shell holds no secrets and opens no network connections except
  the loopback check to the agent's panel port.
- Building on Linux is not supported for the Windows bundle (WebKitGTK
  system libraries would be needed even for a Linux build); use
  Windows or CI.
