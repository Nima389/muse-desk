# Changelog

All notable changes to Muse Desk are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-29

### Added

- **Setup installer + Live portable edition**: releases now ship
  `MuseDesk-<version>-setup.exe` (NSIS wizard, per-user install,
  shortcuts, optional autostart, Windows Apps uninstaller, 2B Desk
  migration) and `MuseDesk-<version>-live-windows-x64.zip`
  (portable; run `MuseDesk.exe` directly or double-click
  `Install.cmd` inside to install anytime). The auto-updater
  prefers the Live zip and still accepts the old zip name.

### Fixed

- **Popup companion freeze/blank text on Windows**: the popup held
  its state lock across Win32 calls that synchronously re-entered its
  window procedure (deadlock), and the tray toggle blocked on it.
  Paint handlers are now lock-free, toggling uses PostMessage, and
  controls are dark-themed owner-drawn with Segoe UI Persian text.
- **Panel opens in the Tauri app**: the agent now prefers
  `MuseDeskPanel.exe` next to it / in the install folder (panel URL
  passed via environment, never logged); the browser is only a
  fallback. Installer shortcuts point at the panel app when present.
- **One icon everywhere**: panel header, favicon, Tauri app, tray,
  popup and exe all use the exact created `assets/icon.png`.

### Added

- **Always-on-top popup companion**: a small native Win32 window that
  stays on screen showing Muse's latest activity, trust status with
  remaining time, and pending approvals with summary, risk score and
  Approve / Deny / Request-correction buttons (same approval flow as
  the panel). It raises without stealing focus when an approval
  arrives, drags by its title strip, minimizes to the tray, and has an
  emergency-stop button. Persian/English following the panel language.

- **ConPTY terminal**: interactive terminal sessions now run on a real
  Windows pseudo-console, so full-screen programs, colors, prompts and
  window resizing behave correctly instead of going through plain pipes.
- **Auto-update**: the agent can check GitHub releases for a newer
  version, download `MuseDesk-<version>-windows-x64.zip`, verify it
  against `SHA256SUMS.txt` (and a detached minisign/signify signature
  when one is published), and install it via `install.ps1 -Update`
  without losing configuration. See `scripts/sign-release.sh` for the
  maintainer signing flow.
- **Exe icon and version metadata**: `MuseDesk.exe` now carries the
  Muse Desk icon (multi-size `.ico` generated from `assets/icon.png`)
  and VERSIONINFO metadata (ProductName "Muse Desk", FileVersion,
  CompanyName "Nima389"), embedded at build time by `build.rs` with no
  extra dependencies.
- **Multi-monitor support**: screen capture and synthetic input cover
  all monitors, including per-monitor DPI scaling, not just the primary
  display.
- **Chunked file transfer**: large files move in chunks with progress
  and resume-friendly bookkeeping instead of hitting the old single
  message size caps.
- **Key rotation and forward secrecy**: session keys rotate
  periodically and per-session, so a later key compromise does not
  expose previously recorded envelopes.
- **Deepnote relay preset**: a ready-made preset for hosting the blind
  relay on a Deepnote project (public relay + token creation page) for
  users without their own server; see `docs/DEPLOY-RELAY.fa.md`.
- **Persian/English panel**: the local control panel is fully bilingual
  (fa/en) with a language switch, and is reorganized into tabs
  (status, approvals, folders/access, audit log, settings).
- **Tauri panel app**: optional native window for the panel
  (`tauri/`, Tauri v2) with a tray icon; it starts the agent if needed
  and opens the local panel without a browser tab. Built in CI by
  `.github/workflows/tauri-windows.yml`.
- **Trust timer redesign**: temporary trust is granted from clear
  duration presets with a visible countdown in the panel, expires on
  its own, and can be revoked instantly; emergency stop still cancels
  it immediately.
- **Approval explanations**: every approval request now explains in
  plain language what will happen, shows a risk level, and offers a
  correction path (edit/reject with a note) instead of a bare
  approve/reject choice.
- **Release automation**: `.github/workflows/release.yml` builds and
  packages the agent zip on Windows and attaches it plus `SHA256SUMS`
  to tagged GitHub releases.

### Changed

- **Full rename to Muse Desk**: the executable is now `MuseDesk.exe`
  (was `2BDesk.exe`), installed to `%LOCALAPPDATA%\MuseDesk`, with data
  in `%APPDATA%\MuseDesk`, autostart registered as `MuseDesk`, and the
  default shared folder `%USERPROFILE%\MuseDeskFiles`. The Cargo
  package is renamed to `musedesk`.
- **Automatic migration**: the installer stops the old app, copies
  configuration and pairing from `%APPDATA%\2BDesk` (old folder kept as
  a backup), removes the old install folder, shortcuts and autostart
  entry, and preserves your previous autostart choice. An old
  `2BDeskFiles` folder is left untouched.
- Installer gained an `-Update` switch for the auto-updater: no
  prompts, configuration preserved, app restarted afterwards.

### Security

- Update downloads are verified (SHA-256, plus detached signature when
  published) before anything is replaced; a failed check aborts the
  update and keeps the running version.
- Forward secrecy (above) limits the value of recorded traffic if a
  device or client key is ever compromised.

## [0.1.0] - 2026-12-28

First release (as `2BDesk.exe`): Rust desktop agent with tray icon and
local Persian panel, blind Node.js relay, Muse-side CLI client,
X25519 + HKDF + ChaCha20-Poly1305 end-to-end encryption, one-time-code
pairing with local approval, Observe/Act/Trusted access tiers,
temporary trust, emergency stop, allowed-folder file access, DPAPI
secret storage, and a hash-chained audit log. Per-user PowerShell
installer/uninstaller, no administrator rights required.
