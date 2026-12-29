![Muse Desk](assets/banner.png)

# Muse Desk

[![Version](https://img.shields.io/badge/version-0.2.0-blue)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey)](#install-windows)

> Worried your Muse account might get closed in the Muse app? Use Muse Desk!

A secure desktop companion agent for Windows that lets Muse work on your
PC — terminal, files, processes, windows and system info — through a blind
relay with end-to-end encryption and local approval for dangerous actions.

> Persian documentation: [README.fa.md](README.fa.md) ·
> Changes: [CHANGELOG.md](CHANGELOG.md)

## How it works

- The desktop agent (`MuseDesk.exe`, Rust, zero external dependencies)
  runs in the system tray and serves a local control panel on
  `127.0.0.1:8765`, in Persian or English, organized in tabs.
- It connects **outbound** to a relay you host, so no port forwarding or
  inbound ports are needed on the PC. No server of your own? A Deepnote
  relay preset is included (see the relay docs).
- Commands and outputs are end-to-end encrypted (X25519 + HKDF +
  ChaCha20-Poly1305) with key rotation and forward secrecy. The relay
  only ever sees opaque envelopes plus connection metadata (timing,
  size, IPs).
- Pairing uses a one-time code shown in the panel and must be approved
  locally on the PC.
- Access tiers: **Observe**, **Act**, **Trusted**. Dangerous actions
  (shell, terminal creation, file write/delete, screenshot, synthetic
  input, power actions, ...) always require local confirmation. Each
  request explains in plain language what will happen, shows a risk
  level, and can be corrected or rejected with a note — unless you
  explicitly enable temporary trust (duration presets with a visible
  countdown; emergency stop cancels it instantly).
- Interactive terminals run on a real ConPTY pseudo-console; screen
  capture and input cover all monitors with per-monitor DPI; large
  files transfer in chunks.
- Emergency stop from the panel, the tray menu, or `Ctrl+Alt+P`.
- Files are only accessible inside folders you allow in the panel
  (default shared folder: `%USERPROFILE%\MuseDeskFiles`).
- Secrets on Windows are stored with DPAPI; every action is recorded in a
  hash-chained local audit log.
- The agent can update itself from GitHub releases: the download is
  verified against `SHA256SUMS.txt` (and a detached signature when
  published) before anything is replaced, and your configuration is
  preserved.

## Components

| Path | What it is |
| --- | --- |
| `src/` | Windows desktop agent (Rust, std only) |
| `ui/` | Local control panel (single HTML file, fa/en) |
| `relay/` | Blind mailbox relay (Node.js >= 20, stdlib only) |
| `client/` | Muse-side CLI client (Node.js >= 20, stdlib only) |
| `packaging/` | Windows installer/uninstaller (PowerShell, per-user) |
| `tauri/` | Optional native panel window (Tauri v2) |
| `docs/` | Security model, relay deployment, operations (Persian) |

## Install (Windows)

Two downloads are published on the release page:

1. **Installer** — `MuseDesk-0.2.0-setup.exe`: run the setup wizard
   and you are done. Best for everyday use on your own PC.
2. **Live (portable)** — `MuseDesk-0.2.0-live-windows-x64.zip`:
   extract it anywhere and run `MuseDesk.exe` directly, no install
   needed. Inside the folder, `Install.cmd` installs it permanently
   whenever you want. See `README-LIVE.txt` in the zip.

|  | Setup (`-setup.exe`) | Live (`-live-...zip`) |
| --- | --- | --- |
| Install needed | Yes, one setup wizard | No, extract and run |
| Best for | Everyday use on your own PC | Trying it out, USB stick, temporary PC |
| Shortcuts / autostart / uninstaller | Created by setup | Only after running `Install.cmd` inside |
| Updates | Run the new setup | Replace the folder, or install from it |
| Your data | `%APPDATA%\MuseDesk` | Same `%APPDATA%\MuseDesk` |

Installing (setup exe, or `Install.cmd` from the Live folder) puts the
app in `%LOCALAPPDATA%\MuseDesk` (no administrator rights), creates
Desktop/Start Menu shortcuts, offers autostart, registers an
uninstaller in Windows Apps, and launches the app. The panel opens in
the Muse Desk app window; review the
allowed folders and access level, configure your relay address and
token, then generate a pairing code for the client.

Upgrading from 0.1.x (`2BDesk.exe`)? Just run the new installer: it
stops the old app, migrates your settings and pairing from
`%APPDATA%\2BDesk` (kept as a backup), removes the old install,
shortcuts and autostart entry, and keeps your autostart choice. Your
old `2BDeskFiles` folder is left untouched.

The executable is currently unsigned, so Windows SmartScreen will warn
on first run. Verify the zip against `SHA256SUMS.txt` from the release
page before running it. The exe itself carries the Muse Desk icon and
version metadata (right-click → Properties → Details).

### Panel app (Tauri)

Prefer a native window over a browser tab? The optional Tauri shell in
[`tauri/`](tauri/README.md) opens the local panel, starts the agent if
it is not running, and lives in the tray. CI builds its NSIS installer
on Windows (`.github/workflows/tauri-windows.yml`).

## Relay

Host the relay on a server you control, behind HTTPS — or use the
Deepnote preset if you have no server. See
[docs/DEPLOY-RELAY.fa.md](docs/DEPLOY-RELAY.fa.md) (Persian) for a full
walkthrough with Caddy for automatic TLS.

```bash
RELAY_TOKEN=$(openssl rand -hex 32) HOST=127.0.0.1 PORT=8787 node relay/relay.mjs
```

## Client

```bash
node client/musedesk-client.mjs pair --relay https://relay.example.com --code XXXX-XXXX-... --name Muse --relay-token <TOKEN>
node client/musedesk-client.mjs status
node client/musedesk-client.mjs shell "git --version"
```

## Build from source

Requires Rust and clang/lld for the Windows target:

```bash
./scripts/build-windows.sh   # x86_64-pc-windows-gnullvm, icon+metadata embedded
./scripts/package.sh         # MuseDesk-0.2.0-windows-x64.zip + SHA256SUMS
./scripts/sign-release.sh dist/MuseDesk-0.2.0-windows-x64.zip dist/SHA256SUMS.txt
```

`build.rs` embeds `assets/icon.ico` (regenerate with
`python3 scripts/make-icon.py`) and VERSIONINFO into the exe using
llvm-windres/windres/llvm-rc/rc.exe, whichever is available; it is a
no-op on non-Windows targets. Tagged releases are also built by
`.github/workflows/release.yml` on Windows.

Note: binaries linked for `x86_64-pc-windows-gnu` with some mingw-w64
toolchains crash before `main()` on real Windows; this project builds
with the `gnullvm` target instead.

## Tests

```bash
cargo test
node --test tests/relay-client.test.mjs
python3 tests/e2e.py
```

## Security notes and limits

- Cryptography is hand-implemented and tested against standard vectors,
  but has had no formal audit. Review
  [docs/SECURITY.fa.md](docs/SECURITY.fa.md).
- An approved shell command is not sandboxed; it runs with your Windows
  account's access. Read approval requests before confirming.
- The exe is not code-signed yet; authenticity comes from the release
  checksums/signature and where you downloaded it from.

## License

MIT — see [LICENSE](LICENSE).
