![Muse Desk](assets/banner.png)

# Muse Desk

[![Version](https://img.shields.io/badge/version-0.3.2-blue)](CHANGELOG.md)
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
  inbound ports are needed on the PC. No server of your own? Deepnote
  and Cloudflare Workers relay presets are included (see the relay docs).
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
  countdown, capped at 24 hours with a stronger warning past 8 hours;
  emergency stop cancels it instantly).
- Interactive terminals run on a real ConPTY pseudo-console; screen
  capture and input cover all monitors with per-monitor DPI; large
  files transfer in chunks.
- Direct chat with Muse from inside the panel, and a phone app
  (PWA) served by the relay at `/app` — see
  [Direct chat and the phone app](#direct-chat-and-the-phone-app).
- Emergency stop from the panel, the tray menu, or `Ctrl+Alt+P`.
- Files are only accessible inside folders you allow in the panel
  (default shared folder: `%USERPROFILE%\MuseDeskFiles`).
- Secrets on Windows are stored with DPAPI; every action is recorded in a
  hash-chained local audit log, and the panel's History tab can
  re-verify that chain on demand.
- The agent can update itself from GitHub releases: the download is
  verified against `SHA256SUMS.txt` (and a detached signature when
  published) before anything is replaced, and your configuration is
  preserved.

## Components

| Path | What it is |
| --- | --- |
| `src/` | Windows desktop agent (Rust, std only) |
| `ui/` | Local control panel (single HTML file, fa/en) |
| `relay/` | Blind mailbox relay, self-hosted (Node.js >= 20, stdlib only) |
| `relay-cloudflare/` | Public relay on Cloudflare Workers + D1: accounts + API keys, phone PWA at `/app`, legacy tokens deprecated |
| `client/` | Muse-side CLI client (Node.js >= 20, stdlib only) |
| `packaging/` | Windows installer/uninstaller (PowerShell, per-user) |
| `tauri/` | Optional native panel window (Tauri v2) |
| `docs/` | Security model, relay deployment, operations (Persian) |

## Install (Windows)

Two downloads are published on the release page:

1. **Installer** — `MuseDesk-0.3.2-setup.exe`: run the setup wizard
   and you are done. Best for everyday use on your own PC.
2. **Live (portable)** — `MuseDesk-0.3.2-live-windows-x64.zip`:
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
API key (or legacy token), then generate a pairing code for the
client.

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
it is not running, and lives in the tray. It reads the agent's bound
panel port from `%APPDATA%\MuseDesk\panel-port.txt` (falling back to
8765) and health-validates the agent before navigating. CI builds its
NSIS installer on Windows (`.github/workflows/tauri-windows.yml`).

## Relay

Since 0.3.1 the Cloudflare Workers relay uses **user accounts + API
keys** instead of an anonymous shared token. If you have no server of
your own, that is the recommended preset:

1. Open the relay's web portal (the Worker root URL, e.g.
   `https://relay.example.com/`) and register with an email +
   password. There is no email verification — the email is just your
   account identifier, so use a strong, unique password.
2. Create an API key in the portal. The key
   (`mdk1.<key-id>.<secret>`) and its **per-key URL**
   (`https://relay.example.com/k/<key-id>`) are shown **exactly
   once** — copy both somewhere safe. The server stores only a hash
   of the secret, so a lost key cannot be shown again; revoke it and
   create a new one (up to 10 active keys per account).
3. In the desktop panel's relay settings, paste the per-key URL as
   the relay address and the key as the API key. Give the client the
   same pair (see below).

Each key only works on its own URL and its mailboxes live in a
separate namespace: a leaked URL is useless without the key, a leaked
key reaches only its own mailboxes, and revoking one key (effective
within 30 seconds) leaves your other keys and pairings untouched. The
relay operator can see your email, key metadata and connection
metadata (IPs, timing, sizes), but never envelope contents — commands
stay end-to-end encrypted (see [docs/SECURITY.md](docs/SECURITY.md)).

**Legacy tokens still work.** The old anonymous flow
(`POST /api/token` + `/v1/mailbox/...`, also used by the Deepnote
preset) is **deprecated** — the token response now carries
`deprecated: true` — but it behaves exactly as before, so existing
pairings keep working with no re-pairing. New setups should prefer an
account API key.

Prefer to run your own relay? Host the Node relay on a server you
control, behind HTTPS; it is unchanged and still uses a shared
`RELAY_TOKEN`. See [docs/DEPLOY-RELAY.fa.md](docs/DEPLOY-RELAY.fa.md)
(Persian) for the full walkthrough: self-hosting with Caddy for
automatic TLS, the Deepnote preset, and deploying the Cloudflare
Workers relay (D1 database, secrets, account portal).

```bash
RELAY_TOKEN=$(openssl rand -hex 32) HOST=127.0.0.1 PORT=8787 node relay/relay.mjs
```

## Client

With a Cloudflare account API key, pair using the key's own URL:

```bash
node client/musedesk-client.mjs pair --relay https://relay.example.com/k/<key-id> --code XXXX-XXXX-... --name Muse --api-key <API_KEY>
node client/musedesk-client.mjs status
node client/musedesk-client.mjs shell "git --version"
```

For a self-hosted relay or a legacy token, `--relay-token <TOKEN>`
still works exactly as before.

## Direct chat and the phone app

Since 0.3.2 you can talk to Muse without leaving Muse Desk:

- **Chat in the panel.** The local control panel has a direct chat
  with Muse. Honest limit: replies are not instant push — Muse
  answers when the Muse-side client next polls the relay, so if
  that client is not running or not checking in, your message waits
  until it does.
- **Phone app (PWA).** The relay serves a phone app at `/app`
  (e.g. `https://relay.example.com/app`). Open it on your phone and
  add it to the home screen; no app store or separate install is
  needed.

The phone pairs as its **own paired client**, exactly like any
other client: a one-time code shown in the panel, approved locally
on the PC. It gets its own identity and key — it does not reuse
the Muse client's — and the owner assigns its access tier
(Observe/Act/Trusted) the same way. Nothing about the safety model
changes: dangerous actions still need local approval on the PC
(the phone cannot approve its own requests), emergency stop and
revoke still work from the panel, and traffic still goes through
the blind relay as end-to-end-encrypted envelopes.

One phone-specific caveat: the phone's client key is stored in the
phone browser's `localStorage`. Anyone who can use that browser
profile on an unlocked phone can act as that paired client (within
its tier), and clearing the browser's site data loses the key, so
the phone would need to pair again. If the phone is lost, revoke
its pairing from the panel. See
[docs/SECURITY.md](docs/SECURITY.md).

## Build from source

Requires Rust and clang/lld for the Windows target:

```bash
./scripts/build-windows.sh   # x86_64-pc-windows-gnullvm, icon+metadata embedded
./scripts/package.sh         # MuseDesk-0.3.2-live-windows-x64.zip + SHA256SUMS
./scripts/sign-release.sh dist/MuseDesk-0.3.2-live-windows-x64.zip dist/SHA256SUMS.txt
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
node --test relay-cloudflare/test/*.mjs
python3 tests/e2e.py
```

CI (`.github/workflows/ci.yml`) runs fmt/clippy (non-failing until the
pre-existing drift is cleaned up), the Rust tests, the relay/client
node tests and the e2e test on Linux, plus a Windows release build
with a `MuseDesk.exe --version` smoke test.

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
