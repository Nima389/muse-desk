# Changelog

All notable changes to Muse Desk are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [0.3.2] - 2027-01-01

### Added

- **Direct chat in the panel**: you can now message Muse straight
  from the local control panel instead of switching to another chat.
  Honest limit: this is not instant push — Muse replies when the
  Muse-side client next polls the relay, so a reply can wait until
  that client is running and checking in.
- **Phone app (PWA) at the relay's `/app`**: open
  `https://<relay-host>/app` on your phone and add it to the home
  screen to use Muse Desk from the phone. The phone pairs as its
  **own paired client** (one-time code from the panel, approved
  locally on the PC, like every other client) — it does not borrow
  the Muse client's identity or key. Pairing, the
  Observe/Act/Trusted access tiers and local approval of dangerous
  actions on the PC are unchanged; the phone is not a way around
  them. Its client key is kept in the phone browser's
  `localStorage` (see `docs/SECURITY.md` /
  `docs/SECURITY.fa.md`).

### Changed

- **Panel UI overhaul**: the local control panel's interface has
  been reworked (layout and styling). This is a presentation
  change; pairing, access tiers, approvals, emergency stop and the
  audit log behave as before.
- All components (agent, client, relay, Tauri panel, installer) now
  report version 0.3.2.

## [0.3.1] - 2026-12-30

### Added

- **User accounts + API keys on the Cloudflare Workers relay**:
  register/log in with email + password (no email verification — the
  email is just an identifier) in the web portal the Worker serves at
  `/`, then create API keys (`mdk1.<id>.<secret>`, shown exactly once,
  up to 10 active keys per account). Each key has its own URL,
  `https://<relay-host>/k/<key-id>`, used as the relay address in the
  panel and the client; keys can be revoked individually (the rest of
  the account keeps working), show created/last-used times, and the
  account password can be changed from the portal. Accounts live in a
  Cloudflare D1 database (`relay-cloudflare/schema.sql`); without the
  D1 binding the account routes return `503 accounts_not_configured`
  while the legacy routes keep working, and `/healthz` reports
  `accounts: true/false`. Deployment steps are in
  `docs/DEPLOY-RELAY.fa.md`.
- **Client `--api-key` option** (the old `--relay-token` still works as
  an alias): relay URLs with a path
  (`https://relay.example.com/k/<key-id>`) are accepted, and
  `whoami` reports the credential type (`api-key` vs `token`) without
  revealing its value. Existing client state needs no migration.
- **Rounded approval popup**: the Win32 popup window, buttons and
  cards now have rounded corners (Windows 11 DWM corner rounding,
  gracefully square on older Windows), the risk label is a pill, and
  spacing is roomier. Approval logic, languages/RTL and the lock-free
  paint handlers are unchanged.

### Changed

- **Legacy relay tokens are deprecated but keep working**: on the
  Cloudflare relay, `POST /api/token` + `/v1/mailbox/...` behave
  exactly as before (the token response now also carries
  `deprecated: true`), so already-paired agents and clients keep
  working with no re-pairing. New setups should use an account API
  key with its per-key URL instead. The self-hosted Node relay
  (`relay/relay.mjs`) is unchanged.
- **Panel relay settings** now say "API key (or legacy token)": the
  Cloudflare preset help walks through register → create a key →
  paste its URL and key, the address placeholder shows the
  `/k/<key-id>` form, and the panel sends the credential as
  `api_key` (the agent still accepts the old `token` field). The
  envelope protocol and the agent's stored config field are
  unchanged, so no re-pairing is needed when switching credentials.
- **Panel polish**: one corner-radius scale for cards, buttons and
  pills, softer shadows, and short hover transitions, matching the
  popup; keyboard focus visibility is preserved.
- All components (agent, client, relay, Tauri panel, installer) now
  report version 0.3.1.

### Security

- **Passwords** are stored as salted PBKDF2-HMAC-SHA256
  (`pbkdf2-sha256$<iterations>$<salt>$<hash>`; 21,000 iterations by
  default to fit the Workers free-plan CPU budget, raisable via the
  `PBKDF2_ITERATIONS` secret; older hashes still verify and are
  re-hashed on next login). Password policy is length only
  (10–128 characters, counted by code point).
- **API key secrets are never stored**: the server keeps only
  `sha256(secret)`. A key works only on its own `/k/<key-id>/` URL
  (the URL id must match the key id), and keyed mailboxes live in a
  per-key namespace, so a leaked URL is useless without the key, a
  leaked key reaches only its own mailboxes, and two keys can never
  read each other's mailboxes even with the same mailbox id.
  Revoking a key takes effect within **30 seconds** (per-isolate
  cache TTL) — fast, but not claimed to be instant.
- **Sessions** are HMAC-signed cookies (`HttpOnly; Secure;
  SameSite=Strict`, 7 days); account mutations additionally require a
  same-origin request, and signature/hash comparisons are
  constant-time. Login locks an account for 15 minutes after 10
  failures, unknown emails run the same PBKDF2 work and return the
  same error (no timing oracle for account existence), and the
  auth/register/keys/mailbox routes are rate-limited.
- **What the Worker sees**: with accounts, the relay operator can see
  your email, key metadata (names, created/last-used/revoked times)
  and connection metadata (IPs, timing, sizes). It still cannot see
  envelope contents — commands and outputs stay end-to-end encrypted
  between the PC and the client. See `docs/SECURITY.fa.md` /
  `docs/SECURITY.md`.

## [0.3.0] - 2026-12-30

### Added

- **Audit chain verification in the panel**: the History tab can now
  re-verify the hash-chained audit log (`audit.log` plus the rotated
  `audit.log.1`) via `POST /api/audit/verify`, reporting how many
  records checked clean or exactly where the chain breaks.
- **Agent health endpoint**: `GET /api/health` on the local panel
  port identifies the agent (`{"app":"musedesk",...}`), and the agent
  records its actually-bound panel port in
  `%APPDATA%\MuseDesk\panel-port.txt` next to `ui-token.txt`.
- **CI workflow** (`.github/workflows/ci.yml`): on branch pushes and
  pull requests, Linux runs `cargo fmt --check` and
  `cargo clippy --all-targets` (both non-failing until the
  pre-existing formatting/clippy drift is cleaned up), `cargo test`,
  the relay/client `node --test` suite and `tests/e2e.py`; Windows
  builds the release exe and smoke-tests `MuseDesk.exe --version`.
- **Cloudflare Workers relay deployment guide**:
  `docs/DEPLOY-RELAY.fa.md` now covers the Cloudflare Workers relay
  (wrangler deploy, `RELAY_SECRET`, token site, custom domain, free
  plan limits) and gives exact steps for the Deepnote preset.

### Changed

- **Temporary trust is capped at 24 hours** (was 7 days): enforced in
  the panel UI and authoritatively in the agent (`/api/trust` rejects
  windows over 1440 minutes; extend buttons stop at the cap).
  Durations over 8 hours show a stronger fa/en warning in the trust
  dialog before enabling.
- **Tauri panel app finds the real panel port**: it reads
  `panel-port.txt` (falling back to 8765) and health-validates the
  agent's `/api/health` identity response before navigating, so it
  works when the agent had to move off port 8765 and never sends the
  panel token to some other local HTTP server holding the port.

### Security

- **Signed-release verification**: auto-update now verifies
  minisign/signify Ed25519 signatures (`SHA256SUMS.txt.sig` and the
  zip `.sig`) against a public key pinned in the agent, instead of
  refusing signed releases. Until the maintainer pins the real key,
  signed releases fail closed; unsigned releases keep the SHA-256
  flow with an explicit warning. Release tags are strictly validated
  before staging (no script injection via tag names).
- **Windows app manifest**: PerMonitorV2 DPI awareness and UTF-8
  code page embedded in the exe.
- `notify.send` notifications carry a fixed `[Muse — <client>]`
  sender label with length caps (no system-notification spoofing).
- Synthetic input is blocked while any confirm-class command is in
  flight, closing the approval-click race.

### Fixed

- Terminal sessions are swept when expired or idle over 30 minutes
  (no orphan shells); `terminal.write` audit records a hash and
  truncated preview of typed input.
- Log rotation works repeatedly on Windows (`audit.log`, `agent.log`).
- Lost relay responses are retried from a queue (`response-lost`
  audited after exhaustion), `pair_accept` retries, and duplicate
  request ids return the cached response instead of re-executing.
- A panicking command no longer kills the agent (`panic="unwind"` +
  `catch_unwind` + poison-tolerant locks); client loops always
  unregister themselves; tray quit is graceful (denies pending,
  audits, saves).
- Client state lock is no longer stolen from a live long call
  (960s stale threshold + pid/heartbeat); relay long-poll
  missed-wakeup double-check in both relays.
- `process.kill` cannot kill the panel/popup/agent children; shell
  responses flag truncated output; seq/cursor persistence is
  lightweight and config saves are debounced.
- Release zip `SHA256SUMS.txt` now covers **both** `MuseDesk.exe`
  and `MuseDeskPanel.exe` (release workflow and `scripts/package.sh`).
- `release.yml` manual `workflow_dispatch` runs no longer attach
  assets to a hardcoded `v0.2.0` release; they only upload a workflow
  artifact. Assets attach to a GitHub release only on tag builds.
- `tauri-windows.yml` no longer skips tag builds when the tagged
  commit did not touch `tauri/` (the `paths:` filter applied to tags
  too); tags and manual runs always build, branch pushes build only
  when `tauri/` changed.
- Panel relay settings: the address placeholder is now
  `https://relay.example.com` (the relay protocol is HTTPS long-poll,
  not `wss://`); the Cloudflare preset is restored from
  `localStorage` like the other presets; and the token help text now
  honestly states the token is stored in the agent config on the
  device, DPAPI-protected on Windows (empty field keeps the current
  token).

## [0.2.0] - 2026-12-29

### Added

- **Setup installer + Live portable edition**: releases now ship
  `MuseDesk-<version>-setup.exe` (NSIS wizard, per-user install,
  shortcuts, optional autostart, Windows Apps uninstaller, 2B Desk
  migration) and `MuseDesk-<version>-live-windows-x64.zip`
  (portable; run `MuseDesk.exe` directly or double-click
  `Install.cmd` inside to install anytime). The auto-updater
  prefers the Live zip and still accepts the old zip name.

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
