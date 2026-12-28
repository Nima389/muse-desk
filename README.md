![Muse Desk](assets/banner.png)

# Muse Desk

A secure desktop companion agent for Windows that lets Muse work on your
PC — terminal, files, processes, windows and system info — through a blind
relay with end-to-end encryption and local approval for dangerous actions.

> Persian documentation: [README.fa.md](README.fa.md)

## How it works

- The desktop agent (Rust, zero external dependencies) runs in the system
  tray and serves a local Persian control panel on `127.0.0.1`.
- It connects **outbound** to a relay you host, so no port forwarding or
  inbound ports are needed on the PC.
- Commands and outputs are end-to-end encrypted (X25519 + HKDF +
  ChaCha20-Poly1305). The relay only ever sees opaque envelopes plus
  connection metadata (timing, size, IPs).
- Pairing uses a one-time code shown in the panel and must be approved
  locally on the PC.
- Access tiers: **Observe**, **Act**, **Trusted**. Dangerous actions
  (shell, terminal creation, file write/delete, screenshot, synthetic
  input, power actions, ...) always require local confirmation showing the
  full command, unless you explicitly enable temporary trust.
- Emergency stop from the panel, the tray menu, or `Ctrl+Alt+P`.
- Files are only accessible inside folders you allow in the panel.
- Secrets on Windows are stored with DPAPI; every action is recorded in a
  hash-chained local audit log.

## Components

| Path | What it is |
| --- | --- |
| `src/` | Windows desktop agent (Rust, std only) |
| `ui/` | Local control panel (single HTML file, Persian/RTL) |
| `relay/` | Blind mailbox relay (Node.js >= 20, stdlib only) |
| `client/` | Muse-side CLI client (Node.js >= 20, stdlib only) |
| `packaging/` | Windows installer/uninstaller (PowerShell, per-user) |
| `docs/` | Security model, relay deployment, operations (Persian) |

## Install (Windows)

Download the release zip, extract it, then:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The panel opens in your browser. Review the allowed folders and access
level, configure your relay address and token, then generate a pairing
code for the client.

The executable is currently unsigned, so Windows SmartScreen will warn on
first run.

## Relay

Host the relay on a server you control, behind HTTPS. See
[docs/DEPLOY-RELAY.fa.md](docs/DEPLOY-RELAY.fa.md) (Persian) for a full
walkthrough with Caddy for automatic TLS.

```bash
RELAY_TOKEN=$(openssl rand -hex 32) HOST=127.0.0.1 PORT=8787 node relay/relay.mjs
```

## Client

```bash
node client/2bdesk-client.mjs pair --relay https://relay.example.com --code XXXX-XXXX-... --name Muse --relay-token <TOKEN>
node client/2bdesk-client.mjs status
node client/2bdesk-client.mjs shell "git --version"
```

## Build from source

Requires Rust and clang/lld for the Windows target:

```bash
./scripts/build-windows.sh   # x86_64-pc-windows-gnullvm
./scripts/package.sh         # release zip
```

Note: binaries linked for `x86_64-pc-windows-gnu` with some mingw-w64
toolchains crash before `main()` on real Windows; this project builds with
the `gnullvm` target instead.

## Tests

```bash
cargo test
node --test tests/relay-client.test.mjs
python3 tests/e2e.py
```

## Security notes and limits

- Cryptography is hand-implemented and tested against standard vectors,
  but has had no formal audit. Review [docs/SECURITY.fa.md](docs/SECURITY.fa.md).
- No forward secrecy or periodic key rotation yet.
- An approved shell command is not sandboxed; it runs with your Windows
  account's access.
- The terminal uses pipes, not ConPTY, so full-screen terminal programs
  will not render correctly.
- Screenshot covers the primary monitor only.

## License

MIT — see [LICENSE](LICENSE).
