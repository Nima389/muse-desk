# Muse Desk Relay

Blind in-memory mailbox relay for Muse Desk (version 0.3.2). The relay
stores and forwards opaque encrypted envelopes between the Muse-side client
(`musedesk-client`) and the Windows desktop agent. **It cannot see command
or response contents** — payloads are end-to-end encrypted (X25519 +
ChaCha20-Poly1305, protocol v1 or forward-secret v2) between the two peers.
The relay only observes metadata: mailbox ids (hashes, not identities),
timing, message sizes, and client IPs. Envelopes are stored as opaque JSON
regardless of their inner protocol version, so protocol upgrades need no
relay change; mailbox ids from both the legacy `2bdesk`-labelled and the
`musedesk`-labelled derivations are 64 hex characters and both are accepted.

رله فقط پیام‌های رمز‌شده را نگه می‌دارد و تحویل می‌دهد؛ محتوای فرمان‌ها و
پاسخ‌ها را نمی‌بیند و کلید رمزگشایی ندارد.

## Run

Requires Node.js >= 20. No dependencies.

```sh
node relay.mjs
# or
npm start
```

## Configuration (env)

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8787` | Listen port |
| `HOST` | `127.0.0.1` | Bind address |
| `RELAY_TOKEN` | _(unset)_ | If set, every route except `GET /healthz` requires `Authorization: Bearer <token>` |
| `TLS_CERT` + `TLS_KEY` | _(unset)_ | Paths to PEM cert/key. Both set → HTTPS; neither → plain HTTP. Setting only one is an error. |
| `RELAY_RATE_LIMIT_PER_MIN` | `6000` | Per-IP request cap per minute (fixed window) |
| `RELAY_MAILBOX_RATE_LIMIT_PER_MIN` | `1200` | Per-mailbox request cap per minute (fixed window) |

Chunked file transfers (512 KiB chunks) use roughly two relay requests per
chunk per direction; for large transfers on a fast link, raise both rate
limits so a transfer is not throttled mid-file (behind a reverse proxy
all peers share the proxy's per-IP bucket). The 4 MiB envelope cap comfortably fits a 512 KiB chunk
(base64-inflated to ~683 KiB) and screenshots.

## TLS / reverse proxy

Two supported deployments:

1. **Behind a reverse proxy (recommended):** leave `TLS_CERT`/`TLS_KEY`
   unset, keep the default `HOST=127.0.0.1`, and terminate TLS in
   Caddy/nginx/… in front of it. Long-poll requests hang up to 30 s, so
   make sure the proxy's read timeout is above that.
2. **Direct HTTPS:** set `TLS_CERT` and `TLS_KEY` to PEM file paths and
   bind a public `HOST` (e.g. `0.0.0.0`).

Always set `RELAY_TOKEN` when the relay is reachable from the internet.
The token is only an access gate for the mailboxes — it does not decrypt
anything, and content stays protected even if the token leaks.

## Deepnote public relay preset

For people without a server, a relay can run as a Deepnote project preset:
the notebook starts this relay (or an equivalent blind mailbox) on the
project's public URL and a small token-creation page issues a per-user
relay token. Guidance for that preset:

- **No tokens are hardcoded** — not in this repo, not in the notebook.
  Generate `RELAY_TOKEN` per deployment/user (e.g. from the token page or
  a Deepnote secret/env var) and hand it to the user out of band. Anyone
  with the preset URL but no token must get `401` on mailbox routes.
- The user then pairs with
  `musedesk-client pair --relay https://<preset-url> --code <CODE> --relay-token <TOKEN>`
  and enters the same relay URL + token in the desktop agent.
- Deepnote machines auto-shutdown after an idle period (set it to the
  longest available option); if the relay sleeps, re-running the notebook's
  deployment block restarts it. Queued envelopes are in memory only and are
  lost on restart — peers detect this via sequence numbers and re-send.
- `GET /healthz` → `{ok:true, service:"musedesk-relay", version:"0.3.2"}`
  is the wake/verify check for the preset.
- A public preset operator sees the same metadata any relay sees (mailbox
  ids, timing, sizes, IPs) but never plaintext. For maximum privacy, run
  your own relay (e.g. on a VPS behind Caddy) instead of a shared preset.

## API

```
POST /v1/mailbox/{id}/messages            body: JSON envelope, max 4 MiB
  -> 202 {ok:true, cursor}                413 if oversized, 401 if unauthorized

GET  /v1/mailbox/{id}/messages?wait=25&after={cursor}
  -> 200 {messages:[{cursor, envelope}], cursor}
     long-polls up to `wait` seconds (cap 30) for messages after `cursor`

GET  /healthz -> 200 {ok:true, service:"musedesk-relay", version:"0.3.2"}
```

- `{id}` is exactly 64 hex characters.
- Each mailbox keeps at most 200 messages / 16 MiB; messages expire after
  1 hour. Global caps (1000 mailboxes, 20000 messages, 64 MiB) bound memory
  use; exceeding them returns 507. Long-poll waiters are capped per mailbox.
  Per-IP and per-mailbox request rates are capped per minute (429 when
  exceeded).
- Storage is in memory only: restarting the relay drops queued envelopes.
  Peers detect this via their sequence numbers and re-send as needed.
- Cursors are opaque monotonically increasing numbers; only compare them.
