# Muse Desk Relay

Blind in-memory mailbox relay for Muse Desk. The relay stores and forwards
opaque encrypted envelopes between the Muse-side client and the Windows
desktop agent. **It cannot see command or response contents** — payloads are
end-to-end encrypted (X25519 + ChaCha20-Poly1305) between the two peers.
The relay only observes metadata: mailbox ids (hashes, not identities),
timing, message sizes, and client IPs.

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
| `RELAY_RATE_LIMIT_PER_MIN` | `600` | Per-IP request cap per minute (fixed window) |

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

## API

```
POST /v1/mailbox/{id}/messages            body: JSON envelope, max 4 MiB
  -> 202 {ok:true, cursor}                413 if oversized, 401 if unauthorized

GET  /v1/mailbox/{id}/messages?wait=25&after={cursor}
  -> 200 {messages:[{cursor, envelope}], cursor}
     long-polls up to `wait` seconds (cap 30) for messages after `cursor`

GET  /healthz -> 200 {ok:true}
```

- `{id}` is exactly 64 hex characters.
- Each mailbox keeps at most 200 messages / 16 MiB; messages expire after
  1 hour. Global caps (1000 mailboxes, 20000 messages, 64 MiB) bound memory
  use; exceeding them returns 507. Long-poll waiters are capped per mailbox.
- Storage is in memory only: restarting the relay drops queued envelopes.
  Peers detect this via their sequence numbers and re-send as needed.
- Cursors are opaque monotonically increasing numbers; only compare them.
