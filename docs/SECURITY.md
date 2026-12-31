# Muse Desk — Security Model (English summary)

This is a short English summary. The full, authoritative document is
[SECURITY.fa.md](SECURITY.fa.md) (Persian); if the two disagree, the
Persian document wins.

## Principle

The PC owner always has the upper hand: pairing starts locally,
dangerous actions need local approval (except a time-boxed temporary
trust window the owner enables), and an emergency stop / closing the
app cuts remote access immediately, with no network involved. The
relay only moves end-to-end-encrypted envelopes; it cannot read
commands or forge valid ones. Everything is audit-logged.

## Access levels

- `observe` — system info and listings only; no file contents, no
  audit log, no terminal output, no changes.
- `act` (recommended default) — plus reading files inside allowed
  folders, opening allowlisted apps/URLs, clipboard write, and typing
  into an already-approved terminal owned by the same client.
- `trusted` — like `act`, plus the owner may enable a time-boxed
  temporary-trust window (max 4 hours, countdown in the panel,
  revocable in one click) during which normally-confirmed actions run
  without per-action approval but are still logged.

Always-confirm actions (outside temporary trust) include arbitrary
shell commands, file deletion, killing processes, screenshots,
synthetic click/typing, clipboard reads, opening files / running
project tasks, shutdown/restart/sleep, and any change to Muse Desk's
own settings (the last group is local-only, never remote).

## Relay, replay, revocation

The relay sees metadata only (timing, size, IPs, session routing id).
Commands carry sequence numbers, timestamps and expiry; the AEAD
nonce is derived from the sequence number, so replaying or renumbering
a captured command fails decryption. Pairing codes are one-time and
short-lived. Revoking pairing or hitting the emergency stop is a
local, unilateral action. Session keys rotate per session (forward
secrecy for captured envelopes).

Since 0.3.1 the Cloudflare Workers relay has user accounts + API
keys. The Worker sees your account email (an identifier only; there
is no email verification), API key metadata (display name, key id —
also present in the key's own `/k/<key-id>/` URL — created,
last-used and revoked times, and which mailboxes sit under which
key), plus the usual connection metadata (IPs, timing, sizes).
Passwords are stored only as PBKDF2 hashes and API key secrets only
as SHA-256 hashes in D1, and a key is shown exactly once at creation,
so a leaked database yields no usable password or key secret — but
it does expose emails and key metadata. None of this changes the
blind-relay guarantee: the Worker still cannot see envelope contents,
because commands and outputs stay end-to-end encrypted between the PC
and the client and the encryption keys live only on those two ends;
the operator can at most cut the service or observe identity and
traffic patterns. Each key works only on its own URL with its
mailboxes namespaced apart from other keys, and revoking a key takes
effect within 30 seconds. The legacy anonymous token route
(`/api/token`) is deprecated but still works for existing pairings;
it has no identity, and a leaked legacy token reaches every mailbox
under that token, which is why new setups should use an API key.

## Secure update

- Downloads come only from the project's GitHub releases: the
  `MuseDesk-<version>-live-windows-x64.zip` asset plus
  `SHA256SUMS.txt`, and detached signatures when published.
- The release tag/version must pass a strict whitelist
  (`v` optional, then digits/dots and a lowercase suffix) before it
  touches a staging path or the generated `update.cmd`; injection
  characters (quotes, `%`, `&`, spaces, slashes, …) are refused.
- If `SHA256SUMS.txt.sig` and/or `<zip>.sig` is published, it is
  verified with Ed25519 against the maintainer public key pinned in
  the binary (`PINNED_MINISIGN_PUBKEY_B64` in `src/update.rs`) —
  the sums signature before the hash inside it is trusted. Minisign
  (`ED` prehashed and legacy `Ed`, including the trusted-comment
  global signature and key-id match) and signify (`Ed`) formats are
  supported. Any signature failure refuses the update.
- With no signature asset, the update proceeds on SHA-256 only and
  the result carries an explicit `signature_warning`.
- The pinned key is currently an all-zero placeholder, so signed
  releases are refused (fail closed) until the maintainer generates
  a keypair offline (`minisign -G -p musedesk.pub -s musedesk.key`),
  pins line 2 of `musedesk.pub` in `src/update.rs`, ships a build
  containing it, and then signs releases with
  `scripts/sign-release.sh`. The secret key is never committed or
  published.
- The exe has no Authenticode code signing yet; these checks do not
  replace Windows code signing / SmartScreen reputation.

## Known MVP limitations

Unsigned exe (SmartScreen warnings); session metadata is visible to
the relay/network; per-action confirmation with no "always allow"
shortcut; clock dependence for replay protection; the hash-chained
audit log lives on the same PC (tamper-evident, not tamper-proof
against the PC account holder); the local panel is HTTP on loopback
only; approved commands run unsandboxed as the Windows user;
hand-rolled, test-vector-pinned cryptography (SHA-256/HKDF/
ChaCha20-Poly1305/X25519, plus SHA-512/BLAKE2b-512/Ed25519 verify in
the updater) without an independent audit; device keys/tokens are
DPAPI-encrypted on Windows where available.
