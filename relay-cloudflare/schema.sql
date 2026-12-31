-- Muse Desk relay accounts schema (Cloudflare D1, SQLite dialect).
--
-- Apply after creating the database (see wrangler.toml):
--   wrangler d1 execute muse-desk-relay --local  --file=schema.sql
--   wrangler d1 execute muse-desk-relay --remote --file=schema.sql
-- All timestamps are unix seconds. Emails are stored lowercased and are
-- identifiers only (no verification mail). API key secrets are never
-- stored: secret_hash is sha256hex(secret).

CREATE TABLE IF NOT EXISTS users (
  id                 TEXT PRIMARY KEY,          -- 32 hex
  email              TEXT NOT NULL UNIQUE,      -- lowercased
  password_hash      TEXT NOT NULL,             -- pbkdf2-sha256$iter$salt$hash
  created_at         INTEGER NOT NULL,
  login_attempts     INTEGER NOT NULL DEFAULT 0,
  login_locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS api_keys (
  id           TEXT PRIMARY KEY,               -- 32 hex; same id as in /k/<id>/ URL
  user_id      TEXT NOT NULL REFERENCES users(id),
  name         TEXT NOT NULL,                  -- display name, max 60 chars
  secret_hash  TEXT NOT NULL,                  -- sha256hex(secret)
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL DEFAULT 0,
  revoked_at   INTEGER                         -- NULL = active
);

CREATE INDEX IF NOT EXISTS api_keys_user ON api_keys(user_id, created_at);
