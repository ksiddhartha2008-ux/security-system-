-- Phase 1.4: password reset and account recovery (SF-AUTH-03)
-- Only the SHA-256 hash of a reset token is stored. A token is single use and
-- expires after 30 minutes; the service revokes any earlier active token when a
-- new one is issued, so an account never accumulates usable links.

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id            TEXT PRIMARY KEY,
  user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash    TEXT NOT NULL UNIQUE,
  expires_at    TEXT NOT NULL,
  consumed_at   TEXT,
  requested_ip  TEXT,
  requested_ua  TEXT,
  created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_password_reset_user
  ON password_reset_tokens(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_password_reset_expiry
  ON password_reset_tokens(expires_at);
