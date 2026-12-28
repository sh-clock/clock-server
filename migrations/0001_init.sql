-- D1 backup schema (protocol v5.1 §7/§14). Apply at deploy with:
--   npx wrangler d1 migrations apply clock-backup --remote
-- The Worker writes one day-keyed snapshot per 03:00 UTC cron run and
-- prunes snapshots older than the 7-day retention window.

CREATE TABLE IF NOT EXISTS backup (
  day   TEXT NOT NULL,
  id    TEXT NOT NULL,
  ver   INTEGER NOT NULL,
  ep    INTEGER NOT NULL,
  nonce BLOB NOT NULL,
  ct    BLOB NOT NULL,
  PRIMARY KEY (day, id)
);

CREATE TABLE IF NOT EXISTS maxver_backup (
  day     TEXT NOT NULL,
  id      TEXT NOT NULL,
  maxver  INTEGER NOT NULL,
  PRIMARY KEY (day, id)
);

CREATE TABLE IF NOT EXISTS config_backup (
  day     TEXT PRIMARY KEY,
  clear   TEXT NOT NULL,  -- JSON: kdf, kdf_params, salt, wrapped, ep, ver
  private TEXT NOT NULL   -- JSON: auth_ui, auth_clock
);
