import type { D1Migration } from "@cloudflare/vitest-plugin";

/**
 * Inlined copy of migrations/0001_init.sql for applyD1Migrations() —
 * tests run inside workerd and cannot read the .sql file from disk.
 * KEEP IN SYNC with migrations/0001_init.sql.
 */
export const MIGRATIONS: D1Migration[] = [
  {
    name: "0001_init.sql",
    queries: [
      `CREATE TABLE IF NOT EXISTS backup (
        day   TEXT NOT NULL,
        id    TEXT NOT NULL,
        ver   INTEGER NOT NULL,
        ep    INTEGER NOT NULL,
        nonce BLOB NOT NULL,
        ct    BLOB NOT NULL,
        PRIMARY KEY (day, id)
      )`,
      `CREATE TABLE IF NOT EXISTS maxver_backup (
        day     TEXT NOT NULL,
        id      TEXT NOT NULL,
        maxver  INTEGER NOT NULL,
        PRIMARY KEY (day, id)
      )`,
      `CREATE TABLE IF NOT EXISTS config_backup (
        day     TEXT PRIMARY KEY,
        clear   TEXT NOT NULL,
        private TEXT NOT NULL
      )`,
    ],
  },
];
