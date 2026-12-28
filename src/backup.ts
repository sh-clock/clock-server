import { json } from "./responses";
import { asBlob, asNum, asStr } from "./util";

/**
 * §14 backup: daily D1 snapshot of the DO's rows / maxver / config
 * (clear params + private column), keyed by UTC day, pruned past 7 daily
 * snapshots. Runs INSIDE the Store DO (single writer, no races) and is
 * triggered by the Worker's 03:00 UTC cron via /internal/backup.
 *
 * The DO -> D1 copy is opaque byte-passthrough: envelopes move verbatim,
 * nothing is decrypted or validated here.
 */

function utcDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10); // YYYY-MM-DD
}

export async function runBackup(
  db: D1Database,
  doSql: SqlStorage,
): Promise<Response> {
  const now = Date.now();
  const day = utcDay(now);
  // BACKUP_RETENTION = 7 daily snapshots: keep day >= today-6, prune older.
  const cutoff = utcDay(now - 6 * 86_400_000);

  const stmts: D1PreparedStatement[] = [
    // Idempotent re-run for the same day (tests, cron retries).
    db.prepare("DELETE FROM backup WHERE day = ?").bind(day),
    db.prepare("DELETE FROM maxver_backup WHERE day = ?").bind(day),
    db.prepare("DELETE FROM config_backup WHERE day = ?").bind(day),
    // Retention prune.
    db.prepare("DELETE FROM backup WHERE day < ?").bind(cutoff),
    db.prepare("DELETE FROM maxver_backup WHERE day < ?").bind(cutoff),
    db.prepare("DELETE FROM config_backup WHERE day < ?").bind(cutoff),
  ];

  for (const r of doSql.exec("SELECT id, ver, ep, nonce, ct FROM rows").toArray()) {
    stmts.push(
      db
        .prepare(
          "INSERT INTO backup (day, id, ver, ep, nonce, ct) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(day, asStr(r.id), asNum(r.ver), asNum(r.ep), asBlob(r.nonce), asBlob(r.ct)),
    );
  }

  for (const r of doSql.exec("SELECT id, maxver FROM maxver").toArray()) {
    stmts.push(
      db
        .prepare("INSERT INTO maxver_backup (day, id, maxver) VALUES (?, ?, ?)")
        .bind(day, asStr(r.id), asNum(r.maxver)),
    );
  }

  const cfg = doSql
    .exec(
      "SELECT kdf, kdf_params, salt, wrapped, ep, ver, auth_ui, auth_clock FROM config WHERE k = 0",
    )
    .toArray()[0];
  if (cfg !== undefined) {
    // §7 config_backup: clear params + private column, both as JSON text.
    // kdf_params is stored as JSON text in the DO and re-embedded as an
    // object here so restore tooling reads one canonical shape.
    const params: unknown = JSON.parse(asStr(cfg.kdf_params));
    const clear = {
      kdf: asStr(cfg.kdf),
      kdf_params: params,
      salt: asStr(cfg.salt),
      wrapped: asStr(cfg.wrapped),
      ep: asNum(cfg.ep),
      ver: asNum(cfg.ver),
    };
    const privateColumn = {
      auth_ui: asStr(cfg.auth_ui),
      auth_clock: asStr(cfg.auth_clock),
    };
    stmts.push(
      db
        .prepare("INSERT INTO config_backup (day, clear, private) VALUES (?, ?, ?)")
        .bind(day, JSON.stringify(clear), JSON.stringify(privateColumn)),
    );
  }

  await db.batch(stmts);
  return json(200, {});
}
