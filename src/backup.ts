import { json } from "./responses";
import { asBlob, asNum, asStr } from "./util";

/**
 * §14 backup: daily D1 snapshot of the DO's rows / maxver / config
 * (clear params + private column), keyed by UTC day, pruned past 7 daily
 * snapshots. Runs INSIDE the Store DO (single writer, no races) and is
 * triggered by the Worker's 03:00 UTC cron via /internal/backup.
 *
 * The DO -> D1 copy is opaque byte-passthrough: envelopes move verbatim,
 * nothing is decrypted or validated here. Rows/maxver are copied in
 * id-cursor pages of 100 so memory stays bounded regardless of row count
 * (one materialize-everything batch would OOM the DO's 128 MB at
 * ~1.5-2k max-size rows); each page is its own atomic D1 batch, so a
 * mid-backup failure leaves a partial day that the next run rebuilds.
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

  // Idempotent re-run for the same day (tests, cron retries) + retention
  // prune — first, so a later failure never resurrects stale rows.
  await db.batch([
    db.prepare("DELETE FROM backup WHERE day = ?").bind(day),
    db.prepare("DELETE FROM maxver_backup WHERE day = ?").bind(day),
    db.prepare("DELETE FROM config_backup WHERE day = ?").bind(day),
    db.prepare("DELETE FROM backup WHERE day < ?").bind(cutoff),
    db.prepare("DELETE FROM maxver_backup WHERE day < ?").bind(cutoff),
    db.prepare("DELETE FROM config_backup WHERE day < ?").bind(cutoff),
  ]);

  let rowsCopied = 0;
  let cursor = "";
  for (;;) {
    const page = doSql
      .exec(
        "SELECT id, ver, ep, nonce, ct FROM rows WHERE id > ? ORDER BY id LIMIT 100",
        cursor,
      )
      .toArray();
    if (page.length === 0) break;
    await db.batch(
      page.map((r) =>
        db
          .prepare(
            "INSERT INTO backup (day, id, ver, ep, nonce, ct) VALUES (?, ?, ?, ?, ?, ?)",
          )
          .bind(day, asStr(r.id), asNum(r.ver), asNum(r.ep), asBlob(r.nonce), asBlob(r.ct)),
      ),
    );
    rowsCopied += page.length;
    const last = page[page.length - 1];
    if (last === undefined) break;
    cursor = asStr(last.id);
  }

  let maxverCopied = 0;
  cursor = "";
  for (;;) {
    const page = doSql
      .exec("SELECT id, maxver FROM maxver WHERE id > ? ORDER BY id LIMIT 100", cursor)
      .toArray();
    if (page.length === 0) break;
    await db.batch(
      page.map((r) =>
        db
          .prepare("INSERT INTO maxver_backup (day, id, maxver) VALUES (?, ?, ?)")
          .bind(day, asStr(r.id), asNum(r.maxver)),
      ),
    );
    maxverCopied += page.length;
    const last = page[page.length - 1];
    if (last === undefined) break;
    cursor = asStr(last.id);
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
    await db.batch([
      db
        .prepare("INSERT INTO config_backup (day, clear, private) VALUES (?, ?, ?)")
        .bind(day, JSON.stringify(clear), JSON.stringify(privateColumn)),
    ]);
  }

  return json(200, { ok: true, rows: rowsCopied, maxver: maxverCopied });
}
