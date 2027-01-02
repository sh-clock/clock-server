import { env } from "cloudflare:workers";
import {
  createExecutionContext,
  createScheduledController,
  waitOnExecutionContext,
} from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import worker from "../src/index";
import { AUTH_CLOCK, AUTH_UI, SALT, wrappedB64 } from "./fixtures";
import { applyMigrations, bootstrap, call, expectSilent404, putRow } from "./helpers";

// §14: the 03:00 UTC cron snapshots rows / maxver / config into D1 and
// prunes past the 7-day retention. The cron carries NO secret — the DO's
// /internal/backup is reachable only through the STORE stub binding.

function day(offsetDays: number): string {
  return new Date(Date.now() - offsetDays * 86_400_000)
    .toISOString()
    .slice(0, 10);
}

async function runCron(): Promise<void> {
  const controller = createScheduledController({ cron: "0 3 * * *" });
  const ctx = createExecutionContext();
  const scheduled = worker.scheduled;
  if (scheduled === undefined) throw new Error("no scheduled handler");
  await scheduled(controller, env, ctx);
  await waitOnExecutionContext(ctx);
}

async function d1All(
  query: string,
  ...params: (string | number | ArrayBuffer)[]
): Promise<Record<string, unknown>[]> {
  const res = await env.DB.prepare(query)
    .bind(...params)
    .all();
  return res.results ?? [];
}

async function d1Count(table: string): Promise<number> {
  const res = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM ${table}`,
  ).first();
  const n = res?.n;
  return typeof n === "number" ? n : 0;
}

/** BLOB length, tolerant of how D1 surfaces blobs (ArrayBuffer locally via
 *  the binding, plain number arrays through the simulated query path). */
function blobLength(v: unknown): number {
  if (v instanceof ArrayBuffer) return v.byteLength;
  if (Array.isArray(v)) return v.length;
  if (ArrayBuffer.isView(v)) return v.byteLength;
  return -1;
}

beforeEach(async () => {
  await applyMigrations();
  await bootstrap();
});

describe("daily backup (§14)", () => {
  it("scheduled() snapshots rows, maxver, and config into D1 for today", async () => {
    // Live row, deleted row (its maxver floor must survive into the
    // snapshot), and a second live row.
    expect((await putRow("alm:a", 1, 1)).status).toBe(200);
    expect((await putRow("alm:a", 2, 1)).status).toBe(200);
    expect((await call("DELETE", "/rows/alm:a?ver=2", { auth: "ui" })).status).toBe(200);
    expect((await putRow("todo:b", 1, 1)).status).toBe(200);

    await runCron();

    const today = day(0);

    // rows: only the LIVE row is in `rows` (alm:a was deleted).
    const rows = await d1All(
      "SELECT id, ver, ep, nonce, ct FROM backup WHERE day = ? ORDER BY id",
      today,
    );
    expect(rows.length).toBe(1);
    expect(rows[0]?.id).toBe("todo:b");
    expect(rows[0]?.ver).toBe(1);
    expect(rows[0]?.ep).toBe(1);
    expect(blobLength(rows[0]?.nonce)).toBe(12);
    expect(blobLength(rows[0]?.ct)).toBe(64);

    // maxver: the floor for the DELETED row is snapshotted too.
    const mv = await d1All(
      "SELECT id, maxver FROM maxver_backup WHERE day = ? ORDER BY id",
      today,
    );
    expect(mv).toEqual([
      { id: "alm:a", maxver: 2 },
      { id: "todo:b", maxver: 1 },
    ]);

    // config: clear params + private column, JSON per §7.
    const cfg = await d1All("SELECT clear, private FROM config_backup WHERE day = ?", today);
    expect(cfg.length).toBe(1);
    const clear = JSON.parse(cfg[0]?.clear as string) as Record<string, unknown>;
    const privateCol = JSON.parse(cfg[0]?.private as string) as Record<string, unknown>;
    expect(clear.kdf).toBe("argon2id");
    expect(clear.salt).toBe(SALT);
    expect(clear.wrapped).toBe(wrappedB64(1));
    expect(clear.ep).toBe(1);
    expect(clear.ver).toBe(1);
    expect(privateCol.auth_ui).toBe(AUTH_UI);
    expect(privateCol.auth_clock).toBe(AUTH_CLOCK);
  });

  it("is idempotent per day and prunes snapshots older than 7 days", async () => {
    // Seed stale snapshots directly in D1: 8 days old (must be pruned) and
    // 6 days old (must be kept — inside the 7-day window).
    const old = day(8);
    const edge = day(6);
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO backup (day, id, ver, ep, nonce, ct) VALUES (?, 'alm:ancient', 1, 1, ?, ?)",
      ).bind(old, new ArrayBuffer(12), new ArrayBuffer(16)),
      env.DB.prepare(
        "INSERT INTO maxver_backup (day, id, maxver) VALUES (?, 'alm:ancient', 1)",
      ).bind(old),
      env.DB.prepare(
        "INSERT INTO config_backup (day, clear, private) VALUES (?, '{}', '{}')",
      ).bind(old),
      env.DB.prepare(
        "INSERT INTO backup (day, id, ver, ep, nonce, ct) VALUES (?, 'alm:edge', 1, 1, ?, ?)",
      ).bind(edge, new ArrayBuffer(12), new ArrayBuffer(16)),
    ]);

    expect((await putRow("todo:t", 1, 1)).status).toBe(200);
    await runCron();
    await runCron(); // twice: a same-day snapshot must not duplicate

    const today = day(0);
    expect(await d1Count("backup")).toBe(2); // today(todo:t) + edge(alm:edge)
    expect(await d1Count("maxver_backup")).toBe(1); // today(todo:t); old pruned
    expect(await d1Count("config_backup")).toBe(1); // today; old pruned

    const todayIds = await d1All("SELECT id FROM backup WHERE day = ?", today);
    expect(todayIds).toEqual([{ id: "todo:t" }]);

    const pruned = await d1All(
      "SELECT id FROM backup WHERE day = ?",
      old,
    );
    expect(pruned).toEqual([]);
    const keptEdge = await d1All("SELECT id FROM backup WHERE day = ?", edge);
    expect(keptEdge).toEqual([{ id: "alm:edge" }]);
  });
});

describe("backup surface hygiene", () => {
  it("/internal/backup is refused at the Worker front door", async () => {
    await expectSilent404(await call("GET", "/internal/backup", { auth: "ui" }));
    await expectSilent404(
      await call("GET", "/internal/backup", { bearer: "ff".repeat(32) }),
    );
  });

  it("paginates: 105 rows (past the 100-row page boundary) all land in D1", async () => {
    // 105 PUTs sit inside the §16 120/min write budget.
    for (let i = 0; i < 105; i++) {
      expect((await putRow(`alm:pg${String(i).padStart(3, "0")}`, 1, 1)).status).toBe(200);
    }
    await runCron();
    const nRows = await d1All("SELECT id FROM backup WHERE day = ?", day(0));
    const nMv = await d1All("SELECT id FROM maxver_backup WHERE day = ?", day(0));
    expect(nRows.length).toBe(105);
    expect(nMv.length).toBe(105);
    // cursor pagination must not drop or duplicate across the boundary
    const ids = (
      await d1All("SELECT id FROM backup WHERE day = ? ORDER BY id", day(0))
    ).map((r) => r.id);
    expect(ids.length).toBe(105);
    expect(new Set(ids).size).toBe(105);
    expect(ids[0]).toBe("alm:pg000");
    expect(ids[104]).toBe("alm:pg104");
  });
});
