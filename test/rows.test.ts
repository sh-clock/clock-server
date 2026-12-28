import { describe, expect, it } from "vitest";
import { ctB64, nonceB64 } from "./fixtures";
import { call, callJson, putRow } from "./helpers";

// §9 row sync: the full arbitration matrix. Trusted server-side merge logic
// is exactly "compare ver, compare ep" — nothing else, ever.

function env(ver: number, ep: number): Record<string, unknown> {
  return { ver, ep, nonce: nonceB64(2), ct: ctB64(64, 3) };
}

describe("PUT /rows/{id} arbitration (§9)", () => {
  it("accepts ver > maxver, echoes the stored envelope, serves it back", async () => {
    const res = await callJson("PUT", "/rows/alm:a1", "ui", env(1, 1));
    expect(res.status).toBe(200);
    const j = (await res.json()) as Record<string, unknown>;
    expect(j.id).toBe("alm:a1");
    expect(j.ver).toBe(1);
    expect(j.ep).toBe(1);
    expect(j.nonce).toBe(nonceB64(2));
    expect(j.ct).toBe(ctB64(64, 3));
    expect(Object.keys(j).sort()).toEqual(["ct", "ep", "id", "nonce", "ver"]);

    const got = await call("GET", "/rows/alm:a1", { auth: "clock" });
    expect(got.status).toBe(200);
    expect(await got.json()).toEqual(j);

    const manifest = await call("GET", "/rows", { auth: "ui" });
    expect(await manifest.json()).toEqual({ rows: [{ id: "alm:a1", ver: 1, ep: 1 }] });
  });

  it("accepts monotone ver bumps", async () => {
    expect((await putRow("alm:a", 1, 1)).status).toBe(200);
    const res = await putRow("alm:a", 2, 1);
    expect(res.status).toBe(200);
    expect(((await res.json()) as Record<string, unknown>).ver).toBe(2);
  });

  it("rebase live: ver <= maxver with row live -> 200 + CURRENT envelope", async () => {
    await putRow("alm:a", 1, 1);
    await putRow("alm:a", 2, 1);
    const res = await putRow("alm:a", 1, 1); // stale ver, row live
    expect(res.status).toBe(200);
    const j = (await res.json()) as Record<string, unknown>;
    expect(j.ver).toBe(2); // the CURRENT envelope, not the stale one
    expect(j.deleted).toBeUndefined();
  });

  it("rebase deleted: ver <= maxver with row absent -> {id, ver:maxver, deleted:true}", async () => {
    await putRow("alm:a", 1, 1);
    await putRow("alm:a", 2, 1);
    const del = await call("DELETE", "/rows/alm:a?ver=2", { auth: "ui" });
    expect(del.status).toBe(200);

    const res = await putRow("alm:a", 1, 1); // stale ver, row gone
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ id: "alm:a", ver: 2, deleted: true });

    const res2 = await putRow("alm:a", 2, 1); // == maxver, still a rebase
    expect(await res2.json()).toEqual({ id: "alm:a", ver: 2, deleted: true });
  });

  it("maxver floor SURVIVES delete: recreate needs ver > old maxver", async () => {
    await putRow("todo:t", 5, 1);
    expect((await call("DELETE", "/rows/todo:t?ver=5", { auth: "ui" })).status).toBe(200);

    // ver 1..5 are all rebases now — the floor survived the delete.
    for (const v of [1, 3, 5]) {
      const res = await putRow("todo:t", v, 1);
      expect(await res.json()).toEqual({ id: "todo:t", ver: 5, deleted: true });
    }
    // ver 6 wins and recreates the row.
    const res = await putRow("todo:t", 6, 1);
    expect(res.status).toBe(200);
    expect(((await res.json()) as Record<string, unknown>).ver).toBe(6);
    const manifest = await call("GET", "/rows", { auth: "ui" });
    expect(await manifest.json()).toEqual({ rows: [{ id: "todo:t", ver: 6, ep: 1 }] });
  });

  it("ep != config ep -> 400 {error:'stale_epoch'} (checked before ver)", async () => {
    await putRow("alm:a", 5, 1);
    // even a would-be-accepted ver is rejected on stale epoch:
    const res = await putRow("alm:a", 99, 2);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "stale_epoch" });
    // and a low-ver stale-ep PUT is also 400 (not a rebase):
    const res2 = await putRow("alm:a", 1, 7);
    expect(await res2.json()).toEqual({ error: "stale_epoch" });
  });

  it("ct cap: 65537 bytes -> 400; exactly 65536 -> 200", async () => {
    const over = await callJson("PUT", "/rows/cal:20260101", "ui", {
      ver: 1,
      ep: 1,
      nonce: nonceB64(2),
      ct: ctB64(65537, 3),
    });
    expect(over.status).toBe(400);

    const at = await callJson("PUT", "/rows/cal:20260101", "ui", {
      ver: 2,
      ep: 1,
      nonce: nonceB64(2),
      ct: ctB64(65536, 3),
    });
    expect(at.status).toBe(200);
    const j = (await at.json()) as Record<string, unknown>;
    expect(atob(j.ct as string).length).toBe(65536); // stored verbatim
  });

  it("id charset law: 1..64 chars of [a-z0-9:-]", async () => {
    const bad = ["BAD", "alm_underscore", "alm%20space", "a".repeat(65)];
    for (const id of bad) {
      const res = await callJson("PUT", `/rows/${id}`, "ui", env(1, 1));
      expect(res.status).toBe(400);
      expect((await res.json()) as { error: string }).toEqual({ error: "bad_id" });
    }
    // "/rows/" (empty id) is not a row route at all -> silent 404
    const empty = await callJson("PUT", "/rows/", "ui", env(1, 1));
    expect(empty.status).toBe(404);
    expect(await empty.text()).toBe("");
    const good = ["a", "alm:uuid-1", "cal:20260101", "todo:x".padEnd(64, "9"), "z:-:9"];
    for (const id of good) {
      const res = await callJson("PUT", `/rows/${id}`, "ui", env(1, 1));
      expect(res.status).toBe(200);
    }
    // GET with a bad id is malformed, not not_found:
    expect((await call("GET", "/rows/BAD", { auth: "ui" })).status).toBe(400);
  });

  it("malformed bodies -> 400", async () => {
    const cases: Record<string, unknown>[] = [
      { ep: 1, nonce: nonceB64(2), ct: ctB64(16, 3) }, // no ver
      { ver: 0, ep: 1, nonce: nonceB64(2), ct: ctB64(16, 3) }, // ver < 1
      { ver: 1.5, ep: 1, nonce: nonceB64(2), ct: ctB64(16, 3) },
      { ver: "1", ep: 1, nonce: nonceB64(2), ct: ctB64(16, 3) },
      { ver: 1, ep: 0, nonce: nonceB64(2), ct: ctB64(16, 3) }, // ep < 1
      { ver: 1, nonce: nonceB64(2), ct: ctB64(16, 3) }, // no ep
      { ver: 1, ep: 1, nonce: "AAAA", ct: ctB64(16, 3) }, // nonce != 12B
      { ver: 1, ep: 1, nonce: nonceB64(2), ct: 42 }, // ct not a string
      { ver: 1, ep: 1, nonce: nonceB64(2), ct: "!!not-b64!!" },
    ];
    for (const body of cases) {
      const res = await callJson("PUT", "/rows/alm:a", "ui", body);
      expect(res.status).toBe(400);
      expect(typeof ((await res.json()) as { error: string }).error).toBe("string");
    }
    const notJson = await call("PUT", "/rows/alm:a", {
      auth: "ui",
      body: "{oops",
      headers: { "Content-Type": "application/json" },
    });
    expect(notJson.status).toBe(400);
  });

  it("unknown JSON fields are ignored (§5 forward compatibility)", async () => {
    const res = await callJson("PUT", "/rows/alm:a", "ui", {
      ...env(1, 1),
      extra: "ignored",
    });
    expect(res.status).toBe(200);
  });
});

describe("GET /rows and /rows/{id} (§9)", () => {
  it("manifest is clear metadata only, sorted, config never included", async () => {
    await putRow("todo:z", 2, 1);
    await putRow("alm:a", 1, 1);
    const res = await call("GET", "/rows", { auth: "clock" });
    expect(await res.json()).toEqual({
      rows: [
        { id: "alm:a", ver: 1, ep: 1 },
        { id: "todo:z", ver: 2, ep: 1 },
      ],
    });
  });

  it("missing id -> 404 {error:'not_found'} (a 404 WITH a body)", async () => {
    const res = await call("GET", "/rows/alm:nope", { auth: "ui" });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found" });
  });

  it("both classes may read", async () => {
    await putRow("alm:a", 1, 1);
    expect((await call("GET", "/rows", { auth: "ui" })).status).toBe(200);
    expect((await call("GET", "/rows", { auth: "clock" })).status).toBe(200);
    expect((await call("GET", "/rows/alm:a", { auth: "clock" })).status).toBe(200);
  });
});

describe("DELETE /rows/{id}?ver=N (§9)", () => {
  it("absent id -> 200 {} (idempotent)", async () => {
    const res = await call("DELETE", "/rows/alm:ghost?ver=3", { auth: "ui" });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({});
  });

  it("ver match -> delete; row disappears from the manifest; maxver stays", async () => {
    await putRow("alm:a", 4, 1);
    const res = await call("DELETE", "/rows/alm:a?ver=4", { auth: "ui" });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({});
    expect(await (await call("GET", "/rows", { auth: "ui" })).json()).toEqual({
      rows: [],
    });
    expect((await call("GET", "/rows/alm:a", { auth: "ui" })).status).toBe(404);
    // floor proof: ver 4 is a deleted-rebase, not an accept
    expect(await (await putRow("alm:a", 4, 1)).json()).toEqual({
      id: "alm:a",
      ver: 4,
      deleted: true,
    });
  });

  it("ver mismatch -> 200 + current envelope (rebase)", async () => {
    await putRow("alm:a", 2, 1);
    const res = await call("DELETE", "/rows/alm:a?ver=1", { auth: "ui" });
    expect(res.status).toBe(200);
    const j = (await res.json()) as Record<string, unknown>;
    expect(j.ver).toBe(2);
    expect(j.deleted).toBeUndefined();
    // row still live:
    expect((await call("GET", "/rows/alm:a", { auth: "ui" })).status).toBe(200);
  });

  it("ver parameter is required", async () => {
    await putRow("alm:a", 1, 1);
    const res = await call("DELETE", "/rows/alm:a", { auth: "ui" });
    expect(res.status).toBe(400);
    expect((await call("DELETE", "/rows/alm:a?ver=abc", { auth: "ui" })).status).toBe(400);
    expect((await call("DELETE", "/rows/alm:a?ver=0", { auth: "ui" })).status).toBe(400);
    // row untouched:
    expect((await call("GET", "/rows/alm:a", { auth: "ui" })).status).toBe(200);
  });
});
