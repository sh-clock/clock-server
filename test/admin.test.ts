import { reset } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { AUTH_CLOCK, AUTH_UI, wrappedB64 } from "./fixtures";
import { call, callJson, putRow } from "./helpers";

// §8.3 rewrap (Type A), §8.4 tokens, §8.7 rekey (Type B commit, v5.1 A2).

async function getConfig(auth: "ui" | "clock" | "admin"): Promise<Record<string, unknown>> {
  const res = await call("GET", "/config", { auth });
  expect(res.status).toBe(200);
  return (await res.json()) as Record<string, unknown>;
}

describe("PUT /bootstrap/rewrap (§8.3)", () => {
  it("atomically replaces wrapped (+salt), bumps ver, touches nothing else", async () => {
    expect((await putRow("alm:a", 1, 1)).status).toBe(200);
    const before = await getConfig("ui");

    const NEWWRAPPED = wrappedB64(7);
    const NEWSALT = "cd".repeat(16);
    const res = await callJson("PUT", "/bootstrap/rewrap", "admin", {
      wrapped: NEWWRAPPED,
      salt: NEWSALT,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({});

    const after = await getConfig("ui");
    expect(after.wrapped).toBe(NEWWRAPPED);
    expect(after.salt).toBe(NEWSALT);
    expect(after.ver).toBe((before.ver as number) + 1); // bumped
    expect(after.ep).toBe(before.ep); // untouched
    expect(after.kdf).toBe("argon2id"); // untouched

    // rows untouched; both bearers still valid
    const row = await call("GET", "/rows/alm:a", { auth: "clock" });
    expect(row.status).toBe(200);
    expect((await call("GET", "/version", { auth: "ui" })).status).toBe(200);
  });

  it("replaces kdf + kdf_params when present", async () => {
    const res = await callJson("PUT", "/bootstrap/rewrap", "admin", {
      wrapped: wrappedB64(7),
      kdf: "pbkdf2",
      kdf_params: { iters: 600000 },
    });
    expect(res.status).toBe(200);
    const cfg = await getConfig("ui");
    expect(cfg.kdf).toBe("pbkdf2");
    expect(cfg.kdf_params).toEqual({ iters: 600000 });
  });

  it("rejects bad bodies", async () => {
    const cases: Record<string, unknown>[] = [
      {}, // wrapped required
      { wrapped: "AAAA" }, // not 60B
      { wrapped: wrappedB64(7), salt: "xx" }, // not hex32
      { wrapped: wrappedB64(7), kdf: "scrypt" },
      { wrapped: wrappedB64(7), kdf: "argon2id", kdf_params: { m_kib: 1, t: 1, p: 1 } },
      { wrapped: wrappedB64(7), kdf: "pbkdf2", kdf_params: { iters: 1 } },
    ];
    for (const body of cases) {
      expect((await callJson("PUT", "/bootstrap/rewrap", "admin", body)).status).toBe(400);
    }
  });

  it("before bootstrap -> 404 {error:'not_found'}", async () => {
    await reset();
    const res = await callJson("PUT", "/bootstrap/rewrap", "admin", {
      wrapped: wrappedB64(7),
    });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found" });
  });
});

describe("PUT /bootstrap/tokens (§8.4)", () => {
  it("rotates AUTH_UI non-destructively", async () => {
    const NEWUI = "44".repeat(32);
    const res = await callJson("PUT", "/bootstrap/tokens", "admin", { auth_ui: NEWUI });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({});

    // old token is gone (silent 404), new one works, clock untouched
    const oldRes = await call("GET", "/config", { auth: "ui" });
    expect(oldRes.status).toBe(404);
    expect((await call("GET", "/config", { bearer: NEWUI })).status).toBe(200);
    expect((await call("GET", "/config", { auth: "clock" })).status).toBe(200);

    // ADMIN_SECRET is NOT a bearer for /config — it must silent-404 there.
    expect((await call("GET", "/config", { auth: "admin" })).status).toBe(404);

    const cfgRes = await call("GET", "/config", { bearer: NEWUI });
    const cfg = (await cfgRes.json()) as Record<string, unknown>;
    expect(cfg.ver).toBe(2); // bumped once
  });

  it("rotates AUTH_CLOCK", async () => {
    const NEWCLOCK = "55".repeat(32);
    expect(
      (await callJson("PUT", "/bootstrap/tokens", "admin", { auth_clock: NEWCLOCK })).status,
    ).toBe(200);
    expect((await call("GET", "/config", { auth: "clock" })).status).toBe(404);
    expect((await call("GET", "/config", { bearer: NEWCLOCK })).status).toBe(200);
    expect((await call("GET", "/config", { auth: "ui" })).status).toBe(200);
  });

  it("no fields -> 400; bad hex -> 400", async () => {
    expect((await callJson("PUT", "/bootstrap/tokens", "admin", {})).status).toBe(400);
    expect(
      (await callJson("PUT", "/bootstrap/tokens", "admin", { auth_ui: "nothex" })).status,
    ).toBe(400);
    expect(
      (await callJson("PUT", "/bootstrap/tokens", "admin", { auth_clock: 7 })).status,
    ).toBe(400);
  });

  it("before bootstrap -> 404 {error:'not_found'}", async () => {
    await reset();
    const res = await callJson("PUT", "/bootstrap/tokens", "admin", { auth_ui: AUTH_UI });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found" });
  });
});

describe("PUT /bootstrap/rekey (§8.7, v5.1 A2)", () => {
  it("atomic ep+1 + wrapped + optional tokens; rows and maxver untouched", async () => {
    expect((await putRow("alm:a", 1, 1)).status).toBe(200);
    expect((await putRow("alm:a", 2, 1)).status).toBe(200);

    const NEWWRAPPED = wrappedB64(9);
    const NEWCLOCK = "66".repeat(32);
    const res = await callJson("PUT", "/bootstrap/rekey", "admin", {
      wrapped: NEWWRAPPED,
      auth_clock: NEWCLOCK,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ep: 2 });

    const cfg = await getConfig("ui");
    expect(cfg.ep).toBe(2);
    expect(cfg.wrapped).toBe(NEWWRAPPED);
    expect(cfg.ver).toBe(2); // bumped exactly once

    // auth_clock rotated; auth_ui NOT (absent from the body)
    expect((await call("GET", "/config", { auth: "ui" })).status).toBe(200);
    expect((await call("GET", "/config", { auth: "clock" })).status).toBe(404);
    expect((await call("GET", "/config", { bearer: NEWCLOCK })).status).toBe(200);

    // rows + maxver untouched: the old envelope is still served verbatim
    const row = await call("GET", "/rows/alm:a", { auth: "ui" });
    const rj = (await row.json()) as Record<string, unknown>;
    expect(rj.ver).toBe(2);
    expect(rj.ep).toBe(1); // still the OLD epoch — readers keep caches (§9a R3)

    // §15 Type B order now works: ep=1 PUTs are stale, ep=2 PUTs pass.
    const stale = await putRow("alm:a", 3, 1);
    expect(stale.status).toBe(400);
    expect(await stale.json()).toEqual({ error: "stale_epoch" });
    const re = await putRow("alm:a", 3, 2);
    expect(re.status).toBe(200);
    expect(((await re.json()) as Record<string, unknown>).ep).toBe(2);

    // maxver floor survived: ver<=3 rebases
    const old = await putRow("alm:a", 1, 2);
    expect(((await old.json()) as Record<string, unknown>).ver).toBe(3);
  });

  it("rejects bad bodies", async () => {
    const cases: Record<string, unknown>[] = [
      {}, // wrapped required
      { wrapped: "AAAA" },
      { wrapped: wrappedB64(9), auth_ui: "nope" },
      { wrapped: wrappedB64(9), auth_clock: "nope" },
    ];
    for (const body of cases) {
      expect((await callJson("PUT", "/bootstrap/rekey", "admin", body)).status).toBe(400);
    }
  });

  it("before bootstrap -> 404 {error:'not_found'}", async () => {
    await reset();
    const res = await callJson("PUT", "/bootstrap/rekey", "admin", {
      wrapped: wrappedB64(9),
    });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found" });
  });
});

describe("admin surface hygiene", () => {
  it("GET/POST on admin paths are unknown routes (PUT-only surface)", async () => {
    expect((await call("GET", "/bootstrap", { auth: "admin" })).status).toBe(404);
    expect((await call("GET", "/bootstrap", { auth: "ui" })).status).toBe(404);
    expect(
      (await call("POST", "/bootstrap/rekey", { auth: "admin", body: "{}" })).status,
    ).toBe(404);
    expect((await call("PUT", "/bootstrap/nope", { auth: "admin", body: "{}" })).status).toBe(
      404,
    );
  });

  it("rewrap/tokens/rekey do not touch rows or maxver", async () => {
    expect((await putRow("todo:t1", 4, 1)).status).toBe(200);
    await callJson("PUT", "/bootstrap/rewrap", "admin", { wrapped: wrappedB64(7) });
    await callJson("PUT", "/bootstrap/tokens", "admin", { auth_clock: "77".repeat(32) });
    const manifest = await call("GET", "/rows", { auth: "ui" });
    expect(await manifest.json()).toEqual({
      rows: [{ id: "todo:t1", ver: 4, ep: 1 }],
    });
  });
});
