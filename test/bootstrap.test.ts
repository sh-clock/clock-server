import { reset } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { AUTH_CLOCK, AUTH_UI, SALT, bootstrapBody, wrappedB64 } from "./fixtures";
import { call, callJson, putRow } from "./helpers";

// §8.1/§8.2 bootstrap + config shape, including the v5.1 A6 "ep" field.

describe("bootstrap (§8.1)", () => {
  it("creates config: 200 {ver:1,ep:1}; GET /config returns CLEAR fields only", async () => {
    await reset(); // guarantee no config
    const res = await callJson("PUT", "/bootstrap", "admin", bootstrapBody());
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ver: 1, ep: 1 });

    const cfg = await call("GET", "/config", { auth: "ui" });
    expect(cfg.status).toBe(200);
    const j: Record<string, unknown> = await cfg.json();
    // §8.2: exactly the clear params — the private column never leaves.
    expect(Object.keys(j).sort()).toEqual([
      "ep",
      "kdf",
      "kdf_params",
      "salt",
      "ver",
      "wrapped",
    ]);
    expect(j.kdf).toBe("argon2id");
    expect(j.kdf_params).toEqual({ m_kib: 65536, t: 3, p: 1 });
    expect(j.salt).toBe(SALT);
    expect(j.ep).toBe(1);
    expect(j.ver).toBe(1);
    expect(j.wrapped).toBe(wrappedB64(1));
  });

  it("second bootstrap -> 409 {error:'exists'}", async () => {
    const res = await callJson("PUT", "/bootstrap", "admin", bootstrapBody());
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: "exists" });
  });

  it("force re-bootstrap DESTRUCTIVELY wipes rows + maxver and resets ep/ver", async () => {
    expect((await putRow("alm:a", 1, 1)).status).toBe(200);
    expect((await putRow("alm:a", 2, 1)).status).toBe(200);

    const res = await callJson("PUT", "/bootstrap", "admin", {
      ...bootstrapBody(),
      force: true,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ver: 1, ep: 1 });

    const manifest = await call("GET", "/rows", { auth: "ui" });
    expect(await manifest.json()).toEqual({ rows: [] });

    // maxver floor is gone too: ver=1 is accepted again after the wipe.
    const re = await putRow("alm:a", 1, 1);
    expect(re.status).toBe(200);
    expect(((await re.json()) as Record<string, unknown>).ver).toBe(1);
  });

  it("force accepts an 'ep' override (v5.1 A6, restore drill)", async () => {
    const res = await callJson("PUT", "/bootstrap", "admin", {
      ...bootstrapBody(),
      force: true,
      ep: 5,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ver: 1, ep: 5 });

    const cfg = await call("GET", "/config", { auth: "clock" });
    expect(((await cfg.json()) as Record<string, unknown>).ep).toBe(5);

    // Writes must now carry ep=5; ep=1 is stale.
    expect((await putRow("alm:a", 1, 5)).status).toBe(200); // baseline
    const stale = await putRow("alm:b", 1, 1);
    expect(stale.status).toBe(400);
    expect(await stale.json()).toEqual({ error: "stale_epoch" });
    expect((await putRow("alm:b", 1, 5)).status).toBe(200);
  });

  it("non-force bootstrap MUST NOT carry 'ep' -> 400", async () => {
    const res = await callJson("PUT", "/bootstrap", "admin", {
      ...bootstrapBody(),
      ep: 2,
    });
    expect(res.status).toBe(400);
  });

  it("force with an out-of-range 'ep' -> 400", async () => {
    const res = await callJson("PUT", "/bootstrap", "admin", {
      ...bootstrapBody(),
      force: true,
      ep: 0,
    });
    expect(res.status).toBe(400);
  });

  it("rejects malformed bootstrap bodies (§8.1 shape law)", async () => {
    const cases: Record<string, unknown>[] = [
      { ...bootstrapBody(), kdf: "scrypt" },
      { ...bootstrapBody(), kdf: "argon2id", kdf_params: { m_kib: 32768, t: 3, p: 1 } },
      { ...bootstrapBody(), kdf: "argon2id", kdf_params: { m_kib: 65536, t: 2, p: 1 } },
      { ...bootstrapBody(), kdf: "argon2id", kdf_params: { m_kib: 65536, t: 3, p: 2 } },
      { ...bootstrapBody(), kdf: "pbkdf2", kdf_params: { iters: 599999 } },
      { ...bootstrapBody(), salt: "XYZ" }, // not hex32
      { ...bootstrapBody(), salt: "ab".repeat(15) }, // 30 hex chars
      { ...bootstrapBody(), wrapped: "AAAA" }, // not 60B
      { ...bootstrapBody(), wrapped: 42 },
      { ...bootstrapBody(), auth_ui: "zz".repeat(32) }, // not hex
      { ...bootstrapBody(), auth_clock: "33".repeat(31) }, // 62 hex chars
      { force: true }, // missing everything
    ];
    for (const body of cases) {
      const res = await callJson("PUT", "/bootstrap", "admin", body);
      expect(res.status).toBe(400);
      const j = (await res.json()) as { error: string };
      expect(typeof j.error).toBe("string");
    }
  });

  it("non-JSON body -> 400", async () => {
    const res = await call("PUT", "/bootstrap", {
      auth: "admin",
      body: "not json",
      headers: { "Content-Type": "application/json" },
    });
    expect(res.status).toBe(400);
  });

  it("pbkdf2 with iters >= 600000 accepted (KDF_LEGACY read-compat)", async () => {
    const res = await callJson("PUT", "/bootstrap", "admin", {
      ...bootstrapBody(),
      force: true,
      kdf: "pbkdf2",
      kdf_params: { iters: 600000 },
    });
    expect(res.status).toBe(200);
    const cfg = await call("GET", "/config", { auth: "ui" });
    const j = (await cfg.json()) as Record<string, unknown>;
    expect(j.kdf).toBe("pbkdf2");
    // tokens from the body are live
    expect((await call("GET", "/version", { auth: "ui" })).status).toBe(200);
    expect((await call("GET", "/version", { auth: "clock" })).status).toBe(200);
  });

  it("GET /version -> {proto:'5.1'} for both bearer classes (§17)", async () => {
    for (const auth of ["ui", "clock"] as const) {
      const res = await call("GET", "/version", { auth });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ proto: "5.1" });
    }
  });

  it("tokens from the bootstrap body are the live bearers", async () => {
    // helpers bootstrapped with AUTH_UI/AUTH_CLOCK fixtures; both work.
    expect((await call("GET", "/config", { auth: "ui" })).status).toBe(200);
    expect((await call("GET", "/config", { auth: "clock" })).status).toBe(200);
    expect(AUTH_UI).not.toBe(AUTH_CLOCK);
  });
});
