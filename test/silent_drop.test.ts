import { reset } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { AUTH_UI, TEST_ADMIN_SECRET, bootstrapBody } from "./fixtures";
import { bootstrap, call, callJson, expectSilent404, putRow } from "./helpers";

// §4 / L3: any request failing a bearer gate -> EMPTY 404. No error
// differentiation, no existence oracle, no enumeration. These tests pin
// the exact silent-drop bytes.

describe("silent drop (L3)", () => {
  it("no token -> empty 404, no WWW-Authenticate, no cache headers", async () => {
    const res = await call("GET", "/config");
    await expectSilent404(res);
  });

  it("malformed Authorization header -> empty 404", async () => {
    const res = await call("GET", "/config", {
      headers: { Authorization: "Basic zzz" },
    });
    await expectSilent404(res);
  });

  it("unknown token -> empty 404", async () => {
    const res = await call("GET", "/config", { bearer: "ff".repeat(32) });
    await expectSilent404(res);
  });

  it("before bootstrap, every request is a silent 404 (no token can match)", async () => {
    await reset(); // guarantee pristine state
    await expectSilent404(await call("GET", "/config", { auth: "ui" }));
    await expectSilent404(await call("GET", "/version", { auth: "clock" }));
    const put = await callJson("PUT", "/rows/alm:x", "ui", { ver: 1, ep: 1 });
    await expectSilent404(put);
  });

  it("unknown route with a VALID token -> empty 404 (no body)", async () => {
    const res = await call("GET", "/nope", { auth: "ui" });
    await expectSilent404(res);
  });

  it("admin routes with the wrong secret -> empty 404", async () => {
    await expectSilent404(
      await callJson("PUT", "/bootstrap", "ui", bootstrapBody()),
    );
    await expectSilent404(
      await callJson("PUT", "/bootstrap/tokens", "ui", { auth_ui: AUTH_UI }),
    );
  });

  it("admin routes with a well-formed but wrong hex64 secret -> empty 404", async () => {
    await expectSilent404(
      await callJson("PUT", "/bootstrap", undefined, {
        ...bootstrapBody(),
        force: true,
      }),
    );
    const res = await call("PUT", "/bootstrap", {
      bearer: "99".repeat(32),
      body: JSON.stringify(bootstrapBody()),
    });
    await expectSilent404(res);
  });

  it("admin routes with no auth -> empty 404", async () => {
    await expectSilent404(
      await call("PUT", "/bootstrap", { body: JSON.stringify(bootstrapBody()) }),
    );
    await expectSilent404(await call("PUT", "/bootstrap/rekey", { body: "{}" }));
  });

  it("ADMIN_SECRET is not a bearer for non-admin routes", async () => {
    // The admin secret must not grant AUTH_UI/AUTH_CLOCK capabilities.
    const res = await call("GET", "/config", { bearer: TEST_ADMIN_SECRET });
    await expectSilent404(res);
  });

  it("clock-class PUT/DELETE -> 403 with empty body (§9)", async () => {
    const put = await callJson("PUT", "/rows/alm:x", "clock", {
      ver: 1,
      ep: 1,
      nonce: "AAAAAAAAAAAAAAAA",
      ct: "AAAA",
    });
    expect(put.status).toBe(403);
    expect(put.headers.get("Content-Length")).toBe("0");
    expect(await put.text()).toBe("");

    const del = await call("DELETE", "/rows/alm:x?ver=1", { auth: "clock" });
    expect(del.status).toBe(403);
    expect(await del.text()).toBe("");
  });

  it("/internal/* is not internet-routable", async () => {
    // The cron-only backup surface must be refused at the front door even
    // with valid credentials.
    await expectSilent404(await call("GET", "/internal/backup", { auth: "ui" }));
    await expectSilent404(
      await call("GET", "/internal/backup", { bearer: TEST_ADMIN_SECRET }),
    );
    await expectSilent404(await call("GET", "/internal", { auth: "ui" }));
    await expectSilent404(await call("POST", "/internal/backup", { auth: "ui" }));
  });

  it("silent drop does not disturb the store (rows still work)", async () => {
    await bootstrap();
    await call("GET", "/config"); // silent drop
    const res = await putRow("alm:a", 1, 1);
    expect(res.status).toBe(200);
  });
});
