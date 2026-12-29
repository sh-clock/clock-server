import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("CORS (browser clients)", () => {
  // The webui lives on a different workers.dev origin than the api worker;
  // browsers preflight cross-origin Authorization requests. Found live by
  // the interactive browser test (session 50): the worker 404'd OPTIONS
  // and the webui could not even fetch /config.

  it("preflight OPTIONS -> 204 with the CORS grant", async () => {
    const r = await SELF.fetch("https://example.com/config", {
      method: "OPTIONS",
      headers: {
        Origin: "https://client.sh-clock.workers.dev",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "authorization",
      },
    });
    expect(r.status).toBe(204);
    expect(r.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(r.headers.get("Access-Control-Allow-Headers")).toContain("Authorization");
  });

  it("OPTIONS on an unknown path also preflights (browser needs 2xx regardless of route)", async () => {
    const r = await SELF.fetch("https://example.com/definitely-not-a-route", {
      method: "OPTIONS",
      headers: { Origin: "https://x.example", "Access-Control-Request-Method": "PUT" },
    });
    expect(r.status).toBe(204);
    expect(r.headers.get("Access-Control-Allow-Origin")).toBe("*");
  });

  it("every response carries Allow-Origin (silent 404 included — no oracle added: the status is already observable)", async () => {
    const r = await SELF.fetch("https://example.com/config");
    expect(r.status).toBe(404);
    expect(r.headers.get("Access-Control-Allow-Origin")).toBe("*");
  });

  it("/internal/* stays blocked AND gets no CORS grant (not a browser surface)", async () => {
    const r = await SELF.fetch("https://example.com/internal/backup", { method: "GET" });
    expect(r.status).toBe(404);
    expect(r.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });
});
