import { describe, expect, it } from "vitest";
import { call, callJson } from "./helpers";
import { ctB64, nonceB64 } from "./fixtures";

// §16: ROW_WRITE_RATE_MAX = 120 row writes per principal per minute -> 429.
// This file is intentionally a SINGLE test: the rate counter is shared
// state within the current minute window.

describe("row write rate limit (§16)", () => {
  it("121st row write in the minute -> 429 {error:'rate'} + Retry-After: 1", async () => {
    const body = { nonce: nonceB64(2), ct: ctB64(16, 3) };
    for (let i = 1; i <= 120; i++) {
      const res = await callJson("PUT", "/rows/todo:r", "ui", { ...body, ver: i, ep: 1 });
      if (res.status !== 200) {
        throw new Error(`warm-up PUT #${i} -> ${res.status} ${await res.text()}`);
      }
    }

    const blocked = await callJson("PUT", "/rows/todo:r", "ui", {
      ...body,
      ver: 121,
      ep: 1,
    });
    expect(blocked.status).toBe(429);
    expect(await blocked.json()).toEqual({ error: "rate" });
    expect(blocked.headers.get("Retry-After")).toBe("1");

    // The budget stays exhausted for the principal within the window —
    // even for a different row id, and for DELETEs (also row writes).
    const other = await callJson("PUT", "/rows/todo:other", "ui", {
      ...body,
      ver: 1,
      ep: 1,
    });
    expect(other.status).toBe(429);
    const del = await callJson("DELETE", "/rows/todo:r?ver=121", "ui", {});
    expect(del.status).toBe(429);

    // Reads are NOT rate limited (only row writes are).
    const manifest = await call("GET", "/rows", { auth: "ui" });
    expect(manifest.status).toBe(200);
  });
});
