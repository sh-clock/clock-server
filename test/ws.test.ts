import { env } from "cloudflare:workers";
import {
  createExecutionContext,
  waitOnExecutionContext,
} from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { AUTH_CLOCK, AUTH_UI } from "./fixtures";
import { call } from "./helpers";

// §10 WebSocket radar + §4a browser sub-protocol auth (v5.1 A5).
// Hibernation: the class is bound at upgrade; frames wake the DO, relay
// to the OPPOSITE class only, and sleep.

async function wsConnect(opts: {
  bearer?: string;
  protocol?: string;
}): Promise<Response> {
  const headers = new Headers({ Upgrade: "websocket" });
  if (opts.bearer !== undefined) {
    headers.set("Authorization", `Bearer ${opts.bearer}`);
  }
  if (opts.protocol !== undefined) {
    headers.set("Sec-WebSocket-Protocol", opts.protocol);
  }
  const ctx = createExecutionContext();
  const res = await worker.fetch(
    new Request("https://clock.example/ws", { headers }),
    env,
    ctx,
  );
  await waitOnExecutionContext(ctx);
  return res;
}

function accept(res: Response): WebSocket {
  if (res.status !== 101) throw new Error(`upgrade failed: ${res.status}`);
  const ws = res.webSocket;
  if (ws === null || ws === undefined) throw new Error("no webSocket on 101");
  // The test client defaults to binaryType "blob"; we assert on raw bytes.
  ws.binaryType = "arraybuffer";
  ws.accept();
  return ws;
}

function closeQuietly(ws: WebSocket | undefined): void {
  try {
    ws?.close();
  } catch {
    // already closed
  }
}

function nextMessage(ws: WebSocket, timeoutMs = 5000): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error("timeout waiting for WS message")),
      timeoutMs,
    );
    ws.addEventListener(
      "message",
      (e: MessageEvent) => {
        clearTimeout(timer);
        resolve(e.data);
      },
      { once: true },
    );
  });
}

/** True iff NO message arrives within `ms` (negative assertions). */
function silentFor(ws: WebSocket, ms: number): Promise<boolean> {
  return new Promise((resolve) => {
    let got = false;
    const onMsg = (): void => {
      got = true;
    };
    ws.addEventListener("message", onMsg);
    setTimeout(() => {
      ws.removeEventListener("message", onMsg);
      resolve(!got);
    }, ms);
  });
}

/** kind u8 | ts u32be | nonce 12B | ct (§10 frame header). */
function frame(kind: number, tsOffsetSec = 0, ctLen = 32): Uint8Array {
  const ts = Math.floor(Date.now() / 1000) + tsOffsetSec;
  const b = new Uint8Array(17 + ctLen);
  b[0] = kind;
  b[1] = (ts >>> 24) & 0xff;
  b[2] = (ts >>> 16) & 0xff;
  b[3] = (ts >>> 8) & 0xff;
  b[4] = ts & 0xff;
  for (let i = 5; i < b.length; i++) b[i] = (i * 31) & 0xff;
  return b;
}

function bytesEqual(a: ArrayBuffer | Uint8Array, b: Uint8Array): boolean {
  const aa = a instanceof Uint8Array ? a : new Uint8Array(a);
  if (aa.length !== b.length) return false;
  for (let i = 0; i < aa.length; i++) if (aa[i] !== b[i]) return false;
  return true;
}

describe("GET /ws upgrade auth (§4/§4a)", () => {
  it("upgrades via the Authorization header; no sub-protocol echoed", async () => {
    const res = await wsConnect({ bearer: AUTH_UI });
    expect(res.status).toBe(101);
    expect(res.headers.get("Sec-WebSocket-Protocol")).toBeNull();
    closeQuietly(accept(res));
  });

  it("upgrades via the sub-protocol clock.v5.<hex64> and echoes it (§4a)", async () => {
    const res = await wsConnect({ protocol: `clock.v5.${AUTH_UI}` });
    expect(res.status).toBe(101);
    expect(res.headers.get("Sec-WebSocket-Protocol")).toBe(`clock.v5.${AUTH_UI}`);
    closeQuietly(accept(res));
  });

  it("clock class upgrades via sub-protocol too", async () => {
    const res = await wsConnect({ protocol: `clock.v5.${AUTH_CLOCK}` });
    expect(res.status).toBe(101);
    closeQuietly(accept(res));
  });

  it("both forms present and EQUAL -> 101", async () => {
    const res = await wsConnect({ bearer: AUTH_UI, protocol: `clock.v5.${AUTH_UI}` });
    expect(res.status).toBe(101);
    closeQuietly(accept(res));
  });

  it("both forms present and DIFFERENT -> silent 404", async () => {
    const res = await wsConnect({ bearer: AUTH_UI, protocol: `clock.v5.${AUTH_CLOCK}` });
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("");
  });

  it("bad/missing token -> silent 404", async () => {
    expect((await wsConnect({ bearer: "ff".repeat(32) })).status).toBe(404);
    expect((await wsConnect({})).status).toBe(404);
    expect((await wsConnect({ protocol: "clock.v5." + "zz".repeat(32) })).status).toBe(404);
    expect((await wsConnect({ bearer: AUTH_UI, protocol: "clock.v5.nothex" })).status).toBe(
      404,
    );
  });

  it("non-clock.v5 sub-protocol offers are ignored for auth", async () => {
    expect((await wsConnect({ protocol: "some.other.v1" })).status).toBe(404);
    // a valid clock.v5 offer alongside junk offers still authenticates:
    const res = await wsConnect({ protocol: `chat.v1, clock.v5.${AUTH_UI}` });
    expect(res.status).toBe(101);
    expect(res.headers.get("Sec-WebSocket-Protocol")).toBe(`clock.v5.${AUTH_UI}`);
    closeQuietly(accept(res));
  });

  it("GET /ws without an Upgrade header -> silent 404", async () => {
    const res = await call("GET", "/ws", { auth: "ui" });
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("");
  });
});

describe("frame relay (§10)", () => {
  it("relays clock -> ui and ui -> clock, NEVER to the origin class", async () => {
    const uiRes = await wsConnect({ bearer: AUTH_UI });
    const clockRes = await wsConnect({ bearer: AUTH_CLOCK });
    const clock2Res = await wsConnect({ protocol: `clock.v5.${AUTH_CLOCK}` });
    const ui = accept(uiRes);
    const clock = accept(clockRes);
    const clock2 = accept(clock2Res);

    // clock -> ui: only the ui socket sees it.
    const pUi = nextMessage(ui);
    const sentClock = frame(0x02, 0, 32); // event (ring-shaped, opaque here)
    clock.send(sentClock);
    const gotUi = await pUi;
    expect(gotUi instanceof ArrayBuffer).toBe(true);
    expect(bytesEqual(gotUi as ArrayBuffer, sentClock)).toBe(true);
    expect(await silentFor(clock, 250)).toBe(true); // own class: nothing
    expect(await silentFor(clock2, 250)).toBe(true); // own class: nothing

    // ui -> clock: both clock sockets see it; the ui socket does not.
    const pC1 = nextMessage(clock);
    const pC2 = nextMessage(clock2);
    const sentUi = frame(0x01, 0, 16); // status
    ui.send(sentUi);
    expect(bytesEqual((await pC1) as ArrayBuffer, sentUi)).toBe(true);
    expect(bytesEqual((await pC2) as ArrayBuffer, sentUi)).toBe(true);
    expect(await silentFor(ui, 250)).toBe(true);

    closeQuietly(ui);
    closeQuietly(clock);
    closeQuietly(clock2);
  });

  it("replay window: |now - ts| > 120s -> NOT relayed", async () => {
    const ui = accept(await wsConnect({ bearer: AUTH_UI }));
    const clock = accept(await wsConnect({ bearer: AUTH_CLOCK }));

    clock.send(frame(0x02, -1000, 32)); // far past
    clock.send(frame(0x02, 1000, 32)); // far future
    expect(await silentFor(ui, 300)).toBe(true);

    // window edge: -115s is inside -> relayed
    const p = nextMessage(ui);
    clock.send(frame(0x02, -115, 8));
    expect(await p).toBeTruthy();

    closeQuietly(ui);
    closeQuietly(clock);
  });

  it("binary-only: text frames are ignored, not relayed, not fatal", async () => {
    const ui = accept(await wsConnect({ bearer: AUTH_UI }));
    const clock = accept(await wsConnect({ bearer: AUTH_CLOCK }));

    clock.send("hello"); // text frame -> ignored
    expect(await silentFor(ui, 300)).toBe(true);

    // connection is still functional afterwards
    const p = nextMessage(ui);
    clock.send(frame(0x02, 0, 8));
    const got = (await p) as ArrayBuffer;
    expect(got.byteLength).toBe(25); // 1 + 4 + 12 + 8
    closeQuietly(ui);
    closeQuietly(clock);
  });

  it("malformed binary frames are dropped silently", async () => {
    const ui = accept(await wsConnect({ bearer: AUTH_UI }));
    const clock = accept(await wsConnect({ bearer: AUTH_CLOCK }));

    clock.send(new Uint8Array(5)); // too short (kind+ts+nonce truncated)
    clock.send(new Uint8Array([0x03, 0, 0, 0, 0, ...new Uint8Array(20)])); // bad kind
    expect(await silentFor(ui, 300)).toBe(true);

    closeQuietly(ui);
    closeQuietly(clock);
  });
});
