import { DurableObject } from "cloudflare:workers";
import { bearerToken, compareTokenHex, parseSubProtocol } from "./auth";
import { runBackup } from "./backup";
import { ADMIN_PUT_ROUTES } from "./routes";
import {
  err400,
  err403empty,
  json,
  notFoundBody,
  rate429,
  silent404,
} from "./responses";
import type { Env } from "./types";
import {
  asBlob,
  asNum,
  asStr,
  b64ToBytes,
  bytesToB64,
  isHex32,
  isHex64,
  isRecord,
  isU32,
  toArrayBuffer,
} from "./util";

/** §2/§16 wire constants (server-enforced only — content is opaque). */
const ROW_CT_MAX = 65536; // ct (incl. GCM tag) in bytes, after base64 decode
const ROW_RATE_MAX = 120; // row writes per principal per 60 s window
const WS_IDLE_CLOSE_MS = 600_000; // §10 WS_IDLE_CLOSE
const EVENT_REPLAY_WINDOW_S = 120; // §10 EVENT_REPLAY_WINDOW
const U32_MAX = 4294967295;

/** §6: row ids are ASCII, 1..64 chars, charset [a-z0-9:-]. */
const ROW_ID_RE = /^[a-z0-9:-]{1,64}$/;

/** Config singleton (§7): clear TEXT params + private token column pair. */
interface ConfigRow {
  kdf: string;
  kdf_params: string; // JSON text, stored verbatim
  salt: string;
  wrapped: string;
  ep: number;
  ver: number;
  auth_ui: string;
  auth_clock: string;
}

interface StoredRow {
  id: string;
  ver: number;
  ep: number;
  nonce: ArrayBuffer;
  ct: ArrayBuffer;
}

/** Hibernation attachment (<= 16 KB; ours is ~40 bytes). */
interface WsAttachment {
  cls: "ui" | "clock";
  lastSeen: number; // ms epoch of last DO-visible activity
}

function parseAttachment(raw: unknown): WsAttachment | null {
  if (!isRecord(raw)) return null;
  const cls = raw.cls;
  const lastSeen = raw.lastSeen;
  if ((cls === "ui" || cls === "clock") && typeof lastSeen === "number") {
    return { cls, lastSeen };
  }
  return null;
}

function envelopeOut(
  id: string,
  ver: number,
  ep: number,
  nonce: Uint8Array,
  ct: Uint8Array,
): Record<string, unknown> {
  return { id, ver, ep, nonce: bytesToB64(nonce), ct: bytesToB64(ct) };
}

function rowEnvelope(row: StoredRow): Record<string, unknown> {
  return envelopeOut(
    row.id,
    row.ver,
    row.ep,
    new Uint8Array(row.nonce),
    new Uint8Array(row.ct),
  );
}

/**
 * Store — the singleton Durable Object holding ALL server state (§7).
 *
 * Threat model: this code is the honest-but-curious server (T1). It sees
 * metadata only (ids, vers, epochs, ciphertext sizes, timing) and can read
 * no content: every ct/nonce blob is stored and returned verbatim. The
 * trusted merge logic is exactly "compare ver, compare ep" (§9 notes) —
 * nothing else, ever.
 */
export class Store extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
    });
    // App-level keepalive auto-response: a text "ping" message is answered
    // "pong" by the runtime WITHOUT waking the DO, and the exchange
    // timestamp is visible to alarm() for the idle sweep (§10).
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  /** §7 schema. Idempotent; also re-run per request so storage resets
   *  (tests) never leave the DO without tables. */
  private ensureSchema(): void {
    const sql = this.ctx.storage.sql;
    sql.exec(`CREATE TABLE IF NOT EXISTS rows (
      id TEXT PRIMARY KEY,
      ver INTEGER NOT NULL,
      ep INTEGER NOT NULL,
      nonce BLOB NOT NULL,
      ct BLOB NOT NULL,
      updated_at INTEGER NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS maxver (
      id TEXT PRIMARY KEY,
      maxver INTEGER NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS config (
      k INTEGER PRIMARY KEY CHECK (k = 0),
      kdf TEXT NOT NULL,
      kdf_params TEXT NOT NULL,
      salt TEXT NOT NULL,
      wrapped TEXT NOT NULL,
      ep INTEGER NOT NULL,
      ver INTEGER NOT NULL,
      auth_ui TEXT NOT NULL,
      auth_clock TEXT NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS writes (
      principal TEXT NOT NULL,
      window INTEGER NOT NULL,
      count INTEGER NOT NULL,
      PRIMARY KEY (principal, window))`);
  }

  private loadConfig(): ConfigRow | null {
    const r = this.ctx.storage.sql
      .exec(
        "SELECT kdf, kdf_params, salt, wrapped, ep, ver, auth_ui, auth_clock FROM config WHERE k = 0",
      )
      .toArray()[0];
    if (r === undefined) return null;
    return {
      kdf: asStr(r.kdf),
      kdf_params: asStr(r.kdf_params),
      salt: asStr(r.salt),
      wrapped: asStr(r.wrapped),
      ep: asNum(r.ep),
      ver: asNum(r.ver),
      auth_ui: asStr(r.auth_ui),
      auth_clock: asStr(r.auth_clock),
    };
  }

  private getMaxver(id: string): number {
    const r = this.ctx.storage.sql
      .exec("SELECT maxver FROM maxver WHERE id = ?", id)
      .toArray()[0];
    return r === undefined ? 0 : asNum(r.maxver);
  }

  private getRow(id: string): StoredRow | null {
    const r = this.ctx.storage.sql
      .exec("SELECT id, ver, ep, nonce, ct FROM rows WHERE id = ?", id)
      .toArray()[0];
    if (r === undefined) return null;
    return {
      id: asStr(r.id),
      ver: asNum(r.ver),
      ep: asNum(r.ep),
      nonce: asBlob(r.nonce),
      ct: asBlob(r.ct),
    };
  }

  /**
   * §16 rate limit: ROW_WRITE_RATE_MAX row writes per principal per minute.
   * Strict and race-free because every write already funnels through this
   * single DO's event loop; the counter is a plain table, pruned as we go.
   */
  private takeRateSlot(principal: string): boolean {
    const win = Math.floor(Date.now() / 60_000);
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM writes WHERE window < ?", win - 1);
    const r = sql
      .exec("SELECT count FROM writes WHERE principal = ? AND window = ?", principal, win)
      .toArray()[0];
    const n = r === undefined ? 0 : asNum(r.count);
    if (n >= ROW_RATE_MAX) return false;
    sql.exec(
      "INSERT INTO writes (principal, window, count) VALUES (?, ?, 1) " +
        "ON CONFLICT(principal, window) DO UPDATE SET count = count + 1",
      principal,
      win,
    );
    return true;
  }

  // ---------------------------------------------------------------- fetch

  override async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);
    const path = url.pathname;

    // /internal/* is NOT internet-routable: the Worker's public fetch
    // handler refuses the whole /internal/ prefix (src/index.ts), so the
    // only caller of /internal/backup is this Worker's own scheduled()
    // cron glue over the STORE stub binding. It carries no secret by
    // design; unknown /internal paths still silent-404.
    if (path === "/internal/backup") {
      if (request.method !== "GET") return silent404();
      return runBackup(this.env.DB, this.ctx.storage.sql);
    }

    // Admin routes (§8): ADMIN_SECRET bearer. The Worker already validated
    // it before forwarding; the DO re-checks (defense in depth) and never
    // trusts its caller.
    if (request.method === "PUT" && ADMIN_PUT_ROUTES.has(path)) {
      const token = bearerToken(request);
      if (
        token === null ||
        !(await compareTokenHex(token, this.env.ADMIN_SECRET ?? ""))
      ) {
        return silent404();
      }
      return this.handleAdmin(path, request);
    }

    // Bearer gate (§4): AUTH_UI or AUTH_CLOCK; class determined here and
    // bound to the connection for WS (§10). Before bootstrap no token can
    // match, so everything is a silent 404.
    const cfg = this.loadConfig();
    if (cfg === null) return silent404();

    // §4a: for WS upgrades the bearer may ride the sub-protocol instead.
    const isWs = path === "/ws" && request.method === "GET";
    const headerTok = bearerToken(request);
    const proto = isWs
      ? parseSubProtocol(request.headers.get("Sec-WebSocket-Protocol"))
      : ({ kind: "none" } as const);
    if (proto.kind === "invalid") return silent404(); // bad clock.v5. offer: never upgrade
    if (headerTok !== null && proto.kind === "token" && headerTok !== proto.token) {
      return silent404(); // both present must agree
    }
    const token = headerTok ?? (proto.kind === "token" ? proto.token : null);
    if (token === null) return silent404();

    let cls: "ui" | "clock";
    if (await compareTokenHex(token, cfg.auth_ui)) cls = "ui";
    else if (await compareTokenHex(token, cfg.auth_clock)) cls = "clock";
    else return silent404();

    if (request.method === "GET") {
      if (path === "/config") return this.getConfig(cfg);
      if (path === "/version") return json(200, { proto: "5.1" }); // §17
      if (path === "/rows") return this.listRows();
      if (path === "/ws") {
        return this.upgradeWebSocket(
          request,
          cls,
          proto.kind === "token" ? proto.token : null,
        );
      }
    }

    const rowMatch = /^\/rows\/([^/]+)$/.exec(path);
    if (rowMatch !== null) {
      const id = safeDecode(rowMatch[1]!);
      if (request.method === "GET") {
        return this.getRowResponse(id);
      }
      if (request.method === "PUT") {
        if (cls !== "ui") return err403empty(); // §9: the clock never writes
        return this.putRow(request, cfg, id);
      }
      if (request.method === "DELETE") {
        if (cls !== "ui") return err403empty();
        return this.deleteRow(url, id);
      }
    }

    return silent404(); // L3: unknown route, naturally indistinguishable
  }

  // ------------------------------------------------------------- §8 config

  private getConfig(cfg: ConfigRow): Response {
    // §8.2: clear params only. The private column never leaves the DO.
    let params: unknown;
    try {
      params = JSON.parse(cfg.kdf_params);
    } catch {
      params = {};
    }
    return json(200, {
      kdf: cfg.kdf,
      kdf_params: params,
      salt: cfg.salt,
      wrapped: cfg.wrapped,
      ep: cfg.ep,
      ver: cfg.ver,
    });
  }

  private async handleAdmin(path: string, request: Request): Promise<Response> {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return err400("bad_json");
    }
    if (!isRecord(body)) return err400("bad_json");
    switch (path) {
      case "/bootstrap":
        return this.adminBootstrap(body);
      case "/bootstrap/rewrap":
        return this.adminRewrap(body);
      case "/bootstrap/tokens":
        return this.adminTokens(body);
      case "/bootstrap/rekey":
        return this.adminRekey(body);
    }
    return silent404();
  }

  /** §8.1 PUT /bootstrap (v5.1 A6: optional "ep" on force). */
  private adminBootstrap(body: Record<string, unknown>): Response {
    if ("force" in body && typeof body.force !== "boolean") {
      return err400("bad_force");
    }
    const force = body.force === true;

    // v5.1 A6: "ep" is force-only (restore drill, §14) and must be u32 >= 1.
    const epField = body.ep;
    let ep = 1;
    if (epField !== undefined) {
      if (!force || !isU32(epField, 1)) return err400("bad_ep");
      ep = epField;
    }

    const kdf = body.kdf;
    if (kdf !== "argon2id" && kdf !== "pbkdf2") return err400("bad_kdf");
    const params = body.kdf_params;
    if (!isRecord(params)) return err400("bad_kdf_params");
    if (kdf === "argon2id") {
      // §2 KDF_DEFAULT is the only accepted new bootstrap shape.
      if (params.m_kib !== 65536 || params.t !== 3 || params.p !== 1) {
        return err400("bad_kdf_params");
      }
    } else {
      // §2 KDF_LEGACY: pbkdf2 read-compat only, iters >= 600000.
      const iters = params.iters;
      if (
        typeof iters !== "number" ||
        !Number.isInteger(iters) ||
        iters < 600000
      ) {
        return err400("bad_kdf_params");
      }
    }
    const salt = body.salt;
    if (!isHex32(salt)) return err400("bad_salt");
    const wrappedStr = body.wrapped;
    if (typeof wrappedStr !== "string") return err400("bad_wrapped");
    const wrappedBytes = b64ToBytes(wrappedStr);
    if (wrappedBytes === null || wrappedBytes.length !== 60) {
      return err400("bad_wrapped"); // 12B nonce || 32B ct || 16B tag (§2)
    }
    const authUi = body.auth_ui;
    if (!isHex64(authUi)) return err400("bad_auth_ui");
    const authClock = body.auth_clock;
    if (!isHex64(authClock)) return err400("bad_auth_clock");

    const existing = this.loadConfig();
    if (existing !== null && !force) {
      return json(409, { error: "exists" });
    }

    // Force re-bootstrap is DESTRUCTIVE (§8.1): wipe rows + maxver
    // (+ rate counters) and reset ver; ep per the v5.1 field (default 1).
    // One transaction so a DO eviction mid-wipe cannot leave the wiped
    // rows under the old config (storage.transactionSync rolls back on
    // throw; raw SQL BEGIN/COMMIT is rejected by the runtime).
    const sql = this.ctx.storage.sql;
    this.ctx.storage.transactionSync(() => {
      sql.exec("DELETE FROM rows");
      sql.exec("DELETE FROM maxver");
      sql.exec("DELETE FROM writes");
      sql.exec(
        "INSERT OR REPLACE INTO config " +
          "(k, kdf, kdf_params, salt, wrapped, ep, ver, auth_ui, auth_clock) " +
          "VALUES (0, ?, ?, ?, ?, ?, 1, ?, ?)",
        kdf,
        JSON.stringify(params),
        salt,
        wrappedStr,
        ep,
        authUi,
        authClock,
      );
    });
    return json(200, { ver: 1, ep });
  }

  /** §8.3 PUT /bootstrap/rewrap — Type A rotation commit. */
  private adminRewrap(body: Record<string, unknown>): Response {
    const cfg = this.loadConfig();
    if (cfg === null) return notFoundBody();
    const wrappedStr = body.wrapped;
    if (typeof wrappedStr !== "string") return err400("bad_wrapped");
    const wb = b64ToBytes(wrappedStr);
    if (wb === null || wb.length !== 60) return err400("bad_wrapped");

    const salt = body.salt;
    if (salt !== undefined && !isHex32(salt)) return err400("bad_salt");
    const kdf = body.kdf;
    if (kdf !== undefined && kdf !== "argon2id" && kdf !== "pbkdf2") {
      return err400("bad_kdf");
    }
    const params = body.kdf_params;
    if (params !== undefined && !isRecord(params)) {
      return err400("bad_kdf_params");
    }
    // Validate params against the effective (new or stored) KDF.
    const effKdf = kdf ?? cfg.kdf;
    if (params !== undefined) {
      if (effKdf === "argon2id") {
        if (params.m_kib !== 65536 || params.t !== 3 || params.p !== 1) {
          return err400("bad_kdf_params");
        }
      } else if (effKdf === "pbkdf2") {
        const iters = params.iters;
        if (
          typeof iters !== "number" ||
          !Number.isInteger(iters) ||
          iters < 600000
        ) {
          return err400("bad_kdf_params");
        }
      }
    }

    // Atomic: wrapped always replaced; salt/kdf/params only when present;
    // config ver bumped; nothing else touched.
    this.ctx.storage.sql.exec(
      "UPDATE config SET wrapped = ?, salt = ?, kdf = ?, kdf_params = ?, ver = ver + 1 WHERE k = 0",
      wrappedStr,
      salt ?? cfg.salt,
      effKdf,
      params === undefined ? cfg.kdf_params : JSON.stringify(params),
    );
    return json(200, {});
  }

  /** §8.4 PUT /bootstrap/tokens — non-destructive token rotation. */
  private adminTokens(body: Record<string, unknown>): Response {
    const cfg = this.loadConfig();
    if (cfg === null) return notFoundBody();
    const ui = body.auth_ui;
    const clock = body.auth_clock;
    if (ui === undefined && clock === undefined) return err400("no_fields");
    if (ui !== undefined && !isHex64(ui)) return err400("bad_auth_ui");
    if (clock !== undefined && !isHex64(clock)) return err400("bad_auth_clock");
    this.ctx.storage.sql.exec(
      "UPDATE config SET auth_ui = ?, auth_clock = ?, ver = ver + 1 WHERE k = 0",
      ui ?? cfg.auth_ui,
      clock ?? cfg.auth_clock,
    );
    return json(200, {});
  }

  /** §8.7 PUT /bootstrap/rekey — ATOMIC Type B commit (v5.1 A2). */
  private adminRekey(body: Record<string, unknown>): Response {
    const cfg = this.loadConfig();
    if (cfg === null) return notFoundBody();
    const wrappedStr = body.wrapped;
    if (typeof wrappedStr !== "string") return err400("bad_wrapped");
    const wb = b64ToBytes(wrappedStr);
    if (wb === null || wb.length !== 60) return err400("bad_wrapped");
    const ui = body.auth_ui;
    if (ui !== undefined && !isHex64(ui)) return err400("bad_auth_ui");
    const clock = body.auth_clock;
    if (clock !== undefined && !isHex64(clock)) return err400("bad_auth_clock");

    const newEp = cfg.ep + 1;
    if (newEp > U32_MAX) return err400("bad_ep"); // epoch exhausted (u32 law)

    // ATOMIC: ep+1, wrapped, optional tokens, ver bump. Rows and maxver
    // UNTOUCHED — readers see the transient per §9a R3 and keep caches.
    this.ctx.storage.sql.exec(
      "UPDATE config SET ep = ?, wrapped = ?, auth_ui = ?, auth_clock = ?, ver = ver + 1 WHERE k = 0",
      newEp,
      wrappedStr,
      ui ?? cfg.auth_ui,
      clock ?? cfg.auth_clock,
    );
    return json(200, { ep: newEp });
  }

  // --------------------------------------------------------------- §9 rows

  private listRows(): Response {
    const rows = this.ctx.storage.sql
      .exec("SELECT id, ver, ep FROM rows ORDER BY id")
      .toArray();
    return json(200, {
      rows: rows.map((r) => ({
        id: asStr(r.id),
        ver: asNum(r.ver),
        ep: asNum(r.ep),
      })),
    });
  }

  private getRowResponse(id: string): Response {
    if (!ROW_ID_RE.test(id)) return err400("bad_id");
    const row = this.getRow(id);
    if (row === null) return notFoundBody();
    return json(200, rowEnvelope(row));
  }

  /** §9 PUT /rows/{id} — arbitration EXACTLY per spec. */
  private async putRow(
    request: Request,
    cfg: ConfigRow,
    id: string,
  ): Promise<Response> {
    if (!ROW_ID_RE.test(id)) return err400("bad_id");
    if (!this.takeRateSlot("ui")) return rate429();

    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return err400("bad_json");
    }
    if (!isRecord(body)) return err400("bad_json");
    if (!isU32(body.ver, 1)) return err400("bad_ver");
    if (!isU32(body.ep, 1)) return err400("bad_ep");
    const nonceStr = body.nonce;
    if (typeof nonceStr !== "string") return err400("bad_nonce");
    const nonceBytes = b64ToBytes(nonceStr);
    if (nonceBytes === null || nonceBytes.length !== 12) {
      return err400("bad_nonce"); // §2 GCM_NONCE_LEN
    }
    const ctStr = body.ct;
    if (typeof ctStr !== "string") return err400("bad_ct");
    const ctBytes = b64ToBytes(ctStr);
    if (ctBytes === null) return err400("bad_ct");
    if (ctBytes.length > ROW_CT_MAX) return err400("ct_too_large"); // §16
    if (body.ep !== cfg.ep) return err400("stale_epoch"); // §9/§16

    const sql = this.ctx.storage.sql;
    const mv = this.getMaxver(id);
    if (body.ver > mv) {
      // Accept: store verbatim (L1), raise the high-water mark.
      sql.exec(
        "INSERT OR REPLACE INTO rows (id, ver, ep, nonce, ct, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        id,
        body.ver,
        body.ep,
        toArrayBuffer(nonceBytes),
        toArrayBuffer(ctBytes),
        Math.floor(Date.now() / 1000),
      );
      sql.exec("INSERT OR REPLACE INTO maxver (id, maxver) VALUES (?, ?)", id, body.ver);
      return json(200, envelopeOut(id, body.ver, body.ep, nonceBytes, ctBytes));
    }

    // ver <= maxver: silent rebase (§9). The client re-reads, re-applies,
    // and re-sends with ver = returned ver + 1.
    const row = this.getRow(id);
    if (row !== null) return json(200, rowEnvelope(row));
    return json(200, { id, ver: mv, deleted: true });
  }

  /** §9 DELETE /rows/{id}?ver=N — idempotent / ver-conditioned. */
  private deleteRow(url: URL, id: string): Response {
    if (!ROW_ID_RE.test(id)) return err400("bad_id");
    if (!this.takeRateSlot("ui")) return rate429();
    const v = url.searchParams.get("ver");
    if (v === null || !/^[0-9]+$/.test(v)) return err400("bad_ver");
    const ver = Number(v);
    if (!Number.isInteger(ver) || ver < 1 || ver > U32_MAX) {
      return err400("bad_ver");
    }
    const row = this.getRow(id);
    if (row === null) return json(200, {}); // idempotent
    if (row.ver === ver) {
      this.ctx.storage.sql.exec("DELETE FROM rows WHERE id = ?", id);
      // maxver(id) SURVIVES the delete as the floor (§6): a stale envelope
      // can never win RMW through delete->recreate.
      return json(200, {});
    }
    return json(200, rowEnvelope(row)); // rebase: client re-reads, re-decides
  }

  // ------------------------------------------------------------ §10 websockets

  private async upgradeWebSocket(
    request: Request,
    cls: "ui" | "clock",
    protoTok: string | null,
  ): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return silent404();
    }
    const pair = new WebSocketPair();
    // Hibernation (§10): the class is bound at upgrade via the socket tag;
    // frames wake the DO, relay, and sleep. No frame storage.
    this.ctx.acceptWebSocket(pair[1], [cls]);
    pair[1].serializeAttachment({ cls, lastSeen: Date.now() });
    await this.ensureIdleAlarm();

    // §4a: a sub-protocol offer the server accepted MUST be echoed (RFC 6455).
    const headers = new Headers();
    if (protoTok !== null) {
      headers.set("Sec-WebSocket-Protocol", "clock.v5." + protoTok);
    }
    return new Response(null, { status: 101, webSocket: pair[0], headers });
  }

  private async ensureIdleAlarm(): Promise<void> {
    // Arm at the EARLIEST live-socket deadline (never later than an
    // already-set alarm). S51 live-conformance finding: the old
    // now+600 scheduling let the first sweep (which fires exactly at
    // the upgrade deadline) miss the strict > check and re-arm at
    // now+600 again — idle sockets actually closed in (600, 1200]s
    // instead of ~600s. §10's letter was met; this makes the letter
    // and the timing agree.
    let target = Date.now() + WS_IDLE_CLOSE_MS;
    for (const ws of this.ctx.getWebSockets()) {
      const auto = this.ctx.getWebSocketAutoResponseTimestamp(ws);
      const att = parseAttachment(ws.deserializeAttachment());
      const lastSeen = Math.max(auto?.getTime() ?? 0, att?.lastSeen ?? 0);
      const due = lastSeen + WS_IDLE_CLOSE_MS;
      if (due < target) {
        target = due;
      }
    }
    const cur = await this.ctx.storage.getAlarm();
    if (cur === null || cur > target) {
      await this.ctx.storage.setAlarm(target);
    }
  }

  override async webSocketMessage(
    ws: WebSocket,
    message: string | ArrayBuffer,
  ): Promise<void> {
    // Binary-only relay (§10). Text frames are ignored — nothing is logged,
    // nothing leaks. (App-level "ping" never reaches here: the auto-response
    // answers it without waking the DO.)
    if (typeof message === "string") return;
    const bytes = new Uint8Array(message);

    const att = parseAttachment(ws.deserializeAttachment());
    if (att === null) return; // unknown class: cannot relay safely
    ws.serializeAttachment({ cls: att.cls, lastSeen: Date.now() });

    // Frame: kind u8 | ts u32be | nonce 12B | ct. kind/ts are AAD-bound on
    // the client; we only check shape and the replay window.
    if (bytes.length < 17) return; // 1 + 4 + 12 minimum (tag-only ct)
    const kind = bytes[0]!;
    if (kind !== 0x01 && kind !== 0x02) return;
    const ts =
      bytes[1]! * 0x1000000 + bytes[2]! * 0x10000 + bytes[3]! * 0x100 + bytes[4]!;
    const nowSec = Math.floor(Date.now() / 1000);
    // Replay window on the AUTHENTICATED ts (the header is inside the AAD).
    // Reject = silently drop; we log nothing.
    if (Math.abs(nowSec - ts) > EVENT_REPLAY_WINDOW_S) return;

    // Direction rules (§10): relay ONLY to the opposite class. The frame's
    // event type is opaque (ct), so class isolation is the enforceable law;
    // "a clock must not originate exit_proof" binds clients, not this relay.
    const other: string = att.cls === "ui" ? "clock" : "ui";
    const payload = new Uint8Array(message);
    for (const target of this.ctx.getWebSockets(other)) {
      try {
        target.send(payload);
      } catch {
        // Socket died between listing and sending; hibernation cleans up.
      }
    }
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
    _wasClean: boolean,
  ): Promise<void> {
    try {
      ws.close(code, reason); // ensure a clean close reaches the client
    } catch {
      // already closed
    }
  }

  /** §10 idle sweep: close sockets silent for > WS_IDLE_CLOSE. */
  override async alarm(): Promise<void> {
    const now = Date.now();
    let live = false;
    for (const ws of this.ctx.getWebSockets()) {
      // Auto-answered "ping"s never wake the DO, but their timestamp is
      // visible here; fall back to the attachment's lastSeen.
      const auto = this.ctx.getWebSocketAutoResponseTimestamp(ws);
      const att = parseAttachment(ws.deserializeAttachment());
      const lastSeen = Math.max(auto?.getTime() ?? 0, att?.lastSeen ?? 0);
      // >= : an alarm armed AT the deadline closes AT the deadline
      // (the first sweep fires exactly on the upgrade deadline).
      if (now - lastSeen >= WS_IDLE_CLOSE_MS) {
        try {
          ws.close(1000, "idle");
        } catch {
          // already closed
        }
      } else {
        live = true;
      }
    }
    if (live) {
      await this.ensureIdleAlarm();
    }
  }
}

/** decodeURIComponent that never throws (bad escapes -> invalid id -> 400). */
function safeDecode(seg: string): string {
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}
