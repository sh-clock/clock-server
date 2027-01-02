/*
 * mock-worker.mjs — a minimal, faithful in-process mock of the clock-v5
 * worker's HTTP surface (§4/§5/§8/§9 of docs/PROTOCOL_v5.0.txt) plus a mock
 * §8.5 setup-channel crypto owner, for the CLI unit tests
 * (scripts/cli/clock-cli.test.mjs). NEVER run against, or instead of, the
 * real worker; it exists so the tests never touch production.
 *
 * Semantics mirror src/do.ts (the real implementation) line-for-line where
 * the CLI depends on them: bootstrap (force + v5.1 "ep"), rewrap, tokens,
 * rekey (atomic ep+1), /config clear shape, §9 row arbitration with the
 * surviving maxver floor, §16 120/min write rate, and the §5 silent drop
 * (empty 404) for every unauthenticated thing. Zero npm deps; node:crypto
 * WebCrypto is used directly on the setup-owner side (an implementation
 * path INDEPENDENT from the client lib — a cross-check, not a copy).
 */
'use strict';

import http from 'node:http';
import nodeCrypto from 'node:crypto';

const U32_MAX = 4294967295;
const ROW_ID_RE = /^[a-z0-9:-]{1,64}$/;
const ROW_WRITE_RATE_MAX = 120; // §16, per principal per minute window
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX32_RE = /^[0-9a-f]{32}$/;

const subtle = nodeCrypto.webcrypto.subtle;
const te = new TextEncoder();

// ---------------------------------------------------------------- helpers

function json(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
const err400 = (res, e) => json(res, 400, { error: e });
const silent404 = (res) => { res.writeHead(404, { 'Content-Length': 0 }); res.end(); };
const notFoundBody = (res) => json(res, 404, { error: 'not_found' });
const rate429 = (res) => {
  res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '1' });
  res.end(JSON.stringify({ error: 'rate' }));
};

function isU32(n, min) {
  return typeof n === 'number' && Number.isInteger(n) && n >= min && n <= U32_MAX;
}
function b64ToBytes(s) {
  if (typeof s !== 'string' || s.length === 0 || s.length % 4 !== 0) return null;
  // strict parity with the worker's atob (util.ts): charset + padding only,
  // no lenient whitespace/urlsafe skipping.
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null;
  const b = Buffer.from(s, 'base64');
  if (b.toString('base64') !== s) return null;
  return new Uint8Array(b);
}
function tokensEqual(a, b) {
  // constant-time over the hex-decoded 32 bytes when both are hex64 (§4);
  // a mock-only simplification of the worker's double-HMAC.
  if (!HEX64_RE.test(a ?? '') || !HEX64_RE.test(b ?? '')) return false;
  return nodeCrypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}
function bearerToken(req) {
  const h = req.headers.authorization;
  if (!h) return null;
  const m = /^Bearer ([0-9a-f]{64})$/.exec(h);
  return m ? m[1] : null;
}
async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 1 << 20) throw new Error('body too large');
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

// ------------------------------------------------------------ mock worker

/**
 * Start the mock worker. Returns { server, url, state, close() }.
 * state = { config, rows: Map, maxver: Map, writes: {win,count} } — exposed
 * for direct test assertions.
 */
export async function startMockWorker({ adminSecret, host = '127.0.0.1', port = 0 } = {}) {
  if (!HEX64_RE.test(adminSecret ?? '')) throw new Error('mock adminSecret must be hex64');
  const state = { config: null, rows: new Map(), maxver: new Map(), writes: { win: 0, count: 0 } };

  function takeRateSlot() {
    const win = Math.floor(Date.now() / 60_000);
    if (state.writes.win !== win) { state.writes.win = win; state.writes.count = 0; }
    if (state.writes.count >= ROW_WRITE_RATE_MAX) return false;
    state.writes.count++;
    return true;
  }
  const envelopeOut = (id, ver, ep, nonce, ct) => ({ id, ver, ep, nonce, ct });
  const rowEnvelope = (row) => envelopeOut(row.id, row.ver, row.ep, row.nonce, row.ct);

  async function handle(req, res, url) {
    const path = url.pathname;
    const token = bearerToken(req);

    // ---- §8 admin routes: ADMIN_SECRET bearer (validated by the Worker
    // shell before the DO; wrong secret never reaches these — silent 404).
    if (['/bootstrap', '/bootstrap/rewrap', '/bootstrap/tokens', '/bootstrap/rekey'].includes(path) && req.method === 'PUT') {
      if (!tokensEqual(token, adminSecret)) return silent404(res);
      let body;
      try { body = JSON.parse((await readBody(req)).toString('utf8') || '{}'); } catch { return err400(res, 'bad_json'); }
      if (!body || typeof body !== 'object') return err400(res, 'bad_json');

      if (path === '/bootstrap') {
        const force = body.force === true;
        if ('force' in body && typeof body.force !== 'boolean') return err400(res, 'bad_force');
        let ep = 1;
        if (body.ep !== undefined) {
          if (!force || !isU32(body.ep, 1)) return err400(res, 'bad_ep'); // v5.1 A6
          ep = body.ep;
        }
        const kdf = body.kdf;
        if (kdf !== 'argon2id' && kdf !== 'pbkdf2') return err400(res, 'bad_kdf');
        const params = body.kdf_params;
        if (!params || typeof params !== 'object') return err400(res, 'bad_kdf_params');
        if (kdf === 'argon2id') {
          if (params.m_kib !== 65536 || params.t !== 3 || params.p !== 1) return err400(res, 'bad_kdf_params');
        } else if (!(Number.isInteger(params.iters) && params.iters >= 600000)) {
          return err400(res, 'bad_kdf_params');
        }
        if (!HEX32_RE.test(body.salt ?? '')) return err400(res, 'bad_salt');
        const wrapped = b64ToBytes(body.wrapped ?? '');
        if (!wrapped || wrapped.length !== 60) return err400(res, 'bad_wrapped');
        if (!HEX64_RE.test(body.auth_ui ?? '')) return err400(res, 'bad_auth_ui');
        if (!HEX64_RE.test(body.auth_clock ?? '')) return err400(res, 'bad_auth_clock');
        if (state.config !== null && !force) return json(res, 409, { error: 'exists' });
        // Force: DESTRUCTIVE wipe (rows, maxver, rate counters); ver resets.
        state.rows.clear();
        state.maxver.clear();
        state.writes = { win: 0, count: 0 };
        state.config = {
          kdf, kdf_params: params, salt: body.salt, wrapped: body.wrapped,
          ep, ver: 1, auth_ui: body.auth_ui, auth_clock: body.auth_clock,
        };
        return json(res, 200, { ver: 1, ep });
      }

      if (state.config === null) return notFoundBody(res);

      if (path === '/bootstrap/rewrap') { // §8.3
        const wrapped = b64ToBytes(body.wrapped ?? '');
        if (!wrapped || wrapped.length !== 60) return err400(res, 'bad_wrapped');
        if (body.salt !== undefined && !HEX32_RE.test(body.salt)) return err400(res, 'bad_salt');
        if (body.kdf !== undefined && body.kdf !== 'argon2id' && body.kdf !== 'pbkdf2') return err400(res, 'bad_kdf');
        if (body.kdf_params !== undefined && typeof body.kdf_params !== 'object') return err400(res, 'bad_kdf_params');
        const cfg = state.config;
        cfg.wrapped = body.wrapped;
        if (body.salt !== undefined) cfg.salt = body.salt;
        if (body.kdf !== undefined) cfg.kdf = body.kdf;
        if (body.kdf_params !== undefined) cfg.kdf_params = body.kdf_params;
        cfg.ver += 1;
        return json(res, 200, {});
      }
      if (path === '/bootstrap/tokens') { // §8.4
        const cfg = state.config;
        if (body.auth_ui === undefined && body.auth_clock === undefined) return err400(res, 'no_fields');
        if (body.auth_ui !== undefined && !HEX64_RE.test(body.auth_ui)) return err400(res, 'bad_auth_ui');
        if (body.auth_clock !== undefined && !HEX64_RE.test(body.auth_clock)) return err400(res, 'bad_auth_clock');
        if (body.auth_ui !== undefined) cfg.auth_ui = body.auth_ui;
        if (body.auth_clock !== undefined) cfg.auth_clock = body.auth_clock;
        cfg.ver += 1;
        return json(res, 200, {});
      }
      // §8.7 rekey — ATOMIC ep+1, wrapped, optional tokens, ver bump
      const wrapped = b64ToBytes(body.wrapped ?? '');
      if (!wrapped || wrapped.length !== 60) return err400(res, 'bad_wrapped');
      if (body.auth_ui !== undefined && !HEX64_RE.test(body.auth_ui)) return err400(res, 'bad_auth_ui');
      if (body.auth_clock !== undefined && !HEX64_RE.test(body.auth_clock)) return err400(res, 'bad_auth_clock');
      const cfg = state.config;
      const newEp = cfg.ep + 1;
      if (newEp > U32_MAX) return err400(res, 'bad_ep');
      cfg.ep = newEp;
      cfg.wrapped = body.wrapped;
      if (body.auth_ui !== undefined) cfg.auth_ui = body.auth_ui;
      if (body.auth_clock !== undefined) cfg.auth_clock = body.auth_clock;
      cfg.ver += 1;
      return json(res, 200, { ep: newEp });
    }

    // ---- everything else needs a config + a valid bearer (§4, L3).
    if (state.config === null) return silent404(res);
    const cfg = state.config;
    let cls = null;
    if (token !== null && tokensEqual(token, cfg.auth_ui)) cls = 'ui';
    else if (token !== null && tokensEqual(token, cfg.auth_clock)) cls = 'clock';
    if (cls === null) return silent404(res); // silent drop, always

    if (req.method === 'GET') {
      if (path === '/config') { // §8.2 — clear params only
        return json(res, 200, {
          kdf: cfg.kdf, kdf_params: cfg.kdf_params, salt: cfg.salt,
          wrapped: cfg.wrapped, ep: cfg.ep, ver: cfg.ver,
        });
      }
      if (path === '/version') return json(res, 200, { proto: '5.1' }); // §17
      if (path === '/rows') { // §9 manifest
        const rows = [...state.rows.values()].map((r) => ({ id: r.id, ver: r.ver, ep: r.ep }))
          .sort((a, b) => (a.id < b.id ? -1 : 1));
        return json(res, 200, { rows });
      }
    }

    const rowMatch = /^\/rows\/([^/]+)$/.exec(path);
    if (rowMatch) {
      const id = decodeURIComponent(rowMatch[1]);
      if (req.method === 'GET') {
        if (!ROW_ID_RE.test(id)) return err400(res, 'bad_id');
        const row = state.rows.get(id);
        if (!row) return notFoundBody(res);
        return json(res, 200, rowEnvelope(row));
      }
      if (req.method === 'PUT' || req.method === 'DELETE') {
        if (cls !== 'ui') { res.writeHead(403, { 'Content-Length': 0 }); return res.end(); } // §9
        // Test hook: MOCK_FAIL_ROW_PUT=<k> fails the k-th row PUT with a 500
        // (simulates a mid-rekey server/CLI failure for the --resume tests).
        if (req.method === 'PUT' && process.env.MOCK_FAIL_ROW_PUT !== undefined) {
          state.failRowPutCount = (state.failRowPutCount ?? 0) + 1;
          if (state.failRowPutCount === Number(process.env.MOCK_FAIL_ROW_PUT)) {
            return json(res, 500, { error: 'mock_fail' });
          }
        }
        if (!takeRateSlot()) return rate429(res);
        if (req.method === 'DELETE') { // §9 ver-conditioned delete
          if (!ROW_ID_RE.test(id)) return err400(res, 'bad_id');
          const v = url.searchParams.get('ver');
          if (v === null || !/^[0-9]+$/.test(v)) return err400(res, 'bad_ver');
          const ver = Number(v);
          if (!Number.isInteger(ver) || ver < 1 || ver > U32_MAX) return err400(res, 'bad_ver');
          const row = state.rows.get(id);
          if (!row) return json(res, 200, {}); // idempotent
          if (row.ver === ver) { state.rows.delete(id); return json(res, 200, {}); } // maxver survives
          return json(res, 200, rowEnvelope(row)); // rebase
        }
        // PUT /rows/{id} — §9 arbitration
        if (!ROW_ID_RE.test(id)) return err400(res, 'bad_id');
        let body;
        try { body = JSON.parse((await readBody(req)).toString('utf8')); } catch { return err400(res, 'bad_json'); }
        if (!body || typeof body !== 'object') return err400(res, 'bad_json');
        if (!isU32(body.ver, 1)) return err400(res, 'bad_ver');
        if (!isU32(body.ep, 1)) return err400(res, 'bad_ep');
        const nonce = b64ToBytes(body.nonce ?? '');
        if (!nonce || nonce.length !== 12) return err400(res, 'bad_nonce');
        const ct = b64ToBytes(body.ct ?? '');
        if (!ct) return err400(res, 'bad_ct');
        if (ct.length > 65536) return err400(res, 'ct_too_large'); // §16
        if (body.ep !== cfg.ep) return err400(res, 'stale_epoch'); // §9/§16
        const mv = state.maxver.get(id) ?? 0;
        if (body.ver > mv) {
          state.rows.set(id, { id, ver: body.ver, ep: body.ep, nonce: body.nonce, ct: body.ct });
          state.maxver.set(id, body.ver);
          return json(res, 200, envelopeOut(id, body.ver, body.ep, body.nonce, body.ct));
        }
        const row = state.rows.get(id);
        if (row) return json(res, 200, rowEnvelope(row)); // silent rebase
        return json(res, 200, { id, ver: mv, deleted: true });
      }
    }

    return silent404(res); // L3
  }

  const server = http.createServer(async (req, res) => {
    try {
      await handle(req, res, new URL(req.url, 'http://mock.local'));
    } catch (e) {
      if (!res.headersSent) err400(res, 'bad_json');
    }
  });
  return await new Promise((resolve) => {
    server.listen(port, host, () => {
      resolve({
        server,
        url: `http://${host}:${server.address().port}`,
        state,
        close: () => { server.closeAllConnections(); return new Promise((r) => server.close(r)); },
      });
    });
  });
}

// -------------------------------------------------- mock §8.5 setup owner

/**
 * Mock crypto owner (§8.5): serves POST /setup/hello and POST /setup/seal on
 * a SoftAP-like local port, with its own X25519 keypair. Derives K_setup and
 * the SAS with the pinned v5.1 derivation, and — unlike the CLI — decrypts
 * the sealed payload with plain node WebCrypto (independent implementation).
 * Returns { server, url, sas: () => '123456', received: () => payload|null,
 *           rejectsSeal: bool (settable), close() }.
 */
export async function startMockSetupOwner({ host = '127.0.0.1', port = 0 } = {}) {
  const own = nodeCrypto.generateKeyPairSync('x25519');
  let session = null; // { cliPubRaw, kSetup }
  let sas = null;
  let received = null;
  let rejectsSeal = false;
  const sealRequests = [];

  const u32be = (u8, off) => new DataView(u8.buffer, u8.byteOffset + off, 4).getUint32(0, false);

  async function deriveSession(cliPubRaw) {
    const spki = Buffer.concat([
      Buffer.from('302a300506032b656e032100', 'hex'), Buffer.from(cliPubRaw),
    ]);
    const cliPub = nodeCrypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    const shared = new Uint8Array(nodeCrypto.diffieHellman({ privateKey: own.privateKey, publicKey: cliPub }));
    // K_setup = HKDF-SHA256(ikm=shared, salt="", info="clock-v5/setup") —
    // implemented with raw WebCrypto (independent of the client lib).
    const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
    const kSetup = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: te.encode('clock-v5/setup') }, ikm, 256));
    const key = await subtle.importKey('raw', kSetup, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mac = new Uint8Array(await subtle.sign('HMAC', key, te.encode('sas')));
    sas = String(u32be(mac, 0) % 1_000_000).padStart(6, '0');
    session = { cliPubRaw, kSetup };
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://192.168.4.1');
    if (req.method === 'POST' && url.pathname === '/setup/hello') {
      const body = JSON.parse((await readBody(req)).toString('utf8'));
      const cliPubRaw = new Uint8Array(Buffer.from(body.cli_pub, 'base64'));
      if (cliPubRaw.length !== 32) return json(res, 400, { error: 'bad_pub' });
      await deriveSession(cliPubRaw);
      const der = own.publicKey.export({ type: 'spki', format: 'der' });
      return json(res, 200, { clock_pub: Buffer.from(der.subarray(der.length - 32)).toString('base64') });
    }
    if (req.method === 'POST' && url.pathname === '/setup/seal') {
      const raw = new Uint8Array(await readBody(req));
      sealRequests.push(raw);
      if (!session) return json(res, 400, { error: 'no_session' });
      if (raw.length < 12 + 16 + 1) return json(res, 400, { error: 'short' });
      const nonce = raw.slice(0, 12), ct = raw.slice(12);
      try {
        const key = await subtle.importKey('raw', session.kSetup, 'AES-GCM', false, ['decrypt']);
        const pt = await subtle.decrypt(
          { name: 'AES-GCM', iv: nonce, additionalData: te.encode('setup'), tagLength: 128 }, key, ct);
        const payload = JSON.parse(new TextDecoder().decode(pt));
        if (rejectsSeal) return json(res, 400, { error: 'rejected' }); // test hook
        received = payload;
        return json(res, 200, {});
      } catch {
        return json(res, 400, { error: 'gcm' });
      }
    }
    return silent404(res);
  });

  return await new Promise((resolve) => {
    server.listen(port, host, () => {
      resolve({
        server,
        url: `http://${host}:${server.address().port}`,
        sas: () => sas,
        received: () => received,
        sealRequestCount: () => sealRequests.length,
        setRejectsSeal: (v) => { rejectsSeal = v; },
        close: () => { server.closeAllConnections(); return new Promise((r) => server.close(r)); },
      });
    });
  });
}
