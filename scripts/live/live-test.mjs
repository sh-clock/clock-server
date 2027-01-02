#!/usr/bin/env node
/*
 * live-test.mjs — LIVE conformance suite for the deployed clock worker
 * (protocol v5.1; §4/§4a/§5/§8/§9/§10/§16/§17 of docs/PROTOCOL_v5.0.txt).
 *
 * Node >= 22 (native fetch + WebSocket), ZERO npm dependencies. The only
 * non-stdlib code loaded is the CLIENT repo's lib/crypto.js — the single
 * source of truth for the wire crypto (the exact file the web client
 * ships), so a pass here proves client<->worker compatibility with ONE
 * crypto implementation, not a re-implementation. It is found at
 * <this-repo>/../../client/lib/crypto.js or via $LIVE_CLIENT_CRYPTO.
 *
 * Usage:
 *   node scripts/live/live-test.mjs                 # full run, incl. the
 *                                                   # ~10-22 min WS idle-close hold
 *   node scripts/live/live-test.mjs --fast          # skip the idle-close hold
 *   node scripts/live/live-test.mjs --destructive   # + full §8 admin lifecycle
 *                                                   # (REGENERATES live state — README first)
 *
 * Credentials are read from env or files, NEVER committed (see README.md):
 *   LIVE_API_BASE            default https://api.sh-clock.workers.dev
 *   LIVE_ADMIN_SECRET        hex64  (or LIVE_ADMIN_SECRET_FILE, or
 *                                    $LIVE_E2E_DIR/ADMIN_SECRET.txt)
 *   LIVE_INVITE_JSON         §8.6 invite JSON (or LIVE_INVITE_FILE, or
 *                            $LIVE_E2E_DIR/TEST_invite.json)
 *   LIVE_PASSWORD            unlock password       (or LIVE_PASSWORD_FILE, or
 *                                    $LIVE_E2E_DIR/PASSWORD.txt)
 *   LIVE_E2E_DIR             default download/e2e state dir (outside this repo)
 *
 * Exit code: 0 = every check that ran passed (skips allowed), 1 = >=1 FAIL,
 * 2 = harness/credential error. With no credentials at all (CI without
 * secrets) the run prints SKIP and exits 0.
 */
'use strict';

import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import path from 'node:path';

const T0 = Date.now();
const ARGV = process.argv.slice(2);
const FAST = ARGV.includes('--fast');
const DESTRUCTIVE = ARGV.includes('--destructive');

// ------------------------------------------------------------------ config

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const E2E_DIR = process.env.LIVE_E2E_DIR
  ?? '/home/z/projects/draft-25f4fb95-08f5-40b0-864e-42ef863de9f6/download/e2e';
const API_BASE = (process.env.LIVE_API_BASE ?? 'https://api.sh-clock.workers.dev').replace(/\/+$/, '');
const WS_URL = API_BASE.replace(/^http/, 'ws') + '/ws';

function readCredential(envVar, fileVar, defaultFile) {
  const fromEnv = (process.env[envVar] ?? '').trim();
  if (fromEnv) return fromEnv;
  const file = process.env[fileVar] ?? (E2E_DIR ? path.join(E2E_DIR, defaultFile) : null);
  if (file && fs.existsSync(file)) return fs.readFileSync(file, 'utf8').trim();
  return null;
}

function findCryptoLib() {
  if (process.env.LIVE_CLIENT_CRYPTO) return process.env.LIVE_CLIENT_CRYPTO;
  const cands = [
    path.resolve(REPO_ROOT, '..', 'client', 'lib', 'crypto.js'), // sibling checkout
    path.resolve(REPO_ROOT, '..', '..', 'repos', 'client', 'lib', 'crypto.js'),
  ];
  for (const c of cands) if (fs.existsSync(c)) return c;
  return null;
}

const ADMIN_SECRET = readCredential('LIVE_ADMIN_SECRET', 'LIVE_ADMIN_SECRET_FILE', 'ADMIN_SECRET.txt');
const INVITE_JSON = readCredential('LIVE_INVITE_JSON', 'LIVE_INVITE_FILE', 'TEST_invite.json');
const PASSWORD = readCredential('LIVE_PASSWORD', 'LIVE_PASSWORD_FILE', 'PASSWORD.txt');
const CRYPTO_LIB = findCryptoLib();

// ------------------------------------------------------------------ helpers

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (s) => new Uint8Array((s.match(/../g) ?? []).map((h) => parseInt(h, 16)));
const b64 = (u8) => Buffer.from(u8).toString('base64');
const rnd = (n) => { // getRandomValues is capped at 65536 bytes per call
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(i + 65536, n)));
  return out;
};
const today = () => new Date().toISOString().slice(0, 10);

// ---- check ledger --------------------------------------------------------
const results = [];
let nPass = 0, nFail = 0, nSkip = 0;

function check(name, cond, detail) {
  const ok = !!cond;
  results.push({ name, ok });
  if (ok) nPass++; else nFail++;
  console.log((ok ? '  [PASS] ' : '  [FAIL] ') + name + (detail ? '  — ' + detail : ''));
  return ok;
}
function skip(name, why) {
  results.push({ name, ok: null });
  nSkip++;
  console.log('  [SKIP] ' + name + ' — ' + why);
}
function info(msg) { console.log('  [info] ' + msg); }
function section(title) { console.log('\n== ' + title + ' =='); }
function mask(s) { return s ? s.slice(0, 4) + '…(' + s.length + ' chars)' : '(none)'; }

function summary() {
  console.log('\n' + '='.repeat(72));
  console.log(`SUMMARY: ${nPass} PASS, ${nFail} FAIL, ${nSkip} SKIP  (${((Date.now() - T0) / 1000).toFixed(0)}s)`);
  for (const r of results) if (r.ok === false) console.log('  FAILED: ' + r.name);
  console.log('='.repeat(72));
}

// ---- HTTP ----------------------------------------------------------------
async function req(method, p, { token, body, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h.Authorization = 'Bearer ' + token;
  let payload;
  if (body !== undefined) {
    h['Content-Type'] = h['Content-Type'] ?? 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const r = await fetch(API_BASE + p, { method, headers: h, body: payload });
  const text = await r.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* keep null */ }
  return { status: r.status, text, headers: r.headers, json };
}

// §5 silent-drop shape of a response (used for byte-level comparison).
function dropShape(r) {
  return {
    status: r.status,
    body: r.text,
    wwwAuth: r.headers.get('www-authenticate'),
    cache: ['cache-control', 'etag', 'last-modified', 'expires', 'pragma']
      .filter((h) => r.headers.get(h) !== null),
    headerNames: [...r.headers.keys()].map((s) => s.toLowerCase()).sort().join(','),
  };
}

async function getManifest(token) {
  const r = await req('GET', '/rows', { token });
  if (r.status !== 200) throw new Error('manifest ' + r.status + ' ' + r.text);
  return r.json.rows;
}
const manifestHas = async (token, id) =>
  (await getManifest(token)).some((row) => row.id === id);

/** DELETE a row, ver-conditioned, retrying once on silent rebase (§9). */
async function deleteRowRetry(token, id) {
  for (let i = 0; i < 3; i++) {
    const g = await req('GET', '/rows/' + id, { token });
    if (g.status === 404) return true; // absent -> idempotent
    if (g.status !== 200) return false;
    const ver = g.json?.ver;
    const d = await req('DELETE', '/rows/' + id + '?ver=' + ver, { token });
    if (d.status === 200 && d.json && d.json.id === undefined) return true; // 200 {}
    // else: silent rebase envelope -> loop with the returned ver
  }
  return false;
}

/** Wait until the fixed 60s rate window (§16: floor(now/60000)) rolls over. */
async function nextRateWindow() {
  const win = Math.floor(Date.now() / 60_000);
  while (Math.floor(Date.now() / 60_000) === win) await sleep(1000);
  await sleep(1500); // margin for in-flight requests of the old window
}

// ------------------------------------------------------------------ crypto

const require2 = createRequire(import.meta.url);
let C = null; // client lib namespace
let KEYS = null; // { K_data, K_c2u, AUTH_UI } (hex tokens derived separately)
let UI = null, CLOCK = null, INVITE = null;

async function unlockFromInvite() {
  INVITE = JSON.parse(INVITE_JSON);
  if (INVITE.v !== 1) throw new Error('invite v mismatch: ' + INVITE.v);
  const kek = await C.deriveKekFromPassword(PASSWORD, unhex(INVITE.salt), INVITE.kdf_params);
  const aes1 = await C.unwrapAes1(kek, Buffer.from(INVITE.wrapped, 'base64'));
  const keys = await C.deriveSubkeys(aes1);
  UI = hex(keys.AUTH_UI);
  if (UI !== String(INVITE.auth_ui).toLowerCase()) {
    throw new Error('invite unlock FAILED: derived AUTH_UI != invite.auth_ui ' +
      '(password wrong, or the live config was re-bootstrapped since the invite was saved)');
  }
  KEYS = keys;
  // AUTH_CLOCK is clock-only (§3/C5); the harness derives it purely to prove
  // the clock class CANNOT write (§9) — the key security property under test.
  CLOCK = hex(await C.hkdf(aes1, C.DOMAIN('AUTH_CLOCK')));
}

async function wrapAes1(kek, aes1) {
  const nonce = rnd(12);
  const ct = await C.gcmEncrypt(kek, nonce, aes1, C.enc.ascii('boot'));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce); out.set(ct, 12);
  return b64(out);
}

// ------------------------------------------------------------------ sections

/** §5: no-auth / bad token / unknown route -> byte-identical EMPTY 404s. */
async function sectionSilentDrop() {
  section('§5 silent drop — identical EMPTY 404s');
  const samples = [
    ['no auth on /config', await req('GET', '/config', {})],
    ['bad hex64 token on /config', await req('GET', '/config', { token: 'deadbeef'.repeat(8) })],
    ['garbage bearer on /config', await req('GET', '/config', { token: 'not-a-token' })],
    ['unknown route, no auth', await req('GET', '/no-such-route-' + hex(rnd(4)), {})],
    ['no auth on /version', await req('GET', '/version', {})],
  ];
  for (const [label, r] of samples) {
    check(`${label} -> 404`, r.status === 404, 'got ' + r.status);
    check(`${label} -> empty body`, r.text === '', 'body=' + JSON.stringify(r.text.slice(0, 60)));
    check(`${label} -> no WWW-Authenticate`, r.headers.get('www-authenticate') === null);
    check(`${label} -> no cache headers`,
      ['cache-control', 'etag', 'last-modified', 'expires', 'pragma']
        .every((h) => r.headers.get(h) === null));
  }
  const shapes = samples.map(([, r]) => dropShape(r));
  check('all silent 404s byte-identical (status+body)',
    shapes.every((s) => s.status === shapes[0].status && s.body === shapes[0].body));
  check('silent 404s carry Content-Length: 0',
    samples.every(([, r]) => ['0', null].includes(r.headers.get('content-length'))),
    'observed: ' + samples.map(([, r]) => String(r.headers.get('content-length'))).join('/'));
  check('silent 404s have identical header-name sets',
    shapes.every((s) => s.headerNames === shapes[0].headerNames),
    shapes[0].headerNames);
}

/** §8.1 gate: admin routes with a WRONG secret are silent 404s (no state change). */
async function sectionAdminGate() {
  section('§8.1 admin gate — wrong secret -> empty 404 (non-destructive)');
  const wrong = '00'.repeat(32);
  for (const route of ['/bootstrap', '/bootstrap/tokens', '/bootstrap/rewrap', '/bootstrap/rekey']) {
    const r = await req('PUT', route, { token: wrong, body: { kdf: 'argon2id' } });
    check(`wrong-secret PUT ${route} -> 404`, r.status === 404, 'got ' + r.status);
    check(`wrong-secret PUT ${route} -> empty body`, r.text === '');
    check(`wrong-secret PUT ${route} -> no WWW-Authenticate`, r.headers.get('www-authenticate') === null);
  }
}

/** §4a: CORS preflights + grants; /internal/* gets NO grant. */
async function sectionCors() {
  section('§4a CORS (browser clients)');
  const pre = await req('OPTIONS', '/config', {
    headers: {
      Origin: 'https://client.sh-clock.workers.dev',
      'Access-Control-Request-Method': 'PUT',
      'Access-Control-Request-Headers': 'authorization, content-type',
    },
  });
  check('OPTIONS preflight -> 204', pre.status === 204, 'got ' + pre.status);
  check('preflight grants Allow-Origin: *', pre.headers.get('access-control-allow-origin') === '*');
  check('preflight Allow-Methods includes PUT/DELETE/OPTIONS',
    ['PUT', 'DELETE', 'OPTIONS'].every((m) => (pre.headers.get('access-control-allow-methods') ?? '').includes(m)),
    pre.headers.get('access-control-allow-methods'));
  check('preflight Allow-Headers includes Authorization',
    (pre.headers.get('access-control-allow-headers') ?? '').toLowerCase().includes('authorization'));

  const pre2 = await req('OPTIONS', '/rows/alm:x', {
    headers: { Origin: 'https://client.sh-clock.workers.dev', 'Access-Control-Request-Method': 'DELETE' },
  });
  check('OPTIONS preflight on /rows/{id} -> 204 + grant',
    pre2.status === 204 && pre2.headers.get('access-control-allow-origin') === '*');

  const r404 = await req('GET', '/definitely-unknown-' + hex(rnd(4)), {});
  check('Allow-Origin present on a 404 (silent drop still carries the grant)',
    r404.status === 404 && r404.headers.get('access-control-allow-origin') === '*');

  for (const p of ['/internal', '/internal/backup', '/internal/other']) {
    const g = await req('GET', p, {});
    check(`GET ${p} -> 404 empty (not internet-routable)`, g.status === 404 && g.text === '');
    check(`GET ${p} -> NO CORS grant`, g.headers.get('access-control-allow-origin') === null,
      'got ' + g.headers.get('access-control-allow-origin'));
    const pu = await req('PUT', p, { body: '{}' });
    check(`PUT ${p} -> 404 empty, NO CORS grant`,
      pu.status === 404 && pu.text === '' && pu.headers.get('access-control-allow-origin') === null);
  }
  // Observation only: the preflight branch runs before the /internal/ block,
  // so OPTIONS /internal/* does get a 204 grant. It grants nothing — no
  // actual cross-origin request against /internal/* can ever succeed.
  const preI = await req('OPTIONS', '/internal/backup', {
    headers: { Origin: 'https://client.sh-clock.workers.dev', 'Access-Control-Request-Method': 'GET' },
  });
  info('OPTIONS /internal/backup (preflight branch) -> ' + preI.status +
    ', Allow-Origin=' + preI.headers.get('access-control-allow-origin') +
    ' — grant is inert: only the preflight is answered, real requests 404.');
}

/** §8.2 /config shape (+ §17 /version). */
async function sectionConfigAndVersion() {
  section('§8.2 GET /config shape');
  const r = await req('GET', '/config', { token: UI });
  check('/config -> 200 (AUTH_UI)', r.status === 200, r.status + ' ' + r.text.slice(0, 80));
  const cfg = r.json ?? {};
  check('kdf == "argon2id"', cfg.kdf === 'argon2id', String(cfg.kdf));
  check('kdf_params == {m_kib:65536,t:3,p:1}',
    cfg.kdf_params && cfg.kdf_params.m_kib === 65536 && cfg.kdf_params.t === 3 && cfg.kdf_params.p === 1,
    JSON.stringify(cfg.kdf_params));
  check('salt is hex32', /^[0-9a-f]{32}$/.test(String(cfg.salt ?? '')));
  check('wrapped is b64 of exactly 60 bytes',
    Buffer.from(String(cfg.wrapped ?? ''), 'base64').length === 60);
  check('ep is u32 >= 1', Number.isInteger(cfg.ep) && cfg.ep >= 1, 'ep=' + cfg.ep);
  check('ver is u32 >= 1', Number.isInteger(cfg.ver) && cfg.ver >= 1, 'ver=' + cfg.ver);
  const keys = Object.keys(cfg).sort().join(',');
  check('clear params only — private column / auth tokens absent',
    keys === 'ep,kdf,kdf_params,salt,ver,wrapped', 'keys=' + keys);
  check('config matches the saved invite (salt+wrapped+ep)',
    cfg.salt === INVITE.salt && cfg.wrapped === INVITE.wrapped && cfg.ep === INVITE.ep);
  const rc = await req('GET', '/config', { token: CLOCK });
  check('/config -> 200 with AUTH_CLOCK too (either class may read)', rc.status === 200);

  section('§17 GET /version');
  for (const [label, tok] of [['AUTH_UI', UI], ['AUTH_CLOCK', CLOCK]]) {
    const v = await req('GET', '/version', { token: tok });
    check(`/version (${label}) -> {"proto":"5.1"}`,
      v.status === 200 && v.json && v.json.proto === '5.1', v.status + ' ' + v.text);
  }
  return cfg;
}

/** §9 row arbitration on a per-run id; §16 clock-class write rejection. */
async function sectionRows(cfg) {
  section('§9 row arbitration (ver/ep RMW law) — per-run ids');
  const runId = crypto.randomUUID();
  const id = 'alm:lt-' + runId; // uuid is [0-9a-] — inside the §6 id charset
  const idClock = 'alm:lt-clk-' + runId;
  const ep = cfg.ep;
  const payloadA = { kind: 'once', date: today(), hh: 7, mm: 30, label: 'live-test', enabled: true, require_exit: false };
  const envA = await C.encryptRow(KEYS.K_data, id, 1, ep, payloadA);
  const envB = await C.encryptRow(KEYS.K_data, id, 1, ep, { ...payloadA, label: 'stale-should-not-land' });

  // 1. fresh create at ver=1
  const p1 = await req('PUT', '/rows/' + id, { token: UI, body: { ver: 1, ep, nonce: envA.nonce, ct: envA.ct } });
  check('PUT ver=1 -> 200 accept (echoed envelope)',
    p1.status === 200 && p1.json?.ver === 1 && p1.json?.nonce === envA.nonce && p1.json?.ct === envA.ct,
    p1.status + ' ' + p1.text.slice(0, 80));

  // 2. ver=1 again (different envelope) -> silent rebase with the LIVE body
  const p2 = await req('PUT', '/rows/' + id, { token: UI, body: { ver: 1, ep, nonce: envB.nonce, ct: envB.ct } });
  check('PUT ver=1 again -> silent rebase (returns CURRENT envelope, not ours)',
    p2.status === 200 && p2.json?.ver === 1 && p2.json?.nonce === envA.nonce && p2.json?.ct === envA.ct,
    p2.status + ' ' + p2.text.slice(0, 80));

  // 3. manifest + GET + decrypt round-trip
  check('manifest contains the row (ver=1)', await manifestHas(UI, id));
  const g1 = await req('GET', '/rows/' + id, { token: UI });
  let dec = null;
  try { dec = await C.decryptRow(KEYS.K_data, g1.json); } catch { /* dec stays null */ }
  check('GET row -> 200 and payload decrypts (client crypto round-trip)',
    g1.status === 200 && dec?.payload?.label === 'live-test');

  // 4. ver-conditioned DELETE + not_found + manifest exclusion
  const d1 = await req('DELETE', '/rows/' + id + '?ver=1', { token: UI });
  check('DELETE ?ver=1 -> 200 {}', d1.status === 200 && d1.json && Object.keys(d1.json).length === 0,
    d1.status + ' ' + d1.text);
  const g2 = await req('GET', '/rows/' + id, { token: UI });
  check('GET after delete -> 404 {"error":"not_found"} (has a body — asymmetric with silent 404)',
    g2.status === 404 && g2.json?.error === 'not_found', g2.status + ' ' + g2.text);
  check('manifest excludes the row after delete', !(await manifestHas(UI, id)));

  // 5. re-create below the surviving maxver floor
  const p3 = await req('PUT', '/rows/' + id, { token: UI, body: { ver: 1, ep, nonce: envA.nonce, ct: envA.ct } });
  check('PUT ver=1 after delete -> rebase {"deleted":true} (maxver floor survives)',
    p3.status === 200 && p3.json?.deleted === true && p3.json?.ver === 1, p3.status + ' ' + p3.text);
  const p4 = await req('PUT', '/rows/' + id, { token: UI, body: { ver: 2, ep, nonce: envB.nonce, ct: envB.ct } });
  check('PUT ver=2 after delete -> ACCEPT (fresh create above the floor)',
    p4.status === 200 && p4.json?.ver === 2 && p4.json?.nonce === envB.nonce, p4.status + ' ' + p4.text.slice(0, 80));
  const man = await getManifest(UI);
  const entry = man.find((row) => row.id === id);
  check('manifest contains the row at ver=2', entry?.ver === 2, JSON.stringify(entry));

  // 6. idempotent delete + stale-epoch delete rebase path
  const d2 = await req('DELETE', '/rows/' + id + '?ver=2', { token: UI });
  const d3 = await req('DELETE', '/rows/' + id + '?ver=2', { token: UI });
  check('DELETE ?ver=2 -> 200 {} then idempotent 200 {}',
    d2.status === 200 && d3.status === 200 && (d3.json && Object.keys(d3.json).length === 0),
    d2.status + '/' + d3.status);

  // 7. §16 ct cap boundary: 64KiB+1 rejected, exactly 64KiB accepted
  const bigBody = (n) => ({ ver: 99, ep, nonce: b64(rnd(12)), ct: b64(rnd(n)) });
  const over = await req('PUT', '/rows/' + id, { token: UI, body: bigBody(65537) });
  check('PUT ct = 64KiB+1 -> 400', over.status === 400, over.status + ' ' + over.text);
  info('ct_too_large error body: ' + over.text);
  const at = await req('PUT', '/rows/' + id, { token: UI, body: { ver: 3, ep, nonce: b64(rnd(12)), ct: b64(rnd(65536)) } });
  check('PUT ct = exactly 64KiB -> 200 (cap is inclusive)', at.status === 200 && at.json?.ver === 3,
    at.status + ' ' + at.text.slice(0, 60));
  await req('DELETE', '/rows/' + id + '?ver=3', { token: UI });

  // 8. bad id charset -> 400
  const badId = await req('PUT', '/rows/BAD_UPPERCASE', { token: UI, body: { ver: 1, ep, nonce: b64(rnd(12)), ct: b64(rnd(64)) } });
  check('PUT /rows/BAD_UPPERCASE -> 400 bad_id', badId.status === 400, badId.status + ' ' + badId.text);
  const badIdG = await req('GET', '/rows/SPACE%20ID', { token: UI });
  check('GET /rows/<bad charset> -> 400 bad_id', badIdG.status === 400, badIdG.status + ' ' + badIdG.text);

  // 9. §9/§16: the clock bearer must NEVER write rows (capability, 403 empty)
  section('§9/§16 clock-class write rejection (KEY security property)');
  const envC = await C.encryptRow(KEYS.K_data, idClock, 1, ep, payloadA);
  const cw = await req('PUT', '/rows/' + idClock, { token: CLOCK, body: { ver: 1, ep, nonce: envC.nonce, ct: envC.ct } });
  check('clock-class PUT /rows -> 403 with EMPTY body', cw.status === 403 && cw.text === '',
    cw.status + ' body=' + JSON.stringify(cw.text));
  const cd = await req('DELETE', '/rows/' + idClock + '?ver=1', { token: CLOCK });
  check('clock-class DELETE /rows -> 403 with EMPTY body', cd.status === 403 && cd.text === '',
    cd.status + ' body=' + JSON.stringify(cd.text));
  const cr = await req('GET', '/rows/' + idClock, { token: CLOCK });
  check('clock-class GET missing row -> 404 not_found (reads ARE allowed for either class)',
    cr.status === 404 && cr.json?.error === 'not_found', cr.status + ' ' + cr.text);
  const cm = await req('GET', '/rows', { token: CLOCK });
  check('clock-class GET /rows manifest -> 200', cm.status === 200 && Array.isArray(cm.json?.rows));

  return { runId, id, idClock, rateId: 'alm:lt-rate-' + runId };
}

/** §16: hammer writes until the 429, then prove reads are unrated. */
async function sectionRateLimit(scratch) {
  section('§16 rate limit — 120 row writes/min -> 429 {"error":"rate"}');
  const body = { ver: 1, ep: (await req('GET', '/config', { token: UI })).json.ep,
    nonce: b64(rnd(12)), ct: b64(rnd(64)) };
  const first = await req('PUT', '/rows/' + scratch.rateId, { token: UI, body });
  check('scratch row PUT ver=1 -> 200', first.status === 200, first.status + ' ' + first.text.slice(0, 60));

  let hit429 = null, attempts = 0, allOk = true;
  const deadline = Date.now() + 300_000;
  while (attempts < 400 && Date.now() < deadline) {
    attempts++;
    const r = await req('PUT', '/rows/' + scratch.rateId, { token: UI, body });
    if (r.status === 429) { hit429 = r; break; }
    if (r.status !== 200) { allOk = false; info('unexpected ' + r.status + ' ' + r.text + ' at attempt ' + attempts); break; }
  }
  check('hammering PUTs hits 429', hit429 !== null, attempts + ' attempts, no 429');
  if (hit429) {
    check('429 body is {"error":"rate"}', hit429.json?.error === 'rate', hit429.text);
    check('429 carries Retry-After', hit429.headers.get('retry-after') === '1',
      'retry-after=' + hit429.headers.get('retry-after'));
    check('all pre-429 writes were 200 (silent rebases)', allOk);
    info('429 fired after ' + attempts + ' hammer attempts (budget is 120/min, minus this run\'s earlier writes)');
  }
  const g = await req('GET', '/rows', { token: UI });
  check('GET /rows still 200 while write-rated (reads unrated)', g.status === 200);
  const gr = await req('GET', '/rows/' + scratch.rateId, { token: UI });
  check('GET row still 200 while write-rated', gr.status === 200);
}

/** §10 WS: sub-protocol auth, relays, replay window, class isolation. */
async function sectionWebsocket() {
  section('§10 websocket radar (sub-protocol auth, relays, replay, isolation)');

  // §4a: an offer that is not "clock.v5.<hex64>" is ignored for auth ->
  // no credential at all -> the upgrade must be refused (silent).
  for (const [label, protos] of [
    ["non-clock sub-protocol offer ('chat')", ['chat']],
    ['clock.v5.<unknown token>', ['clock.v5.' + '00'.repeat(32)]],
  ]) {
    let opened = false;
    try {
      const ws = new WebSocket(WS_URL, protos);
      ws.binaryType = 'arraybuffer';
      await new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error('timeout')), 8000);
        ws.onopen = () => { opened = true; clearTimeout(t); res(); };
        ws.onerror = () => { clearTimeout(t); rej(new Error('refused')); };
      });
      ws.close();
    } catch { /* refused, as required */ }
    check(`WS upgrade refused: ${label}`, !opened);
  }

  const openSub = (token) => new Promise((res, rej) => {
    const ws = new WebSocket(WS_URL, ['clock.v5.' + token]);
    ws.binaryType = 'arraybuffer';
    const t = setTimeout(() => rej(new Error('open timeout')), 10000);
    ws.onopen = () => { clearTimeout(t); res(ws); };
    ws.onerror = () => { clearTimeout(t); rej(new Error('upgrade refused')); };
  });
  const ui = await openSub(UI);
  const clock = await openSub(CLOCK);
  check('ui socket open via sub-protocol; server echoes the accepted protocol',
    ui.protocol === 'clock.v5.' + UI, 'protocol=' + ui.protocol);
  check('clock socket open via sub-protocol; protocol echoed',
    clock.protocol === 'clock.v5.' + CLOCK, 'protocol=' + clock.protocol);

  const frames = { ui: [], clock: [] };
  const recv = { ui: 0, clock: 0 };
  ui.onmessage = (e) => { frames.ui.push(new Uint8Array(e.data)); recv.ui++; };
  clock.onmessage = (e) => { frames.clock.push(new Uint8Array(e.data)); recv.clock++; };
  await sleep(500);

  // ui -> clock: status relay
  const t1 = Math.floor(Date.now() / 1000);
  ui.send(await C.buildWsFrame(KEYS.K_c2u, C.WS_KIND.STATUS, { src: 'ui', state: 'away' }, t1));
  await sleep(1000);
  let dec = null;
  if (frames.clock.length >= 1) { try { dec = await C.parseWsFrame(KEYS.K_c2u, frames.clock[0], t1); } catch {} }
  check('ui->clock status frame relayed + decrypts (state="away")',
    frames.clock.length === 1 && dec?.plaintext?.state === 'away',
    'clock frames=' + frames.clock.length);
  check('status did NOT relay to any ui socket (own-class isolation, part 1)', frames.ui.length === 0);

  // replay window: stale ts dropped silently
  ui.send(await C.buildWsFrame(KEYS.K_c2u, C.WS_KIND.STATUS, { src: 'ui' }, t1 - 400));
  await sleep(1000);
  check('stale-ts frame (now-400s) silently dropped (|ts|>120s window)',
    frames.clock.length === 1 && frames.ui.length === 0, 'clock=' + frames.clock.length + ' ui=' + frames.ui.length);

  // clock -> ui: ring event relay
  const t2 = Math.floor(Date.now() / 1000);
  clock.send(await C.buildWsFrame(KEYS.K_c2u, C.WS_KIND.EVENT,
    { event: 'ring', alm: 'alm:lt-idle', date: today(), occ: 'aabbccddeeff0011' }, t2));
  await sleep(1000);
  let dec2 = null;
  if (frames.ui.length >= 1) { try { dec2 = await C.parseWsFrame(KEYS.K_c2u, frames.ui[0], t2); } catch {} }
  check('clock->ui ring event relayed + decrypts',
    frames.ui.length === 1 && dec2?.plaintext?.event === 'ring', 'ui frames=' + frames.ui.length);

  // second ui->clock status: relays to clock only; ui still exactly 1 frame
  const t3 = Math.floor(Date.now() / 1000);
  ui.send(await C.buildWsFrame(KEYS.K_c2u, C.WS_KIND.STATUS, { src: 'ui', state: 'present' }, t3));
  await sleep(1000);
  check('own-class isolation (part 2): ui frames reach ONLY clock sockets',
    frames.clock.length === 2 && frames.ui.length === 1,
    'clock=' + frames.clock.length + ' ui=' + frames.ui.length);

  // malformed frames: dropped silently, socket stays up
  ui.send(rnd(5)); // too short
  ui.send('hello'); // text frame — ignored
  await sleep(1000);
  check('malformed/too-short/text frames dropped silently, sockets stay open',
    frames.clock.length === 2 && frames.ui.length === 1 &&
    ui.readyState === WebSocket.OPEN && clock.readyState === WebSocket.OPEN,
    'clock=' + frames.clock.length + ' ui=' + frames.ui.length);

  ui.close();
  clock.close();
  await sleep(300);
}

/**
 * §10 WS_IDLE_CLOSE live proof: two FRESH sockets, zero frames sent, hold
 * until the SERVER closes both. Expected: first sweep ~600s after the
 * earliest live socket; the sweep reschedules +600s while any socket is
 * live, so the close must land near 600s (the S52 fix arms the sweep
 * at the earliest live-socket deadline); the harness waits up to 1400s
 * and ASSERTS <= 700s, recording the actual elapsed time.
 */
async function sectionIdleClose() {
  section('§10 WS_IDLE_CLOSE live proof — idle sockets closed by the server');
  const openSub = (token) => new Promise((res, rej) => {
    const ws = new WebSocket(WS_URL, ['clock.v5.' + token]);
    ws.binaryType = 'arraybuffer';
    const t = setTimeout(() => rej(new Error('open timeout')), 10000);
    ws.onopen = () => { clearTimeout(t); res(ws); };
    ws.onerror = () => { clearTimeout(t); rej(new Error('upgrade refused')); };
  });
  const ui = await openSub(UI);
  const clock = await openSub(CLOCK);
  const t0 = Date.now();
  let received = 0;
  ui.onmessage = clock.onmessage = () => received++;
  info('both sockets idle (no frames, no pings) — holding up to 1400s…');

  const waitClose = (ws, label) => new Promise((res) => {
    const started = Date.now();
    const t = setTimeout(() => res({ label, closed: false, elapsed: Date.now() - started }),
      Math.max(0, 1400_000 - (started - t0)));
    ws.onclose = (e) => {
      clearTimeout(t);
      res({ label, closed: true, code: e.code, reason: e.reason, elapsed: Date.now() - started });
    };
    ws.onerror = () => { /* undici fires error before close for abnormal closes */ };
  });
  // heartbeat log so a background tail shows progress
  const beat = setInterval(() => {
    console.log('  [info] idle-hold ' + Math.round((Date.now() - t0) / 1000) +
      's — ui=' + ui.readyState + ' clock=' + clock.readyState);
  }, 60_000);
  beat.unref();
  const [a, b] = await Promise.all([waitClose(ui, 'ui'), waitClose(clock, 'clock')]);
  clearInterval(beat);
  const secs = (ms) => (ms / 1000).toFixed(1) + 's';
  check('server closed the idle ui socket (no client frames sent)',
    a.closed, 'still open after 1400s (readyState ' + ui.readyState + ')');
  check('server closed the idle clock socket (no client frames sent)',
    b.closed, 'still open after 1400s (readyState ' + clock.readyState + ')');
  check('no frames were ever received on either idle socket', received === 0, 'received=' + received);
  check('idle closes arrive with code 1000 ("idle")',
    a.closed && b.closed && a.code === 1000 && b.code === 1000,
    'codes: ui=' + a.code + '/' + JSON.stringify(a.reason) + ' clock=' + b.code + '/' + JSON.stringify(b.reason));
  // S52 audit F3.2: the idle fix (>= close + earliest-deadline arming)
  // must be PINNED — the pre-fix sweep closed in (600,1200]s (1145s
  // observed). Anything later than 700s is a regression of the fix
  // (alarm scheduling is allowed a small grace for DO wake latency).
  check('idle close fires promptly (~600s, not the pre-fix 1145s sweep)',
    a.closed && b.closed && a.elapsed <= 700_000 && b.elapsed <= 700_000,
    'ui=' + secs(a.elapsed) + ' clock=' + secs(b.elapsed) + ' (bound: 700.0s)');
  info('ui socket closed by the server after ' + secs(a.elapsed) + ' idle (code ' + a.code + ' "' + a.reason + '")');
  info('clock socket closed by the server after ' + secs(b.elapsed) + ' idle (code ' + b.code + ' "' + b.reason + '")');
  info('WS_IDLE_CLOSE is 600s; since the S52 fix the sweep arms at the earliest live-socket');
  info('deadline and closes AT it — expected close is ~600-610s (the 700s check above pins it).');
}

// ------------------------------------------------------- destructive (§8)

/** Full §8 admin lifecycle. REGENERATES live state; restores the invite
 *  config + row snapshot at the end. Only ever run against the TEST worker. */
async function sectionDestructive(cfg0) {
  section('§8 admin lifecycle — DESTRUCTIVE (regenerates live state, then restores)');

  // Snapshot EVERYTHING that must survive (config params, tokens, all rows).
  const origAuthClock = CLOCK; // derived at unlock: hkdf(aes1, AUTH_CLOCK)
  const manifest0 = await getManifest(UI);
  const rows0 = [];
  for (const m of manifest0) {
    const r = await req('GET', '/rows/' + m.id, { token: UI });
    if (r.status !== 200) throw new Error('snapshot: GET ' + m.id + ' -> ' + r.status);
    rows0.push(r.json);
  }
  info('snapshot: ' + rows0.length + ' row(s), ep=' + cfg0.ep + ', ver=' + cfg0.ver +
    ', salt=' + cfg0.salt.slice(0, 8) + '…');

  // §8.1 non-force on an existing config -> 409 (safe: validated, not applied)
  const validBody = (over = {}) => ({
    kdf: cfg0.kdf, kdf_params: cfg0.kdf_params, salt: cfg0.salt, wrapped: cfg0.wrapped,
    auth_ui: UI, auth_clock: origAuthClock, ...over,
  });
  const r409 = await req('PUT', '/bootstrap', { token: ADMIN_SECRET, body: validBody() });
  check('PUT /bootstrap without force on existing config -> 409 {"error":"exists"}',
    r409.status === 409 && r409.json?.error === 'exists', r409.status + ' ' + r409.text);
  const rEp = await req('PUT', '/bootstrap', { token: ADMIN_SECRET, body: validBody({ ep: cfg0.ep }) });
  check('PUT /bootstrap with "ep" but no force -> 400 (ep is force-only, §8.1 A6)',
    rEp.status === 400, rEp.status + ' ' + rEp.text);

  // ---- Phase 1: force-wipe + FRESH config -------------------------------
  let phase = 'fresh-bootstrap';
  let uiNow = UI, clockNow = CLOCK, keysNow = KEYS;
  let aes1F = null, kekF = null, cfgF = null;
  let restoreOk = true;
  try {
    const saltF = rnd(16);
    aes1F = rnd(32);
    kekF = await C.deriveKekFromPassword(PASSWORD, saltF, { m_kib: 65536, t: 3, p: 1 });
    const wrappedF = await wrapAes1(kekF, aes1F);
    const uiF = hex((await C.deriveSubkeys(aes1F)).AUTH_UI);
    const clockF = hex(await C.hkdf(aes1F, C.DOMAIN('AUTH_CLOCK')));
    const rb = await req('PUT', '/bootstrap', {
      token: ADMIN_SECRET,
      body: { force: true, kdf: 'argon2id', kdf_params: { m_kib: 65536, t: 3, p: 1 },
        salt: hex(saltF), wrapped: wrappedF, auth_ui: uiF, auth_clock: clockF },
    });
    check('force-wipe + fresh bootstrap -> 200 {"ver":1,"ep":1}',
      rb.status === 200 && rb.json?.ver === 1 && rb.json?.ep === 1, rb.status + ' ' + rb.text);
    uiNow = uiF; clockNow = clockF; keysNow = await C.deriveSubkeys(aes1F);
    const cfgFres = await req('GET', '/config', { token: uiNow });
    cfgF = cfgFres.json;
    check('fresh /config shows the NEW salt/wrapped at ep=1',
      cfgFres.status === 200 && cfgF.salt === hex(saltF) && cfgF.wrapped === wrappedF && cfgF.ep === 1);
    const manF = await getManifest(uiNow);
    check('force-wipe removed ALL rows (manifest empty)', manF.length === 0,
      manF.length + ' row(s) left: ' + manF.map((r) => r.id).join(','));
    const oldTok = await req('GET', '/config', { token: UI });
    check('the OLD (pre-wipe) AUTH_UI is now a silent 404',
      oldTok.status === 404 && oldTok.text === '');

    // ---- Phase 2: §8.4 token rotation (non-destructive) -----------------
    phase = 'tokens';
    const ui2 = hex((await C.deriveSubkeys(rnd(32))).AUTH_UI); // any hex64
    const rt = await req('PUT', '/bootstrap/tokens', { token: ADMIN_SECRET, body: { auth_ui: ui2 } });
    check('PUT /bootstrap/tokens rotation -> 200 {}', rt.status === 200 && rt.json && Object.keys(rt.json).length === 0,
      rt.status + ' ' + rt.text);
    const deadUi = await req('GET', '/config', { token: uiNow });
    check('rotated-away AUTH_UI is a silent 404 immediately',
      deadUi.status === 404 && deadUi.text === '');
    const liveUi = await req('GET', '/config', { token: ui2 });
    check('new AUTH_UI works', liveUi.status === 200);
    const liveClk = await req('GET', '/version', { token: clockNow });
    check('untouched AUTH_CLOCK still works (tokens rotation touches nothing else)',
      liveClk.status === 200 && liveClk.json?.proto === '5.1');
    uiNow = ui2;
    const noFields = await req('PUT', '/bootstrap/tokens', { token: ADMIN_SECRET, body: {} });
    check('PUT /bootstrap/tokens with no fields -> 400', noFields.status === 400, noFields.status + ' ' + noFields.text);

    // ---- Phase 3: §8.3 rewrap (Type A: same AES1, new wrap) -------------
    phase = 'rewrap';
    const wrappedR = await wrapAes1(kekF, aes1F); // same AES1, fresh nonce
    const rr = await req('PUT', '/bootstrap/rewrap', { token: ADMIN_SECRET, body: { wrapped: wrappedR } });
    check('PUT /bootstrap/rewrap -> 200 {}', rr.status === 200, rr.status + ' ' + rr.text);
    const cfgR = (await req('GET', '/config', { token: uiNow })).json;
    check('rewrap replaced the wrapped blob (salt/ep untouched)',
      cfgR.wrapped === wrappedR && cfgR.salt === hex(saltF) && cfgR.ep === 1);
    const unwrapCheck = await C.unwrapAes1(kekF, Buffer.from(wrappedR, 'base64'));
    check('client can still unlock after rewrap (same AES1 under a new wrap)',
      hex(unwrapCheck) === hex(aes1F));
    // a row written under the fresh keys still round-trips
    const rowD = 'alm:lt-dk-' + crypto.randomUUID();
    const envD = await C.encryptRow(keysNow.K_data, rowD, 1, 1, { kind: 'once', label: 'dk' });
    const pd = await req('PUT', '/rows/' + rowD, { token: uiNow, body: { ver: 1, ep: 1, nonce: envD.nonce, ct: envD.ct } });
    check('row PUT at ep=1 under the fresh config -> 200', pd.status === 200 && pd.json?.ver === 1,
      pd.status + ' ' + pd.text.slice(0, 60));

    // ---- Phase 4: §8.7 rekey (Type B commit: ep+1 + new wrapped, atomic) -
    phase = 'rekey';
    const aes1F2 = rnd(32);
    const wrappedK = await wrapAes1(kekF, aes1F2);
    const rk = await req('PUT', '/bootstrap/rekey', { token: ADMIN_SECRET, body: { wrapped: wrappedK } });
    check('PUT /bootstrap/rekey -> 200 {"ep":2}', rk.status === 200 && rk.json?.ep === 2, rk.status + ' ' + rk.text);
    const cfgK = (await req('GET', '/config', { token: uiNow })).json;
    check('config is atomically at ep=2 with the new wrapped blob',
      cfgK.ep === 2 && cfgK.wrapped === wrappedK);
    const stalePut = await req('PUT', '/rows/' + rowD, {
      token: uiNow, body: { ver: 2, ep: 1, nonce: envD.nonce, ct: envD.ct },
    });
    check('row PUT with the OLD ep now -> 400 {"error":"stale_epoch"}',
      stalePut.status === 400 && stalePut.json?.error === 'stale_epoch', stalePut.status + ' ' + stalePut.text);
    // client re-derives from the new wrapped blob and writes at ep=2
    const keys2 = await C.deriveSubkeys(await C.unwrapAes1(kekF, Buffer.from(wrappedK, 'base64')));
    const envD2 = await C.encryptRow(keys2.K_data, rowD, 2, 2, { kind: 'once', label: 'dk-ep2' });
    const pd2 = await req('PUT', '/rows/' + rowD, { token: uiNow, body: { ver: 2, ep: 2, nonce: envD2.nonce, ct: envD2.ct } });
    check('row PUT at ep=2 with re-derived keys -> 200 accept', pd2.status === 200 && pd2.json?.ver === 2,
      pd2.status + ' ' + pd2.text.slice(0, 60));
    const gD2 = await req('GET', '/rows/' + rowD, { token: uiNow });
    const decD2 = await C.decryptRow(keys2.K_data, gD2.json);
    check('re-derived client decrypts the ep=2 row (payload matches)',
      decD2?.payload?.label === 'dk-ep2');
  } catch (e) {
    check('destructive §8 phases completed without error', false,
      'failed during "' + phase + '": ' + e.message);
  }

  // ---- Phase 5: RESTORE the original test state (always attempted) -------
  section('§8 restore — re-deploying the ORIGINAL config + rows (invite must keep working)');
  try {
    const restore = await req('PUT', '/bootstrap', {
      token: ADMIN_SECRET,
      body: { force: true, kdf: cfg0.kdf, kdf_params: cfg0.kdf_params, salt: cfg0.salt,
        wrapped: cfg0.wrapped, auth_ui: UI, auth_clock: origAuthClock, ep: cfg0.ep },
    });
    check('force-wipe + re-bootstrap ORIGINAL config -> 200',
      restore.status === 200 && restore.json?.ep === cfg0.ep, restore.status + ' ' + restore.text);

    // rows: re-PUT at their original ver/ep (maxver was wiped, so all accept).
    // Pace: §16 gives 120 ui-writes/min; force-wipe reset the counter.
    let paced = 0, win = Math.floor(Date.now() / 60_000);
    for (const row of rows0) {
      const w = Math.floor(Date.now() / 60_000);
      if (w !== win) { win = w; paced = 0; }
      if (paced >= 100) { await nextRateWindow(); win = Math.floor(Date.now() / 60_000); paced = 0; }
      const r = await req('PUT', '/rows/' + row.id, {
        token: UI, body: { ver: row.ver, ep: row.ep, nonce: row.nonce, ct: row.ct },
      });
      paced++;
      if (!(r.status === 200 && r.json?.ver === row.ver && r.json?.nonce === row.nonce && r.json?.ct === row.ct)) {
        check('restore row ' + row.id, false, r.status + ' ' + r.text.slice(0, 80));
        restoreOk = false;
      }
    }
    check('all ' + rows0.length + ' snapshot row(s) restored verbatim', restoreOk);

    const cfgZ = (await req('GET', '/config', { token: UI })).json;
    check('restored /config matches the original (salt+wrapped+ep)',
      cfgZ.salt === cfg0.salt && cfgZ.wrapped === cfg0.wrapped && cfgZ.ep === cfg0.ep,
      JSON.stringify({ salt: cfgZ.salt, ep: cfgZ.ep }));
    const manZ = await getManifest(UI);
    const same = manZ.length === manifest0.length && manifest0.every((m0) => {
      const z = manZ.find((r) => r.id === m0.id);
      return z && z.ver === m0.ver && z.ep === m0.ep;
    });
    check('restored manifest matches the snapshot (ids+ver+ep)', same,
      'before=' + manifest0.length + ' after=' + manZ.length);
    let rowsMatch = true;
    for (const row of rows0) {
      const g = await req('GET', '/rows/' + row.id, { token: UI });
      if (!(g.status === 200 && g.json?.nonce === row.nonce && g.json?.ct === row.ct && g.json?.ver === row.ver)) {
        rowsMatch = false;
        check('restored row ' + row.id + ' matches snapshot', false, g.status);
      }
    }
    check('every restored row envelope is byte-identical to the snapshot', rowsMatch);
    // the SAVED invite unlocks the restored state (full re-derivation)
    await unlockFromInvite();
    check('saved invite unlocks the restored config (AUTH_UI re-derived + matched)', true);
  } catch (e) {
    check('restore of the original test state', false, e.message);
    console.log('\n' + '!'.repeat(72));
    console.log('!! WARNING: LIVE STATE MAY NOT BE RESTORED — the saved invite in');
    console.log('!! ' + E2E_DIR + ' may no longer unlock the worker. Re-run this section');
    console.log('!! or re-bootstrap manually (see scripts/live/README.md).');
    console.log('!'.repeat(72) + '\n');
  }
}

// ------------------------------------------------------------------ main

async function main() {
  console.log('clock-server live conformance — ' + new Date().toISOString());
  console.log('  target: ' + API_BASE + '   flags: ' +
    (FAST ? '--fast ' : '') + (DESTRUCTIVE ? '--destructive ' : '') + '(default)');
  console.log('  creds: admin=' + mask(ADMIN_SECRET) + ' invite=' + (INVITE_JSON ? 'yes' : 'NO') +
    ' password=' + (PASSWORD ? 'yes' : 'NO') + ' crypto=' + (CRYPTO_LIB ?? 'NOT FOUND'));

  if (!ADMIN_SECRET && !INVITE_JSON) {
    console.log('\n[SKIP] no live credentials configured (set LIVE_ADMIN_SECRET / LIVE_INVITE_JSON' +
      ' or LIVE_E2E_DIR; see scripts/live/README.md). Nothing to test.');
    process.exit(0);
  }

  // §4/§4a/§5 checks need no credentials at all; §8.1's wrong-secret gate
  // needs only the admin secret (a WRONG secret mutates nothing).
  await sectionSilentDrop();
  await sectionCors();
  if (ADMIN_SECRET) await sectionAdminGate();
  else skip('§8.1 admin gate (wrong secret -> empty 404)', 'no LIVE_ADMIN_SECRET');

  if (!INVITE_JSON || !PASSWORD || !CRYPTO_LIB) {
    skip('§8.2/§9/§10/§16/§17 authenticated checks',
      'need invite + password + the client crypto lib ' +
      '(missing: ' + [!INVITE_JSON && 'invite', !PASSWORD && 'password', !CRYPTO_LIB && 'crypto'].filter(Boolean).join(', ') + ')');
    skip('--destructive §8 lifecycle', 'requires full credentials');
    summary();
    process.exit(nFail ? 1 : 0);
  }

  // unlock exactly like the web client: ONE crypto implementation (client lib)
  C = require2(CRYPTO_LIB);
  try {
    await unlockFromInvite();
    console.log('  invite unlock OK — AUTH_UI cross-check passed (client crypto lib: ' + CRYPTO_LIB + ')');
  } catch (e) {
    console.log('\n[fatal] ' + e.message);
    process.exit(2);
  }

  const cfg = await sectionConfigAndVersion();
  const scratch = await sectionRows(cfg);
  await sectionRateLimit(scratch);

  // cleanup (rate window rolled over first: DELETEs are write-rated too)
  section('cleanup — delete all scratch rows (ver-conditioned)');
  await nextRateWindow();
  for (const id of [scratch.id, scratch.idClock, scratch.rateId]) {
    check('scratch row deleted/absent: ' + id.slice(0, 24) + '…', await deleteRowRetry(UI, id));
  }
  const leftover = (await getManifest(UI)).filter((r) => r.id.includes(scratch.runId));
  check('no scratch rows remain in the manifest', leftover.length === 0,
    leftover.map((r) => r.id).join(','));
  info('note: §9 maxver floors and §16 rate counters for scratch ids remain as harmless ' +
    'metadata residue (no row content, invisible in the manifest).');

  await sectionWebsocket();

  if (DESTRUCTIVE) {
    skip('§10 WS_IDLE_CLOSE hold', '--destructive run (state is regenerated; run the default mode for the idle proof)');
    await sectionDestructive(cfg);
  } else if (FAST) {
    skip('§10 WS_IDLE_CLOSE hold', '--fast');
  } else {
    await sectionIdleClose(); // LAST: up to ~23 min
  }

  summary();
  process.exit(nFail ? 1 : 0);
}

process.on('unhandledRejection', (e) => {
  console.log('\n[fatal] unhandled rejection: ' + (e && e.stack ? e.stack : e));
  summary();
  process.exit(2);
});

main().catch((e) => {
  console.log('\n[fatal] ' + (e && e.stack ? e.stack : e));
  summary();
  process.exit(2);
});
