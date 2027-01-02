#!/usr/bin/env node
/*
 * clock-cli — the operator CLI for the clock-v5 E2EE system (protocol v5.1).
 *
 * Implements the CLI-side deliverables of docs/PROTOCOL_v5.0.txt:
 *   §8.1  bootstrap (+ v5.1 "ep" force option)      `bootstrap`
 *   §8.2  config fetch (invite-derived bearer)      `config`
 *   §8.3  Type A password rotation                   `rewrap`
 *   §8.4  non-destructive token rotation             `tokens`
 *   §8.5  setup channel (SoftAP HTTP + X25519+GCM+6-digit SAS, CLI side)
 *         + v5.1 transport amendment (POST /setup/hello, /setup/seal)  `setup`
 *   §8.6  phone invite generation (password + passwordless variants,
 *         optional terminal QR)                      `bootstrap`/`rekey`/`dump-invite`
 *   §8.7  Type B commit endpoint                     (used by `rekey`)
 *   §14   backup snapshot + restore drill            `snapshot`/`restore`
 *   §15   Type B end-to-end rotation (v5.1 order)    `rekey`
 *
 * Environment: Node >= 22, ZERO npm runtime dependencies. The ONLY crypto
 * implementation is the CLIENT repo's lib/crypto.js, loaded by absolute path
 * (never re-implemented) — the same single-source-of-truth rule as
 * scripts/live/live-test.mjs. X25519 (setup channel) comes from node:crypto
 * ("software everywhere", §2). QR rendering uses the vendored MIT
 * qrcode-generator (scripts/cli/vendor/qrcode.cjs, license header intact).
 *
 * Output convention: machine-readable JSON (invite, config, rotated tokens)
 * goes to STDOUT so it can be redirected (`clock-cli ... > invite.json`);
 * progress, diagnostics and QR renderings go to STDERR.
 *
 * Security posture (details in scripts/cli/README.md):
 *   - the password normally arrives via argv, which is visible in `ps`;
 *     prefer the CLOCK_PASSWORD env var (or CLOCK_PASSWORD_FILE) — see README
 *   - KEK exists only transiently (§3) and is zeroized after use; AES1 and
 *     subkeys are zeroized at command end where practical in JS
 *   - rotated tokens / invites are printed, never stored by the CLI
 */
'use strict';

import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import path from 'node:path';
import nodeCrypto from 'node:crypto';
import readline from 'node:readline/promises';

const CLI_VERSION = '1.0.0';
const PROTO_VERSION = '5.1';
const DEFAULT_API_BASE = 'https://api.sh-clock.workers.dev';
const DEFAULT_SETUP_BASE = 'http://192.168.4.1'; // §8.5 v5.1 transport (SoftAP)
// Same default state dir as scripts/live/live-test.mjs (owner's download/e2e,
// outside the repo; only ever used when it exists on this machine).
const DEFAULT_E2E_DIR =
  '/home/z/projects/draft-25f4fb95-08f5-40b0-864e-42ef863de9f6/download/e2e';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const require2 = createRequire(import.meta.url);

// ---------------------------------------------------------------- helpers

class CliError extends Error {
  constructor(msg, { code = 1, hint = null } = {}) {
    super(msg);
    this.code = code;
    this.hint = hint;
  }
}
class UsageError extends CliError {
  constructor(msg) { super(msg, { code: 2 }); }
}

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (s) =>
  new Uint8Array((String(s).match(/../g) ?? []).map((h) => parseInt(h, 16)));
const b64 = (u8) => Buffer.from(u8).toString('base64');
const b64d = (s) => new Uint8Array(Buffer.from(String(s), 'base64'));
const rnd = (n) => nodeCrypto.getRandomValues(new Uint8Array(n));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const zero = (...u8s) => { for (const u8 of u8s) { if (u8 && u8.fill) u8.fill(0); } };
const isHex64 = (s) => /^[0-9a-f]{64}$/.test(String(s ?? ''));
const isHex32 = (s) => /^[0-9a-f]{32}$/.test(String(s ?? ''));

const log = (msg) => process.stderr.write(msg + '\n');

/** Wait until the fixed 60s §16 rate window (floor(now/60000)) rolls over. */
async function nextRateWindow() {
  const win = Math.floor(Date.now() / 60_000);
  while (Math.floor(Date.now() / 60_000) === win) await sleep(1000);
  await sleep(1500); // margin for in-flight requests of the old window
}

// ------------------------------------------------------------ HTTP client

async function req(apiBase, method, p, { token, body, rawBody, contentType, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h.Authorization = 'Bearer ' + token;
  let payload;
  if (rawBody !== undefined) {
    h['Content-Type'] = contentType ?? 'application/octet-stream';
    payload = rawBody;
  } else if (body !== undefined) {
    h['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  let r;
  try {
    r = await fetch(apiBase.replace(/\/+$/, '') + p, { method, headers: h, body: payload });
  } catch (e) {
    throw new CliError(`cannot reach ${apiBase}: ${e.message}`, {
      hint: 'check --api-base / CLOCK_API_BASE and network',
    });
  }
  const text = await r.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* keep null */ }
  return { status: r.status, text, json, headers: r.headers };
}

/** Row PUT that paces across §16 minute windows on 429 (backoff, not failure). */
async function putRowPaced(apiBase, token, id, body) {
  for (let attempt = 0; ; attempt++) {
    const r = await req(apiBase, 'PUT', '/rows/' + id, { token, body });
    if (r.status === 429 && attempt < 4) {
      log(`  [rate] 429 on ${id} — waiting for the next minute window (§16)…`);
      await nextRateWindow();
      continue;
    }
    return r;
  }
}

async function getManifest(apiBase, token) {
  const r = await req(apiBase, 'GET', '/rows', { token });
  if (r.status !== 200) throw new CliError('GET /rows -> ' + r.status + ' ' + r.text);
  return r.json.rows;
}

/** GET every live row envelope (manifest order). */
async function fetchAllRows(apiBase, token) {
  const manifest = await getManifest(apiBase, token);
  const rows = [];
  for (const m of manifest) {
    const r = await req(apiBase, 'GET', '/rows/' + m.id, { token });
    if (r.status !== 200) throw new CliError('GET /rows/' + m.id + ' -> ' + r.status);
    rows.push(r.json);
  }
  return rows;
}

// ------------------------------------------------- the ONE crypto library

let _cryptoLibCache = null;

/** Locate the client repo's crypto.js (env override, then sibling checkout). */
export function findClientCrypto() {
  const fromEnv = process.env.CLOCK_CLIENT_CRYPTO ?? process.env.LIVE_CLIENT_CRYPTO;
  // Env override must EXIST (CI's best-effort client checkout may have failed;
  // fall through so the suite skips gracefully instead of crashing).
  if (fromEnv && fs.existsSync(fromEnv)) return fromEnv;
  const cands = [
    path.resolve(REPO_ROOT, '..', 'client', 'lib', 'crypto.js'), // sibling checkout
    path.resolve(REPO_ROOT, '..', '..', 'repos', 'client', 'lib', 'crypto.js'),
  ];
  for (const c of cands) if (fs.existsSync(c)) return c;
  return null;
}

/** Load the client crypto library (single source of truth — never re-implement). */
export function loadClientCrypto() {
  if (_cryptoLibCache) return _cryptoLibCache;
  const p = findClientCrypto();
  if (!p) {
    throw new CliError(
      'client crypto library not found (the CLI never re-implements the wire crypto)',
      {
        code: 2,
        hint: 'set CLOCK_CLIENT_CRYPTO to the client repo\'s lib/crypto.js ' +
          '(expected as a sibling checkout: ../client/lib/crypto.js)',
      },
    );
  }
  _cryptoLibCache = require2(p);
  return _cryptoLibCache;
}

// ------------------------------------------------------- §3 unlock / wrap

/**
 * Unlock from a §8.6 invite (password or passwordless variant).
 * Returns { aes1, keys, uiHex, derivedUiHex, tokenConsistent, clockHex, kek }
 * — CALLER MUST zeroize aes1/kek/keys.
 *
 * The BEARER is invite.auth_ui (the authoritative value the server holds);
 * the derived AUTH_UI is cross-checked against it per §8.6. A mismatch is a
 * LEGAL state — AUTH_UI rotated via §8.4, or kept during a `rekey
 * --keep-tokens` — so it is surfaced as a warning, not an error. A wrong
 * password instead fails the GCM unwrap (fatal), and a stale invite is
 * caught by the server's silent 404 on the bearer.
 */
async function unlockFromInvite(C, invite, password) {
  if (!invite || invite.v !== 1) throw new CliError('invite is not a v1 §8.6 invite JSON');
  if (!isHex64(invite.auth_ui)) throw new CliError('invite.auth_ui is not hex64');
  let aes1, kek = null;
  if (invite.aes1 !== undefined) {
    // passwordless variant: AES1 arrives directly (§8.6)
    aes1 = b64d(invite.aes1);
    if (aes1.length !== 32) throw new CliError('invite.aes1 is not 32 bytes');
  } else {
    if (!password) {
      throw new UsageError('password required (positional arg, CLOCK_PASSWORD, or CLOCK_PASSWORD_FILE)');
    }
    if (!isHex32(invite.salt)) throw new CliError('invite.salt is not hex32');
    const wrapped = b64d(invite.wrapped);
    if (wrapped.length !== 60) throw new CliError('invite.wrapped is not a 60-byte blob');
    const params = invite.kdf_params ?? { m_kib: 65536, t: 3, p: 1 };
    if (invite.kdf === 'pbkdf2') {
      throw new CliError('invite uses legacy pbkdf2 (read-compat only, §2) — the CLI writes argon2id only');
    }
    kek = await C.deriveKekFromPassword(password, unhex(invite.salt), params);
    try {
      aes1 = await C.unwrapAes1(kek, wrapped); // GCM throws on wrong password
    } catch {
      zero(kek);
      throw new CliError('unwrap failed: the password does not unlock this invite ' +
        '(wrong password, or the wrap was rotated since the invite was made, §8.3)');
    }
  }
  const keys = await C.deriveSubkeys(aes1);
  const derivedUiHex = hex(keys.AUTH_UI);
  const uiHex = String(invite.auth_ui).toLowerCase(); // authoritative bearer (§8.6/§8.4)
  const tokenConsistent = derivedUiHex === uiHex;
  // The CLI is the provisioning/operator tool (§8.5 step 4 sends auth_clock),
  // so — unlike the phone client — it derives AUTH_CLOCK too.
  const clockHex = hex(await C.hkdf(aes1, C.DOMAIN('AUTH_CLOCK')));
  return { aes1, kek, keys, uiHex, derivedUiHex, tokenConsistent, clockHex };
}

/** Wrap AES1 under KEK: 60B = 12B nonce || ct || tag, AAD "boot" (§8.1). */
async function wrapAes1(C, kek, aes1) {
  const nonce = rnd(12);
  const ct = await C.gcmEncrypt(kek, nonce, aes1, C.enc.ascii('boot'));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce); out.set(ct, 12);
  return b64(out);
}

/** §8.6 invite JSON (password variant). */
export function buildInvite({ ep, salt, wrapped, authUi }) {
  return {
    v: 1, ep, kdf: 'argon2id', kdf_params: { m_kib: 65536, t: 3, p: 1 },
    salt, wrapped, auth_ui: authUi,
  };
}

/** §8.6 invite JSON (passwordless variant — carries AES1 itself). */
export function buildPasswordlessInvite({ ep, aes1, authUi }) {
  return { v: 1, ep, aes1: b64(aes1), auth_ui: authUi };
}

/** GET /config with a bearer + §9a R4 shape validation. */
async function fetchConfig(apiBase, token) {
  const r = await req(apiBase, 'GET', '/config', { token });
  if (r.status === 404 && r.text === '') {
    throw new CliError('GET /config -> silent 404: bearer rejected', {
      hint: 'the invite is stale (ep moved / tokens rotated §8.4 / config re-bootstrapped)',
    });
  }
  if (r.status !== 200) throw new CliError('GET /config -> ' + r.status + ' ' + r.text);
  const cfg = r.json;
  const problems = [];
  if (cfg.kdf !== 'argon2id') problems.push('kdf=' + cfg.kdf);
  if (!isHex32(cfg.salt)) problems.push('salt not hex32');
  if (b64d(cfg.wrapped).length !== 60) problems.push('wrapped not 60B');
  if (!Number.isInteger(cfg.ep) || cfg.ep < 1) problems.push('ep=' + cfg.ep);
  if (problems.length) throw new CliError('config shape invalid (§9a R4): ' + problems.join(', '));
  return cfg;
}

// --------------------------------------------------- §8.5 setup channel

/** X25519 ephemeral keypair; returns nodeCrypto KeyObjects + raw 32B public. */
export function setupX25519Pair() {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('x25519');
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return { publicKey, privateKey, pubRaw: new Uint8Array(der.subarray(der.length - 32)) };
}

/** Import a raw 32B X25519 public key. */
export function x25519PublicFromRaw(raw32) {
  // Fixed SPKI prefix for X25519 (RFC 8410): 302a300506032b656e032100
  const spki = Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), Buffer.from(raw32)]);
  return nodeCrypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

/** X25519 shared secret. */
export function x25519Shared(privateKey, peerPublicKey) {
  return new Uint8Array(nodeCrypto.diffieHellman({ privateKey, publicKey: peerPublicKey }));
}

/** §8.5 step 2: K_setup = HKDF-SHA256(X25519 shared, salt="", "clock-v5/setup"). */
export async function kSetupFromShared(C, shared) {
  return C.hkdf(shared, C.DOMAIN('setup'));
}

/**
 * §8.5 step 3, v5.1 PIN (amendment A3) — the pinned SAS derivation:
 *   v   = u32be(HMAC-SHA256(K_setup, "sas")[0:4])
 *   sas = decimal(v % 1000000), zero-padded to 6 digits
 */
export async function sasFromKSetup(C, kSetup) {
  const mac = await C.hmacSha256(kSetup, C.enc.ascii('sas'));
  const v = new DataView(mac.buffer, mac.byteOffset, 4).getUint32(0, false); // u32be
  return String(v % 1_000_000).padStart(6, '0');
}

/**
 * §8.5 step 4 + F9: seal {aes1, auth_clock, wifi_ssid?, wifi_pass?} as
 * AES-256-GCM(K_setup, fresh 12B nonce, payload JSON, AAD "setup");
 * body = raw binary nonce||ct||tag for POST /setup/seal.
 */
export async function sealSetupPayload(C, kSetup, { aes1, authClock, wifiSsid, wifiPass }) {
  const payload = { aes1: b64(aes1), auth_clock: authClock };
  if (wifiSsid !== undefined && wifiSsid !== null) payload.wifi_ssid = String(wifiSsid);
  if (wifiPass !== undefined && wifiPass !== null) payload.wifi_pass = String(wifiPass);
  const nonce = rnd(12);
  const ct = await C.gcmEncrypt(kSetup, nonce, C.enc.ascii(JSON.stringify(payload)), C.enc.ascii('setup'));
  const body = new Uint8Array(12 + ct.length);
  body.set(nonce); body.set(ct, 12);
  return body;
}

// ------------------------------------------------------------- §8.6 QR

let _qrLib = null;
function loadVendoredQr() {
  if (_qrLib) return _qrLib;
  _qrLib = require2('./vendor/qrcode.cjs');
  return _qrLib;
}

/**
 * Render a scannable QR in the terminal using ANSI half-blocks (▀ ▄ █):
 * one char cell = 2 modules vertically, so modules stay square on the usual
 * 1:2 glyph aspect. Vendored MIT qrcode-generator (auto type-number, ECC M,
 * 4-module quiet zone). `invert` swaps dark/light for dark-background terms
 * (blocks then represent LIGHT modules). Payload must be ASCII (the invite
 * JSON is ASCII by construction: hex + base64 + JSON syntax).
 */
export function renderQrTerminal(text, { invert = false, quiet = 4 } = {}) {
  if (!/^[\x00-\x7f]*$/.test(text)) {
    throw new CliError('QR payload must be ASCII (invite JSON always is)');
  }
  const qrcode = loadVendoredQr();
  const qr = qrcode(0, 'M'); // typeNumber 0 = auto-detect (1..40)
  qr.addData(text, 'Byte');
  qr.make();
  const n = qr.getModuleCount();
  const size = n + 2 * quiet;
  const darkAt = (r, c) => {
    const rr = r - quiet, cc = c - quiet;
    return rr >= 0 && rr < n && cc >= 0 && cc < n && qr.isDark(rr, cc);
  };
  const lines = [];
  for (let r = 0; r < size; r += 2) {
    let line = '';
    for (let c = 0; c < size; c++) {
      const top = darkAt(r, c), bot = r + 1 < size ? darkAt(r + 1, c) : false;
      const chip = top && bot ? '█' : top ? '▀' : bot ? '▄' : ' ';
      line += invert
        ? (chip === ' ' ? '█' : chip === '█' ? ' ' : chip === '▀' ? '▄' : '▀')
        : chip;
    }
    lines.push(line); // keep trailing blanks: they ARE the right quiet zone
  }
  return lines.join('\n');
}

// ------------------------------------------------------- argument parsing

const VALUE_OPTS = new Set([
  'api-base', 'admin-secret', 'invite', 'new-password', 'old-password',
  'old-invite', 'confirm-sas', 'ssid', 'wifi-pass', 'base', 'out',
]);
const KNOWN_FLAGS = new Set([
  'force', 'qr', 'qr-invert', 'passwordless', 'rotate-ui', 'rotate-clock',
  'keep-tokens', 'skip-undecryptable', 'resume', 'skip-old-ep', 'help',
]);
const COMMANDS = new Set([
  'bootstrap', 'config', 'rewrap', 'tokens', 'rekey', 'snapshot', 'restore',
  'setup', 'dump-invite', 'help',
]);

/**
 * Minimal argv parser. `--flag` (boolean), `--opt value` / `--opt=value`.
 * Returns { cmd, positional: string[], flags: Set, opts: {} }.
 */
export function parseArgs(argv) {
  const args = [...argv];
  if (args.length === 0 || args[0] === 'help' || args[0] === '--help' || args[0] === '-h') {
    return { cmd: 'help', positional: [], flags: new Set(), opts: {} };
  }
  if (args[0] === '--version') return { cmd: 'version', positional: [], flags: new Set(), opts: {} };
  const cmd = args.shift();
  if (!COMMANDS.has(cmd)) throw new UsageError('unknown command: ' + cmd);
  const positional = [];
  const flags = new Set();
  const opts = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--help' || a === '-h') { flags.add('help'); continue; }
    if (!a.startsWith('--')) { positional.push(a); continue; }
    const eq = a.indexOf('=');
    let name, val;
    if (eq >= 0) { name = a.slice(2, eq); val = a.slice(eq + 1); }
    else name = a.slice(2);
    if (!/^[a-z-]+$/.test(name)) throw new UsageError('bad option: ' + a);
    if (VALUE_OPTS.has(name)) {
      if (eq < 0) {
        if (i + 1 >= args.length) throw new UsageError(`--${name} needs a value`);
        val = args[++i];
      }
      opts[name] = val;
    } else {
      if (eq >= 0) throw new UsageError(`--${name} does not take a value`);
      if (!KNOWN_FLAGS.has(name)) throw new UsageError(`unknown flag: --${name}`);
      flags.add(name);
    }
  }
  return { cmd, positional, flags, opts };
}

// ---------------------------------------------------- credential loading

function readCredentialFile(file) {
  try { return fs.readFileSync(file, 'utf8').trim(); } catch { return null; }
}

/**
 * Resolve runtime credentials. Priority: CLI flag > env var > file env var >
 * $CLOCK_E2E_DIR file (ADMIN_SECRET.txt / TEST_invite.json / PASSWORD.txt —
 * the same state dir scripts/live uses; never committed, .gitignore-guarded).
 */
export function resolveCredentials(opts, env = process.env) {
  const e2eDir = env.CLOCK_E2E_DIR ?? (fs.existsSync(DEFAULT_E2E_DIR) ? DEFAULT_E2E_DIR : null);
  const e2eFile = (name) => (e2eDir ? path.join(e2eDir, name) : null);
  const fromFile = (fileVar, defaultFile) => {
    const f = env[fileVar] ?? defaultFile;
    return f ? readCredentialFile(f) : null;
  };
  const adminSecret = opts['admin-secret']?.trim() || env.CLOCK_ADMIN_SECRET?.trim() ||
    fromFile('CLOCK_ADMIN_SECRET_FILE', e2eFile('ADMIN_SECRET.txt'));
  let inviteJson = env.CLOCK_INVITE_JSON?.trim() || null;
  let inviteSource = inviteJson ? 'env' : null;
  if (!inviteJson) {
    const inviteFile = opts.invite || env.CLOCK_INVITE_FILE || e2eFile('TEST_invite.json');
    if (opts.invite && !fs.existsSync(opts.invite)) {
      throw new UsageError('invite file not found: ' + opts.invite);
    }
    if (inviteFile && fs.existsSync(inviteFile)) {
      inviteJson = readCredentialFile(inviteFile);
      inviteSource = 'file';
    }
  }
  const password = env.CLOCK_PASSWORD?.trim() ||
    fromFile('CLOCK_PASSWORD_FILE', e2eFile('PASSWORD.txt'));
  return {
    apiBase: (opts['api-base'] || env.CLOCK_API_BASE || DEFAULT_API_BASE).replace(/\/+$/, ''),
    adminSecret: adminSecret || null,
    inviteJson, inviteSource,
    password: password || null,
  };
}

function needAdmin(creds) {
  if (!creds.adminSecret) {
    throw new UsageError('admin secret required (ADMIN_SECRET bearer, §8.1)', {
      hint: 'pass --admin-secret, or set CLOCK_ADMIN_SECRET / CLOCK_ADMIN_SECRET_FILE, ' +
        'or place ADMIN_SECRET.txt in $CLOCK_E2E_DIR',
    });
  }
  if (!isHex64(creds.adminSecret)) {
    throw new UsageError('admin secret must be hex64 (the worker compares the decoded 32 bytes, §4)');
  }
  return creds.adminSecret;
}

function needInvite(creds) {
  if (!creds.inviteJson) {
    throw new UsageError('invite JSON required (§8.6)', {
      hint: 'pass --invite <file>, or set CLOCK_INVITE_JSON / CLOCK_INVITE_FILE, ' +
        'or place TEST_invite.json in $CLOCK_E2E_DIR',
    });
  }
  try { return JSON.parse(creds.inviteJson); } catch {
    throw new UsageError('invite JSON is not parseable');
  }
}

/** Positional password (default arg 0) with env/file fallback; validates >= 40 chars. */
function resolvePassword(cmdArgs, creds, idx = 0) {
  const pw = cmdArgs.positional[idx] ?? creds.password;
  if (!pw) {
    throw new UsageError('password required (positional, CLOCK_PASSWORD, or CLOCK_PASSWORD_FILE)');
  }
  if (pw.length < 40) {
    throw new UsageError(`password must be >= 40 characters (§2 PASSWORD_LEN_MIN; got ${pw.length})`);
  }
  return pw;
}

function printQrMaybe(flags, invite) {
  if (!flags.has('qr')) return;
  const payload = JSON.stringify(invite); // compact — smaller QR
  log(renderQrTerminal(payload, { invert: flags.has('qr-invert') }));
  if (flags.has('qr-invert')) {
    log('(inverted rendering: dark modules drawn as blanks — for dark terminal backgrounds)');
  }
  log(`(QR of the invite JSON — ${payload.length} bytes; scan with the phone, §8.6)`);
}

// ============================================================== commands

/** §8.1 bootstrap: generate everything, PUT, print the §8.6 invite. */
async function cmdBootstrap(parsed, creds) {
  const C = loadClientCrypto();
  const adminSecret = needAdmin(creds);
  const password = resolvePassword(parsed, creds);
  const force = parsed.flags.has('force');
  const passwordless = parsed.flags.has('passwordless');

  const salt = rnd(16);
  const aes1 = rnd(32);
  const kek = await C.deriveKekFromPassword(password, salt);
  const wrapped = await wrapAes1(C, kek, aes1);
  const keys = await C.deriveSubkeys(aes1);
  const authUi = hex(keys.AUTH_UI);
  const authClock = hex(await C.hkdf(aes1, C.DOMAIN('AUTH_CLOCK')));
  zero(kek);

  const body = {
    kdf: 'argon2id', kdf_params: { m_kib: 65536, t: 3, p: 1 },
    salt: hex(salt), wrapped, auth_ui: authUi, auth_clock: authClock,
  };
  if (force) body.force = true;

  const r = await req(creds.apiBase, 'PUT', '/bootstrap', { token: adminSecret, body });
  if (r.status === 409 && r.json?.error === 'exists') {
    zero(aes1, keys.K_data, keys.K_c2u, keys.AUTH_UI);
    throw new CliError('config already exists (§8.1: bootstrap is once-only)', {
      hint: 'pass --force to WIPE all rows + maxver and re-create the config ' +
        '(DESTRUCTIVE; every existing invite and the clock provisioning die with it)',
    });
  }
  if (r.status === 404 && r.text === '') throw new CliError('PUT /bootstrap -> silent 404: admin secret rejected');
  if (r.status !== 200) throw new CliError('PUT /bootstrap -> ' + r.status + ' ' + r.text);
  const ep = r.json.ep;
  if (!Number.isInteger(ep) || ep < 1) throw new CliError('bootstrap response has no valid ep: ' + r.text);

  const invite = passwordless
    ? buildPasswordlessInvite({ ep, aes1, authUi })
    : buildInvite({ ep, salt: hex(salt), wrapped, authUi });
  process.stdout.write(JSON.stringify(invite, null, 2) + '\n');
  printQrMaybe(parsed.flags, invite);
  log(`bootstrap OK (§8.1): ep=${ep}, ver=1${force ? ' (forced: previous rows, maxver and invites were DESTROYED)' : ''}`);
  log('the invite above is the phone\'s out-of-channel credential material (§8.6):');
  log('  - hand it over securely (QR / file), then treat this terminal output as sensitive');
  log('  - losing it before use: rotate AUTH_UI (tokens --rotate-ui, §8.4)');
  if (passwordless) {
    log('  - PASSWORDLESS variant: it carries AES1 itself — anyone holding it reads everything');
  }
  log('  - provision the clock next: `setup` (§8.5)');
  zero(aes1, keys.K_data, keys.K_c2u, keys.AUTH_UI);
}

/** §8.2 config: invite-derived bearer, print shape + ep-vs-invite check. */
async function cmdConfig(parsed, creds) {
  const C = loadClientCrypto();
  const invite = needInvite(creds);
  const password = resolvePassword(parsed, creds);
  const { aes1, kek, keys, uiHex, tokenConsistent } = await unlockFromInvite(C, invite, password);
  zero(kek);
  if (!tokenConsistent) {
    log('note: the invite carries a rotated/kept AUTH_UI (§8.4 / rekey --keep-tokens) — using the invite\'s value as the bearer');
  }
  const cfg = await fetchConfig(creds.apiBase, uiHex);
  process.stdout.write(JSON.stringify(cfg, null, 2) + '\n');
  if (cfg.ep === invite.ep) {
    log(`ep check OK: config ep=${cfg.ep} == invite ep=${invite.ep}`);
  } else {
    log(`WARNING: invite is STALE — invite ep=${invite.ep} but config ep=${cfg.ep} (§8.6: re-issue the invite)`);
  }
  if (cfg.salt !== invite.salt || cfg.wrapped !== invite.wrapped) {
    log('WARNING: config salt/wrapped differ from the invite (rewrap §8.3 or re-bootstrap happened since)');
  }
  log('unlock OK: derived AUTH_UI accepted by the server (§8.6 first-unlock path)');
  zero(aes1, keys.K_data, keys.K_c2u, keys.AUTH_UI);
}

/** §8.3/§15 Type A: re-wrap AES1 (same key), new salt+KEK if the password changes. */
async function cmdRewrap(parsed, creds) {
  const C = loadClientCrypto();
  const adminSecret = needAdmin(creds);
  const invite = needInvite(creds);
  const oldPassword = resolvePassword(parsed, creds);
  const newPassword = parsed.opts['new-password'] ?? process.env.CLOCK_NEW_PASSWORD?.trim();
  if (newPassword !== undefined && newPassword.length < 40) {
    throw new UsageError('--new-password must be >= 40 characters (§2)');
  }
  const { aes1, kek, keys, uiHex } = await unlockFromInvite(C, invite, oldPassword);
  zero(kek);
  const ui = uiHex;
  const cfg = await fetchConfig(creds.apiBase, ui); // bearer sanity + current ep

  const newSalt = newPassword !== undefined ? rnd(16) : unhex(invite.salt);
  const kek2 = await C.deriveKekFromPassword(newPassword ?? oldPassword, newSalt);
  const wrapped2 = await wrapAes1(C, kek2, aes1);
  zero(kek2);
  const body = { wrapped: wrapped2, salt: hex(newSalt), kdf: 'argon2id', kdf_params: { m_kib: 65536, t: 3, p: 1 } };
  const r = await req(creds.apiBase, 'PUT', '/bootstrap/rewrap', { token: adminSecret, body });
  if (r.status === 404 && r.text === '') throw new CliError('PUT /bootstrap/rewrap -> silent 404: admin secret rejected');
  if (r.status !== 200) throw new CliError('PUT /bootstrap/rewrap -> ' + r.status + ' ' + r.text);

  const newInvite = buildInvite({
    ep: cfg.ep, salt: hex(newSalt), wrapped: wrapped2, authUi: invite.auth_ui.toLowerCase(),
  });
  process.stdout.write(JSON.stringify(newInvite, null, 2) + '\n');
  printQrMaybe(parsed.flags, newInvite);
  log('rewrap OK (§8.3, Type A): AES1 unchanged, wrap replaced' +
    (newPassword !== undefined ? ', salt rotated for the new password' : ' (fresh nonce)') +
    `; config ep=${cfg.ep} untouched`);
  log('clock NVS is UNTOUCHED (AES1 unchanged); phones re-unlock with the invite above' +
    (newPassword !== undefined ? ' and the NEW password' : ''));
  zero(aes1, keys.K_data, keys.K_c2u, keys.AUTH_UI);
}

/** §8.4 token rotation: generate random hex64, PUT, print. Never store. */
async function cmdTokens(parsed, creds) {
  const adminSecret = needAdmin(creds);
  const rotateUi = parsed.flags.has('rotate-ui');
  const rotateClock = parsed.flags.has('rotate-clock');
  if (!rotateUi && !rotateClock) {
    throw new UsageError('tokens needs --rotate-ui and/or --rotate-clock (§8.4 requires at least one field)');
  }
  const body = {};
  const out = {};
  if (rotateUi) { body.auth_ui = hex(rnd(32)); out.auth_ui = body.auth_ui; }
  if (rotateClock) { body.auth_clock = hex(rnd(32)); out.auth_clock = body.auth_clock; }
  const r = await req(creds.apiBase, 'PUT', '/bootstrap/tokens', { token: adminSecret, body });
  if (r.status === 404 && r.text === '') throw new CliError('PUT /bootstrap/tokens -> silent 404: admin secret rejected');
  if (r.status !== 200) throw new CliError('PUT /bootstrap/tokens -> ' + r.status + ' ' + r.text);
  process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  log('token rotation OK (§8.4): values above are printed once and NEVER stored — distribute them out-of-channel NOW.');
  if (rotateUi) {
    log('AUTH_UI: the previous value is dead. Phones must receive the new value (it is the bearer in a fresh');
    log('invite). NOTE: a rotated token no longer equals the AES1-derived value — a §8.6 invite must carry');
    log('this exact token in its auth_ui field (derived cross-check mismatches by design).');
  }
  if (rotateClock) {
    log('AUTH_CLOCK: the previous value is dead — re-provision the clock over the setup channel (§8.5, `setup`).');
  }
  log('rows, ep and the wrapped AES1 are untouched (non-destructive by design).');
}

/**
 * §8.7/§15 Type B END-TO-END rekey, v5.1 order (amendment A2):
 * unlock -> snapshot+decrypt rows -> new AES1' + wrap' -> PUT /bootstrap/rekey
 * (atomic ep+1) -> re-encrypt EVERY row (fresh nonce, ver+1, ep') -> verify.
 */
async function cmdRekey(parsed, creds) {
  const C = loadClientCrypto();
  if (parsed.flags.has('resume')) return cmdRekeyResume(parsed, creds, C);
  const adminSecret = needAdmin(creds);
  const invite = needInvite(creds);
  const oldPassword = resolvePassword(parsed, creds);
  const newPassword = parsed.opts['new-password'] ?? process.env.CLOCK_NEW_PASSWORD?.trim();
  if (newPassword !== undefined && newPassword.length < 40) {
    throw new UsageError('--new-password must be >= 40 characters (§2)');
  }
  const keepTokens = parsed.flags.has('keep-tokens');

  const { aes1, kek, keys, uiHex, tokenConsistent } = await unlockFromInvite(C, invite, oldPassword);
  zero(kek);
  const ui = uiHex;
  if (!tokenConsistent) {
    log('note: the invite carries a rotated/kept AUTH_UI (§8.4 / rekey --keep-tokens) — using the invite\'s value as the bearer');
  }
  const cfg = await fetchConfig(creds.apiBase, ui);
  if (cfg.ep !== invite.ep) {
    log(`NOTE: invite ep=${invite.ep} but config ep=${cfg.ep} — using the SERVER's ep (write authority, §3)`);
  }

  // 1. Read + decrypt every live row under the OLD keys (§15 step 2 prep).
  const rows = await fetchAllRows(creds.apiBase, ui);
  const decrypted = [];
  const failed = [];
  for (const row of rows) {
    try {
      const { payload, text } = await C.decryptRow(keys.K_data, row);
      decrypted.push({ row, payload, text });
    } catch (e) {
      failed.push({ id: row.id, err: e.message });
    }
  }
  if (failed.length && !parsed.flags.has('skip-undecryptable')) {
    throw new CliError(
      `${failed.length}/${rows.length} row(s) failed to decrypt under the current keys — ` +
      'refusing to rekey (they would be lost): ' + failed.map((f) => f.id).join(', '),
      { hint: 'inspect the failures (old-ep residue, §9a R3), or pass --skip-undecryptable to abandon them' },
    );
  }
  if (failed.length) log(`WARNING: abandoning ${failed.length} undecryptable row(s): ${failed.map((f) => f.id).join(', ')}`);
  log(`rekey (§15 Type B): ${decrypted.length} row(s) to re-encrypt, ep ${cfg.ep} -> ${cfg.ep + 1}`);

  // 2. New AES1' + wrap' (fresh salt; new password optional).
  const salt2 = rnd(16);
  const kek2 = await C.deriveKekFromPassword(newPassword ?? oldPassword, salt2);
  const aes1b = rnd(32);
  const wrapped2 = await wrapAes1(C, kek2, aes1b);
  zero(kek2);
  const keys2 = await C.deriveSubkeys(aes1b);
  const ui2 = hex(keys2.AUTH_UI);
  const clock2 = hex(await C.hkdf(aes1b, C.DOMAIN('AUTH_CLOCK')));

  // 3. COMMIT: atomic ep+1 + new wrap (+ derived tokens) — §8.7.
  const body = { wrapped: wrapped2 };
  if (!keepTokens) { body.auth_ui = ui2; body.auth_clock = clock2; }
  const rk = await req(creds.apiBase, 'PUT', '/bootstrap/rekey', { token: adminSecret, body });
  if (rk.status === 404 && rk.text === '') throw new CliError('PUT /bootstrap/rekey -> silent 404: admin secret rejected');
  if (rk.status !== 200) throw new CliError('PUT /bootstrap/rekey -> ' + rk.status + ' ' + rk.text);
  const ep2 = rk.json.ep;
  if (!Number.isInteger(ep2) || ep2 !== cfg.ep + 1) {
    throw new CliError('unexpected rekey response (expected ep ' + (cfg.ep + 1) + '): ' + rk.text);
  }

  // 3b. Print the new invite IMMEDIATELY: salt2/AES1' exist only in this
  // process, so if it dies mid-migration the invite is the only way to
  // derive the new keys. Recovery is `rekey --resume` (idempotent).
  const newInvite = buildInvite({
    ep: ep2, salt: hex(salt2), wrapped: wrapped2,
    authUi: (keepTokens ? invite.auth_ui : ui2).toLowerCase(),
  });
  process.stdout.write(JSON.stringify(newInvite, null, 2) + '\n');
  log('NEW INVITE ABOVE — save it NOW. If this command dies before finishing,');
  log('recover with: clock-cli rekey --resume --old-invite <this-rekey\'s-old-invite.json>');

  // 4. Re-encrypt EVERY row: fresh nonce, ver+1, ep' (now ep' == config ep).
  const writer = keepTokens ? ui : ui2;
  const errors = [];
  for (const { row, payload } of decrypted) {
    const env = await C.encryptRow(keys2.K_data, row.id, row.ver + 1, ep2, payload);
    const r = await putRowPaced(creds.apiBase, writer, row.id,
      { ver: row.ver + 1, ep: ep2, nonce: env.nonce, ct: env.ct });
    if (!(r.status === 200 && r.json?.ver === row.ver + 1 && r.json?.deleted !== true)) {
      errors.push(`${row.id}: PUT -> ${r.status} ${r.text.slice(0, 80)}`);
    }
  }
  if (errors.length) {
    throw new CliError('rekey commit landed (ep=' + ep2 + ') but row re-encryption had failures:\n  ' +
      errors.join('\n  ') + '\nThe new invite was printed above. Finish the migration with:\n' +
      '  clock-cli rekey --resume --old-invite <the-old-invite.json>');
  }

  // 5. Verify: manifest at ver+1/ep', every row decrypts under K_data'.
  const manifest2 = await getManifest(creds.apiBase, writer);
  const verProblems = decrypted.filter(({ row }) => {
    const m = manifest2.find((x) => x.id === row.id);
    return !m || m.ver !== row.ver + 1 || m.ep !== ep2;
  });
  if (verProblems.length) {
    throw new CliError('post-rekey verification failed (manifest): ' + verProblems.map((v) => v.row.id).join(', '));
  }
  for (const { row, text } of decrypted) {
    const g = await req(creds.apiBase, 'GET', '/rows/' + row.id, { token: writer });
    const dec = g.status === 200 ? await C.decryptRow(keys2.K_data, g.json).catch(() => null) : null;
    if (!dec || dec.text !== text) {
      throw new CliError('post-rekey verification failed (payload mismatch): ' + row.id);
    }
  }
  log(`verified: ${decrypted.length} row(s) at ep=${ep2}, ver+1, decrypting under the new K_data'`);

  // 6. §15 step-5 obligations (the invite itself was printed at 3b).
  printQrMaybe(parsed.flags, newInvite);
  log('Type B rekey complete (§15): ep ' + cfg.ep + ' -> ' + ep2 + ', fresh AES1, all rows re-encrypted.');
  log('NEXT (§15 step 5): re-provision the CLOCK over the setup channel (`setup`, §8.5) —');
  log('its stored AES1/AUTH_CLOCK are now dead — and re-unlock phones with the invite above.');
  if (newPassword !== undefined) log('the unlock password changed: distribute the NEW password out-of-channel.');
  zero(aes1, keys.K_data, keys.K_c2u, keys.AUTH_UI, aes1b, keys2.K_data, keys2.K_c2u, keys2.AUTH_UI);
}

/**
 * §15 recovery: finish a rekey whose CLI died mid-migration. The commit
 * (atomic ep+1 + new wrapped + rotated tokens) already landed; some rows may
 * still sit at the old epoch. Idempotent: rows already at the config ep are
 * left alone, the rest are decrypted under the OLD invite's keys and
 * re-encrypted at ver+1/ep' under the new keys.
 */
async function cmdRekeyResume(parsed, creds, C) {
  const newInvite = needInvite(creds); // the invite the interrupted rekey printed
  const newPassword = resolvePassword(parsed, creds); // positional stays the (new) password
  const oldInviteFile = parsed.opts['old-invite'];
  if (!oldInviteFile) {
    throw new UsageError('rekey --resume needs the OLD invite (pre-rekey): --old-invite <file>');
  }
  if (!fs.existsSync(oldInviteFile)) throw new UsageError('old invite file not found: ' + oldInviteFile);
  let oldInvite;
  try { oldInvite = JSON.parse(fs.readFileSync(oldInviteFile, 'utf8')); } catch (e) {
    throw new UsageError('old invite is not valid JSON: ' + e.message);
  }
  let oldPassword = parsed.opts['old-password'] ?? process.env.CLOCK_OLD_PASSWORD?.trim();
  if (oldPassword === undefined && process.stdin.isTTY) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    oldPassword = (await rl.question('OLD invite password (pre-rekey): ')).trim();
    rl.close();
  }
  if (!oldPassword) {
    throw new UsageError('old password required (--old-password, CLOCK_OLD_PASSWORD, or TTY prompt)');
  }
  if (oldPassword.length < 40) {
    throw new UsageError('old password must be >= 40 characters (§2)');
  }

  const nu = await unlockFromInvite(C, newInvite, newPassword);
  const ou = await unlockFromInvite(C, oldInvite, oldPassword);
  zero(nu.kek); zero(ou.kek);
  const cfg = await fetchConfig(creds.apiBase, nu.uiHex);
  const ep2 = cfg.ep;
  if (newInvite.ep !== ep2) {
    throw new CliError(
      `config ep=${ep2} but the new invite says ep=${newInvite.ep} — the epoch moved again ` +
      '(another rekey landed after the one being resumed?). Refusing: resume with the invite ' +
      `printed by the rekey that set ep=${ep2}.`);
  }
  log(`resume: config ep=${ep2} (matches the new invite)`);

  const rows = await fetchAllRows(creds.apiBase, nu.uiHex);
  const done = [], pending = [], failed = [];
  for (const row of rows) {
    if (row.ep === ep2) { done.push(row.id); continue; }
    try {
      const { payload } = await C.decryptRow(ou.keys.K_data, row);
      pending.push({ row, payload });
    } catch (e) {
      failed.push({ id: row.id, err: e.message });
    }
  }
  if (failed.length && !parsed.flags.has('skip-undecryptable')) {
    throw new CliError(
      `${failed.length} row(s) decrypt under NEITHER key set — refusing to resume: ` +
      failed.map((f) => f.id).join(', '),
      { hint: 'inspect them, or pass --skip-undecryptable to abandon them' },
    );
  }
  if (failed.length) log(`WARNING: abandoning ${failed.length} undecryptable row(s): ${failed.map((f) => f.id).join(', ')}`);
  log(`resume: ${done.length} row(s) already at ep=${ep2}, ${pending.length} to migrate`);

  const errors = [];
  for (const { row, payload } of pending) {
    const envl = await C.encryptRow(nu.keys.K_data, row.id, row.ver + 1, ep2, payload);
    const r = await putRowPaced(creds.apiBase, nu.uiHex, row.id,
      { ver: row.ver + 1, ep: ep2, nonce: envl.nonce, ct: envl.ct });
    if (!(r.status === 200 && r.json?.ver === row.ver + 1 && r.json?.deleted !== true)) {
      errors.push(`${row.id}: PUT -> ${r.status} ${r.text.slice(0, 80)}`);
    }
  }
  if (errors.length) {
    throw new CliError('resume incomplete — re-run `rekey --resume` (idempotent):\n  ' + errors.join('\n  '));
  }

  // Verify: manifest all at ep', every row decrypts under the new K_data'.
  const manifest2 = await getManifest(creds.apiBase, nu.uiHex);
  const migrated = pending.map((p) => p.row.id);
  const verProblems = pending.filter(({ row }) => {
    const m = manifest2.find((x) => x.id === row.id);
    return !m || m.ver !== row.ver + 1 || m.ep !== ep2;
  });
  if (verProblems.length) {
    throw new CliError('post-resume verification failed (manifest): ' + verProblems.map((v) => v.row.id).join(', '));
  }
  for (const { row, payload } of pending) {
    const g = await req(creds.apiBase, 'GET', '/rows/' + row.id, { token: nu.uiHex });
    const dec = g.status === 200 ? await C.decryptRow(nu.keys.K_data, g.json).catch(() => null) : null;
    if (!dec || JSON.stringify(dec.payload) !== JSON.stringify(payload)) {
      throw new CliError('post-resume verification failed (payload mismatch): ' + row.id);
    }
  }
  log(`resume complete: ${done.length + migrated.length} row(s) at ep=${ep2} (migrated ${migrated.length}), ` +
    'all decrypting under the new K_data\'');
  zero(nu.aes1, nu.keys.K_data, nu.keys.K_c2u, nu.keys.AUTH_UI, ou.aes1, ou.keys.K_data, ou.keys.K_c2u, ou.keys.AUTH_UI);
}

/** §14 snapshot: config + tokens + every row envelope, verbatim, mode 600. */
async function cmdSnapshot(parsed, creds) {
  const C = loadClientCrypto();
  const invite = needInvite(creds);
  const password = resolvePassword(parsed, creds); // [password] — same convention as bootstrap
  const outFile = parsed.opts.out;
  if (!outFile) throw new UsageError('snapshot needs --out <file>');
  const { aes1, kek, keys, uiHex, clockHex } = await unlockFromInvite(C, invite, password);
  zero(kek);
  const cfg = await fetchConfig(creds.apiBase, uiHex);
  const rows = await fetchAllRows(creds.apiBase, uiHex);
  const snap = {
    v: 1, kind: 'clock-snapshot',
    taken: new Date().toISOString(),
    config: {
      kdf: cfg.kdf, kdf_params: cfg.kdf_params, salt: cfg.salt,
      wrapped: cfg.wrapped, ep: cfg.ep, ver: cfg.ver,
    },
    auth: { auth_ui: uiHex, auth_clock: clockHex },
    rows: rows.map(({ id, ver, ep, nonce, ct }) => ({ id, ver, ep, nonce, ct })),
  };
  fs.writeFileSync(outFile, JSON.stringify(snap, null, 2) + '\n', { mode: 0o600 });
  fs.chmodSync(outFile, 0o600); // writeFileSync mode applies only at creation
  log(`snapshot OK (§14): ${rows.length} row(s), ep=${cfg.ep}, config ver=${cfg.ver} -> ${outFile}`);
  log('SENSITIVE: the snapshot holds the wrapped master key + BOTH bearer tokens —');
  log('store it outside the repo (the .gitignore guards, but the disk copy is yours to protect).');
  zero(aes1, keys.K_data, keys.K_c2u, keys.AUTH_UI);
}

/** §14 restore drill: force-bootstrap at the snapshot's ep, rows verbatim. */
async function cmdRestore(parsed, creds) {
  const adminSecret = needAdmin(creds);
  const file = parsed.positional[0];
  if (!file) throw new UsageError('restore needs a snapshot file (positional)');
  if (!fs.existsSync(file)) throw new UsageError('snapshot file not found: ' + file);
  let snap;
  try { snap = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {
    throw new UsageError('snapshot is not valid JSON: ' + e.message);
  }
  if (snap.v !== 1 || snap.kind !== 'clock-snapshot') {
    throw new UsageError('not a clock-snapshot v1 file');
  }
  const { config: cfg, auth, rows } = snap;
  if (!cfg || !isHex32(cfg.salt) || b64d(cfg.wrapped).length !== 60 ||
    !Number.isInteger(cfg.ep) || cfg.ep < 1 || !isHex64(auth?.auth_ui) || !isHex64(auth?.auth_clock) ||
    !Array.isArray(rows)) {
    throw new UsageError('snapshot failed validation (config/auth/rows shape, §9a R4)');
  }
  for (const row of rows) {
    if (typeof row.id !== 'string' || !/^[a-z0-9:-]{1,64}$/.test(row.id) ||
      !Number.isInteger(row.ver) || row.ver < 1 || !Number.isInteger(row.ep) || row.ep < 1 ||
      b64d(row.nonce).length !== 12 || typeof row.ct !== 'string') {
      throw new UsageError('snapshot row failed validation: ' + JSON.stringify(row).slice(0, 80));
    }
  }
  // Old-epoch rows (left by `rekey --skip-undecryptable`, or a mid-rekey
  // crash) cannot be re-PUT verbatim: the DO rejects body.ep !== config ep
  // (stale_epoch, §9). Surface them BEFORE the destructive wipe.
  const skipOldEp = parsed.flags.has('skip-old-ep');
  const oldEpRows = rows.filter((r) => r.ep !== cfg.ep);
  if (oldEpRows.length && !skipOldEp) {
    throw new UsageError(
      `snapshot holds ${oldEpRows.length} row(s) at an older epoch (${oldEpRows.map((r) => r.id).join(', ')}) — ` +
      'they cannot be restored verbatim (stale_epoch). Migrate them first (rekey --resume), ' +
      'or pass --skip-old-ep to restore without them.');
  }
  if (oldEpRows.length) {
    log(`WARNING: skipping ${oldEpRows.length} old-epoch row(s): ${oldEpRows.map((r) => r.id).join(', ')}`);
  }
  const restoreRows = skipOldEp ? rows.filter((r) => r.ep === cfg.ep) : rows;

  log(`restore (§14): force-wipe + re-bootstrap at ep=${cfg.ep}, then ${restoreRows.length} row(s) verbatim`);

  // Force-bootstrap DESTRUCTIVELY wipes rows + maxver; "ep" (v5.1 A6) replays
  // the snapshot's own epoch. Then every envelope is PUT verbatim (ver/ep
  // preserved; maxver was wiped so all vers are accepted).
  const rb = await req(creds.apiBase, 'PUT', '/bootstrap', {
    token: adminSecret,
    body: {
      force: true, kdf: cfg.kdf, kdf_params: cfg.kdf_params, salt: cfg.salt,
      wrapped: cfg.wrapped, auth_ui: auth.auth_ui, auth_clock: auth.auth_clock, ep: cfg.ep,
    },
  });
  if (rb.status === 404 && rb.text === '') throw new CliError('PUT /bootstrap -> silent 404: admin secret rejected');
  if (rb.status !== 200 || rb.json?.ep !== cfg.ep) {
    throw new CliError('force-bootstrap failed: ' + rb.status + ' ' + rb.text);
  }
  const errors = [];
  for (const row of restoreRows) {
    const r = await putRowPaced(creds.apiBase, auth.auth_ui, row.id,
      { ver: row.ver, ep: row.ep, nonce: row.nonce, ct: row.ct });
    if (!(r.status === 200 && r.json?.ver === row.ver && r.json?.nonce === row.nonce && r.json?.ct === row.ct)) {
      errors.push(`${row.id}: PUT -> ${r.status} ${r.text.slice(0, 80)}`);
    }
  }
  if (errors.length) {
    throw new CliError('row restore failures (re-run `restore` — it is idempotent):\n  ' + errors.join('\n  '));
  }

  // Verify: manifest + every envelope byte-identical (§14 drill exit check).
  const manifest = await getManifest(creds.apiBase, auth.auth_ui);
  const same = manifest.length === restoreRows.length && restoreRows.every((row) => {
    const m = manifest.find((x) => x.id === row.id);
    return m && m.ver === row.ver && m.ep === row.ep;
  });
  if (!same) throw new CliError('post-restore manifest mismatch (§14 verification)');
  for (const row of restoreRows) {
    const g = await req(creds.apiBase, 'GET', '/rows/' + row.id, { token: auth.auth_ui });
    if (!(g.status === 200 && g.json?.nonce === row.nonce && g.json?.ct === row.ct && g.json?.ver === row.ver)) {
      throw new CliError('post-restore envelope mismatch: ' + row.id);
    }
  }
  const cfg2 = await fetchConfig(creds.apiBase, auth.auth_ui);
  const cfgSame = cfg2.salt === cfg.salt && cfg2.wrapped === cfg.wrapped && cfg2.ep === cfg.ep;
  log(`restore OK (§14): ${restoreRows.length} row(s) verbatim (byte-identical), config ` +
    (cfgSame ? 'identical' : `MISMATCH (salt/wrapped/ep changed!)`) +
    `, config ver=${cfg2.ver} (§8.1 force resets ver to 1 — cosmetic)`);
  if (!cfgSame) throw new CliError('restored config does not match the snapshot');
  log('clients re-sync from the manifest; any invite matching this config keeps working (§14: state, not secrets).');
}

/** §8.5 setup channel (CLI side): X25519 -> K_setup -> SAS -> seal AES1+AUTH_CLOCK(+WiFi). */
async function cmdSetup(parsed, creds) {
  const C = loadClientCrypto();
  const invite = needInvite(creds);
  const password = resolvePassword(parsed, creds);
  const base = (parsed.opts.base ?? DEFAULT_SETUP_BASE).replace(/\/+$/, '');
  const { aes1, kek, keys, clockHex } = await unlockFromInvite(C, invite, password);
  zero(kek);

  // 1. ephemeral X25519 + publics exchange over POST /setup/hello (v5.1 transport)
  const pair = setupX25519Pair();
  const hello = await req(base, 'POST', '/setup/hello', {
    body: { cli_pub: b64(pair.pubRaw) },
  });
  if (hello.status !== 200 || !hello.json?.clock_pub) {
    throw new CliError('POST /setup/hello -> ' + hello.status + ' ' + hello.text.slice(0, 100), {
      hint: 'is the clock in setup mode (AP "clock-setup-…", http://' + base.replace(/^https?:\/\//, '') + ')?',
    });
  }
  const clockPubRaw = b64d(hello.json.clock_pub);
  if (clockPubRaw.length !== 32) throw new CliError('clock_pub is not a 32-byte X25519 public');

  // 2./3. K_setup + the pinned 6-digit SAS
  const shared = x25519Shared(pair.privateKey, x25519PublicFromRaw(clockPubRaw));
  const kSetup = await kSetupFromShared(C, shared);
  const sas = await sasFromKSetup(C, kSetup);
  log(`SAS: ${sas}  (§8.5 step 3 — compare with the digits on the CLOCK display)`);

  // SAS confirmation is mandatory: user transcribes the clock's digits.
  let confirmed;
  const given = parsed.opts['confirm-sas'];
  if (given !== undefined) {
    if (!/^\d{6}$/.test(given)) throw new UsageError('--confirm-sas must be exactly 6 digits');
    if (given !== sas) {
      throw new CliError(`SAS mismatch (clock shows ${given}, CLI derived ${sas}) — a mismatch means a ` +
        'MITM on the open AP or a broken peer. Aborting BEFORE sealing; restart setup from step 1 (§8.5).');
    }
    confirmed = true;
  } else {
    // Interactive: the user transcribes the digits the CLOCK displays.
    // Works over a pipe too (stdin answers are still checked against the
    // derivation); EOF / empty / wrong input aborts before anything is sealed.
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    let answer;
    try {
      answer = await Promise.race([
        rl.question('Type the 6 digits shown on the CLOCK display (Enter to abort): '),
        new Promise((res) => rl.once('close', () => res(''))),
      ]);
    } finally {
      rl.close();
    }
    answer = String(answer ?? '').trim();
    if (!/^\d{6}$/.test(answer) || answer !== sas) {
      throw new CliError('SAS not confirmed — aborting. Restart setup from step 1 (§8.5).');
    }
    confirmed = true;
  }
  if (!confirmed) throw new CliError('SAS not confirmed');

  // WiFi credentials ride the same sealed payload (extension F9).
  let wifiSsid = parsed.opts.ssid ?? process.env.CLOCK_WIFI_SSID?.trim(),
      wifiPass = parsed.opts['wifi-pass'] ?? process.env.CLOCK_WIFI_PASS?.trim();
  if (process.stdin.isTTY) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    if (wifiSsid === undefined) {
      wifiSsid = (await rl.question('Home WiFi SSID for the clock (Enter to omit): ')).trim();
    }
    if (wifiPass === undefined && wifiSsid) {
      wifiPass = (await rl.question(`WiFi password for "${wifiSsid}" (Enter to omit): `)).trim();
    }
    rl.close();
  }
  if (wifiSsid === '') wifiSsid = undefined;
  if (wifiPass === '') wifiPass = undefined;
  if (wifiPass !== undefined && wifiSsid === undefined) {
    throw new UsageError('--wifi-pass given without an SSID');
  }
  if (wifiSsid === undefined) {
    log('no WiFi credentials supplied — payload omits wifi_ssid/wifi_pass (the clock keeps its stored ones)');
  }

  // 4. seal {aes1, auth_clock, wifi_ssid?, wifi_pass?} AAD "setup" and POST
  const sealed = await sealSetupPayload(C, kSetup, {
    aes1, authClock: clockHex, wifiSsid, wifiPass,
  });
  const seal = await req(base, 'POST', '/setup/seal', { rawBody: Buffer.from(sealed) });
  if (seal.status === 400) {
    throw new CliError('POST /setup/seal -> 400: the clock REJECTED the sealed blob (GCM failed — ' +
      'K_setup mismatch on its side). Nothing was persisted; restart setup.');
  }
  if (seal.status !== 200) throw new CliError('POST /setup/seal -> ' + seal.status + ' ' + seal.text.slice(0, 100));
  log('seal accepted (§8.5 step 4/5): the crypto owner persists AES1 + AUTH_CLOCK to NVS and closes the AP.');
  log('the clock now holds the keys of the invite you unlocked from — it re-derives K_data at boot (§3).');
  zero(aes1, keys.K_data, keys.K_c2u, keys.AUTH_UI, shared, kSetup);
}

/** §8.6 helper: invite summary + unlock check; NEVER prints key material. */
async function cmdDumpInvite(parsed, creds) {
  const invite = needInvite(creds);
  const passwordless = invite.aes1 !== undefined;
  const lines = [];
  lines.push(`invite v${invite.v} (§8.6), variant: ${passwordless ? 'PASSWORDLESS (carries AES1)' : 'password'}`);
  lines.push(`ep          : ${invite.ep}`);
  lines.push(`kdf         : ${invite.kdf ?? '(absent — passwordless)'} ` +
    `${JSON.stringify(invite.kdf_params ?? {})}`);
  if (!passwordless) {
    lines.push(`salt        : ${invite.salt}`);
    lines.push(`wrapped     : ${b64d(invite.wrapped).length === 60 ? 'present (60B, AES1 under KEK, AAD "boot")' : 'MALFORMED'}`);
  } else {
    lines.push('aes1        : present (NOT printed — this variant is read-everything by itself)');
  }
  const aui = String(invite.auth_ui ?? '');
  lines.push(`auth_ui     : ${aui.slice(0, 8)}… (${aui.length === 64 ? 'hex64, prefix shown only' : 'MALFORMED'})`);
  process.stdout.write(lines.join('\n') + '\n');

  const password = parsed.positional[0] ?? creds.password;
  if (!passwordless && password) {
    const C = loadClientCrypto();
    try {
      const { aes1, kek, keys, tokenConsistent } = await unlockFromInvite(C, invite, password);
      zero(kek, aes1, keys.K_data, keys.K_c2u, keys.AUTH_UI);
      log('unlock check: OK — the password unlocks this invite');
      if (!tokenConsistent) {
        log('note: derived AUTH_UI != the invite\'s token (AUTH_UI rotated §8.4, or kept at rekey) —');
        log('      the invite\'s auth_ui is the bearer; derived AUTH_UI is not what the server holds');
      }
    } catch (e) {
      log('unlock check: FAILED — ' + e.message);
    }
  } else if (!passwordless) {
    log('unlock check: skipped (no password given — pass it as a positional argument to check)');
  } else {
    log('unlock check: n/a (passwordless invite)');
  }
}

// ---------------------------------------------------------------- usage

const USAGE = `clock-cli ${CLI_VERSION} — operator CLI for the clock-v5 E2EE system (protocol ${PROTO_VERSION})

Usage: node scripts/cli/clock-cli.mjs <command> [options]

Commands (spec refs: docs/PROTOCOL_v5.0.txt):
  bootstrap [password] [--force] [--qr] [--qr-invert] [--passwordless]
        §8.1: generate salt+AES1+subkeys, wrap AES1 (AAD "boot"), PUT /bootstrap.
        Prints the §8.6 phone invite (password variant) to STDOUT.
        --force            wipe rows+maxver and re-create the config (DESTRUCTIVE)
        --qr               render the invite as a scannable terminal QR (STDERR)
        --qr-invert        QR for dark terminal backgrounds
        --passwordless     print the variant that carries AES1 itself (dangerous)
  config [password]
        §8.2: GET /config with the invite-derived AUTH_UI bearer; prints the
        clear config + the ep-vs-invite staleness check.
  rewrap <password> [--new-password X] [--qr]
        §8.3/§15 Type A: fetch config, unwrap AES1, re-wrap under a new salt
        (and new KEK when --new-password), PUT /bootstrap/rewrap. Rows, ep and
        the clock are untouched. Prints the updated invite.
  tokens --rotate-ui [--rotate-clock]
        §8.4: generate fresh random hex64 token(s), PUT /bootstrap/tokens,
        print them once (out-of-channel distribution is YOUR job).
  rekey <password> [--new-password X] [--keep-tokens] [--skip-undecryptable] [--qr]
        §15 Type B END-TO-END (v5.1 order): unlock -> read+decrypt all rows ->
        new AES1' + wrap' -> PUT /bootstrap/rekey (atomic ep+1) -> print the
        new invite IMMEDIATELY -> re-encrypt every row (fresh nonce, ver+1,
        ep') -> verify. Remember: re-provision the clock (§8.5 'setup') +
        phones re-unlock.
  rekey --resume --old-invite <old.json>
        Recovery after a rekey that died mid-migration: rows already at the
        new ep are skipped, the rest are decrypted under the old invite and
        re-encrypted under the new one. Idempotent. Old password via
        --old-password / CLOCK_OLD_PASSWORD / TTY prompt.
  snapshot [password] --out <file>
        §14: dump config + both tokens + every row envelope verbatim (mode 600,
        SENSITIVE — this is the restore input).
  restore <snapshot.json> [--skip-old-ep]
        §14 drill: force-bootstrap at the snapshot's ep (v5.1 A6), PUT every
        row verbatim (ver/ep preserved), verify byte-identical. Old-epoch
        rows (stale_epoch) refuse the restore unless --skip-old-ep.
  setup [password] [--ssid S] [--wifi-pass P] [--base URL] [--confirm-sas NNNNNN]
        §8.5 setup channel over SoftAP HTTP (default http://192.168.4.1):
        X25519 exchange -> K_setup -> 6-digit SAS (user MUST confirm) ->
        sealed {aes1, auth_clock, wifi_ssid?, wifi_pass?} (AAD "setup").
        Interactive prompts for WiFi credentials when run on a TTY.
  dump-invite [password]
        §8.6 helper: parse an invite, print derived info (ep, kdf, shapes,
        AUTH_UI prefix — never key material), optionally verify the unlock.
  help | --help      this text        --version    version

Global options:
  --api-base URL       worker base (default ${DEFAULT_API_BASE}; env CLOCK_API_BASE)
  --admin-secret HEX   ADMIN_SECRET bearer for §8 routes (§8.1)
  --invite FILE        §8.6 invite JSON file

Credentials (flag > env > file > $CLOCK_E2E_DIR file; NEVER committed):
  admin secret   --admin-secret | CLOCK_ADMIN_SECRET | CLOCK_ADMIN_SECRET_FILE | ADMIN_SECRET.txt
  invite         --invite | CLOCK_INVITE_JSON | CLOCK_INVITE_FILE | TEST_invite.json
  password       positional | CLOCK_PASSWORD | CLOCK_PASSWORD_FILE | PASSWORD.txt
  new password   --new-password | CLOCK_NEW_PASSWORD (rewrap/rekey)
  old password   --old-password | CLOCK_OLD_PASSWORD (rekey --resume)
  wifi ssid/pass --ssid/--wifi-pass | CLOCK_WIFI_SSID/CLOCK_WIFI_PASS (setup)
  crypto lib     CLOCK_CLIENT_CRYPTO (else ../client/lib/crypto.js — the ONE
                 crypto implementation, loaded by absolute path, never copied)

Security: the password in argv is visible in 'ps' — prefer CLOCK_PASSWORD.
Machine-readable JSON goes to STDOUT; diagnostics and QRs to STDERR.
Exit codes: 0 OK, 1 operation failed, 2 usage/credential error.`;

// ------------------------------------------------------------------ main

export async function main(argv = process.argv.slice(2)) {
  const parsed = parseArgs(argv);
  if (parsed.cmd === 'help') { process.stdout.write(USAGE + '\n'); return 0; }
  if (parsed.cmd === 'version') { process.stdout.write(`clock-cli ${CLI_VERSION} (protocol ${PROTO_VERSION})\n`); return 0; }
  const creds = resolveCredentials(parsed.opts);
  switch (parsed.cmd) {
    case 'bootstrap': await cmdBootstrap(parsed, creds); break;
    case 'config': await cmdConfig(parsed, creds); break;
    case 'rewrap': await cmdRewrap(parsed, creds); break;
    case 'tokens': await cmdTokens(parsed, creds); break;
    case 'rekey': await cmdRekey(parsed, creds); break;
    case 'snapshot': await cmdSnapshot(parsed, creds); break;
    case 'restore': await cmdRestore(parsed, creds); break;
    case 'setup': await cmdSetup(parsed, creds); break;
    case 'dump-invite': await cmdDumpInvite(parsed, creds); break;
    default: throw new UsageError('unhandled command ' + parsed.cmd);
  }
  return 0;
}

const _isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (_isMain) {
  main().then(
    (code) => process.exit(code),
    (e) => {
      const msg = e instanceof CliError ? e.message : (e?.stack ?? String(e));
      log('[error] ' + msg);
      if (e instanceof CliError && e.hint) log('        hint: ' + e.hint);
      process.exit(e instanceof CliError ? e.code : 1);
    },
  );
}
