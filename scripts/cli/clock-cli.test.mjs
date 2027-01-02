#!/usr/bin/env node
/*
 * clock-cli.test.mjs — unit + integration tests for scripts/cli/clock-cli.mjs
 * (protocol v5.1 CLI deliverables), run with the BUILT-IN node:test runner:
 *
 *     npm run test:cli        (package.json)  ==  node --test this-file
 *
 * Everything runs against LOCAL mocks (scripts/cli/mock-worker.mjs) — the
 * REAL worker is never touched. The CLI is exercised both via its exported
 * functions and as a spawned child process (real argv/stdout/stderr/exit
 * codes), with the client repo's lib/crypto.js as the crypto (the ONE
 * implementation, same rule as the live suite).
 *
 * If the client repo is not present (CLOCK_CLIENT_CRYPTO unset and no sibling
 * checkout), the crypto-dependent tests SKIP with a notice and the structural
 * tests still run — the same graceful-degradation convention as the live
 * suite. SAS vectors are hand-computed with node:crypto (an implementation
 * path independent from the client lib) and cross-checked against it.
 */
'use strict';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as cli from './clock-cli.mjs';
import { startMockWorker, startMockSetupOwner } from './mock-worker.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.join(HERE, 'clock-cli.mjs');
const CRYPTO_PATH = cli.findClientCrypto();

const PASSWORD = 'test-master-password-0123456789-abcdefghijklmnopqrstuvwxyz-XYZ'; // >= 40 chars, §2
const PASSWORD2 = 'second-master-password-0123456789-abcdefghijklmnopqrstuvwxyz-ABC';
const ADMIN = 'aa'.repeat(32); // hex64, mock-only
const ADMIN_WRONG = 'bb'.repeat(32);

// ---------------------------------------------------------------- context

const ctx = {
  tmp: null, e2e: null,        // temp dirs (e2e: empty, isolates credentials)
  worker: null,                // mock A: full lifecycle
  inviteFile: null,            // current invite file on mock A
  password: PASSWORD,          // current unlock password on mock A
  rows: null,                  // rows written on mock A (lifecycle bookkeeping)
  C: null,                     // client crypto namespace (null => skip)
};

// (loaded lazily via createRequire to keep the import side-effect-free)
import { createRequire } from 'node:module';
const require2 = createRequire(import.meta.url);

before(async () => {
  ctx.tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'clock-cli-test-'));
  ctx.e2e = fs.mkdtempSync(path.join(os.tmpdir(), 'clock-cli-e2e-')); // EMPTY e2e dir
  ctx.worker = await startMockWorker({ adminSecret: ADMIN });
  if (CRYPTO_PATH) ctx.C = require2(CRYPTO_PATH);
  if (!CRYPTO_PATH) {
    console.error('  [notice] client crypto lib not found — crypto-dependent tests SKIP ' +
      '(set CLOCK_CLIENT_CRYPTO to the client repo\'s lib/crypto.js for full coverage)');
  }
});

after(async () => {
  await ctx.worker?.close();
  fs.rmSync(ctx.tmp, { recursive: true, force: true });
  fs.rmSync(ctx.e2e, { recursive: true, force: true });
});

// ------------------------------------------------------------- helpers

/**
 * Spawn the CLI as a real child process with isolated credentials.
 * ASYNC on purpose: the mock server lives in THIS process, so the event loop
 * must keep running while the child talks to it (spawnSync would deadlock).
 */
function runCli(args, { env = {}, input = null } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: {
        ...process.env,
        CLOCK_API_BASE: ctx.worker.url,
        CLOCK_ADMIN_SECRET: ADMIN,
        CLOCK_E2E_DIR: ctx.e2e,
        CLOCK_INVITE_JSON: '',
        CLOCK_PASSWORD: '',
        CLOCK_CLIENT_CRYPTO: CRYPTO_PATH ?? '',
        ...env,
      },
    });
    let out = '', errOut = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { errOut += d; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, out, err: errOut }));
    if (input !== null) child.stdin.write(input);
    child.stdin.end(); // non-interactive runs never read stdin (EOF is safe)
  });
}

/** Async spawn with piped stdio (for the interactive SAS flow). */
function runCliAsync(args, env = {}) {
  const child = spawn(process.execPath, [CLI_PATH, ...args], {
    env: {
      ...process.env,
      CLOCK_API_BASE: ctx.worker.url,
      CLOCK_ADMIN_SECRET: ADMIN,
      CLOCK_E2E_DIR: ctx.e2e,
      CLOCK_INVITE_JSON: '',
      CLOCK_PASSWORD: '',
      CLOCK_CLIENT_CRYPTO: CRYPTO_PATH ?? '',
      ...env,
    },
  });
  let out = '', errOut = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { errOut += d; });
  return { child, getOut: () => out, getErr: () => errOut };
}

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');

async function apiGet(p, token, base) {
  const r = await fetch((base ?? ctx.worker.url) + p, { headers: { Authorization: 'Bearer ' + token } });
  const text = await r.text();
  return { status: r.status, json: text ? JSON.parse(text) : null, text };
}

/** Unlock an invite JSON with the client crypto (mirrors the CLI path). */
async function unlock(invite, password) {
  const C = ctx.C;
  const kek = await C.deriveKekFromPassword(password, new Uint8Array((invite.salt.match(/../g) ?? []).map((h) => parseInt(h, 16))));
  const aes1 = await C.unwrapAes1(kek, Buffer.from(invite.wrapped, 'base64'));
  const keys = await C.deriveSubkeys(aes1);
  return { aes1, keys, ui: hex(keys.AUTH_UI), clock: hex(await C.hkdf(aes1, C.DOMAIN('AUTH_CLOCK'))) };
}

/** Write a row to the mock directly (client lib + fetch — like the live suite). */
async function putRow(ui, id, ver, ep, kData, payload, base) {
  const env = await ctx.C.encryptRow(kData, id, ver, ep, payload);
  const r = await fetch((base ?? ctx.worker.url) + '/rows/' + id, {
    method: 'PUT',
    headers: { Authorization: 'Bearer ' + ui, 'Content-Type': 'application/json' },
    body: JSON.stringify({ ver, ep, nonce: env.nonce, ct: env.ct }),
  });
  assert.equal(r.status, 200, 'direct row PUT failed: ' + await r.text());
  return env;
}

function saveInvite(name, inviteObj) {
  const f = path.join(ctx.tmp, name);
  fs.writeFileSync(f, JSON.stringify(inviteObj));
  return f;
}

// ============================================================ unit tests

test('parseArgs: commands, flags, value options, errors', () => {
  const a = cli.parseArgs(['bootstrap', 'pw123', '--force', '--qr']);
  assert.equal(a.cmd, 'bootstrap');
  assert.deepEqual(a.positional, ['pw123']);
  assert.equal(a.flags.has('force'), true);
  assert.equal(a.opts['api-base'], undefined);
  const b = cli.parseArgs(['setup', '--confirm-sas', '123456', '--base=http://x/', 'pw']);
  assert.equal(b.opts['confirm-sas'], '123456');
  assert.equal(b.opts.base, 'http://x/');
  assert.deepEqual(b.positional, ['pw']);
  assert.equal(cli.parseArgs(['--help']).cmd, 'help');
  assert.equal(cli.parseArgs([]).cmd, 'help');
  assert.equal(cli.parseArgs(['--version']).cmd, 'version');
  assert.throws(() => cli.parseArgs(['bogus']), /unknown command/);
  assert.throws(() => cli.parseArgs(['config', '--nope']), /unknown flag/);
  assert.throws(() => cli.parseArgs(['config', '--api-base']), /needs a value/);
  assert.throws(() => cli.parseArgs(['config', '--force=1']), /does not take a value/);
  assert.throws(() => cli.parseArgs(['bootstrap', 'p', '--foce']), /unknown flag: --foce/); // typo catch
});

test('SAS derivation matches hand-computed HMAC vectors (§8.5 v5.1 PIN)', async () => {
  // Vectors computed independently with node:crypto createHmac (not the
  // client lib): v = u32be(HMAC-SHA256(K,"sas")[0:4]); sas = %06u(v %% 1e6).
  const VECTORS = [
    ['00'.repeat(32), '722539'],
    ['ff'.repeat(32), '287184'],
    ['0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', '738538'],
  ];
  // Minimal stub C (only hmacSha256 + enc.ascii are used): node:crypto path.
  const te = new TextEncoder();
  const stubC = {
    enc: { ascii: (s) => te.encode(s) },
    hmacSha256: async (k, m) => new Uint8Array(
      await import('node:crypto').then((nc) =>
        nc.createHmac('sha256', Buffer.from(k)).update(Buffer.from(m)).digest())),
  };
  for (const [kHex, want] of VECTORS) {
    const got = await cli.sasFromKSetup(stubC, new Uint8Array((kHex.match(/../g) ?? []).map((h) => parseInt(h, 16))));
    assert.equal(got, want, `K=${kHex.slice(0, 16)}…`);
    assert.match(got, /^\d{6}$/);
  }
  // Cross-check with the REAL client lib when available (same WebCrypto).
  if (ctx.C) {
    const got = await cli.sasFromKSetup(ctx.C, new Uint8Array(32));
    assert.equal(got, '722539');
  }
});

test('buildInvite / buildPasswordlessInvite: exact §8.6 shapes', () => {
  const inv = cli.buildInvite({ ep: 3, salt: 'ab'.repeat(16), wrapped: 'W=', authUi: 'cd'.repeat(32) });
  assert.deepEqual(Object.keys(inv).sort(), ['auth_ui', 'ep', 'kdf', 'kdf_params', 'salt', 'v', 'wrapped']);
  assert.equal(inv.v, 1);
  assert.equal(inv.kdf, 'argon2id');
  assert.deepEqual(inv.kdf_params, { m_kib: 65536, t: 3, p: 1 });
  const pin = cli.buildPasswordlessInvite({ ep: 2, aes1: new Uint8Array(32).fill(9), authUi: 'ef'.repeat(32) });
  assert.deepEqual(Object.keys(pin).sort(), ['aes1', 'auth_ui', 'ep', 'v']);
  assert.equal(pin.aes1, Buffer.from(new Uint8Array(32).fill(9)).toString('base64'));
});

test('renderQrTerminal: square half-block matrix, ASCII-only enforcement, invert', () => {
  const payload = JSON.stringify(cli.buildInvite({
    ep: 1, salt: 'ab'.repeat(16), wrapped: 'x'.repeat(80), authUi: 'cd'.repeat(32),
  }));
  const qr = cli.renderQrTerminal(payload);
  const lines = qr.split('\n');
  assert.ok(lines.length > 10, 'QR has many rows');
  const widths = new Set(lines.map((l) => l.length));
  assert.equal(widths.size, 1, 'all rows equal width (square modules)');
  assert.ok(widths.values().next().value > 40, 'invite-sized payload yields a real matrix');
  for (const l of lines) assert.match(l, /^[█▀▄ ]*$/);
  assert.ok(lines.some((l) => l.includes('█') || l.includes('▀') || l.includes('▄')), 'has dark modules');
  // quiet zone: top row and left column are blank (light)
  assert.equal(lines[0].trim(), '', 'top quiet zone');
  assert.ok(lines.every((l) => l.startsWith(' ')), 'left quiet zone');
  // inverted rendering swaps light/dark: the top quiet-zone row becomes solid
  const inv = cli.renderQrTerminal(payload, { invert: true }).split('\n');
  assert.ok(inv[0].length > 0 && inv[0].split('').every((ch) => ch === '█'), 'inverted top row solid');
  assert.throws(() => cli.renderQrTerminal('nön-ascii'), /ASCII/);
});

test('resolveCredentials: flag > env > file precedence, e2e dir isolation', () => {
  const f1 = path.join(ctx.tmp, 'sec.txt'); fs.writeFileSync(f1, ' FromFile  \n');
  const f2 = path.join(ctx.tmp, 'inv.json'); fs.writeFileSync(f2, JSON.stringify({ v: 1 }));
  const env = { CLOCK_ADMIN_SECRET_FILE: f1, CLOCK_E2E_DIR: ctx.e2e };
  let c = cli.resolveCredentials({}, env);
  assert.equal(c.adminSecret, 'FromFile');
  assert.equal(c.inviteJson, null, 'empty e2e dir yields no invite');
  c = cli.resolveCredentials({ 'admin-secret': 'ff'.repeat(32) }, { ...env, CLOCK_ADMIN_SECRET: 'ee'.repeat(32) });
  assert.equal(c.adminSecret, 'ff'.repeat(32), 'flag wins');
  c = cli.resolveCredentials({}, { ...env, CLOCK_ADMIN_SECRET: 'ee'.repeat(32) });
  assert.equal(c.adminSecret, 'ee'.repeat(32), 'env wins over file');
  c = cli.resolveCredentials({}, { ...env, CLOCK_INVITE_FILE: f2 });
  assert.deepEqual(JSON.parse(c.inviteJson), { v: 1 });
  c = cli.resolveCredentials({}, { ...env, CLOCK_API_BASE: 'http://x//' });
  assert.equal(c.apiBase, 'http://x');
});

test('CLI --help / --version / usage errors (no crypto lib needed)', async () => {
  const h = await runCli(['--help']);
  assert.equal(h.code, 0);
  for (const cmd of ['bootstrap', 'config', 'rewrap', 'tokens', 'rekey', 'snapshot', 'restore', 'setup', 'dump-invite']) {
    assert.ok(h.out.includes(cmd), 'help lists ' + cmd);
  }
  assert.ok(h.out.includes('CLOCK_PASSWORD'), 'help documents the env var');
  const v = await runCli(['--version']);
  assert.equal(v.code, 0);
  assert.match(v.out, /clock-cli \d+\.\d+\.\d+ \(protocol 5\.1\)/);
  const bad = await runCli(['frobnicate']);
  assert.equal(bad.code, 2);
  assert.match(bad.err, /unknown command/);
  assert.equal((await runCli(['tokens'])).code, 2, 'tokens without a rotate flag is a usage error');
  assert.equal((await runCli(['bootstrap', 'shortpw'])).code, 2, 'short password rejected (§2)');
});

// ================================================= full lifecycle (mock A)

test('bootstrap: fresh config + §8.6 invite on stdout; 409 friendly; --qr renders', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const r = await runCli(['bootstrap', PASSWORD]);
  assert.equal(r.code, 0, r.err);
  const invite = JSON.parse(r.out); // stdout is the invite, and ONLY that
  assert.equal(invite.v, 1);
  assert.equal(invite.ep, 1);
  assert.equal(invite.kdf, 'argon2id');
  assert.deepEqual(invite.kdf_params, { m_kib: 65536, t: 3, p: 1 });
  assert.match(invite.salt, /^[0-9a-f]{32}$/);
  assert.match(invite.auth_ui, /^[0-9a-f]{64}$/);
  assert.equal(Buffer.from(invite.wrapped, 'base64').length, 60);
  assert.ok(r.err.includes('§8.1') || r.err.includes('bootstrap OK'));

  // second bootstrap without --force -> friendly 409, exit 1, no state change
  const again = await runCli(['bootstrap', PASSWORD]);
  assert.equal(again.code, 1);
  assert.match(again.err, /already exists/);
  assert.match(again.err, /--force/);

  const cfg = (await apiGet('/config', (await unlock(invite, PASSWORD)).ui)).json;
  assert.equal(cfg.ep, 1);

  ctx.inviteFile = saveInvite('invite-a1.json', invite);
});

test('config: clear shape, ep-vs-invite check, stale-ep warning', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const r = await runCli(['config', PASSWORD, '--invite', ctx.inviteFile]);
  assert.equal(r.code, 0, r.err);
  const cfg = JSON.parse(r.out);
  assert.deepEqual(Object.keys(cfg).sort(), ['ep', 'kdf', 'kdf_params', 'salt', 'ver', 'wrapped']);
  assert.equal(cfg.ep, 1);
  assert.ok(r.err.includes('ep check OK'), 'ep check message');

  // tampered invite ep -> stale warning (bearer still valid)
  const invite = JSON.parse(fs.readFileSync(ctx.inviteFile, 'utf8'));
  const stale = saveInvite('invite-stale.json', { ...invite, ep: invite.ep + 5 });
  const r2 = await runCli(['config', PASSWORD, '--invite', stale]);
  assert.equal(r2.code, 0);
  assert.match(r2.err, /STALE/);

  // wrong password -> unlock cross-check fails
  const r3 = await runCli(['config', PASSWORD2, '--invite', ctx.inviteFile]);
  assert.equal(r3.code, 1);
  assert.match(r3.err, /unwrap failed: the password does not unlock this invite/);
});

test('rows round-trip: client-lib writes decrypt through the CLI-held keys', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const invite = JSON.parse(fs.readFileSync(ctx.inviteFile, 'utf8'));
  const { ui, keys } = await unlock(invite, PASSWORD);
  ctx.rows = [
    { id: 'alm:cli-a', ver: 1, payload: { kind: 'once', date: '2027-01-01', hh: 7, mm: 30, label: 'alarm-one', enabled: true } },
    { id: 'todo:cli-b', ver: 1, payload: { title: 'milk', done: false, bucket: '2027-01' } },
  ];
  for (const r of ctx.rows) await putRow(ui, r.id, r.ver, 1, keys.K_data, r.payload);
  const manifest = (await apiGet('/rows', ui)).json.rows;
  assert.equal(manifest.length, 2);
});

test('rewrap (same password): fresh nonce wrap, AES1 unchanged, invite re-issued', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const old = JSON.parse(fs.readFileSync(ctx.inviteFile, 'utf8'));
  const r = await runCli(['rewrap', PASSWORD, '--invite', ctx.inviteFile]);
  assert.equal(r.code, 0, r.err);
  const invite = JSON.parse(r.out);
  assert.equal(invite.salt, old.salt, 'same salt (no password change)');
  assert.notEqual(invite.wrapped, old.wrapped, 'fresh wrap nonce');
  assert.equal(invite.auth_ui, old.auth_ui);
  const cfg = (await apiGet('/config', (await unlock(invite, PASSWORD)).ui)).json;
  assert.equal(cfg.wrapped, invite.wrapped, 'config carries the new wrap');
  // AES1 unchanged: the rows written before still decrypt with the new unlock
  const { keys } = await unlock(invite, PASSWORD);
  const row = await apiGet('/rows/alm:cli-a', (await unlock(invite, PASSWORD)).ui);
  const dec = await ctx.C.decryptRow(keys.K_data, row.json);
  assert.equal(dec.payload.label, 'alarm-one');
  assert.ok(r.err.includes('Type A'));
  ctx.inviteFile = saveInvite('invite-a2.json', invite);
});

test('rewrap --new-password: old password dies, new one unlocks', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const r = await runCli(['rewrap', PASSWORD, '--new-password', PASSWORD2, '--invite', ctx.inviteFile]);
  assert.equal(r.code, 0, r.err);
  const invite = JSON.parse(r.out);
  const oldSalt = JSON.parse(fs.readFileSync(ctx.inviteFile, 'utf8')).salt;
  assert.notEqual(invite.salt, oldSalt, 'salt rotated for the new KEK');
  const ok = await runCli(['config', PASSWORD2, '--invite', saveInvite('invite-a3.json', invite)]);
  assert.equal(ok.code, 0, ok.err);
  const bad = await runCli(['config', PASSWORD, '--invite', saveInvite('invite-a3b.json', invite)]);
  assert.equal(bad.code, 1);
  assert.match(bad.err, /unwrap failed: the password does not unlock this invite/);
  ctx.inviteFile = saveInvite('invite-a3.json', invite);
  ctx.password = PASSWORD2;
});

test('rekey (§15 Type B, v5.1 order): ep+1, all rows re-encrypted ver+1, new invite', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const before = JSON.parse(fs.readFileSync(ctx.inviteFile, 'utf8'));
  const r = await runCli(['rekey', ctx.password, '--invite', ctx.inviteFile]);
  assert.equal(r.code, 0, r.err);
  const invite = JSON.parse(r.out);
  assert.equal(invite.ep, before.ep + 1, 'ep advanced');
  assert.match(r.err, /re-provision the CLOCK over the setup channel/);
  assert.match(r.err, /§8.5|setup/);

  // server-side: config at ep+1 with the new wrap; every row ver+1/ep'
  const { ui, keys } = await unlock(invite, ctx.password);
  const cfg = (await apiGet('/config', ui)).json;
  assert.equal(cfg.ep, before.ep + 1);
  assert.equal(cfg.wrapped, invite.wrapped);
  const manifest = (await apiGet('/rows', ui)).json.rows;
  assert.equal(manifest.length, ctx.rows.length);
  for (const m of manifest) {
    assert.equal(m.ep, invite.ep);
    const want = ctx.rows.find((x) => x.id === m.id);
    assert.equal(m.ver, want.ver + 1, `${m.id} at ver+1`);
    const row = (await apiGet('/rows/' + m.id, ui)).json;
    const dec = await ctx.C.decryptRow(keys.K_data, row);
    assert.deepEqual(dec.payload, want.payload, `${m.id} payload survives rekey`);
  }
  // the OLD invite is dead (tokens rotated with AES1' by default): its
  // derived AUTH_UI no longer authenticates anywhere
  const oldKeys = await unlock(before, ctx.password);
  assert.equal((await apiGet('/config', oldKeys.ui)).status, 404, 'old AUTH_UI dead after rekey');
  ctx.inviteFile = saveInvite('invite-a4.json', invite);
});

test('rekey --keep-tokens: bearer from the previous invite stays valid', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const prevFile = ctx.inviteFile;
  const r = await runCli(['rekey', ctx.password, '--keep-tokens', '--invite', prevFile]);
  assert.equal(r.code, 0, r.err);
  const invite = JSON.parse(r.out);
  const prev = JSON.parse(fs.readFileSync(prevFile, 'utf8'));
  assert.equal(invite.auth_ui, prev.auth_ui, 'AUTH_UI kept');
  assert.equal(invite.ep, prev.ep + 1);
  // the PREVIOUS invite (same token, old wrap) still authenticates — its
  // derived AUTH_UI equals the kept one — though its wrapped blob is stale.
  const stillWorks = await runCli(['config', ctx.password, '--invite', prevFile]);
  assert.equal(stillWorks.code, 0, 'kept token still accepted');
  assert.match(stillWorks.err, /differ from the invite/); // wrap moved under it
  ctx.inviteFile = saveInvite('invite-a5.json', invite);
});

test('rekey refuses when a row is undecryptable; --skip-undecryptable abandons it', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const mock = await startMockWorker({ adminSecret: ADMIN });
  try {
    const b = await runCli(['bootstrap', PASSWORD], { env: { CLOCK_API_BASE: mock.url } });
    const invite = JSON.parse(b.out);
    const f = saveInvite('invite-d.json', invite);
    const { ui, keys } = await unlock(invite, PASSWORD);
    await putRow(ui, 'alm:good', 1, 1, keys.K_data, { label: 'good' }, mock.url);
    // a row sealed under a RANDOM key (simulates old-ep residue / corruption)
    const junk = await ctx.C.encryptRow(new Uint8Array(32).fill(3), 'alm:junk', 1, 1, { label: 'junk' });
    const pj = await fetch(mock.url + '/rows/alm:junk', {
      method: 'PUT', headers: { Authorization: 'Bearer ' + ui, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ver: 1, ep: 1, nonce: junk.nonce, ct: junk.ct }),
    });
    assert.equal(pj.status, 200);

    const refuse = await runCli(['rekey', PASSWORD, '--invite', f], { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(refuse.code, 1);
    assert.match(refuse.err, /failed to decrypt/);
    assert.match(refuse.err, /--skip-undecryptable/);

    const skip = await runCli(['rekey', PASSWORD, '--skip-undecryptable', '--invite', f], { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(skip.code, 0, skip.err);
    const invite2 = JSON.parse(skip.out);
    const { ui: ui2, keys: keys2 } = await unlock(invite2, PASSWORD);
    const man = (await apiGet('/rows', ui2, mock.url)).json.rows;
    // the good row moved to ver+1/ep2 under the new keys; junk is abandoned as-is
    const good = man.find((m) => m.id === 'alm:good');
    assert.equal(good.ver, 2); assert.equal(good.ep, 2);
    const junkM = man.find((m) => m.id === 'alm:junk');
    assert.equal(junkM.ver, 1); assert.equal(junkM.ep, 1, 'undecryptable row left untouched');
    const dec = await ctx.C.decryptRow(keys2.K_data, (await apiGet('/rows/alm:good', ui2, mock.url)).json);
    assert.equal(dec.payload.label, 'good');
  } finally {
    await mock.close();
  }
});

test('snapshot + restore (§14): byte-identical envelopes, config replay, invite survives', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const snapFile = path.join(ctx.tmp, 'snap.json');
  const s = await runCli(['snapshot', ctx.password, '--out', snapFile, '--invite', ctx.inviteFile]);
  assert.equal(s.code, 0, s.err);
  const snap = JSON.parse(fs.readFileSync(snapFile, 'utf8'));
  assert.equal(snap.v, 1);
  assert.equal(snap.kind, 'clock-snapshot');
  assert.equal(snap.rows.length, ctx.rows.length);
  assert.match(snap.auth.auth_ui, /^[0-9a-f]{64}$/);
  assert.equal((fs.statSync(snapFile).mode & 0o777), 0o600, 'snapshot written mode 600');

  // destroy the state: force-bootstrap with a DIFFERENT password
  const wipe = await runCli(['bootstrap', 'throwaway-password-0123456789-abcdefghijklmnopqrstuvwxyz', '--force'], { });
  assert.equal(wipe.code, 0, wipe.err);
  const wipeInvite = JSON.parse(wipe.out);
  const wUi = (await unlock(wipeInvite, 'throwaway-password-0123456789-abcdefghijklmnopqrstuvwxyz')).ui;
  assert.equal((await apiGet('/rows', wUi)).json.rows.length, 0, 'rows wiped');

  // restore: config back at the snapshot's ep, rows verbatim + byte-identical
  const r = await runCli(['restore', snapFile]);
  assert.equal(r.code, 0, r.err);
  assert.match(r.err, /restore OK/);
  const cfg = (await apiGet('/config', snap.auth.auth_ui)).json;
  assert.equal(cfg.salt, snap.config.salt);
  assert.equal(cfg.wrapped, snap.config.wrapped);
  assert.equal(cfg.ep, snap.config.ep, 'ep replayed from the snapshot (v5.1 A6)');
  const man = (await apiGet('/rows', snap.auth.auth_ui)).json.rows;
  assert.equal(man.length, snap.rows.length);
  for (const row of snap.rows) {
    const g = await apiGet('/rows/' + row.id, snap.auth.auth_ui);
    assert.equal(g.json.nonce, row.nonce, row.id + ' nonce verbatim');
    assert.equal(g.json.ct, row.ct, row.id + ' ct verbatim');
    assert.equal(g.json.ver, row.ver);
    assert.equal(g.json.ep, row.ep);
  }
  // the pre-wipe invite unlocks the restored state again
  const ok = await runCli(['config', ctx.password, '--invite', ctx.inviteFile]);
  assert.equal(ok.code, 0, ok.err);

  // snapshot validation failures
  const bad1 = path.join(ctx.tmp, 'bad1.json'); fs.writeFileSync(bad1, '{oops');
  assert.equal((await runCli(['restore', bad1])).code, 2);
  const bad2 = path.join(ctx.tmp, 'bad2.json');
  fs.writeFileSync(bad2, JSON.stringify({ v: 1, kind: 'other', config: {}, auth: {}, rows: [] }));
  assert.equal((await runCli(['restore', bad2])).code, 2);
  assert.equal((await runCli(['restore', path.join(ctx.tmp, 'missing.json')])).code, 2);
});

test('rekey prints the invite BEFORE row migration; --resume finishes a died migration', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const mock = await startMockWorker({ adminSecret: ADMIN });
  try {
    const b = await runCli(['bootstrap', PASSWORD], { env: { CLOCK_API_BASE: mock.url } });
    const oldInviteFile = saveInvite('res-old.json', JSON.parse(b.out));
    const { ui, keys } = await unlock(JSON.parse(b.out), PASSWORD);
    for (let i = 1; i <= 3; i++) {
      await putRow(ui, 'alm:r' + i, 1, 1, keys.K_data, { n: i }, mock.url);
    }

    // fail the 2nd row PUT of the rekey: row 1 already migrated, row 2 fails
    process.env.MOCK_FAIL_ROW_PUT = '2';
    let died;
    try {
      died = await runCli(['rekey', PASSWORD, '--invite', oldInviteFile], { env: { CLOCK_API_BASE: mock.url } });
    } finally { delete process.env.MOCK_FAIL_ROW_PUT; }
    assert.equal(died.code, 1, 'rekey must fail when a row PUT fails');
    assert.match(died.err, /rekey commit landed/);
    assert.match(died.err, /--resume/);
    // the invite was printed BEFORE the failure — stdout is ONLY the invite
    const newInvite = JSON.parse(died.out);
    assert.equal(newInvite.ep, 2);
    assert.match(newInvite.auth_ui, /^[0-9a-f]{64}$/);
    const newInviteFile = saveInvite('res-new.json', newInvite);

    // state on the server: the loop CONTINUES past a failed PUT (errors are
    // collected), so r1+r3 migrated to ep2 and only r2 is stuck at ep1
    const mid = (await apiGet('/rows', newInvite.auth_ui, mock.url)).json.rows;
    assert.equal(mid.find((m) => m.id === 'alm:r1').ep, 2, 'r1 migrated before the failure');
    assert.equal(mid.find((m) => m.id === 'alm:r2').ep, 1, 'r2 stuck at the old ep');
    assert.equal(mid.find((m) => m.id === 'alm:r3').ep, 2, 'r3 migrated (loop continues past errors)');

    // resume: migrates the stuck row under the new keys
    const res = await runCli(
      ['rekey', '--resume', '--old-invite', oldInviteFile, '--invite', newInviteFile, PASSWORD, '--old-password', PASSWORD],
      { env: { CLOCK_API_BASE: mock.url } },
    );
    assert.equal(res.code, 0, res.err);
    assert.match(res.err, /1 to migrate/);
    assert.match(res.err, /resume complete/);
    const { keys: keys2 } = await unlock(newInvite, PASSWORD);
    const man = (await apiGet('/rows', newInvite.auth_ui, mock.url)).json.rows;
    assert.equal(man.length, 3);
    for (const m of man) {
      assert.equal(m.ep, 2, m.id + ' at ep2 after resume');
      assert.equal(m.ver, 2, m.id + ' at ver+1 after resume');
      const dec = await ctx.C.decryptRow(keys2.K_data, (await apiGet('/rows/' + m.id, newInvite.auth_ui, mock.url)).json);
      assert.equal(dec.payload.n, Number(m.id.slice(-1)), m.id + ' payload intact');
    }

    // resume is idempotent: everything already at ep2 -> 0 to migrate
    const again = await runCli(
      ['rekey', '--resume', '--old-invite', oldInviteFile, '--invite', newInviteFile, PASSWORD, '--old-password', PASSWORD],
      { env: { CLOCK_API_BASE: mock.url } },
    );
    assert.equal(again.code, 0, again.err);
    assert.match(again.err, /0 to migrate/);
  } finally {
    await mock.close();
  }
});

test('snapshot chmods a pre-existing world-readable file to 600', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const snapFile = path.join(ctx.tmp, 'snap-existing.json');
  fs.writeFileSync(snapFile, 'stale');
  fs.chmodSync(snapFile, 0o644);
  const s = await runCli(['snapshot', ctx.password, '--out', snapFile, '--invite', ctx.inviteFile]);
  assert.equal(s.code, 0, s.err);
  assert.equal((fs.statSync(snapFile).mode & 0o777), 0o600, 'existing file chmodded to 600');
  assert.equal(JSON.parse(fs.readFileSync(snapFile, 'utf8')).kind, 'clock-snapshot');
});

test('restore refuses old-epoch rows before wiping; --skip-old-ep restores without them', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const mock = await startMockWorker({ adminSecret: ADMIN });
  try {
    const b = await runCli(['bootstrap', PASSWORD], { env: { CLOCK_API_BASE: mock.url } });
    const invite1 = JSON.parse(b.out);
    const { ui, keys } = await unlock(invite1, PASSWORD);
    await putRow(ui, 'alm:good', 1, 1, keys.K_data, { label: 'good' }, mock.url);
    // junk row under a random key at ep1 — rekey --skip-undecryptable leaves
    // it at the OLD ep while the config moves to ep2
    const junk = await ctx.C.encryptRow(new Uint8Array(32).fill(7), 'alm:junk', 1, 1, { label: 'junk' });
    const pj = await fetch(mock.url + '/rows/alm:junk', {
      method: 'PUT', headers: { Authorization: 'Bearer ' + ui, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ver: 1, ep: 1, nonce: junk.nonce, ct: junk.ct }),
    });
    assert.equal(pj.status, 200);
    const rk = await runCli(['rekey', PASSWORD, '--skip-undecryptable', '--invite', saveInvite('oe-1.json', invite1)],
      { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(rk.code, 0, rk.err);
    const invite2 = JSON.parse(rk.out);

    // snapshot of the mixed-epoch state
    const snapFile = path.join(ctx.tmp, 'snap-oldep.json');
    const s = await runCli(['snapshot', PASSWORD, '--out', snapFile, '--invite', saveInvite('oe-2.json', invite2)],
      { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(s.code, 0, s.err);
    const snap = JSON.parse(fs.readFileSync(snapFile, 'utf8'));
    assert.equal(snap.rows.find((r) => r.id === 'alm:good').ep, 2);
    assert.equal(snap.rows.find((r) => r.id === 'alm:junk').ep, 1, 'junk row snapshotted at the old ep');

    // plain restore REFUSES (nothing wiped yet)
    const refuse = await runCli(['restore', snapFile], { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(refuse.code, 2);
    assert.match(refuse.err, /older epoch/);
    assert.match(refuse.err, /skip-old-ep/);

    // --skip-old-ep proceeds: good row verbatim, junk row left out
    const r = await runCli(['restore', snapFile, '--skip-old-ep'], { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(r.code, 0, r.err);
    const man = (await apiGet('/rows', snap.auth.auth_ui, mock.url)).json.rows;
    assert.equal(man.length, 1);
    assert.equal(man[0].id, 'alm:good');
    assert.equal(man[0].ep, 2, 'good row restored at its own ep');
  } finally {
    await mock.close();
  }
});

test('secret flags read env fallbacks; --invite bad path names the file', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const mock = await startMockWorker({ adminSecret: ADMIN });
  try {
    const b = await runCli(['bootstrap', PASSWORD], { env: { CLOCK_API_BASE: mock.url } });
    const invite = JSON.parse(b.out);
    const NEWPW = 'rotated-env-password-0123456789-abcdefghijklmnop';
    const rw = await runCli(['rewrap', PASSWORD, '--invite', saveInvite('env-1.json', invite)],
      { env: { CLOCK_API_BASE: mock.url, CLOCK_NEW_PASSWORD: NEWPW } });
    assert.equal(rw.code, 0, rw.err);
    const invite2 = JSON.parse(rw.out);
    const cfgOk = await runCli(['config', NEWPW, '--invite', saveInvite('env-2.json', invite2)],
      { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(cfgOk.code, 0, 'new password (from env) unlocks the rewrap');

    const badPath = await runCli(['config', PASSWORD, '--invite', path.join(ctx.tmp, 'nope.json')],
      { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(badPath.code, 2);
    assert.match(badPath.err, /invite file not found/);
  } finally {
    await mock.close();
  }
});

test('bootstrap --force wipes; --passwordless variant; --qr terminal render', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const mock = await startMockWorker({ adminSecret: ADMIN });
  try {
    const b1 = await runCli(['bootstrap', PASSWORD], { env: { CLOCK_API_BASE: mock.url } });
    const invite1 = JSON.parse(b1.out);
    const { ui, keys } = await unlock(invite1, PASSWORD);
    await putRow(ui, 'alm:x', 1, 1, keys.K_data, { a: 1 }, mock.url);

    const f = await runCli(['bootstrap', PASSWORD, '--force', '--qr'], { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(f.code, 0, f.err);
    const invite2 = JSON.parse(f.out);
    assert.notEqual(invite2.salt, invite1.salt, 'fresh salt');
    assert.equal(invite2.ep, 1, 'ep reset to 1 by force (no "ep" field given)');
    const ui2 = (await unlock(invite2, PASSWORD)).ui;
    assert.equal((await apiGet('/rows', ui2, mock.url)).json.rows.length, 0, 'rows wiped');
    assert.ok(f.err.includes('█') || f.err.includes('▀'), 'QR rendered on stderr');
    const qrLines = f.err.split('\n').filter((l) => /^[█▀▄ ]+$/.test(l));
    assert.ok(qrLines.length > 20, 'QR has real matrix rows');
    // stdout stays pure JSON even with --qr
    assert.doesNotThrow(() => JSON.parse(f.out));

    // passwordless invite: carries AES1; unlocks without any password
    const p = await runCli(['bootstrap', PASSWORD, '--force', '--passwordless'], { env: { CLOCK_API_BASE: mock.url } });
    const pinv = JSON.parse(p.out);
    assert.deepEqual(Object.keys(pinv).sort(), ['aes1', 'auth_ui', 'ep', 'v']);
    const aes1 = new Uint8Array(Buffer.from(pinv.aes1, 'base64'));
    const uiP = hex((await ctx.C.deriveSubkeys(aes1)).AUTH_UI);
    assert.equal(uiP, pinv.auth_ui, 'passwordless auth_ui is the AES1-derived value');
    assert.ok(p.err.includes('PASSWORDLESS'), 'variant warning printed');
  } finally {
    await mock.close();
  }
});

// ======================================================= tokens (mock B)

test('tokens --rotate-ui / --rotate-clock (§8.4): generate, PUT, print, old dies', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const mock = await startMockWorker({ adminSecret: ADMIN });
  try {
    const b = await runCli(['bootstrap', PASSWORD], { env: { CLOCK_API_BASE: mock.url } });
    const invite = JSON.parse(b.out);
    const oldUi = (await unlock(invite, PASSWORD)).ui;

    const noFlags = await runCli(['tokens'], { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(noFlags.code, 2);

    const r = await runCli(['tokens', '--rotate-ui'], { env: { CLOCK_API_BASE: mock.url } });
    assert.equal(r.code, 0, r.err);
    const out = JSON.parse(r.out);
    assert.match(out.auth_ui, /^[0-9a-f]{64}$/);
    assert.notEqual(out.auth_ui, oldUi);
    assert.ok(r.err.includes('out-of-channel'), 'distribution warning');
    assert.equal((await apiGet('/config', oldUi, mock.url)).status, 404, 'old AUTH_UI dead');
    assert.equal((await apiGet('/config', out.auth_ui, mock.url)).status, 200, 'new AUTH_UI live');

    const r2 = await runCli(['tokens', '--rotate-ui', '--rotate-clock'], { env: { CLOCK_API_BASE: mock.url } });
    const out2 = JSON.parse(r2.out);
    assert.match(out2.auth_ui, /^[0-9a-f]{64}$/);
    assert.match(out2.auth_clock, /^[0-9a-f]{64}$/);
    assert.notEqual(out2.auth_clock, out.auth_ui);

    // wrong admin secret -> silent 404 -> clean CLI error
    const wrong = await runCli(['tokens', '--rotate-ui'], {
      env: { CLOCK_API_BASE: mock.url, CLOCK_ADMIN_SECRET: ADMIN_WRONG },
    });
    assert.equal(wrong.code, 1);
    assert.match(wrong.err, /silent 404/);
  } finally {
    await mock.close();
  }
});

// ================================================== setup channel (mock C)

/** Await the first match of `re` in a child's accumulated stderr. */
function waitErr(re, child, timeout = 15000) {
  return new Promise((resolve, reject) => {
    let acc = '';
    const t = setTimeout(() => reject(new Error('timeout waiting for ' + re + '; stderr so far: ' + acc)), timeout);
    const onData = (d) => {
      acc += d;
      const m = re.exec(acc);
      if (m) { clearTimeout(t); resolve(m); }
    };
    child.stderr.on('data', onData);
    child.on('close', () => {
      const m = re.exec(acc);
      if (m) { clearTimeout(t); resolve(m); }
    });
  });
}

/** Await the owner's SAS (derived during /setup/hello, polled). */
function ownerSas(owner) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    (function poll() {
      const s = owner.sas();
      if (s) return resolve(s);
      if (Date.now() - t0 > 5000) return reject(new Error('owner SAS not derived'));
      setTimeout(poll, 25);
    })();
  });
}

test('setup channel (§8.5): X25519 -> K_setup -> SAS on both sides -> sealed payload', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const worker = await startMockWorker({ adminSecret: ADMIN });
  const owners = []; // every mock owner this test creates — closed in finally
  const newOwner = async () => { const o = await startMockSetupOwner({}); owners.push(o); return o; };
  const owner = await newOwner();
  try {
    const b = await runCli(['bootstrap', PASSWORD], { env: { CLOCK_API_BASE: worker.url } });
    const inviteFile = saveInvite('invite-c.json', JSON.parse(b.out));
    const want = await unlock(JSON.parse(fs.readFileSync(inviteFile, 'utf8')), PASSWORD);
    const wrongFor = (sas) => (sas === '000000' ? '000001' : '000000');

    // -- happy path: interactive SAS over a pipe. Read the CLI's SAS, check
    // it equals the owner's INDEPENDENT derivation, answer with the digits.
    const run = (args) => runCliAsync(['setup', PASSWORD, '--invite', inviteFile, ...args],
      { CLOCK_API_BASE: worker.url });
    const good = run(['--base', owner.url, '--ssid', 'HomeNet', '--wifi-pass', 'hunter42']);
    const cliSas = (await waitErr(/SAS: (\d{6})  \(§8\.5 step 3/, good.child))[1];
    assert.equal(cliSas, await ownerSas(owner), 'CLI SAS == owner SAS (same K_setup, both sides)');
    good.child.stdin.write(cliSas + '\n');
    assert.equal(await new Promise((r) => good.child.on('close', r)), 0, 'exit 0; stderr=' + good.getErr());
    // the owner decrypted the sealed blob with plain WebCrypto (independent
    // path) and received exactly the invite's AES1/AUTH_CLOCK + WiFi (F9)
    const got = owner.received();
    assert.equal(got.aes1, Buffer.from(want.aes1).toString('base64'), 'owner received AES1');
    assert.equal(got.auth_clock, want.clock, 'owner received AUTH_CLOCK');
    assert.equal(got.wifi_ssid, 'HomeNet');
    assert.equal(got.wifi_pass, 'hunter42');
    assert.equal(owner.sealRequestCount(), 1);

    // -- WRONG digits on the interactive prompt -> abort BEFORE sealing
    const owner2 = await newOwner();
    const bad = run(['--base', owner2.url]);
    const badSas = (await waitErr(/SAS: (\d{6})/, bad.child))[1];
    bad.child.stdin.write(wrongFor(badSas) + '\n');
    assert.equal(await new Promise((r) => bad.child.on('close', r)), 1);
    assert.equal(owner2.sealRequestCount(), 0, 'nothing sealed on SAS mismatch');
    assert.match(bad.getErr(), /SAS not confirmed/);

    // -- --confirm-sas with WRONG digits (non-interactive) -> abort, no seal
    const owner3 = await newOwner();
    const flag = run(['--base', owner3.url, '--confirm-sas', '999998']);
    await new Promise((r) => flag.child.on('close', (c) => r(c)));
    assert.notEqual(flag.child.exitCode, 0);
    assert.equal(owner3.sealRequestCount(), 0);
    assert.match(flag.getErr(), /SAS mismatch/);

    // -- EOF on stdin (no --confirm-sas) -> abort after printing the SAS
    const eof = await runCli(
      ['setup', PASSWORD, '--invite', inviteFile, '--base', owner3.url],
      { input: '', env: { CLOCK_API_BASE: worker.url } },
    );
    assert.equal(eof.code, 1, 'EOF run aborts: ' + eof.err);
    assert.match(eof.err, /SAS: \d{6}/, 'SAS still printed');
    assert.equal(owner3.sealRequestCount(), 0, 'never sealed');

    // -- owner REJECTS the sealed blob (its setRejectsSeal hook) -> the CLI
    // reports the 400 and exits nonzero (nothing persisted on the clock)
    const owner4 = await newOwner();
    owner4.setRejectsSeal(true);
    const rej = run(['--base', owner4.url]);
    const rejSas = (await waitErr(/SAS: (\d{6})/, rej.child))[1];
    rej.child.stdin.write(rejSas + '\n');
    assert.equal(await new Promise((r) => rej.child.on('close', r)), 1);
    assert.match(rej.getErr(), /REJECTED/);

    // -- the crypto path, function-level, against a fresh owner: proves the
    // exported helpers produce exactly what an independent peer accepts
    const owner5 = await newOwner();
    const pair = cli.setupX25519Pair();
    const hello = await (await fetch(owner5.url + '/setup/hello', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cli_pub: Buffer.from(pair.pubRaw).toString('base64') }),
    })).json();
    const clockPub = new Uint8Array(Buffer.from(hello.clock_pub, 'base64'));
    const kSetup = await cli.kSetupFromShared(ctx.C, cli.x25519Shared(pair.privateKey, cli.x25519PublicFromRaw(clockPub)));
    const sas = await cli.sasFromKSetup(ctx.C, kSetup);
    assert.equal(sas, await ownerSas(owner5), 'exported-path SAS matches the owner');
    const sealed = await cli.sealSetupPayload(ctx.C, kSetup, {
      aes1: want.aes1, authClock: want.clock, wifiSsid: 'Net5', wifiPass: 'pw5',
    });
    const sealRes = await fetch(owner5.url + '/setup/seal', { method: 'POST', body: Buffer.from(sealed) });
    assert.equal(sealRes.status, 200);
    assert.equal(owner5.received().wifi_ssid, 'Net5');
  } finally {
    for (const o of owners) await o.close().catch(() => {});
    await worker.close().catch(() => {});
  }
});

// ======================================================= dump-invite

test('dump-invite: derived info only, never key material', { skip: !CRYPTO_PATH && 'client crypto lib missing' }, async () => {
  const invite = JSON.parse(fs.readFileSync(ctx.inviteFile, 'utf8'));
  const r = await runCli(['dump-invite', ctx.password, '--invite', ctx.inviteFile]);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, new RegExp('ep\\s+: ' + invite.ep));
  assert.match(r.out, /argon2id/);
  assert.match(r.out, /auth_ui\s+: [0-9a-f]{8}…/);
  assert.match(r.err, /unlock check: OK/);
  // never the full values
  assert.ok(!r.out.includes(invite.auth_ui), 'full AUTH_UI must not appear');
  assert.ok(!r.out.includes(invite.wrapped), 'wrapped blob must not appear');
  assert.ok(!r.err.includes(invite.auth_ui));

  // wrong password -> FAILED check, still no key material
  const bad = await runCli(['dump-invite', 'wrong-password-0123456789-abcdefghijklmnopqrstuvwxyz-XX', '--invite', ctx.inviteFile]);
  assert.equal(bad.code, 0, 'dump-invite itself succeeds (informational)');
  assert.match(bad.err, /unlock check: FAILED/);

  // passwordless variant
  const pinv = cli.buildPasswordlessInvite({ ep: 9, aes1: new Uint8Array(32).fill(5), authUi: 'ab'.repeat(32) });
  const pf = saveInvite('invite-pwless.json', pinv);
  const p = await runCli(['dump-invite', '--invite', pf]);
  assert.equal(p.code, 0);
  assert.match(p.out, /PASSWORDLESS/);
  assert.ok(!p.out.includes(Buffer.from(new Uint8Array(32).fill(5)).toString('base64')));
  assert.ok(!p.out.includes(pinv.aes1));
});

test('admin-secret and invite credential errors are clean usage errors', async () => {
  const r = await runCli(['tokens', '--rotate-ui'], { env: { CLOCK_ADMIN_SECRET: '' } });
  assert.equal(r.code, 2);
  assert.match(r.err, /admin secret required/);
  const r2 = await runCli(['config', PASSWORD]); // no invite anywhere
  assert.equal(r2.code, 2);
  assert.match(r2.err, /invite JSON required/);
  const r3 = await runCli(['bootstrap', PASSWORD], { env: { CLOCK_ADMIN_SECRET: 'not-hex' } });
  assert.equal(r3.code, 2);
  assert.match(r3.err, /hex64/);
});
