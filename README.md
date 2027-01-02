# clock-server

E2EE relay for the encrypted clock (protocol **v5.1** — see
`docs/PROTOCOL_v5.0.txt`, the source of truth). Cloudflare Worker +
Durable Object (SQLite) + D1 backup; free tier end to end.

The server is an **untrusted relay** (threat model T1/T2): it stores
AEAD ciphertext opaquely, relays WebSocket frames between connection
classes, and can read no content. It holds no content keys — the only
secrets it ever sees are the deploy-time `ADMIN_SECRET` and the two
capability handles (`AUTH_UI`, `AUTH_CLOCK`) it gates on but cannot use.

## Architecture

- `src/index.ts` — Worker front door: gates the `ADMIN_SECRET` admin
  surface with constant-time comparison, blocks `/internal/*` from the
  internet, forwards everything else to the singleton Store DO, and runs
  the 03:00 UTC backup cron.
- `src/do.ts` — `Store` Durable Object: ALL state and ALL protocol logic
  (§8 bootstrap/config, §9 row arbitration, §10 WebSocket radar with
  hibernation). SQLite-backed; single-writer, so the ver/ep/maxver
  arbitration and the 120/min rate counter are strictly race-free.
- `src/backup.ts` — §14 daily D1 snapshot (rows, maxver, config incl.
  private column), 7-day retention. NOTE: `config_backup.private` stores
  BOTH bearer tokens in plaintext — any credential that can read this D1
  database is equivalent to full read/write API access. Treat D1 read
  scopes like the ADMIN_SECRET itself.
- `src/auth.ts` — hex64 decode + constant-time double-HMAC comparison.
- `src/responses.ts` — the §5 error policy, including the byte-exact
  silent drop (404, `Content-Length: 0`, no body, no `WWW-Authenticate`).
- `migrations/0001_init.sql` — D1 backup tables.

## Route table

| Route | Auth | Notes |
| --- | --- | --- |
| `PUT /bootstrap` | `ADMIN_SECRET` | §8.1. Create (`ep=1`) / force-wipe; v5.1 optional `ep` on force |
| `PUT /bootstrap/rewrap` | `ADMIN_SECRET` | §8.3. Type A password-change commit |
| `PUT /bootstrap/tokens` | `ADMIN_SECRET` | §8.4. Non-destructive token rotation |
| `PUT /bootstrap/rekey` | `ADMIN_SECRET` | §8.7. ATOMIC Type B commit: `ep+1` + wrapped (+ tokens) |
| `GET /config` | either bearer | §8.2. Clear params only |
| `GET /version` | either bearer | `{"proto":"5.1"}` |
| `GET /rows` | either bearer | §9 manifest |
| `GET /rows/{id}` | either bearer | §9 envelope, or `404 {"error":"not_found"}` |
| `PUT /rows/{id}` | `AUTH_UI` only | §9 arbitration (`stale_epoch` / accept / silent rebase) |
| `DELETE /rows/{id}?ver=N` | `AUTH_UI` only | §9 ver-conditioned, idempotent |
| `GET /ws` | either bearer §4 | §10. Header **or** `Sec-WebSocket-Protocol: clock.v5.<hex64>` (§4a, echoed in the 101) |
| anything else | — | empty 404 (silent drop, L3) |

Error policy: unauthenticated -> **empty** 404; authenticated malformed ->
`400 {"error":"..."}`; clock-class write -> `403` empty; missing resource
-> `404 {"error":"not_found"}`; over rate -> `429 {"error":"rate"}` with
`Retry-After: 1`.

## Local development

```sh
npm install
npx wrangler dev        # http://127.0.0.1:8787 (ADMIN_SECRET unset: admin
                        # routes silent-404; use --var ADMIN_SECRET:<hex64>
                        # to exercise them locally)
```

## Tests

```sh
npm run typecheck       # tsc --noEmit, strict, zero errors
npm test                # vitest run — fully offline (workerd simulates the
                        # DO, WebSocket hibernation, and D1)
```

CI (`.github/workflows/test.yml`) runs install + typecheck + test only.
It never deploys and never sees production secrets.

## Deploy runbook (maintainer shell — CI never deploys)

1. **D1 database** (once):
   ```sh
   npx wrangler d1 create clock-backup
   # put the printed database_id into wrangler.jsonc (replacing
   # "SET_AT_DEPLOY"), commit.
   npx wrangler d1 migrations apply clock-backup --remote
   ```
2. **Admin secret** (once, and on rotation):
   ```sh
   openssl rand -hex 32   # 64 lowercase hex chars — the comparison is
                          # hex64 constant-time, so this shape is REQUIRED
   npx wrangler secret put ADMIN_SECRET
   ```
3. **Deploy**:
   ```sh
   npm run deploy         # wrangler deploy (provisions the Store DO
                          # namespace via "exports" on first deploy)
   ```
4. **Bootstrap** (CLI-side, §8.1): `PUT /bootstrap` with the admin secret.

## No secrets in this repo

Nothing in this repository is secret. `ADMIN_SECRET` is a deploy-time
Worker secret (`wrangler secret put`); `AUTH_UI`/`AUTH_CLOCK` live only
in the DO's config private column and on user devices. Test fixtures are
public, obviously-fake values. Never commit real tokens, never commit
build output, never commit `.wrangler/` or `node_modules/`.
