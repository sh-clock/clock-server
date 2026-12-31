# Live conformance suite — the deployed worker

`live-test.mjs` is a repeatable, ordered conformance run against the
**production** worker (protocol v5.1, default `https://api.sh-clock.workers.dev`).
Every check is a `[PASS]`/`[FAIL]` line, the run ends with a summary, and the
exit code is nonzero on any FAIL. Node >= 22, **zero npm dependencies**; the
only non-stdlib code is the client repo's `lib/crypto.js` (loaded by absolute
path, never re-implemented), so a pass proves client<->worker wire
compatibility with the ONE crypto implementation the web client ships.

```
node scripts/live/live-test.mjs                # full run (includes the idle-close hold)
node scripts/live/live-test.mjs --fast         # skip the ~10-22 min idle-close hold
node scripts/live/live-test.mjs --destructive  # + full §8 admin lifecycle (see below)
```

## What runs (in order)

| Section | Protocol | What is asserted |
|---|---|---|
| Silent drop | §4/§5 | no-auth / bad-hex64-token / garbage-bearer / unknown-route / no-auth-`/version` all return **byte-identical EMPTY 404s**: status+body equal, no `WWW-Authenticate`, no cache headers, `Content-Length: 0`, identical header-name sets. |
| Admin gate | §8.1 | wrong-secret `PUT /bootstrap{,/tokens,/rewrap,/rekey}` -> empty 404 (non-destructive: a wrong secret mutates nothing). |
| CORS | §4a | `OPTIONS` preflight -> `204` + `Allow-Origin: *` + methods/headers grants; the grant is present on a 404; `/internal/*` responses carry **no** grant and 404 empty. |
| `/config` | §8.2 | exact clear shape (`kdf/kdf_params/salt/wrapped/ep/ver`), `ep >= 1`, 60-byte wrapped blob, **no private column / auth tokens**, readable by either class, matches the saved invite. |
| `/version` | §17 | `{"proto":"5.1"}` with both AUTH_UI and AUTH_CLOCK. |
| Row arbitration | §9 | on per-run UUID ids: ver=1 accept (echoed envelope); ver=1 again -> **silent rebase returning the CURRENT envelope**; manifest contains/excludes at each step; `GET` missing -> `404 {"error":"not_found"}`; ver-conditioned `DELETE` + idempotent re-delete; `PUT ver=1` after delete -> rebase `{"deleted":true}` (maxver floor); `PUT ver=2` after delete -> ACCEPT; ct = 64KiB+1 -> 400, exactly 64KiB -> 200; bad id charset -> 400; **clock-class PUT/DELETE -> 403 empty** (the clock bearer can never write rows). |
| Rate limit | §16 | hammering row PUTs on a scratch row hits `429 {"error":"rate"}` + `Retry-After: 1` within the 120/min budget; GETs still work while write-rated. |
| Cleanup | — | all scratch rows deleted (ver-conditioned, rebase-aware). |
| WebSocket | §10/§4a | bad/unknown sub-protocol offers refused; sub-protocol auth accepted and **echoed**; ui->clock status relay (decrypts); stale-ts (−400s) dropped; clock->ui ring relay (decrypts); own-class isolation (no ui->ui or clock->clock relay); malformed/text frames dropped silently. |
| Idle close | §10 | two FRESH sockets, zero frames, held until the server closes both (code 1000 "idle"). **Last, and slow — see below.** |
| Destructive | §8 | only with `--destructive` — see below. |

### The idle-close hold (why the full run takes 10-22 minutes)

`WS_IDLE_CLOSE` is 600s. A Durable-Object sweep closes sockets idle for
**> 600s** and then reschedules itself +600s while any socket is live, so the
close lands at ~600-610s after the sockets went idle (the S52 earliest-deadline fix; the suite asserts <= 700s); a
single-interval close (~600-610s) happens only when the first alarm fires
late. The harness therefore waits up to 1400s and records the actual elapsed
time. Use `--fast` to skip it (it is skipped automatically in CI and in
`--destructive` runs).

## Credentials (runtime only — NEVER commit)

Read from env or files; nothing secret is ever written to the repo (the
`.gitignore` guards the filenames too):

| env | file fallback (under `$LIVE_E2E_DIR`) | what |
|---|---|---|
| `LIVE_API_BASE` | — (default `https://api.sh-clock.workers.dev`) | target worker |
| `LIVE_ADMIN_SECRET` | `ADMIN_SECRET.txt` | deploy-time admin secret (hex64) |
| `LIVE_INVITE_JSON` | `TEST_invite.json` | §8.6 invite JSON for the live config |
| `LIVE_PASSWORD` | `PASSWORD.txt` | the invite's unlock password |
| `LIVE_E2E_DIR` | — | dir holding the files above (default: the owner's `download/e2e` state dir, outside this repo) |
| `LIVE_CLIENT_CRYPTO` | — | override path to the client's `lib/crypto.js` (otherwise `<repo>/../client/lib/crypto.js`) |

With no admin secret AND no invite the run prints `[SKIP]` and exits 0
(CI without secrets). With only the admin secret it runs the unauthenticated
subset (silent drop, CORS, `/internal/*`, admin gate). Full authenticated
coverage needs invite + password + the client crypto lib.

### Refreshing the `download/e2e` state after a permanent re-bootstrap

The invite must match the live config. If the live config is ever
re-bootstrapped for keeps (e.g. by hand), regenerate the state files:

```sh
cp /path/to/ADMIN_SECRET.txt /tmp/admin_secret.txt
node download/e2e/e2e_bootstrap.js        # bootstraps a fresh config, writes /tmp/invite.json
cp /tmp/invite.json download/e2e/TEST_invite.json
printf 'the-new-password' > download/e2e/PASSWORD.txt   # >= 40 chars, TEST ONLY
```

`ADMIN_SECRET` itself lives in Cloudflare (set at deploy time via `wrangler
secret put`) — rotating it there is an owner action, not a file edit.

## `--destructive` mode — READ FIRST

`--destructive` exercises the full §8 admin lifecycle and **REGENERATES live
state**. Only ever run it against the dedicated TEST worker.

What it does, in order:

1. `PUT /bootstrap` wrong secret -> empty 404; non-force on an existing
   config -> `409 {"error":"exists"}`; `"ep"` without `force` -> 400.
2. **Snapshots** the current state: `/config` params, both auth tokens
   (AUTH_CLOCK re-derived from the invite), every row envelope.
3. `force:true` re-bootstrap with a FRESH config (new salt/AES1/tokens) —
   rows and maxver are wiped (verified: manifest empty, old tokens dead).
4. `PUT /bootstrap/tokens` rotation — old AUTH_UI instantly dead, new one
   works, untouched AUTH_CLOCK keeps working, no-fields -> 400.
5. `PUT /bootstrap/rewrap` (Type A) — wrapped blob replaced, salt/ep
   untouched, the client can still unlock (same AES1, new wrap).
6. `PUT /bootstrap/rekey` (Type B, §8.7) — atomic `ep 1->2` + new wrapped:
   ep=1 PUTs now `400 stale_epoch`; a re-derived client writes and decrypts
   a row at ep=2.
7. **Restores the original test state**: force-wipe again + re-bootstrap the
   ORIGINAL config (same salt/wrapped/auth tokens/ep from the invite), then
   re-PUTs every snapshotted row verbatim, and re-verifies: `/config`
   matches, the manifest matches, every envelope is byte-identical, and the
   **saved invite still unlocks**.

Caveats:

- Anything written to the worker between the snapshot (2) and the restore
  (7) is **lost** (the window is ~1-2 minutes).
- Both auth tokens are briefly replaced — concurrent clients fail during the
  window; sockets opened before are unaffected (class bound at upgrade).
- Row restores share the §16 write budget (120/min); large snapshots are
  paced across minute windows automatically.
- If the run dies mid-way it still attempts the restore; if the restore
  itself fails it prints a loud warning — recovery is to re-run
  `e2e_bootstrap.js` as above (which also produces a fresh invite) or to
  re-bootstrap manually from the `download/e2e` values.

Residue note (applies to every run): per-run scratch rows are deleted, but
their §9 maxver floors and §16 rate counters remain as harmless metadata
(no row content, invisible in the manifest). A run also consumes most of one
minute-window of the shared ui write budget, so other writers may see 429s
for up to a minute afterwards.

## CI smoke (`.github/workflows/live-smoke.yml`)

`workflow_dispatch` only — never on push. The OWNER must add repo secrets
(the job skips gracefully, with a notice, until they exist):

- `LIVE_API_BASE` — the worker URL
- `LIVE_ADMIN_SECRET` — the admin secret
- `LIVE_INVITE_JSON` — the §8.6 invite JSON (optional)
- `LIVE_INVITE_PASSWORD` — the invite password (optional)

CI runs `--fast` (no idle hold, never destructive). Without the invite
secrets it covers the unauthenticated subset (silent drop, CORS, `/internal`,
admin gate); with them, and if the sibling `sh-clock/client` repo checks out
(best-effort step — it must be readable by the runner), the full
authenticated suite runs.

## Live results

First full run against production, 2026-12-30 (commit these files landed in):

| run | result | notes |
|---|---|---|
| `--fast` | **102 PASS / 0 FAIL** | everything except the idle hold |
| default (full) | **106 PASS / 0 FAIL** (~20 min) | incl. idle close: BOTH idle sockets closed by the server, code 1000 `"idle"`, after **1145s** idle (see the note on the sweep below) |
| `--destructive` | **128 PASS / 0 FAIL** (~4 min) | full §8 lifecycle; original config + all rows restored byte-identically; the saved invite still unlocks |

Measured §16 live: the 429 fired after 110 hammer attempts on top of ~10
earlier writes in the same minute window — exactly the 120/min budget.

Measured idle close: WS_IDLE_CLOSE is 600s, but the DO sweep reschedules
itself `now + 600s` while any socket is live and its first pass at exactly
+600.000s misses the strict `idle > 600s` comparison — so idle sockets are
closed in `(600s, ~1200s]` pre-fix (1145s observed), 610s after the S52 fix — pinned by the suite's 700s bound. Per §10's
"server closes idle after WS_IDLE_CLOSE" (and irrelevant to live clients,
which ping every 300s), but worth knowing: a 610s hold is NOT enough to
observe the close.

## Not covered (and why)

- **§14 daily D1 backup**: production cron triggers cannot be fired on
  demand — `wrangler dev --test-scheduled` (+ `curl /__scheduled`) is
  local-only, and there is no remote "run scheduled handler" API. The backup
  path itself is covered offline in `test/backup.test.ts`; the 03:00 UTC cron
  on the deployed worker can only be observed by waiting for it (or by
  checking the D1 tables afterwards).
- **§4a "header and sub-protocol both present must agree"**: Node's
  WebSocket API cannot set request headers, so this needs a raw-socket
  client (the C harness territory). The sub-protocol path itself is fully
  covered here.
- **§10 ping keepalive keeping a socket alive past 600s**: would need
  another 10+ min hold with an active pinger; the idle-close proof covers
  the sweep, the offline `test/ws.test.ts` covers the ping accounting.
- **§8.5/§8.6 setup channel + SAS, §11-§15 client choreography**: device- and
  client-side law with no additional wire surface on this worker.
