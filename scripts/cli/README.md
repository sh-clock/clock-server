# clock-cli — the operator CLI (protocol v5.1)

`clock-cli.mjs` is the operator-side deliverable of the v5.1 spec
(`docs/PROTOCOL_v5.0.txt`): bootstrap, config inspection, Type A password
rotation, token rotation, the phone invite, the setup channel, Type B rekey,
and the backup/restore drill — §8.1-§8.7, §14, §15.

```
node scripts/cli/clock-cli.mjs <command> [options]     # --help for everything
```

Node >= 22, **zero npm dependencies**. The only crypto implementation is the
client repo's `lib/crypto.js`, loaded by absolute path and never re-implemented
(the same single-source-of-truth rule as `scripts/live/live-test.mjs`). X25519
for the setup channel comes from `node:crypto` ("software everywhere", §2).
Terminal QRs use the vendored MIT `qrcode-generator`
(`scripts/cli/vendor/qrcode.cjs`, Kazuhiko Arase, license header intact —
single-file UMD, no transitive deps).

## Commands

| command | spec | what it does |
|---|---|---|
| `bootstrap [password] [--force] [--qr] [--passwordless]` | §8.1, §8.6 | Generates salt + AES1 + subkeys, wraps AES1 under the argon2id KEK (AAD `"boot"`), `PUT /bootstrap`. Prints the phone invite JSON to **stdout**. `--force` wipes rows+maxver and re-creates (DESTRUCTIVE). `--qr` renders a scannable half-block QR on stderr. `--passwordless` prints the variant that carries AES1 itself. |
| `config [password]` | §8.2 | Unlocks the invite, `GET /config` with the invite-derived bearer, prints the clear config + the ep-vs-invite staleness check (§8.6). |
| `rewrap <password> [--new-password X]` | §8.3, §15 Type A | Fetches config, unwraps AES1, re-wraps it under a fresh salt (+ new KEK when `--new-password`), `PUT /bootstrap/rewrap`. Rows, ep and the clock are untouched. Prints the updated invite. |
| `tokens --rotate-ui [--rotate-clock]` | §8.4 | Generates random hex64 token(s), `PUT /bootstrap/tokens`, prints them once. Non-destructive (no re-key); distribution is your job. |
| `rekey <password> [--new-password X] [--keep-tokens] [--skip-undecryptable] [--qr]` | §8.7, §15 Type B | The big one, in the v5.1 order: unlock → read+decrypt ALL rows → new AES1' + wrap' → `PUT /bootstrap/rekey` (atomic ep+1) → print the new invite IMMEDIATELY → re-encrypt every row (fresh nonce, ver+1, ep') → verify. Reminds you to re-provision the clock (§8.5) and re-unlock phones. Refuses to run if any row fails to decrypt (unless `--skip-undecryptable`). |
| `rekey --resume --old-invite <old.json>` | §15 recovery | Finishes a rekey whose CLI died mid-migration (the commit had landed, rows only partly migrated). Rows already at the new ep are skipped; the rest are decrypted under the old invite and re-encrypted under the new one. Idempotent. Old password: `--old-password` / `CLOCK_OLD_PASSWORD` / TTY prompt. |
| `snapshot [password] --out <file>` | §14 | Dumps config + both bearer tokens + every row envelope verbatim (mode 600, chmod'd on every write). The restore input. |
| `restore <snapshot.json> [--skip-old-ep]` | §14 | Force-bootstraps at the snapshot's ep (v5.1 A6), PUTs every row verbatim (ver/ep preserved), verifies byte-identical envelopes + manifest. Old-epoch rows (from `rekey --skip-undecryptable` or a mid-rekey crash) refuse the restore unless `--skip-old-ep`. |
| `setup [password] [--ssid S] [--wifi-pass P] [--base URL] [--confirm-sas NNNNNN]` | §8.5 | The CLI side of the SoftAP setup channel (default `http://192.168.4.1`): ephemeral X25519 → `POST /setup/hello` → `K_setup` = HKDF-SHA256(shared, `""`, `"clock-v5/setup"`) → 6-digit SAS (`u32be(HMAC-SHA256(K_setup,"sas")[0:4]) % 1e6`, zero-padded — the v5.1 pinned derivation) → user confirms → sealed `{aes1, auth_clock, wifi_ssid?, wifi_pass?}` (AAD `"setup"`) via `POST /setup/seal`. Wrong/missing SAS aborts before anything is sealed. |
| `dump-invite [password]` | §8.6 | Invite summary (ep, kdf, shapes, AUTH_UI **prefix only**) + optional unlock check. Never prints key material. |
| `help`, `--version` | | usage / version |

Machine-readable output (invite, config, rotated tokens) goes to **stdout** so
it can be redirected (`clock-cli ... > invite.json`); diagnostics and QRs go to
**stderr**. Exit codes: `0` OK, `1` operation failed, `2` usage/credential
error.

## Credentials (runtime only — NEVER committed)

Priority: CLI flag > env var > file > `$CLOCK_E2E_DIR` file (the same
`download/e2e` state dir the live suite reads; the `.gitignore` guards the
filenames).

| what | flag | env | file fallback |
|---|---|---|---|
| worker base | `--api-base` | `CLOCK_API_BASE` | — (default `https://api.sh-clock.workers.dev`) |
| admin secret (§8) | `--admin-secret` | `CLOCK_ADMIN_SECRET` | `CLOCK_ADMIN_SECRET_FILE` or `$CLOCK_E2E_DIR/ADMIN_SECRET.txt` |
| invite JSON | `--invite <file>` | `CLOCK_INVITE_JSON` / `CLOCK_INVITE_FILE` | `$CLOCK_E2E_DIR/TEST_invite.json` |
| password | positional | `CLOCK_PASSWORD` | `CLOCK_PASSWORD_FILE` or `$CLOCK_E2E_DIR/PASSWORD.txt` |
| crypto lib | — | `CLOCK_CLIENT_CRYPTO` (or `LIVE_CLIENT_CRYPTO`) | sibling checkout `../client/lib/crypto.js` |

## Security notes

- **argv leaks secrets.** A password passed as a positional argument (or
  `--new-password` / `--wifi-pass` as a flag value) is visible to every
  process on the machine (`ps`). Prefer the env forms — `CLOCK_PASSWORD`,
  `CLOCK_NEW_PASSWORD`, `CLOCK_OLD_PASSWORD`, `CLOCK_WIFI_SSID`,
  `CLOCK_WIFI_PASS` — or the `*_FILE` variants; the argv forms exist for
  interactive convenience only.
- **Zeroization where practical in JS**: the KEK is zeroized immediately after
  the AES1 unwrap (§3: it exists only transiently), and AES1/subkeys are
  zeroized at command end. Derived hex strings (bearer tokens) cannot be
  zeroized in a JS string — treat terminal scrollback as sensitive after
  `bootstrap`/`rekey`/`tokens`.
- **Tokens and invites are printed, never stored.** `tokens` output is the only
  copy; distribute it out-of-channel immediately. Losing a rotated AUTH_UI
  before distribution means re-issuing (§8.4 again) — there is no recovery.
- **`snapshot` files are sensitive**: they contain the wrapped master key and
  BOTH bearer tokens. They are written mode 600; store them outside the repo.
- **The invite is out-of-channel material** (§8.6): handing it over is the
  phone's entire bootstrap. The passwordless variant carries AES1 itself and
  must be treated as read-everything.
- `rekey` rotates AUTH_UI/AUTH_CLOCK to freshly derived values by default
  (consistent with the new AES1'); `--keep-tokens` keeps the current pair —
  then the printed invite's `auth_ui` is the bearer even though it no longer
  equals the derived value (the CLI notes this when unlocking such an invite).

## QR rendering

`--qr` (on `bootstrap`/`rewrap`/`rekey`) renders the invite JSON as a QR built
from ANSI half-blocks (`▀ ▄ █`), one char cell = 2 modules, so modules stay
square on the usual 1:2 terminal glyph. Dark modules are drawn as blocks
(suitable for light terminal backgrounds); pass `--qr-invert` on dark
backgrounds (light modules are then the blocks — inverted codes are not
reliably scannable, so use whichever form gives you dark-on-light). A full
invite is ~400 bytes → a version-15-ish code (~70 rows of half-blocks);
maximize the terminal, then scan with the phone.

## Tests

```
npm run test:cli      # node --test scripts/cli/clock-cli.test.mjs
```

20 tests: argument parsing, hand-computed SAS vectors (independently derived
with `node:crypto` and cross-checked against the client lib), invite builders,
terminal-QR shape, credential precedence, and full child-process lifecycles
against `mock-worker.mjs` (a faithful in-process mock of the worker's §8/§9
surface — including the §9 arbitration, the surviving maxver floor, the §16
rate window, and the §5 silent drop — plus a mock §8.5 crypto owner that
decrypts with plain WebCrypto, an implementation path independent from the
client lib). **The real worker is never touched.**

If the client repo is not present (`CLOCK_CLIENT_CRYPTO` unset and no sibling
checkout), the crypto-dependent tests skip with a notice and the structural
tests still run — the same graceful-degradation convention as the live suite.
The npm `test` (vitest/workerd) suite explicitly excludes `scripts/**`:
these are node:test files.

CI (`.github/workflows/test.yml`) runs `npm run test:cli` after the worker
tests, using a best-effort checkout of the sibling `sh-clock/client` repo for
`lib/crypto.js`.

## Live smoke (the destructive choreography, manual)

Against the real worker, in this order (see `scripts/live/README.md` for the
caveats — this regenerates live state and restores it):

```
node scripts/cli/clock-cli.mjs snapshot --out /tmp/orig.json   # 1. safety net
node scripts/cli/clock-cli.mjs rekey <password>                 # 2. real rows ver+1
node scripts/cli/clock-cli.mjs bootstrap <password> --force     # 3. fresh state
node scripts/cli/clock-cli.mjs config <password> --invite <new> # 4. sanity
node scripts/cli/clock-cli.mjs rewrap <password> --new-password X --invite <new>  # 5.
node scripts/cli/clock-cli.mjs restore /tmp/orig.json           # 6. byte-identical
node scripts/cli/clock-cli.mjs dump-invite <password>           # 7. invite still unlocks
```

`tokens` and `setup` are covered by the unit suite against local mocks
(`setup` cannot be tested against real hardware here — its firmware-side
counterpart is `setup_channel.c` on the device).
