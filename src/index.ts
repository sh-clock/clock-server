import { bearerToken, compareTokenHex } from "./auth";
import { ADMIN_PUT_ROUTES } from "./routes";
import { silent404 } from "./responses";
import type { Env } from "./types";

// The Durable Object class must be exported from the main module for the
// wrangler.jsonc "exports" namespace declaration.
export { Store } from "./do";

/**
 * Worker: untrusted relay front door (L1). It does NO crypto and holds NO
 * content keys. Responsibilities:
 *   1. Gate the ADMIN_SECRET admin surface (§8) with the same constant-time
 *      hex64 comparison as the bearer gate — wrong/missing -> silent 404.
 *   2. Block the /internal/ prefix from the internet (see below).
 *   3. Forward everything else, untouched, to the singleton Store DO.
 */
export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const path = new URL(request.url).pathname;

    // /internal/* is reachable ONLY through the STORE Durable Object
    // binding, which is same-Worker-internal and not internet-routable:
    // every external request enters THIS handler, and we refuse the whole
    // /internal/ prefix before any forwarding. The sole caller of the DO's
    // /internal/backup is our own scheduled() cron glue below, which
    // carries no secret by design (the DO's admin routes are separately
    // ADMIN_SECRET-gated; /internal/backup writes only to our own D1).
    if (path === "/internal" || path.startsWith("/internal/")) {
      return silent404();
    }

    // CORS (browser clients — the webui is a DIFFERENT origin from this
    // worker). Auth is the hex64 bearer in the Authorization header
    // (§4) — never cookies — so a wildcard Allow-Origin grants nothing
    // to unauthenticated origins: a browser page can still only read
    // what a valid bearer authorizes, and it never HAS one (keys are
    // derived in the client from the invite; the bearer never rides a
    // cookie or a URL). Browsers require a 2xx with the CORS headers
    // for the preflight; the node/OkHttp clients never send OPTIONS.
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, PUT, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Authorization, Content-Type",
          "Access-Control-Max-Age": "86400",
        },
      });
    }

    if (request.method === "PUT" && ADMIN_PUT_ROUTES.has(path)) {
      const token = bearerToken(request);
      // Wrong or missing ADMIN_SECRET -> EMPTY 404 (§8.1; no existence
      // oracle — indistinguishable from an unknown route).
      if (
        token === null ||
        !(await compareTokenHex(token, env.ADMIN_SECRET ?? ""))
      ) {
        return silent404();
      }
      // Forward; the DO re-validates (defense in depth) and owns the
      // body semantics.
    }

    // Every response carries the CORS grant (the browser only exposes
    // cross-origin bodies on responses with the header; without it the
    // webui cannot read /config even with a valid bearer).
    const res = await env.STORE.get(env.STORE.idFromName("main")).fetch(request);
    const out = new Response(res.body, res);
    out.headers.set("Access-Control-Allow-Origin", "*");
    return out;
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    // §14 daily backup (03:00 UTC cron, wrangler.jsonc triggers). The cron
    // carries NO admin secret: /internal/backup is trusted only because it
    // is stub-binding-reachable (see the guard in fetch()). A failed backup
    // surfaces in the worker logs (the DO's own error path).
    ctx.waitUntil(
      env.STORE
        .get(env.STORE.idFromName("main"))
        .fetch("https://do/internal/backup")
        .then((res) => {
          if (res.status !== 200) {
            console.error(`cron backup failed: /internal/backup -> ${res.status}`);
          }
        })
        .catch((e: unknown) => {
          console.error("cron backup error:", e instanceof Error ? e.message : String(e));
        }),
    );
  },
} satisfies ExportedHandler<Env>;
