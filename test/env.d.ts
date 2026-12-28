/**
 * Project bindings for the test-side `env` imported from "cloudflare:workers".
 * @cloudflare/workers-types declares Cloudflare.Env as an empty interface
 * specifically so projects can merge their bindings into it — this mirrors
 * wrangler.jsonc plus the ADMIN_SECRET deploy-time secret (test value is
 * injected by vitest.config.ts miniflare.vars).
 */
declare namespace Cloudflare {
  interface Env {
    STORE: DurableObjectNamespace<import("../src/do").Store>;
    DB: D1Database;
    ADMIN_SECRET: string;
  }
}
