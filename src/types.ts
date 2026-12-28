import type { Store } from "./do";

/**
 * Worker/DO bindings (wrangler.jsonc + the deploy-time secret).
 * ADMIN_SECRET is set with `wrangler secret put ADMIN_SECRET` and must be
 * exactly 64 lowercase hex characters (it is compared with the same
 * constant-time hex64 comparison as the AUTH_* bearer tokens, §4).
 * It may be undefined in un-deployed/dev contexts; every consumer treats
 * that as "no admin access".
 */
export interface Env {
  /** Singleton Store Durable Object (all state, all arbitration). */
  STORE: DurableObjectNamespace<Store>;
  /** D1: backup target only, written by the 03:00 UTC cron (§14). */
  DB: D1Database;
  ADMIN_SECRET: string;
}
