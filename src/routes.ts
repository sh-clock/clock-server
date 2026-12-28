/**
 * ADMIN_SECRET-gated admin surface (§8.1 / §8.3 / §8.4 / §8.7).
 * These are the only routes authenticated with the deploy-time secret
 * instead of an AUTH_* bearer. Shared by the Worker (first gate, before
 * forwarding) and the Store DO (re-check, defense in depth).
 */
export const ADMIN_PUT_ROUTES: ReadonlySet<string> = new Set([
  "/bootstrap",
  "/bootstrap/rewrap",
  "/bootstrap/tokens",
  "/bootstrap/rekey",
]);
