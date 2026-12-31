import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  // scripts/** holds the operator CLI's own suite (node:test, run via
  // `npm run test:cli`) — not vitest/workerd tests; keep them out of here.
  test: { exclude: [...configDefaults.exclude, "scripts/**"] },
  plugins: [
    cloudflareTest({
      // Tests run fully offline: DO + WebSocket hibernation + D1 are all
      // simulated locally by workerd. The ADMIN_SECRET the code gates on
      // comes from the committed .dev.vars file (a public test fixture —
      // see the comment there; the production secret is set at deploy time
      // with `wrangler secret put ADMIN_SECRET` and is not in this repo).
      remoteBindings: false,
      wrangler: { configPath: "./wrangler.jsonc" },
    }),
  ],
});
