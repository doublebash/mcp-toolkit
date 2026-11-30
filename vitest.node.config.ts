import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Local red/green loop for the OAuth tests under plain Node. `npm test` (and CI)
// still use vitest.config.ts and the real Workers pool.
export default defineConfig({
  resolve: {
    alias: {
      "cloudflare:test": fileURLToPath(
        new URL("./tests/support/cloudflareTest.ts", import.meta.url),
      ),
    },
  },
  test: {
    environment: "node",
    include: ["tests/oauth/**/*.test.ts"],
  },
});
