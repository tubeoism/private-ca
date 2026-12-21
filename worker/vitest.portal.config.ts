import { defineConfig } from "vitest/config";

// Portal crypto runs in browsers; Node's WebCrypto exercises the same code.
export default defineConfig({ test: { include: ["portal/test/**/*.test.ts"], environment: "node", testTimeout: 60_000 } });
