import { applyD1Migrations, env, reset } from "cloudflare:test";
import { beforeEach } from "vitest";

type Migrations = Parameters<typeof applyD1Migrations>[1];

// Every test starts from an empty, freshly migrated database.
beforeEach(async () => {
  await reset();
  await applyD1Migrations((env as unknown as { DB: D1Database }).DB, (env as unknown as { TEST_MIGRATIONS: Migrations }).TEST_MIGRATIONS);
});
