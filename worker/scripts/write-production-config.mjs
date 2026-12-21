// Writes wrangler.production.jsonc (git-ignored) from environment variables, so no
// deployment-specific value is ever committed. Used by .github/workflows/deploy.yml.
import { readFileSync, writeFileSync } from "node:fs";

const need = (name) => {
  const v = (process.env[name] ?? "").trim();
  if (!v) throw new Error(`Missing ${name}.`);
  return v;
};
const optional = (name) => (process.env[name] ?? "").trim();

const host = need("PKI_HOST");
if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) throw new Error("PKI_HOST must be a bare host name.");

// Base config: drop full-line // comments, then parse.
const base = JSON.parse(
  readFileSync("wrangler.jsonc", "utf8")
    .split("\n")
    .filter((l) => !/^\s*\/\//.test(l))
    .join("\n"),
);

const vars = {
  PUBLIC_BASE_URL: `http://${host}`,
  PORTAL_ORIGIN: `https://${host}`,
  ORG_NAME: need("ORG_NAME"),
  MAIL_FROM: need("MAIL_FROM"),
  MAIL_FROM_NAME: optional("MAIL_FROM_NAME") || "PKI",
};
// Set once the Access application exists; until then the admin API answers 503.
for (const k of ["ACCESS_TEAM_DOMAIN", "ACCESS_AUD", "TURNSTILE_SITE_KEY"]) if (optional(k)) vars[k] = optional(k);

const prod = {
  ...base,
  d1_databases: [{ ...base.d1_databases[0], database_id: need("D1_DATABASE_ID") }],
  vars, // DEV_MODE is deliberately absent
  routes: [{ pattern: host, custom_domain: true }],
};
delete prod.$schema;
writeFileSync("wrangler.production.jsonc", JSON.stringify(prod, null, 2) + "\n");
console.log(`wrangler.production.jsonc written for ${host}`);
