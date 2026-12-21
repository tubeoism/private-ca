// Bundles the self-service portal (portal/src) into public/assets/portal.js.
import { build } from "esbuild";

await build({
  entryPoints: ["portal/src/main.ts"],
  bundle: true,
  format: "esm",
  target: ["es2020"],
  minify: true,
  sourcemap: true,
  outfile: "public/assets/portal.js",
  legalComments: "linked",
  logLevel: "warning",
});
