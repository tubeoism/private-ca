import { handleAdmin } from "./adminApi";
import { runScheduled } from "./cron";
import type { Env } from "./env";
import { isDev } from "./env";
import { handleOcsp } from "./ocsp";
import { handlePortal } from "./portalApi";
import { handleCaCert, handleCps, handleCrl, handleInfo } from "./publicRoutes";
import { errorResponse, HttpError, json } from "./util";

/** Local development only: lets end-to-end tests read the mail that would have gone out. */
async function devOutbox(req: Request, env: Env) {
  const email = new URL(req.url).searchParams.get("email") ?? "";
  const row = await env.DB.prepare("SELECT subject, text FROM dev_outbox WHERE to_email = ? ORDER BY id DESC LIMIT 1").bind(email).first();
  return json(row ?? {});
}

/** Paths relying parties fetch over plain HTTP. Everything else is HTTPS only. */
const PKI_PATH = /^\/(crl\/[0-9a-f]{2,40}\.crl|ca\/[0-9a-f]{2,40}\.crt|ocsp(\/.*)?)$/;

const CSP =
  "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; " +
  "connect-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

function withSecurityHeaders(resp: Response): Response {
  const r = new Response(resp.body, resp);
  r.headers.set("x-content-type-options", "nosniff");
  r.headers.set("referrer-policy", "no-referrer");
  r.headers.set("x-frame-options", "DENY");
  r.headers.set("permissions-policy", "camera=(), microphone=(), geolocation=()");
  if ((r.headers.get("content-type") ?? "").includes("text/html")) r.headers.set("content-security-policy", CSP);
  return r;
}

async function route(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;

  let m = /^\/crl\/([0-9a-f]{2,40})\.crl$/.exec(path);
  if (m && (req.method === "GET" || req.method === "HEAD")) return handleCrl(env, m[1]!);
  m = /^\/ca\/([0-9a-f]{2,40})\.crt$/.exec(path);
  if (m && (req.method === "GET" || req.method === "HEAD")) return handleCaCert(env, m[1]!);
  if (path === "/ocsp" || path.startsWith("/ocsp/")) return handleOcsp(req, env);

  if (url.protocol === "http:" && !isDev(env)) {
    url.protocol = "https:";
    return Response.redirect(url.toString(), 301);
  }

  if (path === "/cps") return handleCps();
  if (path === "/api/dev/outbox" && isDev(env)) return devOutbox(req, env);
  if (path === "/api/public/info" && req.method === "GET") return handleInfo(env);
  if (path.startsWith("/api/admin/")) return handleAdmin(req, env);
  if (path.startsWith("/api/portal/")) return handlePortal(req, env);
  if (path.startsWith("/api/")) return errorResponse(404, "Not found.");
  return env.ASSETS.fetch(req);
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    try {
      const resp = await route(req, env);
      return PKI_PATH.test(new URL(req.url).pathname) ? resp : withSecurityHeaders(resp);
    } catch (e) {
      if (e instanceof HttpError) return withSecurityHeaders(errorResponse(e.status, e.message));
      console.error(e);
      return withSecurityHeaders(errorResponse(500, "Internal error."));
    }
  },

  async scheduled(_ctrl: ScheduledController, env: Env, ctx: ExecutionContext) {
    ctx.waitUntil(runScheduled(env));
  },
} satisfies ExportedHandler<Env>;
