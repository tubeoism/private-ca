import type { Env } from "./env";
import { json, blob } from "./util";
// The certificate policy is bundled at build time (wrangler "Text" rule for *.md).
import cps from "../../docs/certificate-policy.md";

export async function handleCrl(env: Env, serial: string): Promise<Response> {
  const row = await env.DB.prepare("SELECT der, next_update FROM crl_publications WHERE issuer_serial = ? ORDER BY crl_number DESC LIMIT 1")
    .bind(serial)
    .first<{ der: unknown; next_update: string }>();
  if (!row) return new Response("Not found", { status: 404 });
  const secondsLeft = Math.floor((new Date(row.next_update).getTime() - Date.now()) / 1000);
  const maxAge = Math.max(0, Math.min(3600, secondsLeft));
  return new Response(blob(row.der), { headers: { "content-type": "application/pkix-crl", "cache-control": `public, max-age=${maxAge}` } });
}

export async function handleCaCert(env: Env, serial: string): Promise<Response> {
  const row = await env.DB.prepare("SELECT cert_der FROM ca_certs WHERE serial_hex = ? AND role IN ('root','issuing')").bind(serial).first<{ cert_der: unknown }>();
  if (!row) return new Response("Not found", { status: 404 });
  return new Response(blob(row.cert_der), { headers: { "content-type": "application/pkix-cert", "cache-control": "public, max-age=86400" } });
}

export async function handleInfo(env: Env): Promise<Response> {
  const cas = await env.DB.prepare("SELECT role, serial_hex, subject, not_after FROM ca_certs WHERE role IN ('root','issuing') AND status = 'active' ORDER BY role DESC").all<{
    role: string;
    serial_hex: string;
    subject: string;
    not_after: string;
  }>();
  return json({
    org_name: env.ORG_NAME,
    turnstile_site_key: env.TURNSTILE_SITE_KEY || null,
    ca_certs: cas.results.map((c) => ({ ...c, url: `/ca/${c.serial_hex}.crt` })),
  });
}

export function handleCps(): Response {
  return new Response(cps, { headers: { "content-type": "text/markdown; charset=utf-8", "cache-control": "public, max-age=3600" } });
}
