import type { Env } from "./env";
import { isDev } from "./env";
import { b64decode, HttpError, nowIso, sha256Hex, blob } from "./util";

export const SCHEME = "PCA-ADMIN-V1";
const MAX_SKEW_SECONDS = 300;

export interface AdminIdentity {
  keyId: string;
  accessSubject: string;
  signature: string;
}

export async function canonical(method: string, pathAndQuery: string, ts: string, nonce: string, body: Uint8Array) {
  return [SCHEME, method.toUpperCase(), pathAndQuery, ts, nonce, await sha256Hex(body)].join("\n");
}

// ---------------------------------------------------------------------------------------------
// Cloudflare Access: the JWT Access adds after checking the service token.
// ---------------------------------------------------------------------------------------------

interface Jwk extends JsonWebKey {
  kid?: string;
}
let jwksCache: { team: string; at: number; keys: Jwk[] } | null = null;

async function accessKeys(team: string, force = false): Promise<Jwk[]> {
  if (!force && jwksCache && jwksCache.team === team && Date.now() - jwksCache.at < 3600_000) return jwksCache.keys;
  const resp = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!resp.ok) throw new HttpError(503, "Could not load Cloudflare Access signing keys.");
  const body = (await resp.json()) as { keys: Jwk[] };
  jwksCache = { team, at: Date.now(), keys: body.keys };
  return body.keys;
}

function decodePart(part: string): Record<string, unknown> {
  try {
    return JSON.parse(new TextDecoder().decode(b64decode(part))) as Record<string, unknown>;
  } catch {
    throw new HttpError(401, "Malformed Access token.");
  }
}

export async function verifyAccess(req: Request, env: Env): Promise<string> {
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) {
    if (isDev(env)) return "dev";
    throw new HttpError(503, "Cloudflare Access is not configured for the admin API.");
  }
  const token = req.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) throw new HttpError(401, "Missing Cloudflare Access token.");
  const [h, p, s] = token.split(".");
  if (!h || !p || !s) throw new HttpError(401, "Malformed Access token.");
  const header = decodePart(h);
  const payload = decodePart(p);
  if (header.alg !== "RS256") throw new HttpError(401, "Unexpected Access token algorithm.");

  let keys = await accessKeys(env.ACCESS_TEAM_DOMAIN);
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    keys = await accessKeys(env.ACCESS_TEAM_DOMAIN, true);
    jwk = keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) throw new HttpError(401, "Unknown Access signing key.");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64decode(s), new TextEncoder().encode(`${h}.${p}`));
  if (!ok) throw new HttpError(401, "Invalid Access token signature.");

  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(env.ACCESS_AUD)) throw new HttpError(401, "Access token audience mismatch.");
  if (payload.iss !== `https://${env.ACCESS_TEAM_DOMAIN}`) throw new HttpError(401, "Access token issuer mismatch.");
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp < now) throw new HttpError(401, "Access token expired.");
  if (typeof payload.nbf === "number" && payload.nbf > now + 60) throw new HttpError(401, "Access token not yet valid.");
  return String(payload.common_name ?? payload.email ?? payload.sub ?? "access");
}

// ---------------------------------------------------------------------------------------------
// Per-command signature with a registered admin key (ECDSA P-256, P1363, base64url).
// ---------------------------------------------------------------------------------------------

export async function verifyCommand(req: Request, env: Env, body: Uint8Array, accessSubject: string): Promise<AdminIdentity> {
  const keyId = req.headers.get("X-PCA-Key-Id") ?? "";
  const ts = req.headers.get("X-PCA-Timestamp") ?? "";
  const nonce = req.headers.get("X-PCA-Nonce") ?? "";
  const sig = req.headers.get("X-PCA-Signature") ?? "";
  if (!/^[0-9a-f]{16}$/.test(keyId) || !/^\d{9,11}$/.test(ts) || !/^[0-9a-f]{32}$/.test(nonce) || !sig)
    throw new HttpError(401, "Missing or malformed admin signature headers.");

  const skew = Math.abs(Math.floor(Date.now() / 1000) - Number(ts));
  if (skew > MAX_SKEW_SECONDS) throw new HttpError(401, "Admin command timestamp is outside the allowed window. Check the PC clock.");

  const row = await env.DB.prepare("SELECT public_key_spki FROM admin_keys WHERE key_id = ? AND active = 1")
    .bind(keyId)
    .first<{ public_key_spki: unknown }>();
  if (!row) throw new HttpError(401, "Unknown or inactive admin key.");

  const key = await crypto.subtle.importKey("spki", blob(row.public_key_spki), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const url = new URL(req.url);
  const msg = await canonical(req.method, url.pathname + url.search, ts, nonce, body);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, b64decode(sig), new TextEncoder().encode(msg));
  if (!ok) throw new HttpError(401, "Invalid admin command signature.");

  // Replay protection: a nonce is accepted once.
  try {
    await env.DB.prepare("INSERT INTO admin_nonces (nonce, key_id, expires_at) VALUES (?,?,?)")
      .bind(nonce, keyId, new Date(Date.now() + 2 * MAX_SKEW_SECONDS * 1000).toISOString())
      .run();
  } catch {
    throw new HttpError(401, "Replayed admin command.");
  }
  return { keyId, accessSubject, signature: sig };
}

export async function cleanupNonces(env: Env) {
  await env.DB.prepare("DELETE FROM admin_nonces WHERE expires_at < ?").bind(nowIso()).run();
}
