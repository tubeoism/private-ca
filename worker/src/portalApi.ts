import { audit } from "./audit";
import { revokeSerial } from "./adminApi";
import type { Env } from "./env";
import { isDev } from "./env";
import { portalLink, sendMail } from "./mail";
import { addMinutes, b64encode, derToPem, errorResponse, hmacHex, HttpError, json, nowIso, randomDigits, randomHex, readJson, safeEqual, blob } from "./util";
import { inspectCsrPem } from "./x509";

const OTP_MINUTES = 10;
const OTP_MAX_ATTEMPTS = 5;
const SESSION_HOURS = 8;
const STEP_UP_MINUTES = 5;
const REISSUE_REASONS = new Set(["lost_device", "new_device", "expiring", "other"]);
const SUBSCRIBER_REVOKE_REASONS = new Set(["keyCompromise", "cessationOfOperation", "unspecified"]);
const REQUIRED_KEY_BITS = 3072;

interface Subscriber {
  id: number;
  email: string;
  full_name: string;
  org: string;
  org_unit: string | null;
  tax_code: string | null;
  status: string;
}

function pepper(env: Env): string {
  if (env.SESSION_PEPPER) return env.SESSION_PEPPER;
  if (isDev(env)) return "dev-only-pepper";
  throw new HttpError(503, "SESSION_PEPPER is not configured.");
}

const secureOrigin = (env: Env) => env.PORTAL_ORIGIN.startsWith("https://");
const cookieName = (env: Env) => (secureOrigin(env) ? "__Host-pca" : "pca_session");

function sessionCookie(env: Env, value: string, maxAge: number) {
  return `${cookieName(env)}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secureOrigin(env) ? "; Secure" : ""}`;
}

function readCookie(req: Request, name: string): string | null {
  const header = req.headers.get("cookie") ?? "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

async function rateLimit(env: Env, key: string, max: number, windowMinutes: number) {
  const now = new Date();
  const row = await env.DB.prepare("SELECT window_start, count FROM rate_limits WHERE key = ?").bind(key).first<{ window_start: string; count: number }>();
  if (!row || new Date(row.window_start).getTime() + windowMinutes * 60_000 < now.getTime()) {
    await env.DB.prepare("INSERT INTO rate_limits (key, window_start, count) VALUES (?,?,1) ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, count = 1")
      .bind(key, now.toISOString())
      .run();
    return;
  }
  if (row.count >= max) throw new HttpError(429, "Too many attempts. Please wait a few minutes and try again.");
  await env.DB.prepare("UPDATE rate_limits SET count = count + 1 WHERE key = ?").bind(key).run();
}

async function verifyTurnstile(env: Env, token: string | undefined, ip: string) {
  if (!env.TURNSTILE_SECRET) return;
  if (!token) throw new HttpError(400, "Please complete the human check.");
  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET);
  form.append("response", token);
  form.append("remoteip", ip);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: form });
  const body = (await r.json()) as { success: boolean };
  if (!body.success) throw new HttpError(400, "The human check failed. Please try again.");
}

async function issueOtp(env: Env, sub: Subscriber, purpose: "login" | "step_up") {
  const emailHash = await hmacHex(pepper(env), `email:${sub.email.toLowerCase()}`);
  await rateLimit(env, `otp:${purpose}:${emailHash}`, 3, 15);
  const code = randomDigits(6);
  const codeHash = await hmacHex(pepper(env), `otp:${emailHash}:${purpose}:${code}`);
  const now = new Date();
  await env.DB.batch([
    env.DB.prepare("UPDATE otp_challenges SET consumed_at = ? WHERE email_hash = ? AND purpose = ? AND consumed_at IS NULL").bind(now.toISOString(), emailHash, purpose),
    env.DB.prepare("INSERT INTO otp_challenges (email_hash, code_hash, purpose, expires_at, created_at) VALUES (?,?,?,?,?)").bind(
      emailHash,
      codeHash,
      purpose,
      addMinutes(now, OTP_MINUTES).toISOString(),
      now.toISOString(),
    ),
  ]);
  const what = purpose === "login" ? "sign in to" : "confirm a revocation on";
  await sendMail(env, {
    to: sub.email,
    subject: `${env.ORG_NAME}: your code is ${code}`,
    text: `Use this code to ${what} the certificate portal: ${code}\n\nIt expires in ${OTP_MINUTES} minutes. If you did not ask for it, ignore this message; nobody can use your account without the code.`,
  });
}

async function checkOtp(env: Env, email: string, purpose: "login" | "step_up", code: string): Promise<boolean> {
  if (!/^\d{6}$/.test(code)) return false;
  const emailHash = await hmacHex(pepper(env), `email:${email.toLowerCase()}`);
  const row = await env.DB.prepare(
    "SELECT id, code_hash, attempts, expires_at FROM otp_challenges WHERE email_hash = ? AND purpose = ? AND consumed_at IS NULL ORDER BY id DESC LIMIT 1",
  )
    .bind(emailHash, purpose)
    .first<{ id: number; code_hash: string; attempts: number; expires_at: string }>();
  if (!row || row.attempts >= OTP_MAX_ATTEMPTS || new Date(row.expires_at).getTime() < Date.now()) return false;
  const expected = await hmacHex(pepper(env), `otp:${emailHash}:${purpose}:${code}`);
  if (!safeEqual(expected, row.code_hash)) {
    await env.DB.prepare("UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = ?").bind(row.id).run();
    return false;
  }
  await env.DB.prepare("UPDATE otp_challenges SET consumed_at = ? WHERE id = ?").bind(nowIso(), row.id).run();
  return true;
}

async function currentSession(req: Request, env: Env): Promise<{ sub: Subscriber; idHash: string; stepUpUntil: string | null }> {
  const raw = readCookie(req, cookieName(env));
  if (!raw || !/^[0-9a-f]{64}$/.test(raw)) throw new HttpError(401, "Please sign in.");
  const idHash = await hmacHex(pepper(env), `session:${raw}`);
  const row = await env.DB.prepare(
    "SELECT s.expires_at, s.step_up_until, u.id, u.email, u.full_name, u.org, u.org_unit, u.tax_code, u.status FROM sessions s JOIN subscribers u ON u.id = s.subscriber_id WHERE s.id_hash = ?",
  )
    .bind(idHash)
    .first<Subscriber & { expires_at: string; step_up_until: string | null }>();
  if (!row || new Date(row.expires_at).getTime() < Date.now() || row.status !== "active") throw new HttpError(401, "Your session has ended. Please sign in again.");
  const { expires_at: _e, step_up_until, ...sub } = row;
  return { sub, idHash, stepUpUntil: step_up_until };
}

function checkOrigin(req: Request, env: Env) {
  const origin = req.headers.get("origin");
  if (origin !== env.PORTAL_ORIGIN.replace(/\/$/, "")) throw new HttpError(403, "Cross-origin request refused.");
}

export async function handlePortal(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  if (req.method === "POST") checkOrigin(req, env);
  const ip = req.headers.get("cf-connecting-ip") ?? "local";

  if (req.method === "POST" && path === "/api/portal/otp/request") {
    const body = await readJson<{ email: string; turnstile_token?: string }>(req);
    await rateLimit(env, `ip:${ip}`, 30, 60);
    await verifyTurnstile(env, body.turnstile_token, ip);
    const email = String(body.email ?? "").trim().toLowerCase();
    const sub = await env.DB.prepare("SELECT * FROM subscribers WHERE email = ? AND status = 'active'").bind(email).first<Subscriber>();
    if (sub) await issueOtp(env, sub, "login");
    // Same answer whether or not the address is registered.
    return json({ ok: true, message: "If this e-mail address is registered, a 6-digit code is on its way." });
  }

  if (req.method === "POST" && path === "/api/portal/otp/verify") {
    const body = await readJson<{ email: string; code: string }>(req);
    await rateLimit(env, `ipv:${ip}`, 30, 60);
    const email = String(body.email ?? "").trim().toLowerCase();
    const sub = await env.DB.prepare("SELECT * FROM subscribers WHERE email = ? AND status = 'active'").bind(email).first<Subscriber>();
    if (!sub || !(await checkOtp(env, email, "login", String(body.code ?? "")))) return errorResponse(401, "The code is wrong or has expired.");
    const raw = randomHex(32);
    const now = new Date();
    await env.DB.prepare("INSERT INTO sessions (id_hash, subscriber_id, created_at, expires_at) VALUES (?,?,?,?)")
      .bind(await hmacHex(pepper(env), `session:${raw}`), sub.id, now.toISOString(), new Date(now.getTime() + SESSION_HOURS * 3600_000).toISOString())
      .run();
    await audit(env.DB, { actorType: "subscriber", actorId: String(sub.id), action: "portal.sign_in", entity: "subscriber", entityId: String(sub.id) });
    return json({ ok: true }, 200, { "set-cookie": sessionCookie(env, raw, SESSION_HOURS * 3600) });
  }

  const session = await currentSession(req, env);
  const sub = session.sub;

  if (req.method === "POST" && path === "/api/portal/logout") {
    await env.DB.prepare("DELETE FROM sessions WHERE id_hash = ?").bind(session.idHash).run();
    return json({ ok: true }, 200, { "set-cookie": sessionCookie(env, "", 0) });
  }

  if (req.method === "GET" && path === "/api/portal/me") {
    const certs = await env.DB.prepare(
      "SELECT serial_hex, not_before, not_after, status, revoked_at, revocation_reason, request_id, admin_generated, downloaded_at IS NOT NULL AS downloaded FROM certificates WHERE subscriber_id = ? ORDER BY issued_at DESC",
    )
      .bind(sub.id)
      .all();
    const reqs = await env.DB.prepare("SELECT id, type, status, reason, created_at, decided_at, decision_note FROM requests WHERE subscriber_id = ? ORDER BY created_at DESC LIMIT 20")
      .bind(sub.id)
      .all();
    return json({
      subscriber: { email: sub.email, full_name: sub.full_name, org: sub.org, org_unit: sub.org_unit, tax_code: sub.tax_code },
      certificates: certs.results,
      requests: reqs.results,
      key_bits: REQUIRED_KEY_BITS,
    });
  }

  if (req.method === "POST" && path === "/api/portal/requests") {
    const body = await readJson<{ type: string; reason?: string; csr_pem: string; replaces_serial?: string }>(req, 16 * 1024);
    const type = body.type;
    if (type !== "issue" && type !== "reissue") throw new HttpError(400, "Unknown request type.");
    const valid = await env.DB.prepare("SELECT serial_hex FROM certificates WHERE subscriber_id = ? AND status = 'valid'").bind(sub.id).all<{ serial_hex: string }>();
    let replaces: string | null = null;
    const reason = type === "reissue" ? String(body.reason ?? "") : null;
    if (type === "issue" && valid.results.length > 0) throw new HttpError(409, "You already have a valid certificate. Ask for a re-issue instead.");
    if (type === "reissue") {
      if (!REISSUE_REASONS.has(reason!)) throw new HttpError(400, "Choose a reason for the re-issue.");
      replaces = body.replaces_serial ?? null;
      if (replaces && !valid.results.some((v) => v.serial_hex === replaces)) throw new HttpError(400, "The certificate to replace is not one of your valid certificates.");
    }
    const csr = await inspectCsrPem(String(body.csr_pem ?? ""));
    if (csr.modulusBits !== REQUIRED_KEY_BITS || csr.publicExponent !== 65537) throw new HttpError(400, `The key must be RSA ${REQUIRED_KEY_BITS} with exponent 65537.`);
    const reused = await env.DB.prepare(
      "SELECT 1 FROM certificates WHERE spki_sha256 = ? UNION SELECT 1 FROM requests WHERE spki_sha256 = ? AND status IN ('pending','fulfilled')",
    )
      .bind(csr.spkiSha256, csr.spkiSha256)
      .first();
    if (reused) throw new HttpError(409, "This key has already been used. Generate a new one.");

    const id = crypto.randomUUID();
    try {
      await env.DB.prepare("INSERT INTO requests (id, subscriber_id, type, csr_pem, spki_sha256, reason, replaces_serial, status, created_at) VALUES (?,?,?,?,?,?,?,'pending',?)")
        .bind(id, sub.id, type, body.csr_pem, csr.spkiSha256, reason, replaces, nowIso())
        .run();
    } catch (e) {
      if (String(e).includes("UNIQUE")) throw new HttpError(409, "You already have a request waiting for approval. Cancel it first to send a new one.");
      throw e;
    }
    await audit(env.DB, { actorType: "subscriber", actorId: String(sub.id), action: `request.${type}`, entity: "request", entityId: id, detail: { reason, replaces } });

    // A lost or stolen device means the old key may be in someone else's hands: revoke now.
    if (type === "reissue" && reason === "lost_device" && replaces) {
      await revokeSerial(env, replaces, "keyCompromise", "subscriber", String(sub.id), { via: "reissue_lost_device" });
    }
    if (env.ADMIN_ALERT_EMAIL)
      await sendMail(env, {
        to: env.ADMIN_ALERT_EMAIL,
        subject: `${env.ORG_NAME} PKI: new ${type} request`,
        text: `A ${type} request is waiting for approval in the admin console.${reason ? ` Reason given: ${reason}.` : ""}`,
      });
    return json({ id }, 201);
  }

  let m = /^\/api\/portal\/requests\/([0-9a-f-]{36})\/cancel$/.exec(path);
  if (req.method === "POST" && m) {
    const res = await env.DB.prepare("UPDATE requests SET status = 'cancelled', decided_at = ?, decided_by = ? WHERE id = ? AND subscriber_id = ? AND status = 'pending'")
      .bind(nowIso(), `subscriber:${sub.id}`, m[1], sub.id)
      .run();
    if (!res.meta.changes) throw new HttpError(404, "No pending request to cancel.");
    await audit(env.DB, { actorType: "subscriber", actorId: String(sub.id), action: "request.cancel", entity: "request", entityId: m[1]! });
    return json({ ok: true });
  }

  m = /^\/api\/portal\/certificates\/([0-9a-f]{2,40})$/.exec(path);
  if (req.method === "GET" && m) {
    const row = await env.DB.prepare("SELECT cert_der, issuer_serial, admin_generated, pkcs12_der, status FROM certificates WHERE serial_hex = ? AND subscriber_id = ?")
      .bind(m[1], sub.id)
      .first<{ cert_der: unknown; issuer_serial: string; admin_generated: number; pkcs12_der: unknown; status: string }>();
    if (!row) throw new HttpError(404, "No such certificate.");
    const chain: string[] = [];
    let next: string | null = row.issuer_serial;
    for (let depth = 0; next && depth < 3; depth++) {
      const ca: { cert_der: unknown; issuer_serial: string | null } | null = await env.DB.prepare("SELECT cert_der, issuer_serial FROM ca_certs WHERE serial_hex = ?")
        .bind(next)
        .first<{ cert_der: unknown; issuer_serial: string | null }>();
      if (!ca) break;
      chain.push(derToPem(blob(ca.cert_der), "CERTIFICATE"));
      next = ca.issuer_serial;
    }
    return json({
      cert_pem: derToPem(blob(row.cert_der), "CERTIFICATE"),
      chain_pem: chain,
      status: row.status,
      admin_generated: row.admin_generated === 1,
      pkcs12_b64: row.pkcs12_der ? b64encode(blob(row.pkcs12_der)) : null,
    });
  }

  m = /^\/api\/portal\/certificates\/([0-9a-f]{2,40})\/installed$/.exec(path);
  if (req.method === "POST" && m) {
    const serial = m[1]!;
    const row = await env.DB.prepare("SELECT replaces_serial, downloaded_at FROM certificates WHERE serial_hex = ? AND subscriber_id = ? AND status = 'valid'")
      .bind(serial, sub.id)
      .first<{ replaces_serial: string | null; downloaded_at: string | null }>();
    if (!row) throw new HttpError(404, "No such valid certificate.");
    if (!row.downloaded_at) {
      // The admin-generated PKCS#12 is handed out once and then removed.
      await env.DB.prepare("UPDATE certificates SET downloaded_at = ?, pkcs12_der = NULL WHERE serial_hex = ?").bind(nowIso(), serial).run();
      await audit(env.DB, { actorType: "subscriber", actorId: String(sub.id), action: "certificate.download", entity: "certificate", entityId: serial });
      if (row.replaces_serial) await revokeSerial(env, row.replaces_serial, "superseded", "system", "portal", { superseded_by: serial });
    }
    return json({ ok: true });
  }

  if (req.method === "POST" && path === "/api/portal/step-up") {
    await issueOtp(env, sub, "step_up");
    return json({ ok: true });
  }

  m = /^\/api\/portal\/certificates\/([0-9a-f]{2,40})\/revoke$/.exec(path);
  if (req.method === "POST" && m) {
    const serial = m[1]!;
    const body = await readJson<{ code: string; reason: string }>(req);
    if (!SUBSCRIBER_REVOKE_REASONS.has(body.reason)) throw new HttpError(400, "Choose a reason.");
    if (!(await checkOtp(env, sub.email, "step_up", String(body.code ?? "")))) return errorResponse(401, "The confirmation code is wrong or has expired.");
    await env.DB.prepare("UPDATE sessions SET step_up_until = ? WHERE id_hash = ?").bind(addMinutes(new Date(), STEP_UP_MINUTES).toISOString(), session.idHash).run();
    const owned = await env.DB.prepare("SELECT 1 FROM certificates WHERE serial_hex = ? AND subscriber_id = ?").bind(serial, sub.id).first();
    if (!owned) throw new HttpError(404, "No such certificate.");
    if (!(await revokeSerial(env, serial, body.reason, "subscriber", String(sub.id)))) throw new HttpError(409, "The certificate is not valid.");
    await sendMail(env, {
      to: sub.email,
      subject: `${env.ORG_NAME}: certificate revoked`,
      text: `Your certificate ${serial} was revoked at your request. If you did not do this, contact the administrator straight away. You can request a new certificate at ${portalLink(env)}.`,
    });
    if (env.ADMIN_ALERT_EMAIL)
      await sendMail(env, { to: env.ADMIN_ALERT_EMAIL, subject: `${env.ORG_NAME} PKI: certificate revoked by its holder`, text: `Certificate ${serial} was revoked by its holder (reason: ${body.reason}). Sign and upload a new CRL from the admin console.` });
    return json({ ok: true });
  }

  return errorResponse(404, "Not found.");
}
