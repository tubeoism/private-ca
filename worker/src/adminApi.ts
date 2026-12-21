import { audit, verifyChain } from "./audit";
import { verifyAccess, verifyCommand, type AdminIdentity } from "./adminAuth";
import type { Env } from "./env";
import { portalLink, sendMail } from "./mail";
import { createOcspCsr, activateOcspCert } from "./ocspAdmin";
import { b64decode, b64encode, derToPem, errorResponse, HttpError, json, nowIso, parseJsonBytes, sha256Hex, blob } from "./util";
import { isIssuedBy, parseCertificate, parseCertificatePem, parseCrl } from "./x509";

const REASONS = new Set(["unspecified", "keyCompromise", "affiliationChanged", "superseded", "cessationOfOperation"]);
const EMAIL_RE = /^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$/;
const TAX_RE = /^[0-9]{10}(-[0-9]{3})?$/;

type Handler = (ctx: { req: Request; env: Env; admin: AdminIdentity; body: Uint8Array; params: string[] }) => Promise<Response>;

const routes: [string, RegExp, Handler][] = [
  ["GET", /^\/api\/admin\/status$/, status],
  ["GET", /^\/api\/admin\/subscribers$/, listSubscribers],
  ["POST", /^\/api\/admin\/subscribers\/import$/, importSubscribers],
  ["POST", /^\/api\/admin\/subscribers\/(\d+)\/status$/, setSubscriberStatus],
  ["GET", /^\/api\/admin\/requests$/, listRequests],
  ["POST", /^\/api\/admin\/requests\/([0-9a-f-]{36})\/reject$/, rejectRequest],
  ["POST", /^\/api\/admin\/certificates$/, uploadCertificate],
  ["GET", /^\/api\/admin\/certificates$/, listCertificates],
  ["POST", /^\/api\/admin\/certificates\/([0-9a-f]{2,40})\/revoke$/, revokeCertificate],
  ["GET", /^\/api\/admin\/revocations$/, listRevocations],
  ["POST", /^\/api\/admin\/ca-certs$/, publishCaCert],
  ["POST", /^\/api\/admin\/ca-certs\/([0-9a-f]{2,40})\/revoke$/, revokeCaCert],
  ["POST", /^\/api\/admin\/crls$/, uploadCrl],
  ["POST", /^\/api\/admin\/ocsp\/csr$/, ocspCsr],
  ["POST", /^\/api\/admin\/ocsp\/cert$/, ocspCert],
  ["GET", /^\/api\/admin\/audit$/, auditExport],
  ["POST", /^\/api\/admin\/admin-keys$/, addAdminKey],
  ["POST", /^\/api\/admin\/admin-keys\/([0-9a-f]{16})\/deactivate$/, deactivateAdminKey],
];

export async function handleAdmin(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  const accessSubject = await verifyAccess(req, env);
  const body = new Uint8Array(await req.arrayBuffer());
  if (body.byteLength > 2 * 1024 * 1024) throw new HttpError(413, "Request body too large.");

  if (req.method === "POST" && url.pathname === "/api/admin/bootstrap") return bootstrap(env, body, accessSubject);

  for (const [method, re, handler] of routes) {
    const m = re.exec(url.pathname);
    if (!m) continue;
    if (req.method !== method) return errorResponse(405, "Method not allowed.");
    const admin = await verifyCommand(req, env, body, accessSubject);
    return handler({ req, env, admin, body, params: m.slice(1) });
  }
  return errorResponse(404, "Not found.");
}

const actor = (a: AdminIdentity) => `key:${a.keyId}`;

async function importEcdsaSpki(spki: Uint8Array) {
  try {
    await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  } catch {
    throw new HttpError(400, "The admin public key must be an ECDSA P-256 SubjectPublicKeyInfo.");
  }
}

interface KeyRegistration {
  key_id: string;
  label: string;
  public_key_spki_b64: string;
}

async function validateKeyRegistration(r: KeyRegistration) {
  const spki = b64decode(r.public_key_spki_b64 ?? "");
  await importEcdsaSpki(spki);
  const expected = (await sha256Hex(spki)).slice(0, 16);
  if (r.key_id !== expected) throw new HttpError(400, "key_id must be the first 16 hex characters of SHA-256(SPKI).");
  const label = String(r.label ?? "").trim();
  if (!label || label.length > 100) throw new HttpError(400, "A label of 1 to 100 characters is required.");
  return { spki, label };
}

/** Registers the first admin key. Allowed only while no admin key exists, and only through Access. */
async function bootstrap(env: Env, body: Uint8Array, accessSubject: string): Promise<Response> {
  const r = parseJsonBytes<KeyRegistration>(body);
  const { spki, label } = await validateKeyRegistration(r);
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM admin_keys").first<{ n: number }>();
  if ((count?.n ?? 0) > 0) throw new HttpError(409, "An admin key is already registered. Add further keys with a signed command.");
  await env.DB.prepare("INSERT INTO admin_keys (key_id, public_key_spki, label, active, created_at, created_by) VALUES (?,?,?,1,?,?)")
    .bind(r.key_id, spki, label, nowIso(), `access:${accessSubject}`)
    .run();
  await audit(env.DB, { actorType: "admin", actorId: `access:${accessSubject}`, action: "admin_key.bootstrap", entity: "admin_key", entityId: r.key_id, detail: { label } });
  return json({ ok: true }, 201);
}

async function addAdminKey({ env, admin, body }: Parameters<Handler>[0]) {
  const r = parseJsonBytes<KeyRegistration>(body);
  const { spki, label } = await validateKeyRegistration(r);
  await env.DB.prepare("INSERT INTO admin_keys (key_id, public_key_spki, label, active, created_at, created_by) VALUES (?,?,?,1,?,?)")
    .bind(r.key_id, spki, label, nowIso(), actor(admin))
    .run();
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: "admin_key.add", entity: "admin_key", entityId: r.key_id, detail: { label, sig: admin.signature } });
  return json({ ok: true }, 201);
}

async function deactivateAdminKey({ env, admin, params }: Parameters<Handler>[0]) {
  const keyId = params[0]!;
  const active = await env.DB.prepare("SELECT COUNT(*) AS n FROM admin_keys WHERE active = 1").first<{ n: number }>();
  if ((active?.n ?? 0) <= 1) throw new HttpError(409, "Refusing to deactivate the last active admin key.");
  const res = await env.DB.prepare("UPDATE admin_keys SET active = 0 WHERE key_id = ? AND active = 1").bind(keyId).run();
  if (!res.meta.changes) throw new HttpError(404, "No such active key.");
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: "admin_key.deactivate", entity: "admin_key", entityId: keyId, detail: { sig: admin.signature } });
  return json({ ok: true });
}

async function status({ env }: Parameters<Handler>[0]) {
  const ca = await env.DB.prepare("SELECT role, serial_hex, subject, not_after, status FROM ca_certs ORDER BY published_at").all();
  const crls = await env.DB.prepare(
    "SELECT issuer_serial, MAX(crl_number) AS crl_number, (SELECT next_update FROM crl_publications c2 WHERE c2.issuer_serial = c.issuer_serial ORDER BY crl_number DESC LIMIT 1) AS next_update FROM crl_publications c GROUP BY issuer_serial",
  ).all();
  const pending = await env.DB.prepare("SELECT COUNT(*) AS n FROM requests WHERE status = 'pending'").first<{ n: number }>();
  const ocsp = await env.DB.prepare("SELECT not_after FROM ocsp_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1").first<{ not_after: string }>();
  return json({ ca_certs: ca.results, crls: crls.results, pending_requests: pending?.n ?? 0, ocsp_responder_not_after: ocsp?.not_after ?? null });
}

async function listSubscribers({ env }: Parameters<Handler>[0]) {
  const r = await env.DB.prepare("SELECT id, email, full_name, org, org_unit, tax_code, status, preloaded_at FROM subscribers ORDER BY full_name").all();
  return json({ subscribers: r.results });
}

interface SubscriberIn {
  email: string;
  full_name: string;
  org: string;
  org_unit?: string | null;
  tax_code?: string | null;
}

async function importSubscribers({ env, admin, body }: Parameters<Handler>[0]) {
  const r = parseJsonBytes<{ subscribers: SubscriberIn[]; send_invites: boolean }>(body);
  if (!Array.isArray(r.subscribers) || r.subscribers.length === 0 || r.subscribers.length > 500)
    throw new HttpError(400, "Provide 1 to 500 subscribers.");
  const clean = r.subscribers.map((s, i) => {
    const email = String(s.email ?? "").trim().toLowerCase();
    const full_name = String(s.full_name ?? "").trim();
    const org = String(s.org ?? "").trim();
    const org_unit = s.org_unit ? String(s.org_unit).trim() : null;
    const tax_code = s.tax_code ? String(s.tax_code).trim() : null;
    if (!EMAIL_RE.test(email)) throw new HttpError(400, `Row ${i + 1}: invalid e-mail.`);
    if (!full_name || full_name.length > 128 || !org || org.length > 128 || (org_unit?.length ?? 0) > 128)
      throw new HttpError(400, `Row ${i + 1}: name or organisation missing or too long.`);
    if (tax_code && !TAX_RE.test(tax_code)) throw new HttpError(400, `Row ${i + 1}: tax code must be 10 digits, optionally -NNN.`);
    return { email, full_name, org, org_unit, tax_code };
  });
  if (new Set(clean.map((c) => c.email)).size !== clean.length) throw new HttpError(400, "Duplicate e-mail addresses in the import.");

  const now = nowIso();
  let created = 0;
  let updated = 0;
  const toInvite: string[] = [];
  for (const s of clean) {
    const existing = await env.DB.prepare("SELECT id, invited_at FROM subscribers WHERE email = ?").bind(s.email).first<{ id: number; invited_at: string | null }>();
    if (existing) {
      await env.DB.prepare("UPDATE subscribers SET full_name = ?, org = ?, org_unit = ?, tax_code = ?, updated_at = ? WHERE id = ?")
        .bind(s.full_name, s.org, s.org_unit, s.tax_code, now, existing.id)
        .run();
      updated++;
      if (!existing.invited_at) toInvite.push(s.email);
    } else {
      await env.DB.prepare(
        "INSERT INTO subscribers (email, full_name, org, org_unit, tax_code, status, preloaded_at, preloaded_by, updated_at) VALUES (?,?,?,?,?,'active',?,?,?)",
      )
        .bind(s.email, s.full_name, s.org, s.org_unit, s.tax_code, now, actor(admin), now)
        .run();
      created++;
      toInvite.push(s.email);
    }
  }
  let invited = 0;
  if (r.send_invites) {
    for (const email of toInvite) {
      await sendMail(env, {
        to: email,
        subject: `${env.ORG_NAME}: your signing certificate`,
        text:
          `You have been registered for a document-signing certificate issued by ${env.ORG_NAME}.\n\n` +
          `Open ${portalLink(env)} on the computer where you will sign documents, sign in with this e-mail address ` +
          `and follow the steps. Your private key is created in your browser and never leaves your computer.\n\n` +
          `If you did not expect this message, you can ignore it.`,
      });
      await env.DB.prepare("UPDATE subscribers SET invited_at = ? WHERE email = ?").bind(nowIso(), email).run();
      invited++;
    }
  }
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: "subscriber.import", entity: "subscriber", detail: { created, updated, invited, sig: admin.signature } });
  return json({ created, updated, invited });
}

async function setSubscriberStatus({ env, admin, body, params }: Parameters<Handler>[0]) {
  const id = Number(params[0]);
  const { status: st } = parseJsonBytes<{ status: string }>(body);
  if (st !== "active" && st !== "disabled") throw new HttpError(400, "status must be active or disabled.");
  const res = await env.DB.prepare("UPDATE subscribers SET status = ?, updated_at = ? WHERE id = ?").bind(st, nowIso(), id).run();
  if (!res.meta.changes) throw new HttpError(404, "No such subscriber.");
  if (st === "disabled") {
    await env.DB.prepare("DELETE FROM sessions WHERE subscriber_id = ?").bind(id).run();
    await env.DB.prepare("UPDATE requests SET status = 'cancelled', decided_at = ?, decided_by = ?, decision_note = 'subscriber disabled' WHERE subscriber_id = ? AND status = 'pending'")
      .bind(nowIso(), actor(admin), id)
      .run();
  }
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: `subscriber.${st}`, entity: "subscriber", entityId: String(id), detail: { sig: admin.signature } });
  return json({ ok: true });
}

async function listRequests({ req, env }: Parameters<Handler>[0]) {
  const st = new URL(req.url).searchParams.get("status") ?? "pending";
  if (!["pending", "rejected", "fulfilled", "cancelled", "all"].includes(st)) throw new HttpError(400, "Unknown status filter.");
  const sql =
    "SELECT r.id, r.subscriber_id, s.email, s.full_name, s.org, s.org_unit, s.tax_code, r.type, r.csr_pem, r.reason, r.status, r.created_at " +
    "FROM requests r JOIN subscribers s ON s.id = r.subscriber_id " +
    (st === "all" ? "" : "WHERE r.status = ? ") +
    "ORDER BY r.created_at";
  const stmt = st === "all" ? env.DB.prepare(sql) : env.DB.prepare(sql).bind(st);
  return json({ requests: (await stmt.all()).results });
}

async function rejectRequest({ env, admin, body, params }: Parameters<Handler>[0]) {
  const id = params[0]!;
  const { note } = parseJsonBytes<{ note: string }>(body);
  const row = await env.DB.prepare("SELECT r.subscriber_id, s.email FROM requests r JOIN subscribers s ON s.id = r.subscriber_id WHERE r.id = ? AND r.status = 'pending'")
    .bind(id)
    .first<{ subscriber_id: number; email: string }>();
  if (!row) throw new HttpError(404, "No such pending request.");
  await env.DB.prepare("UPDATE requests SET status = 'rejected', decided_at = ?, decided_by = ?, decision_note = ? WHERE id = ?")
    .bind(nowIso(), actor(admin), String(note ?? "").slice(0, 500), id)
    .run();
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: "request.reject", entity: "request", entityId: id, detail: { sig: admin.signature } });
  await sendMail(env, {
    to: row.email,
    subject: `${env.ORG_NAME}: certificate request not approved`,
    text: `Your certificate request was not approved.${note ? `\n\nNote from the administrator: ${String(note).slice(0, 500)}` : ""}\n\nYou can submit a new request at ${portalLink(env)}.`,
  });
  return json({ ok: true });
}

interface UploadIn {
  subscriber_id: number;
  request_id: string | null;
  cert_pem: string;
  admin_generated: boolean;
  pkcs12_b64: string | null;
}

async function activeIssuing(env: Env, serial: string) {
  const row = await env.DB.prepare("SELECT cert_der, status, role FROM ca_certs WHERE serial_hex = ?").bind(serial).first<{ cert_der: unknown; status: string; role: string }>();
  if (!row || row.role !== "issuing" || row.status !== "active") return null;
  return parseCertificate(blob(row.cert_der));
}

/**
 * Records a certificate the admin console signed. The Worker checks it chains to the active
 * Issuing CA and, for a request, that it certifies exactly the key in that request's CSR.
 */
async function uploadCertificate({ env, admin, body }: Parameters<Handler>[0]) {
  const r = parseJsonBytes<UploadIn>(body);
  const cert = await parseCertificatePem(r.cert_pem);
  if (cert.isCa) throw new HttpError(400, "A CA certificate cannot be uploaded as a subscriber certificate.");

  const issuers = await env.DB.prepare("SELECT serial_hex FROM ca_certs WHERE role = 'issuing' AND status = 'active'").all<{ serial_hex: string }>();
  let issuerSerial: string | null = null;
  for (const i of issuers.results) {
    const ic = await activeIssuing(env, i.serial_hex);
    if (ic && (await isIssuedBy(cert, ic))) {
      issuerSerial = i.serial_hex;
      break;
    }
  }
  if (!issuerSerial) throw new HttpError(400, "The certificate is not signed by an active Issuing CA.");

  const sub = await env.DB.prepare("SELECT id, email, status FROM subscribers WHERE id = ?").bind(r.subscriber_id).first<{ id: number; email: string; status: string }>();
  if (!sub || sub.status !== "active") throw new HttpError(400, "Unknown or disabled subscriber.");

  let replaces: string | null = null;
  if (r.request_id) {
    const reqRow = await env.DB.prepare("SELECT subscriber_id, spki_sha256, status, replaces_serial FROM requests WHERE id = ?")
      .bind(r.request_id)
      .first<{ subscriber_id: number; spki_sha256: string; status: string; replaces_serial: string | null }>();
    if (!reqRow || reqRow.status !== "pending") throw new HttpError(409, "The request is not pending.");
    if (reqRow.subscriber_id !== sub.id) throw new HttpError(400, "The request belongs to another subscriber.");
    if (reqRow.spki_sha256 !== cert.spkiSha256) throw new HttpError(400, "The certificate does not certify the key in the request.");
    replaces = reqRow.replaces_serial;
  } else if (!r.admin_generated) {
    throw new HttpError(400, "A certificate without a request must be marked admin_generated.");
  }

  let p12: Uint8Array | null = null;
  if (r.admin_generated) {
    if (!r.pkcs12_b64) throw new HttpError(400, "An admin-generated certificate needs its encrypted PKCS#12.");
    p12 = b64decode(r.pkcs12_b64);
    if (p12.byteLength > 64 * 1024) throw new HttpError(413, "PKCS#12 too large.");
  }

  const now = nowIso();
  const stmts = [
    env.DB.prepare(
      "INSERT INTO certificates (serial_hex, subscriber_id, issuer_serial, profile, not_before, not_after, cert_der, spki_sha256, status, request_id, replaces_serial, admin_generated, pkcs12_der, issued_at) VALUES (?,?,?,?,?,?,?,?,'valid',?,?,?,?,?)",
    ).bind(cert.serialHex, sub.id, issuerSerial, "user-document-signing", cert.notBefore.toISOString(), cert.notAfter.toISOString(), cert.der, cert.spkiSha256, r.request_id, replaces, r.admin_generated ? 1 : 0, p12, now),
  ];
  if (r.request_id)
    stmts.push(env.DB.prepare("UPDATE requests SET status = 'fulfilled', decided_at = ?, decided_by = ? WHERE id = ? AND status = 'pending'").bind(now, actor(admin), r.request_id));
  try {
    await env.DB.batch(stmts);
  } catch (e) {
    if (String(e).includes("UNIQUE")) throw new HttpError(409, "This serial number or public key is already registered.");
    throw e;
  }
  await audit(env.DB, {
    actorType: "admin",
    actorId: actor(admin),
    action: r.admin_generated ? "certificate.issue_admin_generated" : "certificate.issue",
    entity: "certificate",
    entityId: cert.serialHex,
    detail: { subscriber_id: sub.id, request_id: r.request_id, not_after: cert.notAfter.toISOString(), sig: admin.signature },
  });
  await sendMail(env, {
    to: sub.email,
    subject: `${env.ORG_NAME}: your certificate is ready`,
    text: r.admin_generated
      ? `Your certificate has been issued. Sign in at ${portalLink(env)} to download the certificate file. The administrator will give you its password in person; it is never sent by e-mail.`
      : `Your certificate has been issued. Open ${portalLink(env)} in the same browser you used for the request, sign in and finish the download.`,
  });
  return json({ serial_hex: cert.serialHex }, 201);
}

async function listCertificates({ req, env }: Parameters<Handler>[0]) {
  const st = new URL(req.url).searchParams.get("status");
  if (st && !["valid", "revoked", "expired"].includes(st)) throw new HttpError(400, "Unknown status filter.");
  const sql =
    "SELECT c.serial_hex, c.subscriber_id, s.email, s.full_name, c.issuer_serial, c.profile, c.not_before, c.not_after, c.status, c.revoked_at, c.revocation_reason " +
    "FROM certificates c JOIN subscribers s ON s.id = c.subscriber_id " +
    (st ? "WHERE c.status = ? " : "") +
    "ORDER BY c.issued_at DESC";
  const stmt = st ? env.DB.prepare(sql).bind(st) : env.DB.prepare(sql);
  return json({ certificates: (await stmt.all()).results });
}

export async function revokeSerial(env: Env, serial: string, reason: string, actorType: "admin" | "subscriber" | "system", actorId: string, detail: Record<string, unknown> = {}) {
  if (!REASONS.has(reason)) throw new HttpError(400, "Unsupported revocation reason.");
  const now = nowIso();
  const res = await env.DB.prepare("UPDATE certificates SET status = 'revoked', revoked_at = ?, revocation_reason = ? WHERE serial_hex = ? AND status = 'valid'")
    .bind(now, reason, serial)
    .run();
  if (!res.meta.changes) return false;
  await audit(env.DB, { actorType, actorId, action: "certificate.revoke", entity: "certificate", entityId: serial, detail: { reason, ...detail } });
  return true;
}

async function revokeCertificate({ env, admin, body, params }: Parameters<Handler>[0]) {
  const serial = params[0]!;
  const { reason } = parseJsonBytes<{ reason: string }>(body);
  // A CA certificate can never be revoked through this path (it is not in this table).
  const owner = await env.DB.prepare("SELECT s.email FROM certificates c JOIN subscribers s ON s.id = c.subscriber_id WHERE c.serial_hex = ?").bind(serial).first<{ email: string }>();
  if (!owner) throw new HttpError(404, "No such subscriber certificate.");
  if (!(await revokeSerial(env, serial, reason, "admin", actor(admin), { sig: admin.signature }))) throw new HttpError(409, "The certificate is not valid.");
  await sendMail(env, {
    to: owner.email,
    subject: `${env.ORG_NAME}: your certificate was revoked`,
    text: `The administrator revoked your signing certificate (serial ${serial}). Signatures you make with it from now on will not be trusted. You can request a new certificate at ${portalLink(env)}.`,
  });
  return json({ ok: true });
}

async function listRevocations({ req, env }: Parameters<Handler>[0]) {
  const issuer = new URL(req.url).searchParams.get("issuer_serial") ?? "";
  if (!/^[0-9a-f]{2,40}$/.test(issuer)) throw new HttpError(400, "issuer_serial is required.");
  const ca = await env.DB.prepare("SELECT role FROM ca_certs WHERE serial_hex = ?").bind(issuer).first<{ role: string }>();
  if (!ca) throw new HttpError(404, "Unknown CA.");
  // Root CRLs list revoked Issuing/OCSP CA certificates; Issuing CRLs list subscriber certificates.
  const entries =
    ca.role === "root"
      ? await env.DB.prepare("SELECT serial_hex, revoked_at, 'caCompromise' AS reason FROM ca_certs WHERE issuer_serial = ? AND status = 'revoked' AND revoked_at IS NOT NULL").bind(issuer).all()
      : await env.DB.prepare("SELECT serial_hex, revoked_at, revocation_reason AS reason FROM certificates WHERE issuer_serial = ? AND status = 'revoked' AND revoked_at IS NOT NULL ORDER BY revoked_at").bind(issuer).all();
  const last = await env.DB.prepare("SELECT MAX(crl_number) AS n FROM crl_publications WHERE issuer_serial = ?").bind(issuer).first<{ n: number | null }>();
  return json({ entries: entries.results, last_crl_number: last?.n ?? 0 });
}

async function publishCaCert({ env, admin, body }: Parameters<Handler>[0]) {
  const r = parseJsonBytes<{ role: string; cert_pem: string }>(body);
  if (r.role !== "root" && r.role !== "issuing") throw new HttpError(400, "role must be root or issuing.");
  const cert = await parseCertificatePem(r.cert_pem);
  if (!cert.isCa) throw new HttpError(400, "Not a CA certificate.");

  let issuerSerial: string | null = null;
  if (r.role === "root") {
    if (!(await isIssuedBy(cert, cert))) throw new HttpError(400, "A root certificate must be self-signed.");
  } else {
    const roots = await env.DB.prepare("SELECT serial_hex, cert_der FROM ca_certs WHERE role = 'root' AND status = 'active'").all<{ serial_hex: string; cert_der: unknown }>();
    for (const root of roots.results) {
      if (await isIssuedBy(cert, await parseCertificate(blob(root.cert_der)))) issuerSerial = root.serial_hex;
    }
    if (!issuerSerial) throw new HttpError(400, "The issuing certificate is not signed by a published root.");
  }
  try {
    await env.DB.prepare("INSERT INTO ca_certs (serial_hex, role, subject, issuer_serial, not_before, not_after, cert_der, spki_sha256, status, published_at) VALUES (?,?,?,?,?,?,?,?,'active',?)")
      .bind(cert.serialHex, r.role, cert.subject, issuerSerial, cert.notBefore.toISOString(), cert.notAfter.toISOString(), cert.der, cert.spkiSha256, nowIso())
      .run();
  } catch (e) {
    if (String(e).includes("UNIQUE")) throw new HttpError(409, "This CA certificate is already published.");
    throw e;
  }
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: `ca.publish_${r.role}`, entity: "ca_cert", entityId: cert.serialHex, detail: { subject: cert.subject, sig: admin.signature } });
  return json({ serial_hex: cert.serialHex }, 201);
}

/**
 * Revokes an Issuing CA (compromise procedure). Subscriber certificates under it stop being
 * issued at once; relying parties see the revocation once a new Root CRL is signed offline.
 */
async function revokeCaCert({ env, admin, params }: Parameters<Handler>[0]) {
  const serial = params[0]!;
  const res = await env.DB.prepare("UPDATE ca_certs SET status = 'revoked', revoked_at = ? WHERE serial_hex = ? AND role = 'issuing' AND status = 'active'")
    .bind(nowIso(), serial)
    .run();
  if (!res.meta.changes) throw new HttpError(404, "No such active Issuing CA.");
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: "ca.revoke_issuing", entity: "ca_cert", entityId: serial, detail: { sig: admin.signature } });
  await env.DB.prepare("UPDATE ocsp_keys SET status = 'retired' WHERE issuer_serial = ? AND status = 'active'").bind(serial).run();
  return json({ ok: true });
}

async function uploadCrl({ env, admin, body }: Parameters<Handler>[0]) {
  const r = parseJsonBytes<{ issuer_serial: string; crl_b64: string }>(body);
  const ca = await env.DB.prepare("SELECT cert_der FROM ca_certs WHERE serial_hex = ? AND role IN ('root','issuing')").bind(r.issuer_serial).first<{ cert_der: unknown }>();
  if (!ca) throw new HttpError(404, "Unknown CA.");
  const der = b64decode(r.crl_b64);
  if (der.byteLength > 1024 * 1024) throw new HttpError(413, "CRL too large.");
  const crl = await parseCrl(der, await parseCertificate(blob(ca.cert_der)));
  const last = await env.DB.prepare("SELECT MAX(crl_number) AS n FROM crl_publications WHERE issuer_serial = ?").bind(r.issuer_serial).first<{ n: number | null }>();
  if (last?.n != null && crl.crlNumber <= BigInt(last.n)) throw new HttpError(409, `CRL Number must be greater than ${last.n}.`);
  if (crl.nextUpdate.getTime() <= Date.now()) throw new HttpError(400, "The CRL is already past its nextUpdate.");
  await env.DB.prepare("INSERT INTO crl_publications (issuer_serial, crl_number, this_update, next_update, der, uploaded_by, uploaded_at) VALUES (?,?,?,?,?,?,?)")
    .bind(r.issuer_serial, Number(crl.crlNumber), crl.thisUpdate.toISOString(), crl.nextUpdate.toISOString(), der, actor(admin), nowIso())
    .run();
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: "crl.publish", entity: "crl", entityId: `${r.issuer_serial}#${crl.crlNumber}`, detail: { next_update: crl.nextUpdate.toISOString(), sig: admin.signature } });
  return json({ crl_number: Number(crl.crlNumber), next_update: crl.nextUpdate.toISOString() }, 201);
}

async function ocspCsr({ env, admin }: Parameters<Handler>[0]) {
  const csr = await createOcspCsr(env);
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: "ocsp.key_generate", entity: "ocsp_key", entityId: csr.id, detail: { sig: admin.signature } });
  return json({ csr_pem: csr.csrPem }, 201);
}

async function ocspCert({ env, admin, body }: Parameters<Handler>[0]) {
  const r = parseJsonBytes<{ cert_pem: string }>(body);
  const res = await activateOcspCert(env, r.cert_pem);
  await audit(env.DB, { actorType: "admin", actorId: actor(admin), action: "ocsp.activate", entity: "ocsp_key", entityId: res.id, detail: { not_after: res.notAfter, sig: admin.signature } });
  return json({ ok: true, not_after: res.notAfter });
}

async function auditExport({ req, env }: Parameters<Handler>[0]) {
  const u = new URL(req.url).searchParams;
  const after = Math.max(0, Number(u.get("after_id") ?? 0) | 0);
  const limit = Math.min(1000, Math.max(1, Number(u.get("limit") ?? 500) | 0));
  const rows = await env.DB.prepare("SELECT id, ts, actor_type, actor_id, action, entity, entity_id, detail_json, prev_hash, hash FROM audit_log WHERE id > ? ORDER BY id LIMIT ?")
    .bind(after, limit)
    .all<{ id: number; ts: string; actor_type: string; actor_id: string; action: string; entity: string; entity_id: string | null; detail_json: string | null; prev_hash: string; hash: string }>();
  let startPrev: string | undefined;
  if (after > 0) {
    const prevRow = await env.DB.prepare("SELECT hash FROM audit_log WHERE id = ?").bind(after).first<{ hash: string }>();
    startPrev = prevRow?.hash;
  }
  const verified = rows.results.length === 0 || (await verifyChain(rows.results, startPrev));
  return json({ entries: rows.results, chain_verified: verified });
}

export { derToPem, b64encode };
