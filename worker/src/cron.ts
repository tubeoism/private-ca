import { audit } from "./audit";
import { cleanupNonces } from "./adminAuth";
import type { Env } from "./env";
import { portalLink, sendMail } from "./mail";
import { nowIso } from "./util";

const CRL_ALERT_HOURS = 48;
const OCSP_ALERT_DAYS = 30;
const EXPIRY_REMINDER_DAYS = 30;

async function alertAdmin(env: Env, subject: string, text: string) {
  if (!env.ADMIN_ALERT_EMAIL) return;
  await sendMail(env, { to: env.ADMIN_ALERT_EMAIL, subject: `${env.ORG_NAME} PKI: ${subject}`, text });
}

export async function runScheduled(env: Env): Promise<Record<string, number>> {
  const now = nowIso();
  const stats: Record<string, number> = {};

  await env.DB.batch([
    env.DB.prepare("DELETE FROM otp_challenges WHERE expires_at < ?").bind(now),
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
    env.DB.prepare("DELETE FROM rate_limits WHERE window_start < ?").bind(new Date(Date.now() - 24 * 3600_000).toISOString()),
  ]);
  await cleanupNonces(env);

  const expired = await env.DB.prepare("UPDATE certificates SET status = 'expired' WHERE status = 'valid' AND not_after < ?").bind(now).run();
  stats.expired = expired.meta.changes ?? 0;

  // CRLs close to nextUpdate: relying parties will reject signatures once a CRL is stale.
  const crls = await env.DB.prepare(
    "SELECT c.issuer_serial, c.crl_number, c.next_update FROM crl_publications c WHERE c.crl_number = (SELECT MAX(crl_number) FROM crl_publications WHERE issuer_serial = c.issuer_serial) AND c.alerted_at IS NULL AND c.next_update < ?",
  )
    .bind(new Date(Date.now() + CRL_ALERT_HOURS * 3600_000).toISOString())
    .all<{ issuer_serial: string; crl_number: number; next_update: string }>();
  for (const c of crls.results) {
    await alertAdmin(env, "CRL about to expire", `The CRL of CA ${c.issuer_serial} (number ${c.crl_number}) expires at ${c.next_update}. Open the admin console and sign a new CRL.`);
    await env.DB.prepare("UPDATE crl_publications SET alerted_at = ? WHERE issuer_serial = ? AND crl_number = ?").bind(now, c.issuer_serial, c.crl_number).run();
  }
  stats.crl_alerts = crls.results.length;

  const ocsp = await env.DB.prepare("SELECT id, not_after FROM ocsp_keys WHERE status = 'active' AND alerted_at IS NULL AND not_after < ?")
    .bind(new Date(Date.now() + OCSP_ALERT_DAYS * 86400_000).toISOString())
    .all<{ id: string; not_after: string }>();
  for (const o of ocsp.results) {
    await alertAdmin(env, "OCSP responder certificate expiring", `The OCSP responder certificate expires at ${o.not_after}. Use "Renew OCSP responder" in the admin console.`);
    await env.DB.prepare("UPDATE ocsp_keys SET alerted_at = ? WHERE id = ?").bind(now, o.id).run();
  }
  stats.ocsp_alerts = ocsp.results.length;

  const expiring = await env.DB.prepare(
    "SELECT c.serial_hex, c.not_after, s.email FROM certificates c JOIN subscribers s ON s.id = c.subscriber_id WHERE c.status = 'valid' AND c.expiry_reminded_at IS NULL AND c.not_after < ? AND s.status = 'active'",
  )
    .bind(new Date(Date.now() + EXPIRY_REMINDER_DAYS * 86400_000).toISOString())
    .all<{ serial_hex: string; not_after: string; email: string }>();
  for (const c of expiring.results) {
    await sendMail(env, {
      to: c.email,
      subject: `${env.ORG_NAME}: your certificate expires soon`,
      text: `Your signing certificate expires on ${c.not_after.slice(0, 10)}. Sign in at ${portalLink(env)} and request a re-issue (reason: expiring).`,
    });
    await env.DB.prepare("UPDATE certificates SET expiry_reminded_at = ? WHERE serial_hex = ?").bind(now, c.serial_hex).run();
  }
  stats.expiry_reminders = expiring.results.length;

  if (stats.expired || stats.crl_alerts || stats.ocsp_alerts || stats.expiry_reminders)
    await audit(env.DB, { actorType: "system", actorId: "cron", action: "maintenance.run", entity: "system", detail: stats });
  return stats;
}
