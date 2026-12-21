import type { Env } from "./env";
import { isDev } from "./env";
import { nowIso } from "./util";

export interface Mail {
  to: string;
  subject: string;
  text: string;
}

/**
 * Sends a notice through Brevo's transactional API. Mail carries codes and notices only:
 * never a certificate, private key or password.
 */
export async function sendMail(env: Env, m: Mail): Promise<void> {
  if (!env.BREVO_API_KEY) {
    if (isDev(env)) {
      await env.DB.prepare("INSERT INTO dev_outbox (to_email, subject, text, created_at) VALUES (?,?,?,?)")
        .bind(m.to, m.subject, m.text, nowIso())
        .run();
      return;
    }
    throw new Error("BREVO_API_KEY is not configured.");
  }
  const resp = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": env.BREVO_API_KEY, "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      sender: { email: env.MAIL_FROM, name: env.MAIL_FROM_NAME },
      to: [{ email: m.to }],
      subject: m.subject,
      textContent: m.text,
    }),
  });
  if (!resp.ok) throw new Error(`Brevo returned ${resp.status}.`);
}

export const portalLink = (env: Env) => env.PORTAL_ORIGIN.replace(/\/$/, "") + "/";
