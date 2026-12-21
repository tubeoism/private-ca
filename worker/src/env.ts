export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;

  /** Plain-HTTP origin used in CRL/AIA URLs, e.g. http://pki.example.com. */
  PUBLIC_BASE_URL: string;
  /** HTTPS origin of the portal, e.g. https://pki.example.com. Used for Origin checks and links. */
  PORTAL_ORIGIN: string;
  ORG_NAME: string;
  MAIL_FROM: string;
  MAIL_FROM_NAME: string;
  /** Cloudflare Access team domain, e.g. myteam.cloudflareaccess.com. */
  ACCESS_TEAM_DOMAIN: string;
  /** Audience (AUD) tag of the Access application that protects /api/admin/*. */
  ACCESS_AUD: string;
  TURNSTILE_SITE_KEY: string;
  /** "1" only for local development and tests. Never set in production. */
  DEV_MODE?: string;

  // Secrets (wrangler secret put …)
  BREVO_API_KEY?: string;
  ADMIN_ALERT_EMAIL?: string;
  /** Random string; keys the HMAC used to hash e-mails, codes and session ids. */
  SESSION_PEPPER?: string;
  /** Base64 of 32 random bytes; wraps the OCSP responder private key at rest. */
  OCSP_WRAP_KEY?: string;
  TURNSTILE_SECRET?: string;
}

/**
 * Development mode relaxes Access, mail and HTTPS. As a safeguard it can never be active when the
 * portal is configured with an https:// origin, i.e. in any real deployment.
 */
export const isDev = (env: Env) => env.DEV_MODE === "1" && !env.PORTAL_ORIGIN.startsWith("https://");
