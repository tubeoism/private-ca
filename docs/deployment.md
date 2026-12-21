# Deployment

This guide takes the system from an empty Cloudflare account to the first issued certificate.
Every value specific to your organisation (domain, sender address, account ids) lives in files
that are **not** committed: `worker/wrangler.production.jsonc`, Worker secrets and the admin
console's local settings.

Placeholders used below: `pki.example.com` (your PKI host), `example.com` (your mail domain).

## 1. Decide the fixed values

These end up inside certificates and cannot change afterwards.

| Value | Example | Used for |
|---|---|---|
| PKI host | `pki.example.com` | Portal (HTTPS), CRL/AIA/OCSP URLs (HTTP) |
| Organisation name | `Example Company Ltd` | Subject `O` of every certificate |
| Country | `VN` | Subject `C` |

## 2. Brevo

1. Add and authenticate the sender domain (SPF and DKIM records Brevo gives you).
2. Create an API key for transactional e-mail. Keep it for step 3.4.

Brevo only carries one-time codes and notices. It never carries certificates, keys or passwords.

## 3. Cloudflare Worker and D1

Run from `worker/` on the admin machine (Node 22+, see `prerequisites.md`).

```sh
npm ci
npx wrangler login
npx wrangler d1 create private-ca          # note the database_id
cp wrangler.jsonc wrangler.production.jsonc  # git-ignored
```

### 3.1 Edit `wrangler.production.jsonc`

| Key | Value |
|---|---|
| `d1_databases[0].database_id` | from `d1 create` |
| `vars.PUBLIC_BASE_URL` | `http://pki.example.com` (plain HTTP, no trailing slash) |
| `vars.PORTAL_ORIGIN` | `https://pki.example.com` |
| `vars.ORG_NAME` | display name in the portal and e-mails |
| `vars.MAIL_FROM`, `vars.MAIL_FROM_NAME` | authenticated Brevo sender |
| `vars.ACCESS_TEAM_DOMAIN`, `vars.ACCESS_AUD` | from step 4 |
| `vars.TURNSTILE_SITE_KEY` | optional, from step 5 |
| `vars.DEV_MODE` | **delete this line** |
| `routes` | add `[{ "pattern": "pki.example.com", "custom_domain": true }]` |

### 3.2 Create the tables

```sh
npx wrangler d1 migrations apply private-ca --remote -c wrangler.production.jsonc
```

### 3.3 Deploy

```sh
npm run build:portal
npx wrangler deploy -c wrangler.production.jsonc
```

### 3.4 Secrets

```sh
npx wrangler secret put BREVO_API_KEY      -c wrangler.production.jsonc
npx wrangler secret put ADMIN_ALERT_EMAIL  -c wrangler.production.jsonc   # where CRL/OCSP/request alerts go
openssl rand -hex 32    | npx wrangler secret put SESSION_PEPPER -c wrangler.production.jsonc
openssl rand -base64 32 | npx wrangler secret put OCSP_WRAP_KEY  -c wrangler.production.jsonc
npx wrangler secret put TURNSTILE_SECRET   -c wrangler.production.jsonc   # optional
```

Keep a copy of `OCSP_WRAP_KEY` in the password manager. Losing it only means renewing the OCSP
responder; it does not affect issued certificates.

### 3.5 HTTP must stay available for CRL, AIA and OCSP

Windows and Acrobat fetch revocation data over plain HTTP. The Worker itself redirects portal
traffic to HTTPS and serves `/crl/*`, `/ca/*` and `/ocsp` over HTTP. On the zone:

- **Always Use HTTPS** cannot be switched off for one host (Configuration Rules have no such
  setting, and it also applies to Worker custom domains). If it is on for the zone, first create a
  Redirect Rule with expression `(not ssl and http.host ne "pki.example.com")`, target
  `concat("https://", http.host, http.request.uri.path)`, status 301, preserve query string;
  check it with Trace, then turn **Always Use HTTPS** off. Other hosts keep their HTTPS redirect;
- zone-wide HSTS with `includeSubDomains` only affects browsers (the portal is HTTPS anyway);
  Windows and Acrobat revocation checks do not apply HSTS.

Check: `curl -I http://pki.example.com/` returns `301` to HTTPS, and `curl -I http://pki.example.com/api/public/info`
also redirects, while `/crl/...` answers over HTTP once a CRL exists.

### 3.6 Deploy from GitHub Actions (alternative to 3.1 to 3.3)

The `deploy` workflow (manual, Actions → deploy → Run workflow) runs the tests, writes the
production config from repository settings, applies migrations and deploys. Nothing
deployment-specific is committed.

| Kind | Name | Value |
|---|---|---|
| Secret | `CLOUDFLARE_API_TOKEN` | API token: template **Edit Cloudflare Workers**, plus **Account → D1 → Edit**; zone limited to the PKI zone |
| Variable | `CF_ACCOUNT_ID` | Cloudflare account id |
| Variable | `D1_DATABASE_ID` | from `d1 create` |
| Variable | `PKI_HOST` | `pki.example.com` |
| Variable | `ORG_NAME`, `MAIL_FROM`, `MAIL_FROM_NAME` | as in 3.1 |
| Variable | `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `TURNSTILE_SITE_KEY` | after step 4 / 5; re-run the workflow |

Worker secrets (3.4) are still set with `wrangler secret put` or in the dashboard
(Workers → private-ca → Settings → Variables and Secrets).

## 4. Cloudflare Access for the admin API

1. Zero Trust → Access → Service Auth → create a **service token**. Keep the Client ID and Secret for the admin console.
2. Zero Trust → Access → Applications → **Self-hosted**: domain `pki.example.com`, path `/api/admin/*`.
   Policy action **Service Auth**, include the service token from step 1.
3. Copy the application's **AUD tag** into `ACCESS_AUD`, and your team domain (`<team>.cloudflareaccess.com`)
   into `ACCESS_TEAM_DOMAIN`. Redeploy.

Without both values the Worker refuses every admin call (`503`). Every admin call is additionally
signed with the administrator's own key, so a leaked service token alone cannot change anything.

## 5. Turnstile (optional)

Create a widget for `pki.example.com`, put the site key in `TURNSTILE_SITE_KEY` and the secret in
`TURNSTILE_SECRET`. The portal then asks for the check before sending a sign-in code.

## 6. Admin console (Windows 10/11)

```powershell
dotnet publish src/PrivateCa.Admin -c Release -r win-x64 --self-contained false -o C:\PrivateCa
C:\PrivateCa\PrivateCa.Admin.exe
```

## 7. First run

Follow `docs/runbook.md`, section "First-time setup". In short:

1. **Cấu hình**: public base URL (`http://pki.example.com`), organisation, country, API URL
   (`https://pki.example.com`), Access Client ID and Secret, then **Lưu cấu hình**.
2. **Cấu hình → Khóa admin**: create the admin key, then **Đăng ký khóa với Worker** (works once).
3. **Nghi thức CA**: create the Root CA onto USB media, then the Issuing CA, then **Công bố CA**.
4. Unlock (admin + Issuing passphrases), **CRL và OCSP → Gia hạn OCSP responder**, then
   **Ký và tải CRL Issuing ngay**.
5. **Người dùng**: import the staff CSV and send invitations.

## 8. Acceptance checks

| Check | How | Expected |
|---|---|---|
| Chain and revocation over the network | `certutil -verify -urlfetch user.cer` on a domain PC with the Root installed | Chain OK, CRL and OCSP retrieved |
| OCSP | `openssl ocsp -issuer issuing.pem -cert user.pem -url http://pki.example.com/ocsp -CAfile chain.pem` | `good`, then `revoked` within a minute of a self-revocation |
| PDF signing | Sign a PDF in Adobe Acrobat with an RSA 3072 certificate, open on a second PC | Signature valid, signer identity trusted |
| Office signing | Word → Add a Digital Signature | Signature valid |
| Alerts | Let a CRL get within 48 h of `nextUpdate` | Alert e-mail to `ADMIN_ALERT_EMAIL` |
