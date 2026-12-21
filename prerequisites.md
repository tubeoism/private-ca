# Prerequisites

Check what is already installed before adding anything, and install project-scoped where the
tool allows it (for example `node_modules` rather than global packages).

## Admin console

| Tool | Version | Check | Notes |
|---|---|---|---|
| Windows | 10 (1709 or later) or 11 | `winver` | Needed for AES-encrypted PKCS#12 import |
| .NET SDK | 10.0 LTS | `dotnet --list-sdks` | Supported until November 2028; also builds (not runs) the console on Linux for CI |
| Visual Studio 2026 or VS Code with C# Dev Kit | latest | | Either works |
| `certutil` | built into Windows | `certutil -?` | Chain and revocation checks |

## Worker and portal

| Tool | Version | Check | Notes |
|---|---|---|---|
| Node.js | 22 LTS or later | `node --version` | |
| Wrangler, Vitest, esbuild | pinned in `worker/package.json` | `npx wrangler --version` | `npm ci` in `worker/`, never global; `.npmrc` sets `legacy-peer-deps` for the Vitest plugin |
| Cloudflare account | Workers Free plan is enough | | Worker, D1 database, Access application |
| Brevo account | | | Transactional e-mail API key, stored as a Worker secret |

## Verification and test tools

| Tool | Check | Used for |
|---|---|---|
| OpenSSL 3.x | `openssl version` | Test fixtures, CRL and OCSP checks in the test suites |
| Adobe Acrobat Reader | | Signing test PDFs at the phase 2 gate |

## Secrets (never in this repository)

| Secret | Where it lives |
|---|---|
| Root CA private key | Encrypted PKCS#8 file on offline USB media |
| Issuing CA private key | Administrator's machine, encrypted PKCS#8 file |
| Admin command-signing key | Administrator's machine |
| Brevo API key, `SESSION_PEPPER`, `OCSP_WRAP_KEY`, `ADMIN_ALERT_EMAIL`, `TURNSTILE_SECRET` | Cloudflare Worker secrets |
| Cloudflare Access client secret | Admin console settings, encrypted with Windows DPAPI |
