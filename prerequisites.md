# Prerequisites

Check what is already installed before adding anything, and install project-scoped where the
tool allows it (for example `node_modules` rather than global packages).

## Phase 0 (current)

Documentation and profiles only. Nothing to install beyond `git`.

## Admin console (phase 1 onward)

| Tool | Version | Check | Notes |
|---|---|---|---|
| Windows | 10 (1709 or later) or 11 | `winver` | Needed for AES-encrypted PKCS#12 import |
| .NET SDK | 10.0 LTS | `dotnet --list-sdks` | Supported until November 2028 |
| Visual Studio 2026 or VS Code with C# Dev Kit | latest | | Either works |
| `certutil` | built into Windows | `certutil -?` | Chain and revocation checks |

## Worker and portal (phase 1 onward)

| Tool | Version | Check | Notes |
|---|---|---|---|
| Node.js | 22 LTS or later | `node --version` | |
| Wrangler | 4.x, as a project dev dependency | `npx wrangler --version` | Install in `worker/` with `npm install`, not globally |
| Cloudflare account | Workers Free plan is enough | | Worker, D1 database, Access application |
| Brevo account | | | Transactional e-mail API key, stored as a Worker secret |

## Verification tools (phase 1 onward)

| Tool | Check | Used for |
|---|---|---|
| OpenSSL 3.x | `openssl version` | Inspecting certificates, CRLs and OCSP responses |
| Adobe Acrobat Reader | | Signing test PDFs at the phase 2 gate |

## Secrets (never in this repository)

| Secret | Where it lives |
|---|---|
| Root CA private key | Encrypted PKCS#8 file on offline USB media |
| Issuing CA private key | Administrator's machine (Windows CNG key store or encrypted file) |
| Admin command-signing key | Administrator's machine |
| Brevo API key, Cloudflare Access service token | Cloudflare Worker secrets / admin console local settings |
