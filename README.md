# private-ca

A small, self-hosted certificate authority for issuing and managing document-signing
certificates for the members of one organisation (designed for fewer than 100 users).

## Goal

Give an organisation a controlled, auditable way to:

- issue each pre-registered user a personal certificate for signing documents (PDF, Office) and e-mail;
- let users request a re-issue or revoke their own certificate through a self-service web portal;
- publish revocation status (CRL, later OCSP) that Windows and Adobe Acrobat can check;
- keep every CA private key off the cloud, on the administrator's machine.

## How it is put together

| Part | Technology | Holds | Does |
|---|---|---|---|
| Admin console | Windows desktop app, .NET 10 LTS | Root CA key (offline), Issuing CA key | Loads the user list, approves requests, signs certificates and CRLs, uploads them |
| Registry and portal | Cloudflare Worker + D1 | Users, requests, issued certificates, CRLs, audit log. No CA keys | Self-service portal, admin API, CRL / CA certificate distribution, OCSP (later) |
| Notifications | Brevo transactional e-mail | Nothing secret | One-time login codes and status notices only. Certificates and keys are never e-mailed |

Users generate their own key pair in the browser and submit a certificate signing request (CSR).
Nobody else ever sees a user's private key.

## Status

Phases 0 to 3 are implemented and tested; nothing is deployed from this repository automatically.

| Phase | Scope | State |
|---|---|---|
| 0 | Certificate policy, certificate profiles, repository setup | Done |
| 1 | Worker + D1 + signed admin API, CRL/AIA publishing; admin console (key ceremony, user import, CSR signing, revocation, CRL signing) | Done |
| 2 | Self-service portal: e-mail OTP sign-in, in-browser key generation and CSR, PKCS#12 assembly, re-issue and revoke | Done |
| 3 | Delegated OCSP responder, CRL/OCSP/expiry alerts, hash-chained audit log, automated tests | Done |
| 4 | Optional: hardware key storage, Group Policy root distribution, S/MIME encryption profile | Not started |

## Repository layout

| Path | Content |
|---|---|
| `docs/certificate-policy.md` | Certificate policy and practice statement (short form) |
| `docs/deployment.md` | Step-by-step deployment to Cloudflare and Brevo |
| `docs/runbook.md` | Key ceremony, routine operations, incident procedures |
| `docs/admin-api.md` | Admin API and its request-signing scheme |
| `profiles/` | Certificate profiles (the single source of truth for certificate contents) |
| `src/PrivateCa.Core/` | Issuance, CRL, key files, CSV import, admin API client, operations (cross-platform) |
| `src/PrivateCa.Admin/` | Windows admin console (WPF, .NET 10) |
| `worker/` | Cloudflare Worker, D1 migrations, self-service portal |
| `tests/` | .NET unit tests and the end-to-end test |
| `prerequisites.md` | Tools needed to build and run each part |

## Testing

| Suite | Command | Covers |
|---|---|---|
| .NET unit | `dotnet test tests/PrivateCa.Core.Tests` | Profiles, chain building, CRLs, key files, CSV, signing vector; OpenSSL cross-checks |
| Worker | `cd worker && npm test` | Admin auth, replay protection, registry rules, portal flows, audit chain, portal crypto |
| End to end | `cd worker && npm run e2e` | Ceremony → publish → import → request → approve → CRL → OCSP → revoke → fallback PKCS#12 → audit export |

## Security rules for this repository

- No private keys, PKCS#12 files, passwords, API tokens or real user data are ever committed.
  `.gitignore` blocks the common file types; secrets live in Cloudflare secrets and on the
  administrator's machine.
- Deployment-specific values (domain, organisation name) are configuration, not code.

## License

MIT. See [LICENSE](LICENSE).
