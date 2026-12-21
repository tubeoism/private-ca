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

Phase 0: policy, certificate profiles and repository scaffold. No application code yet.

| Phase | Scope |
|---|---|
| 0 | Certificate policy, certificate profiles, repository setup |
| 1 | Worker + D1 + admin API, CRL/AIA publishing; admin console MVP (key ceremony, user import, CSR signing, revocation, CRL signing) |
| 2 | Self-service portal: e-mail OTP login, in-browser key generation and CSR, PKCS#12 assembly, re-issue and revoke |
| 3 | Delegated OCSP responder, expiry and CRL alerts, hash-chained audit log, automated tests |
| 4 | Optional: hardware key storage, Group Policy root distribution, S/MIME encryption profile |

## Repository layout

| Path | Content |
|---|---|
| `docs/certificate-policy.md` | Certificate policy and practice statement (short form) |
| `profiles/` | Certificate profiles used by the admin console |
| `prerequisites.md` | Tools needed to build and run each part |

## Security rules for this repository

- No private keys, PKCS#12 files, passwords, API tokens or real user data are ever committed.
  `.gitignore` blocks the common file types; secrets live in Cloudflare secrets and on the
  administrator's machine.
- Deployment-specific values (domain, organisation name) are configuration, not code.

## License

MIT. See [LICENSE](LICENSE).
