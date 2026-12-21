# Admin API

Base path `/api/admin/`. Every call needs:

1. A Cloudflare Access service token (`CF-Access-Client-Id`, `CF-Access-Client-Secret`); Access
   adds a signed JWT that the Worker verifies (issuer, audience, expiry).
2. A signature with a registered admin key (ECDSA P-256):

| Header | Value |
|---|---|
| `X-PCA-Key-Id` | first 16 hex characters of SHA-256(SPKI) |
| `X-PCA-Timestamp` | Unix seconds; accepted within ±300 s |
| `X-PCA-Nonce` | 32 hex characters, single use |
| `X-PCA-Signature` | base64url IEEE P1363 signature over the canonical string |

Canonical string (lines joined with `\n`):

```
PCA-ADMIN-V1
<METHOD>
<path and query>
<timestamp>
<nonce>
<hex SHA-256 of the request body>
```

The signature is stored in the audit log with each change.

| Method | Path | Purpose |
|---|---|---|
| POST | `bootstrap` | Register the first admin key (Access only, refused once a key exists) |
| POST | `admin-keys`, `admin-keys/{id}/deactivate` | Add or retire admin keys (the last active key cannot be retired) |
| GET | `status` | CA certificates, latest CRLs, pending requests, OCSP expiry |
| GET / POST | `subscribers`, `subscribers/import`, `subscribers/{id}/status` | Registry |
| GET / POST | `requests?status=`, `requests/{id}/reject` | Queue |
| GET / POST | `certificates?status=`, `certificates`, `certificates/{serial}/revoke` | Issued certificates; uploads must chain to the active Issuing CA and certify the requested key |
| GET | `revocations?issuer_serial=` | Entries and last CRL Number for signing the next CRL |
| POST | `ca-certs`, `ca-certs/{serial}/revoke` | Publish Root/Issuing; revoke an Issuing CA |
| POST | `crls` | Upload a signed CRL; signature, issuer and increasing CRL Number are checked |
| POST | `ocsp/csr`, `ocsp/cert` | Worker generates the responder key; the console signs and activates it |
| GET | `audit?after_id=&limit=` | Audit export with hash-chain verification |
