# Certificate Policy and Certification Practice Statement (short form)

| Item | Value |
|---|---|
| Document | private-ca CP/CPS, short form |
| Version | 0.2 (draft) |
| Policy OID | `2.25.102381839789256677817083431752719801419.1` |
| Structure | Condensed from RFC 3647; sections keep its numbering |
| Status | Draft until approved by the Policy Owner |

Deployment-specific values are written as placeholders and set in configuration, never in code:

| Placeholder | Meaning | Example |
|---|---|---|
| `{BASE_URL}` | Public base URL of the Worker, plain HTTP for CRL/AIA | `http://pki.example.com` |
| `{BASE_HOST}` | Host name part of `{BASE_URL}`, used for HTTPS links | `pki.example.com` |
| `{ORG_NAME}` | Legal name of the organisation | `Example Company Ltd` |
| `{COUNTRY}` | ISO 3166 country code | `VN` |

The admin console must refuse to sign any certificate while `{BASE_URL}` is unset, because the
URLs embedded in an issued certificate can never be changed afterwards.

---

## 1. Introduction

### 1.1 Overview

private-ca is a two-tier internal public key infrastructure:

```
Root CA (offline, RSA 4096, 20 years)
└── Issuing CA (admin machine, RSA 3072, 10 years)
    ├── User document-signing certificates (RSA 3072, 3 years)
    └── OCSP responder certificate (ECDSA P-256, 90 days)
```

### 1.2 Document name and identification

This document is identified by the policy OID above. The OID sits under a UUID-based arc
(ITU-T X.667), which needs no registration. Sub-arcs are reserved as follows:

| OID suffix | Use |
|---|---|
| `.1` | This policy (all certificates issued under it carry this OID) |
| `.2` | Reserved for a future S/MIME encryption policy |
| `.3` | Reserved for a future code-signing policy |

### 1.3 Participants

| Role | Who | Responsibility |
|---|---|---|
| Policy Owner | Designated by the organisation | Approves this document and its changes |
| CA Administrator | Named person(s) operating the admin console | Key ceremonies, user import, approval of issue/re-issue requests, CRL signing |
| Witness | A second person, for Root key ceremonies | Observes and signs the ceremony record |
| Subscriber | A pre-registered member of the organisation | Generates and protects their own key; requests re-issue or revocation |
| Relying party | Anyone verifying a signature | Checks the chain and revocation status before relying on a signature |

### 1.4 Certificate usage

Permitted:

- signing documents (PDF, Office) and e-mail messages within the organisation;
- evidencing internal approvals and acknowledgements.

Not permitted:

- TLS server certificates, code signing, or encryption of data at rest (not issued under this policy);
- any use presented as a digital signature from a licensed public certification service.
  Certificates under this policy are an internal control. Before relying on them with external
  parties, the organisation must confirm their standing under applicable electronic-transaction law.

### 1.5 Policy administration

Changes are made by pull request to this repository and take effect when merged with the
Policy Owner's approval. The version table at the top is updated with every change.

## 2. Publication and repository responsibilities

| Item | Location | Protocol |
|---|---|---|
| CA certificates | `{BASE_URL}/ca/{issuer-serial-hex}.crt` (DER) | HTTP |
| CRLs | `{BASE_URL}/crl/{issuer-serial-hex}.crl` (DER, `application/pkix-crl`) | HTTP |
| OCSP | `{BASE_URL}/ocsp` (RFC 6960, GET and POST) | HTTP |
| This document | `{BASE_URL}/cps` | HTTPS |

CRL and AIA paths are served over plain HTTP because revocation checkers do not follow HTTPS
reliably; the content is signed, so transport security is not required.

## 3. Identification and authentication

### 3.1 Naming

Subject distinguished names use the attributes defined in `profiles/user-document-signing.json`.
The common name is the subscriber's full name as held in the organisation's records. E-mail
addresses appear only in the Subject Alternative Name.

### 3.2 Initial identity validation

Only people the CA Administrator imports from the organisation's own staff list can obtain a
certificate. The import is the identity check; the portal never accepts self-registration.

### 3.3 Authentication for re-key (re-issue)

The subscriber signs in with a one-time code sent to the registered e-mail address. Every re-issue
request then requires CA Administrator approval.

### 3.4 Authentication for revocation

The subscriber signs in with a one-time code and confirms with a second one-time code (step-up).
No approval is needed: revocation takes effect in the registry at once. The CA Administrator can
revoke any certificate directly from the admin console.

## 4. Certificate life-cycle operational requirements

| Stage | Rule |
|---|---|
| Application | Subscriber generates an RSA 3072 key pair in the browser and submits a PKCS#10 CSR. The private key never leaves the subscriber's device |
| Processing | The CA Administrator reviews pending requests. The person approving cannot be the person who requested |
| Issuance | The admin console signs with the Issuing CA key using the profile; it rejects a CSR whose public key was already certified (SPKI hash check) or whose signature does not verify |
| Delivery | The certificate is uploaded to the registry; the subscriber is notified by e-mail and downloads it from the portal, where the browser assembles the PKCS#12 file. Certificates, keys and passwords are never sent by e-mail |
| Fallback issuance | For a subscriber who cannot use the browser flow, the admin console may generate the key and an AES-256 encrypted PKCS#12; the password is shown once in the portal, never e-mailed. This is logged as admin-generated |
| Renewal (same key) | Not offered. Every new certificate needs a new key |
| Re-key (re-issue) | On subscriber request with approval. The old certificate is revoked as *superseded* when the new one is downloaded, or at once as *keyCompromise* if the reason is a lost or compromised device |
| Revocation reasons | unspecified, keyCompromise, affiliationChanged, superseded, cessationOfOperation. certificateHold is not used |
| Revocation on departure | The CA Administrator revokes (*affiliationChanged*) and disables the subscriber on the leaving date |
| CRL issuance, Issuing CA | `nextUpdate` = 7 days; re-signed daily while the admin console runs and after every revocation sync. The Worker alerts the CA Administrator when less than 48 hours remain |
| CRL issuance, Root CA | `nextUpdate` = 12 months; re-signed at least yearly and immediately if the Issuing CA is revoked |
| CRL content | CRL Number (strictly increasing), Authority Key Identifier, reason code per entry. The Worker rejects an upload whose CRL Number is not higher than the current one |
| OCSP | Delegated responder certificate issued by the Issuing CA, key generated and held (wrapped) by the Worker; responses valid 24 hours; reflects a revocation as soon as it is recorded |
| Key escrow | None. The CA does not hold copies of subscriber private keys |

## 5. Facility, management and operational controls

| Control | Requirement |
|---|---|
| Segregation of duties | Requester and approver are different people for every issue and re-issue |
| Admin API access | Cloudflare Access service token plus a signature on every admin command by a registered admin key; signatures are stored in the audit log |
| Audit log | Append-only (update and delete blocked by database triggers), hash-chained, exported by the admin console at least monthly |
| Events logged | Imports, requests, approvals, rejections, issuance, revocation, CRL publication, admin key changes, sign-ins and failed one-time codes |
| Log review | CA Administrator reviews the log monthly; Policy Owner reviews a sample quarterly |
| Root key ceremony | Scripted, performed offline with a witness; the record (date, participants, key fingerprints, certificate hashes) is kept outside this repository |
| Backup | Root key: encrypted file on USB media plus one backup copy stored separately. Issuing key: encrypted backup on separate media |
| Compromise of the Issuing CA | Revoke the Issuing CA on a new Root CRL, create a new Issuing CA, re-issue all subscriber certificates |
| Compromise of the Root CA | Retire the hierarchy, notify relying parties, build a new hierarchy |
| CA termination | Publish final CRLs with `nextUpdate` set beyond the last certificate expiry and keep them available until then |

## 6. Technical security controls

| Item | Root CA | Issuing CA | Subscriber | OCSP responder |
|---|---|---|---|---|
| Algorithm | RSA 4096 | RSA 3072 | RSA 3072 | ECDSA P-256 |
| Signature hash | SHA-256 | SHA-256 | SHA-256 | SHA-256 |
| Validity | 20 years | 10 years | 3 years | 90 days at most |
| Generated where | Admin console, offline | Admin console | Subscriber's browser (WebCrypto) | Admin console |
| Stored where | Encrypted PKCS#8 (AES-256, PBKDF2) on USB, offline | Admin machine, encrypted PKCS#8 file (hardware token optional later) | Subscriber's device, PKCS#12 with AES-256 | D1, AES-GCM wrapped with a Worker secret |
| Passphrase | At least 20 characters, kept in a password manager | Same | Chosen by subscriber | n/a |

Validity rules:

- A certificate's `notAfter` must not be later than its issuer's `notAfter`. The admin console
  refuses to issue a subscriber certificate when the Issuing CA has less than 3 years left, which
  forces the Issuing CA to be replaced no later than its seventh year.
- `notBefore` is back-dated 5 minutes to absorb clock skew.
- Serial numbers are 16 random bytes (positive, at least 64 bits of entropy), unique per issuer.

## 7. Certificate, CRL and OCSP profiles

The authoritative profiles are the JSON files in `profiles/`. The admin console loads them and
must not issue a certificate that does not match a profile.

## 8. Compliance audit

The Policy Owner, or an internal auditor independent of the CA Administrator, reviews operation
against this document at least once a year: key custody, ceremony records, segregation of duties
in approvals, timeliness of revocation and CRL publication, and the integrity of the audit log.

## 9. Other matters

| Topic | Position |
|---|---|
| Fees | None |
| Personal data | Only name, organisation, unit, organisation tax code and work e-mail are collected, from the organisation's own records |
| Liability | Certificates are provided for internal use without warranty |
| Amendments | By pull request; material changes (algorithms, validity, approval rules) require Policy Owner approval |
