# Certificate profiles

Each JSON file describes one kind of certificate. The admin console loads these files and refuses
to issue anything that does not match a profile. Changing a profile is a policy change (see
`docs/certificate-policy.md`, section 1.5) and raises its `version`.

| File | Certificate | Status |
|---|---|---|
| `root-ca.json` | Self-signed Root CA | Ready for phase 1 |
| `issuing-ca.json` | Issuing CA under the Root | Ready for phase 1 |
| `user-document-signing.json` | Subscriber document and e-mail signing | Ready for phase 1 |
| `ocsp-responder.json` | Delegated OCSP responder | Ready |

## Placeholders

Values in braces are filled in at signing time. Any unresolved placeholder blocks issuance.

| Placeholder | Source |
|---|---|
| `{BASE_URL}` | Deployment configuration, plain HTTP, no trailing slash |
| `{BASE_HOST}` | Host part of `{BASE_URL}` |
| `{ORG_NAME}`, `config:ORG_NAME` | Deployment configuration |
| `config:COUNTRY` | Deployment configuration (ISO 3166 alpha-2) |
| `{ISSUER_SERIAL_HEX}` | Serial number of the signing CA, lower-case hex without separators |
| `subscriber.*` | Subscriber registry record, never the CSR |

## Field reference

| Field | Meaning |
|---|---|
| `key` | Algorithm and size; `generatedBy` says where the key pair is created |
| `validity` | Lifetime; `capAtIssuerNotAfter` shortens to the issuer's end date, `refuseIfIssuerRemainingShorter` refuses instead |
| `serial.randomBytes` | Length of the random serial; the top bit is cleared so the number stays positive |
| `csrChecks` | Checks applied to an incoming PKCS#10 request |
| `subject.attributes` | Distinguished name, in order, with OID, whether required, and where the value comes from |
| `extensions` | X.509 v3 extensions; `null` means the extension is omitted |
| `crl` | CRL schedule for a CA profile |
| `pkcs12` | How the subscriber's PKCS#12 file is protected |

## Design notes

- Subscriber certificates are for signing only (`digitalSignature`, `nonRepudiation`). Encryption,
  if ever needed, gets a separate profile and key.
- `clientAuth` is deliberately not included; the agreed purpose is document and e-mail signing.
- The Microsoft Document Signing OID is `1.3.6.1.4.1.311.10.3.12`.
- E-mail addresses go only in the Subject Alternative Name, not in the subject DN.
- Subscriber certificates carry the OCSP URL from the first production certificate, because the
  URL cannot be added to a certificate later. Renew the OCSP responder before approving the first
  request (see `docs/runbook.md`). If the responder is ever unavailable, clients fall back to the CRL.
- Neither CA certificate carries an Extended Key Usage, to avoid chain-building problems on Windows.
