-- private-ca registry. D1 is the single source of truth for subscribers, requests,
-- issued certificates, published CA certificates and CRLs, and the audit trail.
-- No CA private key is ever stored here.

CREATE TABLE subscribers (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  full_name     TEXT NOT NULL,
  org           TEXT NOT NULL,
  org_unit      TEXT,
  tax_code      TEXT,
  status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  preloaded_at  TEXT NOT NULL,
  preloaded_by  TEXT NOT NULL,
  invited_at    TEXT,
  updated_at    TEXT NOT NULL
);

CREATE TABLE ca_certs (
  serial_hex    TEXT PRIMARY KEY,
  role          TEXT NOT NULL CHECK (role IN ('root', 'issuing', 'ocsp')),
  subject       TEXT NOT NULL,
  issuer_serial TEXT,
  not_before    TEXT NOT NULL,
  not_after     TEXT NOT NULL,
  cert_der      BLOB NOT NULL,
  spki_sha256   TEXT NOT NULL,
  status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired', 'revoked')),
  published_at  TEXT NOT NULL,
  revoked_at    TEXT
);

CREATE TABLE requests (
  id              TEXT PRIMARY KEY,
  subscriber_id   INTEGER NOT NULL REFERENCES subscribers(id),
  type            TEXT NOT NULL CHECK (type IN ('issue', 'reissue')),
  csr_pem         TEXT NOT NULL,
  spki_sha256     TEXT NOT NULL,
  reason          TEXT,
  replaces_serial TEXT,
  status          TEXT NOT NULL CHECK (status IN ('pending', 'rejected', 'fulfilled', 'cancelled')),
  created_at      TEXT NOT NULL,
  decided_at      TEXT,
  decided_by      TEXT,
  decision_note   TEXT
);
-- At most one open request per subscriber.
CREATE UNIQUE INDEX requests_one_pending ON requests(subscriber_id) WHERE status = 'pending';

CREATE TABLE certificates (
  serial_hex         TEXT PRIMARY KEY,
  subscriber_id      INTEGER NOT NULL REFERENCES subscribers(id),
  issuer_serial      TEXT NOT NULL REFERENCES ca_certs(serial_hex),
  profile            TEXT NOT NULL,
  not_before         TEXT NOT NULL,
  not_after          TEXT NOT NULL,
  cert_der           BLOB NOT NULL,
  spki_sha256        TEXT NOT NULL UNIQUE,
  status             TEXT NOT NULL CHECK (status IN ('valid', 'revoked', 'expired')),
  revoked_at         TEXT,
  revocation_reason  TEXT,
  request_id         TEXT REFERENCES requests(id),
  replaces_serial    TEXT,
  admin_generated    INTEGER NOT NULL DEFAULT 0,
  pkcs12_der         BLOB,
  downloaded_at      TEXT,
  issued_at          TEXT NOT NULL,
  expiry_reminded_at TEXT
);
CREATE INDEX certificates_by_subscriber ON certificates(subscriber_id);
CREATE INDEX certificates_by_issuer_status ON certificates(issuer_serial, status);

CREATE TABLE crl_publications (
  issuer_serial TEXT NOT NULL REFERENCES ca_certs(serial_hex),
  crl_number    INTEGER NOT NULL,
  this_update   TEXT NOT NULL,
  next_update   TEXT NOT NULL,
  der           BLOB NOT NULL,
  uploaded_by   TEXT NOT NULL,
  uploaded_at   TEXT NOT NULL,
  alerted_at    TEXT,
  PRIMARY KEY (issuer_serial, crl_number)
);

CREATE TABLE otp_challenges (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  email_hash  TEXT NOT NULL,
  code_hash   TEXT NOT NULL,
  purpose     TEXT NOT NULL CHECK (purpose IN ('login', 'step_up')),
  expires_at  TEXT NOT NULL,
  attempts    INTEGER NOT NULL DEFAULT 0,
  consumed_at TEXT,
  created_at  TEXT NOT NULL
);
CREATE INDEX otp_lookup ON otp_challenges(email_hash, purpose, created_at);

CREATE TABLE sessions (
  id_hash       TEXT PRIMARY KEY,
  subscriber_id INTEGER NOT NULL REFERENCES subscribers(id),
  created_at    TEXT NOT NULL,
  expires_at    TEXT NOT NULL,
  step_up_until TEXT
);

CREATE TABLE admin_keys (
  key_id          TEXT PRIMARY KEY,
  public_key_spki BLOB NOT NULL,
  label           TEXT NOT NULL,
  active          INTEGER NOT NULL DEFAULT 1,
  created_at      TEXT NOT NULL,
  created_by      TEXT NOT NULL
);

CREATE TABLE admin_nonces (
  nonce      TEXT PRIMARY KEY,
  key_id     TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

-- Delegated OCSP responder keys, generated inside the Worker and stored wrapped
-- (AES-GCM) with the OCSP_WRAP_KEY secret. They can sign status responses only.
CREATE TABLE ocsp_keys (
  id            TEXT PRIMARY KEY,
  wrapped_pkcs8 BLOB NOT NULL,
  iv            BLOB NOT NULL,
  spki_sha256   TEXT NOT NULL,
  cert_der      BLOB,
  issuer_serial TEXT,
  status        TEXT NOT NULL CHECK (status IN ('pending', 'active', 'retired')),
  created_at    TEXT NOT NULL,
  not_after     TEXT,
  alerted_at    TEXT
);

CREATE TABLE rate_limits (
  key          TEXT PRIMARY KEY,
  window_start TEXT NOT NULL,
  count        INTEGER NOT NULL
);

-- Append-only, hash-chained audit trail. prev_hash is UNIQUE so two writers can
-- never extend the chain from the same entry; the loser retries.
CREATE TABLE audit_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          TEXT NOT NULL,
  actor_type  TEXT NOT NULL CHECK (actor_type IN ('admin', 'subscriber', 'system')),
  actor_id    TEXT NOT NULL,
  action      TEXT NOT NULL,
  entity      TEXT NOT NULL,
  entity_id   TEXT,
  detail_json TEXT,
  prev_hash   TEXT NOT NULL UNIQUE,
  hash        TEXT NOT NULL UNIQUE
);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

-- Used only when DEV_MODE=1 and no Brevo key is set: outgoing mail is kept here
-- so local development and tests can read one-time codes.
CREATE TABLE dev_outbox (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  to_email   TEXT NOT NULL,
  subject    TEXT NOT NULL,
  text       TEXT NOT NULL,
  created_at TEXT NOT NULL
);
