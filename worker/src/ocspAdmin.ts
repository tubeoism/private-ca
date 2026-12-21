import type { Env } from "./env";
import { b64decode, derToPem, HttpError, nowIso, sha256Hex, blob } from "./util";
import { asn1js, ensureEngine, isIssuedBy, parseCertificate, parseCertificatePem, pkijs } from "./x509";

async function wrapKey(env: Env): Promise<CryptoKey> {
  if (!env.OCSP_WRAP_KEY) throw new HttpError(503, "OCSP_WRAP_KEY is not configured.");
  const raw = b64decode(env.OCSP_WRAP_KEY);
  if (raw.byteLength !== 32) throw new HttpError(503, "OCSP_WRAP_KEY must be 32 random bytes, base64-encoded.");
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/**
 * Generates a fresh ECDSA P-256 responder key inside the Worker, stores it wrapped with
 * OCSP_WRAP_KEY, and returns a CSR for the admin console to sign under the ocsp-responder profile.
 */
export async function createOcspCsr(env: Env): Promise<{ id: string; csrPem: string }> {
  ensureEngine();
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", kp.privateKey)) as ArrayBuffer);
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapped = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await wrapKey(env), pkcs8);

  const csr = new pkijs.CertificationRequest();
  csr.version = 0;
  csr.subject.typesAndValues.push(new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: "OCSP responder key" }) }));
  // PKCS#10 requires the attributes [0] SET even when empty; strict parsers (.NET) reject it otherwise.
  csr.attributes = [];
  await csr.subjectPublicKeyInfo.importKey(kp.publicKey);
  await csr.sign(kp.privateKey, "SHA-256");
  const der = csr.toSchema(true).toBER(false);

  const id = crypto.randomUUID();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM ocsp_keys WHERE status = 'pending'"),
    env.DB.prepare("INSERT INTO ocsp_keys (id, wrapped_pkcs8, iv, spki_sha256, status, created_at) VALUES (?,?,?,?, 'pending', ?)").bind(
      id,
      new Uint8Array(wrapped),
      iv,
      await sha256Hex(spki),
      nowIso(),
    ),
  ]);
  return { id, csrPem: derToPem(der, "CERTIFICATE REQUEST") };
}

export async function activateOcspCert(env: Env, certPem: string): Promise<{ id: string; notAfter: string }> {
  const cert = await parseCertificatePem(certPem);
  if (!cert.ekus.includes("1.3.6.1.5.5.7.3.9")) throw new HttpError(400, "The certificate lacks the OCSPSigning extended key usage.");
  const key = await env.DB.prepare("SELECT id FROM ocsp_keys WHERE status = 'pending' AND spki_sha256 = ?").bind(cert.spkiSha256).first<{ id: string }>();
  if (!key) throw new HttpError(409, "No pending OCSP key matches this certificate. Generate a new CSR first.");

  const issuers = await env.DB.prepare("SELECT serial_hex, cert_der FROM ca_certs WHERE role = 'issuing' AND status = 'active'").all<{ serial_hex: string; cert_der: unknown }>();
  let issuerSerial: string | null = null;
  for (const i of issuers.results) if (await isIssuedBy(cert, await parseCertificate(blob(i.cert_der)))) issuerSerial = i.serial_hex;
  if (!issuerSerial) throw new HttpError(400, "The responder certificate is not signed by an active Issuing CA.");

  await env.DB.batch([
    env.DB.prepare("UPDATE ocsp_keys SET status = 'retired' WHERE status = 'active' AND issuer_serial = ?").bind(issuerSerial),
    env.DB.prepare("UPDATE ocsp_keys SET status = 'active', cert_der = ?, issuer_serial = ?, not_after = ? WHERE id = ?").bind(
      cert.der,
      issuerSerial,
      cert.notAfter.toISOString(),
      key.id,
    ),
  ]);
  return { id: key.id, notAfter: cert.notAfter.toISOString() };
}

const keyCache = new Map<string, CryptoKey>();

export async function loadResponderKey(env: Env, id: string, wrapped: Uint8Array<ArrayBuffer>, iv: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const cached = keyCache.get(id);
  if (cached) return cached;
  const pkcs8 = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await wrapKey(env), wrapped);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  keyCache.set(id, key);
  return key;
}
