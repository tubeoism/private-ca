// Browser-side key handling. The private key is generated here, never sent anywhere, and only
// leaves the browser inside a password-protected PKCS#12 file the user downloads.
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";

export const KEY_BITS = 3072;
const PKCS12_ITERATIONS = 100_000;
// pkijs generates the IV itself.
const AES256 = { name: "AES-CBC", length: 256 };
const RSA_ALG: RsaHashedKeyGenParams = { name: "RSASSA-PKCS1-v1_5", modulusLength: KEY_BITS, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };

let engineReady = false;
function engine(cryptoImpl: Crypto = globalThis.crypto) {
  if (!engineReady) {
    pkijs.setEngine("browser", new pkijs.CryptoEngine({ name: "browser", crypto: cryptoImpl }) as unknown as pkijs.ICryptoEngine);
    engineReady = true;
  }
}

export async function generateKeyPair(): Promise<CryptoKeyPair> {
  engine();
  // Extractable so it can be placed in the PKCS#12 later; it stays in this browser until then.
  return (await crypto.subtle.generateKey(RSA_ALG, true, ["sign", "verify"])) as CryptoKeyPair;
}

function pem(der: ArrayBuffer, label: string) {
  const b = new Uint8Array(der);
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return `-----BEGIN ${label}-----\n${btoa(s).replace(/(.{64})/g, "$1\n").replace(/\n$/, "")}\n-----END ${label}-----\n`;
}

export function pemToDer(text: string): ArrayBuffer {
  const b64 = text.replace(/-----(BEGIN|END)[^-]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

/** PKCS#10 request. The CA ignores the subject: names come from the registry. */
export async function createCsr(keys: CryptoKeyPair, commonName: string): Promise<string> {
  engine();
  const csr = new pkijs.CertificationRequest();
  csr.version = 0;
  csr.subject.typesAndValues.push(new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: commonName.slice(0, 64) || "subscriber" }) }));
  // PKCS#10 requires the attributes [0] SET even when empty; strict parsers (.NET) reject it otherwise.
  csr.attributes = [];
  await csr.subjectPublicKeyInfo.importKey(keys.publicKey);
  await csr.sign(keys.privateKey, "SHA-256");
  return pem(csr.toSchema(true).toBER(false), "CERTIFICATE REQUEST");
}

/** True when the certificate certifies this key pair's public key. */
export async function certificateMatchesKey(certPem: string, keys: CryptoKeyPair): Promise<boolean> {
  engine();
  const cert = pkijs.Certificate.fromBER(pemToDer(certPem));
  const a = new Uint8Array(cert.subjectPublicKeyInfo.toSchema().toBER(false));
  const b = new Uint8Array((await crypto.subtle.exportKey("spki", keys.publicKey)) as ArrayBuffer);
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function utf8(s: string): ArrayBuffer {
  return new TextEncoder().encode(s).buffer as ArrayBuffer;
}

/**
 * Builds a PKCS#12 (PBES2 AES-256-CBC, PBKDF2-HMAC-SHA256, SHA-256 MAC) that Windows 10 1709+
 * and Windows 11 import. Contains the key, the certificate and the CA chain.
 */
export async function createPkcs12(keys: CryptoKeyPair, certPem: string, chainPem: string[], password: string, friendlyName: string): Promise<Uint8Array> {
  engine();
  const pwd = utf8(password);
  const cert = pkijs.Certificate.fromBER(pemToDer(certPem));
  const chain = chainPem.map((c) => pkijs.Certificate.fromBER(pemToDer(c)));
  const localKeyId = await crypto.subtle.digest("SHA-1", cert.toSchema(true).toBER(false));
  const attrs = () => [
    new pkijs.Attribute({ type: "1.2.840.113549.1.9.21", values: [new asn1js.OctetString({ valueHex: localKeyId })] }),
    new pkijs.Attribute({ type: "1.2.840.113549.1.9.20", values: [new asn1js.BmpString({ value: friendlyName })] }),
  ];

  const pkcs8 = (await crypto.subtle.exportKey("pkcs8", keys.privateKey)) as ArrayBuffer;
  const keyBag = new pkijs.PKCS8ShroudedKeyBag({ parsedValue: pkijs.PrivateKeyInfo.fromBER(pkcs8) });
  await keyBag.makeInternalValues({
    password: pwd,
    contentEncryptionAlgorithm: AES256 as unknown as pkijs.ContentEncryptionAlgorithm,
    hmacHashAlgorithm: "SHA-256",
    iterationCount: PKCS12_ITERATIONS,
  });

  const keyContents = new pkijs.SafeContents({
    safeBags: [new pkijs.SafeBag({ bagId: "1.2.840.113549.1.12.10.1.2", bagValue: keyBag, bagAttributes: attrs() })],
  });
  const certContents = new pkijs.SafeContents({
    safeBags: [
      new pkijs.SafeBag({ bagId: "1.2.840.113549.1.12.10.1.3", bagValue: new pkijs.CertBag({ parsedValue: cert }), bagAttributes: attrs() }),
      ...chain.map((c) => new pkijs.SafeBag({ bagId: "1.2.840.113549.1.12.10.1.3", bagValue: new pkijs.CertBag({ parsedValue: c }) })),
    ],
  });

  const authSafe = new pkijs.AuthenticatedSafe({
    parsedValue: { safeContents: [{ privacyMode: 0, value: keyContents }, { privacyMode: 1, value: certContents }] },
  });
  await authSafe.makeInternalValues({
    safeContents: [
      {},
      { password: pwd, contentEncryptionAlgorithm: AES256 as unknown as pkijs.ContentEncryptionAlgorithm, hmacHashAlgorithm: "SHA-256", iterationCount: PKCS12_ITERATIONS },
    ],
  });

  const pfx = new pkijs.PFX({ parsedValue: { integrityMode: 0, authenticatedSafe: authSafe } });
  await pfx.makeInternalValues({ password: pwd, iterations: PKCS12_ITERATIONS, pbkdf2HashAlgorithm: "SHA-256", hmacHashAlgorithm: "SHA-256" });
  return new Uint8Array(pfx.toSchema().toBER(false));
}

/** Test hook: lets Node supply its WebCrypto. */
export function useCrypto(c: Crypto) {
  engineReady = false;
  engine(c);
}
