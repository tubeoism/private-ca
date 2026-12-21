import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { HttpError, pemToDer, sha256Hex, toHex } from "./util";

let engineSet = false;
function ensureEngine() {
  if (engineSet) return;
  pkijs.setEngine("workers", new pkijs.CryptoEngine({ name: "workers", crypto }) as unknown as pkijs.ICryptoEngine);
  engineSet = true;
}

const NAME_LABELS: Record<string, string> = {
  "2.5.4.6": "C",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.3": "CN",
  "2.5.4.97": "organizationIdentifier",
};

export function nameToString(name: pkijs.RelativeDistinguishedNames): string {
  return name.typesAndValues
    .map((tv) => `${NAME_LABELS[tv.type] ?? tv.type}=${String((tv.value as { valueBlock: { value: unknown } }).valueBlock.value)}`)
    .join(", ");
}

function tryParse<T>(parse: () => T, what: string): T {
  try {
    return parse();
  } catch {
    throw new HttpError(400, `Malformed ${what}.`);
  }
}

/** Hex of an INTEGER's content octets without redundant leading zero bytes. */
export function integerHex(i: asn1js.Integer): string {
  let b = new Uint8Array(i.valueBlock.valueHexView);
  while (b.length > 1 && b[0] === 0) b = b.subarray(1);
  return toHex(b);
}

export interface ParsedCert {
  der: Uint8Array;
  cert: pkijs.Certificate;
  serialHex: string;
  subject: string;
  issuer: string;
  notBefore: Date;
  notAfter: Date;
  spkiSha256: string;
  isCa: boolean;
  ekus: string[];
}

export async function parseCertificate(der: Uint8Array): Promise<ParsedCert> {
  ensureEngine();
  const cert = tryParse(() => pkijs.Certificate.fromBER(der), "certificate");
  const spki = cert.subjectPublicKeyInfo.toSchema().toBER(false);
  const bc = cert.extensions?.find((e: pkijs.Extension) => e.extnID === "2.5.29.19")?.parsedValue as pkijs.BasicConstraints | undefined;
  const eku = cert.extensions?.find((e: pkijs.Extension) => e.extnID === "2.5.29.37")?.parsedValue as pkijs.ExtKeyUsage | undefined;
  return {
    der,
    cert,
    serialHex: integerHex(cert.serialNumber),
    subject: nameToString(cert.subject),
    issuer: nameToString(cert.issuer),
    notBefore: cert.notBefore.value,
    notAfter: cert.notAfter.value,
    spkiSha256: await sha256Hex(new Uint8Array(spki)),
    isCa: Boolean(bc?.cA),
    ekus: eku?.keyPurposes ?? [],
  };
}

export const parseCertificatePem = (pem: string) => parseCertificate(pemToDer(pem, "CERTIFICATE"));

/** True when `child` is signed by `issuer` and names it as issuer. */
export async function isIssuedBy(child: ParsedCert, issuer: ParsedCert): Promise<boolean> {
  ensureEngine();
  if (!child.cert.issuer.isEqual(issuer.cert.subject)) return false;
  try {
    return await child.cert.verify(issuer.cert);
  } catch {
    return false;
  }
}

export interface ParsedCsr {
  spkiSha256: string;
  modulusBits: number;
  publicExponent: number;
}

/** Verifies a PKCS#10 self-signature and returns the key facts the registry needs. */
export async function inspectCsrPem(pem: string): Promise<ParsedCsr> {
  ensureEngine();
  const der = pemToDer(pem, "CERTIFICATE REQUEST");
  const csr = tryParse(() => pkijs.CertificationRequest.fromBER(der), "certificate request");
  let ok = false;
  try {
    ok = await csr.verify();
  } catch {
    ok = false;
  }
  if (!ok) throw new HttpError(400, "The certificate request signature does not verify.");
  const spki = new Uint8Array(csr.subjectPublicKeyInfo.toSchema().toBER(false));
  if (csr.subjectPublicKeyInfo.algorithm.algorithmId !== "1.2.840.113549.1.1.1") throw new HttpError(400, "The request must carry an RSA key.");
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("spki", spki, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
  } catch {
    throw new HttpError(400, "The request public key could not be read.");
  }
  const alg = key.algorithm as unknown as { modulusLength: number; publicExponent: Uint8Array };
  const e = Array.from(alg.publicExponent).reduce((acc: number, b: number) => acc * 256 + b, 0);
  return { spkiSha256: await sha256Hex(spki), modulusBits: alg.modulusLength, publicExponent: e };
}

export interface ParsedCrl {
  crl: pkijs.CertificateRevocationList;
  crlNumber: bigint;
  thisUpdate: Date;
  nextUpdate: Date;
}

export async function parseCrl(der: Uint8Array, issuer: ParsedCert): Promise<ParsedCrl> {
  ensureEngine();
  const crl = tryParse(() => pkijs.CertificateRevocationList.fromBER(der), "CRL");
  if (!crl.issuer.isEqual(issuer.cert.subject)) throw new HttpError(400, "The CRL issuer does not match the CA.");
  let ok = false;
  try {
    ok = await crl.verify({ issuerCertificate: issuer.cert });
  } catch {
    ok = false;
  }
  if (!ok) throw new HttpError(400, "The CRL signature does not verify against the CA certificate.");
  const numExt = crl.crlExtensions?.extensions.find((e: pkijs.Extension) => e.extnID === "2.5.29.20");
  if (!numExt) throw new HttpError(400, "The CRL has no CRL Number.");
  const num = numExt.parsedValue as asn1js.Integer;
  if (!crl.nextUpdate) throw new HttpError(400, "The CRL has no nextUpdate.");
  return {
    crl,
    crlNumber: BigInt("0x" + integerHex(num)),
    thisUpdate: crl.thisUpdate.value,
    nextUpdate: crl.nextUpdate.value,
  };
}

export { asn1js, pkijs, ensureEngine };
