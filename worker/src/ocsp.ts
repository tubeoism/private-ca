import type { Env } from "./env";
import { loadResponderKey } from "./ocspAdmin";
import { b64decode, toHex, blob } from "./util";
import { asn1js, ensureEngine, integerHex, parseCertificate, pkijs } from "./x509";

const OID_BASIC = "1.3.6.1.5.5.7.48.1.1";
const OID_NONCE = "1.3.6.1.5.5.7.48.1.2";
const HASHES: Record<string, string> = { "1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.1": "SHA-256" };
const REASON_CODES: Record<string, number> = {
  unspecified: 0,
  keyCompromise: 1,
  caCompromise: 2,
  affiliationChanged: 3,
  superseded: 4,
  cessationOfOperation: 5,
};
const RESPONSE_VALIDITY_HOURS = 24;
const MAX_REQUESTS = 10;

function errorResponse(status: number): Response {
  const r = new pkijs.OCSPResponse();
  r.responseStatus.valueBlock.valueDec = status;
  return new Response(r.toSchema().toBER(false), { status: 200, headers: { "content-type": "application/ocsp-response", "cache-control": "no-store" } });
}

const bytesEqual = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

interface IssuerInfo {
  serial: string;
  cert: pkijs.Certificate;
  nameDer: Uint8Array;
  keyBits: Uint8Array;
}

/** RFC 6960 responder for the delegated OCSP key. Accepts GET (/ocsp/{base64}) and POST (/ocsp). */
export async function handleOcsp(req: Request, env: Env): Promise<Response> {
  ensureEngine();
  let der: Uint8Array;
  const url = new URL(req.url);
  try {
    if (req.method === "POST") {
      der = new Uint8Array(await req.arrayBuffer());
      if (der.byteLength > 4096) return errorResponse(1);
    } else if (req.method === "GET") {
      const enc = decodeURIComponent(url.pathname.replace(/^\/ocsp\/?/, ""));
      if (!enc || enc.length > 4096) return errorResponse(1);
      der = b64decode(enc);
    } else {
      return new Response("Method not allowed", { status: 405 });
    }
  } catch {
    return errorResponse(1);
  }

  let ocspReq: pkijs.OCSPRequest;
  try {
    ocspReq = pkijs.OCSPRequest.fromBER(der);
  } catch {
    return errorResponse(1); // malformedRequest
  }
  const list = ocspReq.tbsRequest.requestList;
  if (list.length === 0 || list.length > MAX_REQUESTS) return errorResponse(1);

  const keyRow = await env.DB.prepare("SELECT id, wrapped_pkcs8, iv, cert_der, issuer_serial FROM ocsp_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1").first<{
    id: string;
    wrapped_pkcs8: unknown;
    iv: unknown;
    cert_der: unknown;
    issuer_serial: string;
  }>();
  if (!keyRow) return errorResponse(3); // tryLater: no responder configured
  const responder = await parseCertificate(blob(keyRow.cert_der));
  if (responder.notAfter.getTime() < Date.now()) return errorResponse(3);

  const issuerRow = await env.DB.prepare("SELECT serial_hex, cert_der FROM ca_certs WHERE serial_hex = ?").bind(keyRow.issuer_serial).first<{ serial_hex: string; cert_der: unknown }>();
  if (!issuerRow) return errorResponse(2);
  const issuerCert = (await parseCertificate(blob(issuerRow.cert_der))).cert;
  const issuer: IssuerInfo = {
    serial: issuerRow.serial_hex,
    cert: issuerCert,
    nameDer: new Uint8Array(issuerCert.subject.toSchema().toBER(false)),
    keyBits: new Uint8Array(issuerCert.subjectPublicKeyInfo.subjectPublicKey.valueBlock.valueHexView),
  };

  const now = new Date();
  const next = new Date(now.getTime() + RESPONSE_VALIDITY_HOURS * 3600_000);
  const responses: pkijs.SingleResponse[] = [];
  for (const r of list) {
    const id = r.reqCert;
    const algName = HASHES[id.hashAlgorithm.algorithmId];
    if (!algName) return errorResponse(1);
    const nameHash = new Uint8Array(await crypto.subtle.digest(algName, issuer.nameDer));
    const keyHash = new Uint8Array(await crypto.subtle.digest(algName, issuer.keyBits));
    const authoritative =
      bytesEqual(nameHash, new Uint8Array(id.issuerNameHash.valueBlock.valueHexView)) && bytesEqual(keyHash, new Uint8Array(id.issuerKeyHash.valueBlock.valueHexView));
    if (!authoritative) return errorResponse(6); // unauthorized

    const serial = integerHex(id.serialNumber);
    const row = await env.DB.prepare("SELECT status, revoked_at, revocation_reason FROM certificates WHERE serial_hex = ? AND issuer_serial = ?")
      .bind(serial, issuer.serial)
      .first<{ status: string; revoked_at: string | null; revocation_reason: string | null }>();

    let certStatus: asn1js.BaseBlock;
    if (!row) {
      certStatus = new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 2 }, valueHex: new ArrayBuffer(0) }); // unknown
    } else if (row.status === "revoked" && row.revoked_at) {
      const inner: asn1js.BaseBlock[] = [new asn1js.GeneralizedTime({ valueDate: new Date(row.revoked_at) })];
      const code = REASON_CODES[row.revocation_reason ?? "unspecified"];
      if (code !== undefined)
        inner.push(new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: 0 }, value: [new asn1js.Enumerated({ value: code })] }));
      certStatus = new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: 1 }, value: inner });
    } else {
      certStatus = new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 0 }, valueHex: new ArrayBuffer(0) }); // good
    }
    responses.push(new pkijs.SingleResponse({ certID: id, certStatus, thisUpdate: now, nextUpdate: next }));
  }

  const basic = new pkijs.BasicOCSPResponse();
  const responderKeyHash = new Uint8Array(await crypto.subtle.digest("SHA-1", responder.cert.subjectPublicKeyInfo.subjectPublicKey.valueBlock.valueHexView));
  basic.tbsResponseData.responderID = new asn1js.OctetString({ valueHex: responderKeyHash });
  basic.tbsResponseData.producedAt = now;
  basic.tbsResponseData.responses = responses;
  const nonce = ocspReq.tbsRequest.requestExtensions?.find((e) => e.extnID === OID_NONCE);
  if (nonce) basic.tbsResponseData.responseExtensions = [new pkijs.Extension({ extnID: OID_NONCE, extnValue: new Uint8Array(nonce.extnValue.valueBlock.valueHexView).buffer })];
  basic.certs = [responder.cert];

  const key = await loadResponderKey(env, keyRow.id, blob(keyRow.wrapped_pkcs8), blob(keyRow.iv));
  await basic.sign(key, "SHA-256");

  const resp = new pkijs.OCSPResponse();
  resp.responseStatus.valueBlock.valueDec = 0;
  resp.responseBytes = new pkijs.ResponseBytes({
    responseType: OID_BASIC,
    response: new asn1js.OctetString({ valueHex: basic.toSchema().toBER(false) }),
  });
  const maxAge = nonce ? 0 : 3600;
  return new Response(resp.toSchema().toBER(false), {
    status: 200,
    headers: {
      "content-type": "application/ocsp-response",
      "cache-control": maxAge ? `public, max-age=${maxAge}` : "no-store",
      "x-ocsp-serials": responses.length.toString(),
      etag: `"${toHex(new Uint8Array(await crypto.subtle.digest("SHA-1", new Uint8Array(der)))).slice(0, 16)}"`,
    },
  });
}
