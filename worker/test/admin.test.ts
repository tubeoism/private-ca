import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { canonical } from "../src/adminAuth";
import type { Env } from "../src/env";
import { Admin, expectOk, fixtures, ORIGIN, Portal, seed, tenv } from "./helpers";

describe("admin command signatures", () => {
  it("matches the canonical vector shared with the .NET client", async () => {
    const c = await canonical("post", "/api/admin/crls?x=1", "1766300000", "00112233445566778899aabbccddeeff", new TextEncoder().encode('{"a":1}'));
    expect(c).toBe(
      "PCA-ADMIN-V1\nPOST\n/api/admin/crls?x=1\n1766300000\n00112233445566778899aabbccddeeff\n015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862",
    );
  });

  it("bootstraps once, then requires signed commands", async () => {
    const admin = await Admin.create();
    expectOk(await admin.bootstrap(), 201);
    expect((await admin.bootstrap()).status).toBe(409);

    const unsigned = await SELF.fetch(`${ORIGIN}/api/admin/status`);
    expect(unsigned.status).toBe(401);

    const ok = await admin.call("GET", "/api/admin/status");
    expect(ok.status).toBe(200);
  });

  it("rejects replayed nonces, stale timestamps, tampered bodies and unknown keys", async () => {
    const admin = await Admin.create();
    expectOk(await admin.bootstrap(), 201);
    const h = await admin.headers("GET", "/api/admin/status", "");
    expect((await SELF.fetch(`${ORIGIN}/api/admin/status`, { headers: h })).status).toBe(200);
    expect((await SELF.fetch(`${ORIGIN}/api/admin/status`, { headers: h })).status).toBe(401);

    const stale = await admin.headers("GET", "/api/admin/status", "", { ts: String(Math.floor(Date.now() / 1000) - 3600) });
    expect((await SELF.fetch(`${ORIGIN}/api/admin/status`, { headers: stale })).status).toBe(401);

    const body = JSON.stringify({ status: "disabled" });
    const signed = await admin.headers("POST", "/api/admin/subscribers/1/status", body);
    const tampered = await SELF.fetch(`${ORIGIN}/api/admin/subscribers/1/status`, { method: "POST", headers: signed, body: JSON.stringify({ status: "active" }) });
    expect(tampered.status).toBe(401);

    const stranger = await Admin.create();
    expect((await stranger.call("GET", "/api/admin/status")).status).toBe(401);
  });

  it("requires a valid Cloudflare Access token when Access is configured", async () => {
    const configured = { ...env, DEV_MODE: "0", ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com", ACCESS_AUD: "aud" } as unknown as Env;
    const r = await worker.fetch(new Request("https://pki.example.com/api/admin/status"), configured);
    expect(r.status).toBe(401);
    expect(await r.json()).toMatchObject({ error: "Missing Cloudflare Access token." });

    const notConfigured = { ...env, DEV_MODE: "0", ACCESS_TEAM_DOMAIN: "", ACCESS_AUD: "" } as unknown as Env;
    const r2 = await worker.fetch(new Request("https://pki.example.com/api/admin/status"), notConfigured);
    expect(r2.status).toBe(503);
  });
});

describe("CA certificates and CRLs", () => {
  it("publishes root and issuing, serves them, and enforces increasing CRL numbers", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const f = fixtures();
    const status = (await (await admin.call("GET", "/api/admin/status")).json()) as { ca_certs: { role: string; serial_hex: string }[] };
    const issuing = status.ca_certs.find((c) => c.role === "issuing")!;
    const root = status.ca_certs.find((c) => c.role === "root")!;
    expect(issuing.serial_hex).toMatch(/^2b[0-9a-f]{30}$/);

    const crt = await SELF.fetch(`http://pki.example.com/ca/${root.serial_hex}.crt`);
    expect(crt.status).toBe(200);
    expect(crt.headers.get("content-type")).toBe("application/pkix-cert");

    expect((await admin.call("POST", "/api/admin/crls", { issuer_serial: issuing.serial_hex, crl_b64: f.crl2 })).status).toBe(201);
    const older = await admin.call("POST", "/api/admin/crls", { issuer_serial: issuing.serial_hex, crl_b64: f.crl1 });
    expect(older.status).toBe(409);
    // A CRL signed by the issuing CA cannot be filed under the root.
    expect((await admin.call("POST", "/api/admin/crls", { issuer_serial: root.serial_hex, crl_b64: f.crl1 })).status).toBe(400);

    const crl = await SELF.fetch(`http://pki.example.com/crl/${issuing.serial_hex}.crl`);
    expect(crl.status).toBe(200);
    expect(crl.headers.get("content-type")).toBe("application/pkix-crl");
    expect(new Uint8Array(await crl.arrayBuffer())).toEqual(Uint8Array.from(atob(f.crl2), (c) => c.charCodeAt(0)));
  });

  it("refuses an issuing certificate that no published root signed", async () => {
    const admin = await Admin.create();
    expectOk(await admin.bootstrap(), 201);
    const r = await admin.call("POST", "/api/admin/ca-certs", { role: "issuing", cert_pem: fixtures().issuing });
    expect(r.status).toBe(400);
  });
});

describe("issuance through the admin API", () => {
  it("accepts only a certificate that certifies the requested key, then revokes it", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const f = fixtures();
    const portal = new Portal();
    await portal.signIn("alice@example.com");
    expectOk(await portal.post("/api/portal/requests", { type: "issue", csr_pem: f.userCsr }), 201);

    const list = (await (await admin.call("GET", "/api/admin/requests?status=pending")).json()) as { requests: { id: string; subscriber_id: number; csr_pem: string }[] };
    expect(list.requests).toHaveLength(1);
    const reqRow = list.requests[0]!;
    expect(reqRow.csr_pem).toContain("CERTIFICATE REQUEST");

    // A certificate for a different key is refused.
    const other = await admin.call("POST", "/api/admin/certificates", { subscriber_id: reqRow.subscriber_id, request_id: reqRow.id, cert_pem: f.issuing, admin_generated: false, pkcs12_b64: null });
    expect(other.status).toBe(400);

    const up = await admin.call("POST", "/api/admin/certificates", { subscriber_id: reqRow.subscriber_id, request_id: reqRow.id, cert_pem: f.userCert, admin_generated: false, pkcs12_b64: null });
    expect(up.status).toBe(201);
    const { serial_hex } = (await up.json()) as { serial_hex: string };
    expect(serial_hex).toMatch(/^3c/);

    const dup = await admin.call("POST", "/api/admin/certificates", { subscriber_id: reqRow.subscriber_id, request_id: reqRow.id, cert_pem: f.userCert, admin_generated: false, pkcs12_b64: null });
    expect(dup.status).toBe(409);

    const issuing = (await (await admin.call("GET", "/api/admin/status")).json()) as { ca_certs: { role: string; serial_hex: string }[] };
    const issuingSerial = issuing.ca_certs.find((c) => c.role === "issuing")!.serial_hex;

    expectOk(await admin.call("POST", `/api/admin/certificates/${serial_hex}/revoke`, { reason: "keyCompromise" }), 200);
    expect((await admin.call("POST", `/api/admin/certificates/${serial_hex}/revoke`, { reason: "keyCompromise" })).status).toBe(409);
    const rev = (await (await admin.call("GET", `/api/admin/revocations?issuer_serial=${issuingSerial}`)).json()) as { entries: { serial_hex: string; reason: string }[] };
    expect(rev.entries).toEqual([expect.objectContaining({ serial_hex, reason: "keyCompromise" })]);
  });
});

describe("audit trail", () => {
  it("is hash-chained and append-only", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const a = (await (await admin.call("GET", "/api/admin/audit?after_id=0&limit=100")).json()) as { entries: { id: number }[]; chain_verified: boolean };
    expect(a.entries.length).toBeGreaterThanOrEqual(4);
    expect(a.chain_verified).toBe(true);
    await expect(tenv.DB.prepare("UPDATE audit_log SET action = 'x' WHERE id = 1").run()).rejects.toThrow(/append-only/);
    await expect(tenv.DB.prepare("DELETE FROM audit_log").run()).rejects.toThrow(/append-only/);
  });
});

describe("development helpers", () => {
  it("ignores DEV_MODE when the portal origin is HTTPS", async () => {
    const misconfigured = { ...env, DEV_MODE: "1", PORTAL_ORIGIN: "https://pki.example.com", ACCESS_TEAM_DOMAIN: "", ACCESS_AUD: "" } as unknown as Env;
    expect((await worker.fetch(new Request("https://pki.example.com/api/admin/status"), misconfigured)).status).toBe(503);
    expect((await worker.fetch(new Request("https://pki.example.com/api/dev/outbox?email=a@example.com"), misconfigured)).status).toBe(404);
  });

  it("does not expose the dev outbox outside DEV_MODE", async () => {
    const prod = { ...env, DEV_MODE: "0" } as unknown as Env;
    const r = await worker.fetch(new Request("https://pki.example.com/api/dev/outbox?email=a@example.com"), prod);
    expect(r.status).toBe(404);
  });

  it("redirects plain-HTTP portal traffic to HTTPS but serves CRLs over HTTP outside DEV_MODE", async () => {
    const prod = { ...env, DEV_MODE: "0" } as unknown as Env;
    const portal = await worker.fetch(new Request("http://pki.example.com/"), prod);
    expect(portal.status).toBe(301);
    expect(portal.headers.get("location")).toBe("https://pki.example.com/");
    const crl = await worker.fetch(new Request("http://pki.example.com/crl/aa.crl"), prod);
    expect(crl.status).toBe(404);
  });
});
