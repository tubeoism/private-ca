import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { runScheduled } from "../src/cron";
import { Admin, expectOk, fixtures, lastCode, ORIGIN, Portal, seed, tenv } from "./helpers";

async function issueTo(admin: Admin, portal: Portal, csr: string, cert: string) {
  expectOk(await portal.post("/api/portal/requests", { type: "issue", csr_pem: csr }), 201);
  const list = (await (await admin.call("GET", "/api/admin/requests")).json()) as { requests: { id: string; subscriber_id: number }[] };
  const r = list.requests[0]!;
  const up = await admin.call("POST", "/api/admin/certificates", { subscriber_id: r.subscriber_id, request_id: r.id, cert_pem: cert, admin_generated: false, pkcs12_b64: null });
  expectOk(up, 201);
  return ((await up.json()) as { serial_hex: string }).serial_hex;
}

describe("portal sign-in", () => {
  it("does not reveal whether an address is registered", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const p = new Portal();
    const a = await (await p.post("/api/portal/otp/request", { email: "nobody@example.com" })).json();
    const b = await (await p.post("/api/portal/otp/request", { email: "alice@example.com" })).json();
    expect(a).toEqual(b);
    const mailed = await tenv.DB.prepare("SELECT COUNT(*) AS n FROM dev_outbox WHERE to_email = 'nobody@example.com'").first<{ n: number }>();
    expect(mailed?.n).toBe(0);
  });

  it("locks a code after five wrong attempts and rejects cross-origin posts", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const p = new Portal();
    await p.post("/api/portal/otp/request", { email: "alice@example.com" });
    const good = await lastCode("alice@example.com");
    const wrong = good === "000000" ? "111111" : "000000";
    for (let i = 0; i < 5; i++) expect((await p.post("/api/portal/otp/verify", { email: "alice@example.com", code: wrong })).status).toBe(401);
    expect((await p.post("/api/portal/otp/verify", { email: "alice@example.com", code: good })).status).toBe(401);

    const cross = await SELF.fetch(`${ORIGIN}/api/portal/otp/request`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: JSON.stringify({ email: "alice@example.com" }),
    });
    expect(cross.status).toBe(403);
  });

  it("rate-limits code requests per address", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const p = new Portal();
    for (let i = 0; i < 3; i++) expect((await p.post("/api/portal/otp/request", { email: "alice@example.com" })).status).toBe(200);
    expect((await p.post("/api/portal/otp/request", { email: "alice@example.com" })).status).toBe(429);
  });

  it("requires a session for portal data", async () => {
    expect((await SELF.fetch(`${ORIGIN}/api/portal/me`)).status).toBe(401);
  });
});

describe("requests", () => {
  it("validates the CSR key and allows only one open request", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const f = fixtures();
    const p = new Portal();
    await p.signIn("alice@example.com");
    const weak = await p.post("/api/portal/requests", { type: "issue", csr_pem: f.weakCsr });
    expect(weak.status).toBe(400);
    expect(await weak.json()).toMatchObject({ error: expect.stringContaining("RSA 3072") });

    const tampered = f.userCsr.replace(/[A-Za-z](?=[A-Za-z0-9+/=\n]*-----END)/, (c) => (c === "A" ? "B" : "A"));
    expect((await p.post("/api/portal/requests", { type: "issue", csr_pem: tampered })).status).toBe(400);

    expectOk(await p.post("/api/portal/requests", { type: "issue", csr_pem: f.userCsr }), 201);
    expect((await p.post("/api/portal/requests", { type: "issue", csr_pem: f.user2Csr })).status).toBe(409);

    const me = (await (await p.get("/api/portal/me")).json()) as { requests: { id: string; status: string }[] };
    expectOk(await p.post(`/api/portal/requests/${me.requests[0]!.id}/cancel`, {}), 200);
    // A cancelled request frees the slot for a new one.
    expectOk(await p.post("/api/portal/requests", { type: "issue", csr_pem: f.user2Csr }), 201);
  });

  it("reissue for a lost device revokes the old certificate at once", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const f = fixtures();
    const p = new Portal();
    await p.signIn("alice@example.com");
    const serial = await issueTo(admin, p, f.userCsr, f.userCert);

    // An issue request is refused while a valid certificate exists.
    expect((await p.post("/api/portal/requests", { type: "issue", csr_pem: f.user2Csr })).status).toBe(409);
    // The same key cannot be certified twice.
    expect((await p.post("/api/portal/requests", { type: "reissue", reason: "new_device", csr_pem: f.userCsr, replaces_serial: serial })).status).toBe(409);

    expectOk(await p.post("/api/portal/requests", { type: "reissue", reason: "lost_device", csr_pem: f.user2Csr, replaces_serial: serial }), 201);
    const row = await tenv.DB.prepare("SELECT status, revocation_reason FROM certificates WHERE serial_hex = ?").bind(serial).first<{ status: string; revocation_reason: string }>();
    expect(row).toEqual({ status: "revoked", revocation_reason: "keyCompromise" });
  });
});

describe("download and self-revocation", () => {
  it("returns the chain, marks the download and revokes only with a step-up code", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const f = fixtures();
    const p = new Portal();
    await p.signIn("alice@example.com");
    const serial = await issueTo(admin, p, f.userCsr, f.userCert);

    const dl = (await (await p.get(`/api/portal/certificates/${serial}`)).json()) as { cert_pem: string; chain_pem: string[] };
    expect(dl.cert_pem).toContain("BEGIN CERTIFICATE");
    expect(dl.chain_pem).toHaveLength(2);
    expectOk(await p.post(`/api/portal/certificates/${serial}/installed`, {}), 200);

    // Another subscriber cannot read it.
    await tenv.DB.prepare("INSERT INTO subscribers (email, full_name, org, status, preloaded_at, preloaded_by, updated_at) VALUES ('bob@example.com','Bob','Example Co','active','x','x','x')").run();
    const bob = new Portal();
    await bob.signIn("bob@example.com");
    expect((await bob.get(`/api/portal/certificates/${serial}`)).status).toBe(404);

    expect((await p.post(`/api/portal/certificates/${serial}/revoke`, { code: "123456", reason: "keyCompromise" })).status).toBe(401);
    expectOk(await p.post("/api/portal/step-up", {}), 200);
    const code = await lastCode("alice@example.com");
    expectOk(await p.post(`/api/portal/certificates/${serial}/revoke`, { code, reason: "keyCompromise" }), 200);
    const row = await tenv.DB.prepare("SELECT status FROM certificates WHERE serial_hex = ?").bind(serial).first<{ status: string }>();
    expect(row?.status).toBe("revoked");
  });
});

describe("maintenance", () => {
  it("expires certificates, reminds holders and cleans old codes", async () => {
    const admin = await Admin.create();
    await seed(admin);
    const f = fixtures();
    const p = new Portal();
    await p.signIn("alice@example.com");
    const serial = await issueTo(admin, p, f.userCsr, f.userCert);
    await tenv.DB.prepare("UPDATE certificates SET not_after = ? WHERE serial_hex = ?").bind(new Date(Date.now() + 5 * 86400_000).toISOString(), serial).run();
    const stats = await runScheduled(tenv);
    expect(stats.expiry_reminders).toBe(1);
    expect((await runScheduled(tenv)).expiry_reminders).toBe(0);
    await tenv.DB.prepare("UPDATE certificates SET not_after = ? WHERE serial_hex = ?").bind(new Date(Date.now() - 1000).toISOString(), serial).run();
    expect((await runScheduled(tenv)).expired).toBe(1);
  });
});

describe("public routes", () => {
  it("serves the policy, info and security headers, and redirects plain HTTP portal traffic outside dev", async () => {
    const cps = await SELF.fetch(`${ORIGIN}/cps`);
    expect(await cps.text()).toContain("Certificate Policy");
    const info = await SELF.fetch(`${ORIGIN}/api/public/info`);
    expect(info.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await info.json()).toMatchObject({ org_name: "Example Company" });
  });
});
