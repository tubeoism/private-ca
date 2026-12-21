import { env, SELF } from "cloudflare:test";
import type { Env } from "../src/env";
import { b64encode, sha256Hex } from "../src/util";

/** The test bindings, typed. */
export const tenv = env as unknown as Env & { FIXTURES: string };

export interface Fixtures {
  root: string;
  issuing: string;
  userCsr: string;
  userCert: string;
  user2Csr: string;
  weakCsr: string;
  crl1: string;
  crl2: string;
}

export const fixtures = (): Fixtures => JSON.parse(tenv.FIXTURES) as Fixtures;

export const ORIGIN = "http://localhost:8787";

export class Admin {
  constructor(private key: CryptoKeyPair, public keyId: string, public spkiB64: string) {}

  static async create(): Promise<Admin> {
    const key = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const spki = new Uint8Array((await crypto.subtle.exportKey("spki", key.publicKey)) as ArrayBuffer);
    return new Admin(key, (await sha256Hex(spki)).slice(0, 16), b64encode(spki));
  }

  async bootstrap() {
    return SELF.fetch(`${ORIGIN}/api/admin/bootstrap`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key_id: this.keyId, label: "test admin", public_key_spki_b64: this.spkiB64 }),
    });
  }

  async headers(method: string, pathAndQuery: string, body: string, overrides: { ts?: string; nonce?: string } = {}) {
    const ts = overrides.ts ?? String(Math.floor(Date.now() / 1000));
    const nonce = overrides.nonce ?? [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
    const canonical = ["PCA-ADMIN-V1", method, pathAndQuery, ts, nonce, await sha256Hex(new TextEncoder().encode(body))].join("\n");
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.key.privateKey, new TextEncoder().encode(canonical)));
    return {
      "content-type": "application/json",
      "X-PCA-Key-Id": this.keyId,
      "X-PCA-Timestamp": ts,
      "X-PCA-Nonce": nonce,
      "X-PCA-Signature": b64encode(sig).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
    };
  }

  async call(method: string, pathAndQuery: string, body?: unknown) {
    const text = body === undefined ? "" : JSON.stringify(body);
    return SELF.fetch(`${ORIGIN}${pathAndQuery}`, { method, headers: await this.headers(method, pathAndQuery, text), body: body === undefined ? undefined : text });
  }
}

export async function lastCode(email: string): Promise<string> {
  const row = await tenv.DB.prepare("SELECT text FROM dev_outbox WHERE to_email = ? ORDER BY id DESC LIMIT 1").bind(email).first<{ text: string }>();
  const m = /(\d{6})/.exec(row?.text ?? "");
  if (!m?.[1]) throw new Error("No code mailed to " + email);
  return m[1];
}

export class Portal {
  cookie = "";
  async post(path: string, body: unknown) {
    const r = await SELF.fetch(`${ORIGIN}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: ORIGIN, cookie: this.cookie },
      body: JSON.stringify(body),
    });
    const sc = r.headers.get("set-cookie");
    if (sc) this.cookie = sc.split(";")[0]!;
    return r;
  }
  get(path: string) {
    return SELF.fetch(`${ORIGIN}${path}`, { headers: { cookie: this.cookie } });
  }
  async signIn(email: string) {
    await this.post("/api/portal/otp/request", { email });
    const r = await this.post("/api/portal/otp/verify", { email, code: await lastCode(email) });
    if (r.status !== 200) throw new Error("sign-in failed " + (await r.text()));
  }
}

/** Publishes the fixture root + issuing and imports one subscriber. */
export async function seed(admin: Admin) {
  const f = fixtures();
  expectOk(await admin.bootstrap(), 201);
  expectOk(await admin.call("POST", "/api/admin/ca-certs", { role: "root", cert_pem: f.root }), 201);
  expectOk(await admin.call("POST", "/api/admin/ca-certs", { role: "issuing", cert_pem: f.issuing }), 201);
  expectOk(
    await admin.call("POST", "/api/admin/subscribers/import", {
      subscribers: [{ email: "alice@example.com", full_name: "Alice", org: "Example Co", org_unit: "Finance", tax_code: "0100000000" }],
      send_invites: true,
    }),
    200,
  );
}

export function expectOk(r: Response, status: number) {
  if (r.status !== status) throw new Error(`Expected ${status}, got ${r.status}`);
}
