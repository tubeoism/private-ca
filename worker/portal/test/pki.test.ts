import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { webcrypto } from "node:crypto";
import { afterAll, describe, expect, it } from "vitest";
import { certificateMatchesKey, createCsr, createPkcs12, generateKeyPair, useCrypto } from "../src/pki";

useCrypto(webcrypto as unknown as Crypto);
const dir = mkdtempSync(join(tmpdir(), "pca-portal-"));
const p = (n: string) => join(dir, n);
function ssl(...a: string[]): string {
  const r = spawnSync("openssl", a, { cwd: dir, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`openssl ${a[0]} failed: ${r.stderr}`);
  return r.stdout + r.stderr;
}
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("browser key handling", () => {
  it("builds a CSR OpenSSL verifies, and a PKCS#12 OpenSSL opens with the password only", async () => {
    const keys = await generateKeyPair();
    const csr = await createCsr(keys, "subscriber");
    writeFileSync(p("u.csr"), csr);
    expect(ssl("req", "-in", "u.csr", "-noout", "-verify", "-text")).toMatch(/Public-Key: \(3072 bit\)/);
    // The empty attributes [0] SET must be present: the .NET admin console rejects CSRs without it.
    expect(ssl("asn1parse", "-in", "u.csr")).toMatch(/cont \[ 0 \]/);

    ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-subj", "/CN=Test CA", "-days", "10", "-out", "ca.pem");
    ssl("x509", "-req", "-in", "u.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "0x1234", "-days", "10", "-out", "u.pem");
    const certPem = readFileSync(p("u.pem"), "utf8");
    expect(await certificateMatchesKey(certPem, keys)).toBe(true);
    expect(await certificateMatchesKey(readFileSync(p("ca.pem"), "utf8"), keys)).toBe(false);

    const pfx = await createPkcs12(keys, certPem, [readFileSync(p("ca.pem"), "utf8")], "correct horse 123", "Chứng chỉ ký Test");
    writeFileSync(p("u.p12"), pfx);
    const info = ssl("pkcs12", "-in", "u.p12", "-info", "-noout", "-passin", "pass:correct horse 123");
    expect(info).toContain("MAC: sha256");
    expect(info).toMatch(/PBES2, PBKDF2, AES-256-CBC, Iteration 100000, PRF hmacWithSHA256/);
    const out = ssl("pkcs12", "-in", "u.p12", "-nodes", "-passin", "pass:correct horse 123");
    expect(out).toContain("BEGIN PRIVATE KEY");
    expect(out.match(/BEGIN CERTIFICATE/g)).toHaveLength(2);
    expect(out).toContain("localKeyID");

    expect(() => ssl("pkcs12", "-in", "u.p12", "-info", "-noout", "-passin", "pass:wrong")).toThrow();
  });
});
