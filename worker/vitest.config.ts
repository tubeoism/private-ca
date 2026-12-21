import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

/**
 * Builds a throwaway test hierarchy with OpenSSL (Root, Issuing, one user CSR + certificate,
 * two Issuing CRLs). Nothing is written to the repository; keys live in a temp dir that is
 * deleted before the tests start.
 */
function buildFixtures() {
  const dir = mkdtempSync(join(tmpdir(), "pca-fixtures-"));
  const p = (n: string) => join(dir, n);
  const ssl = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
  try {
    writeFileSync(
      p("ext.cnf"),
      [
        "[root]",
        "basicConstraints=critical,CA:TRUE,pathlen:1",
        "keyUsage=critical,keyCertSign,cRLSign",
        "subjectKeyIdentifier=hash",
        "[issuing]",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "keyUsage=critical,keyCertSign,cRLSign",
        "subjectKeyIdentifier=hash",
        "authorityKeyIdentifier=keyid",
        "[user]",
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical,digitalSignature,nonRepudiation",
        "subjectKeyIdentifier=hash",
        "authorityKeyIdentifier=keyid",
        "[crl]",
        "authorityKeyIdentifier=keyid",
        "[ca]",
        "default_ca=ca_default",
        "[ca_default]",
        "database=index.txt",
        "crlnumber=crlnumber",
        "default_md=sha256",
        "default_crl_days=7",
        "crl_extensions=crl",
        "",
      ].join("\n"),
    );
    writeFileSync(p("index.txt"), "");
    writeFileSync(p("crlnumber"), "01\n");
    const serial = (lead: string) => "0x" + lead + Math.random().toString(16).slice(2).padEnd(14, "0").slice(0, 14) + "0011223344556677";
    ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-subj", "/C=VN/O=Test/CN=Test Root", "-days", "3650", "-sha256", "-set_serial", serial("1a"), "-config", p("ext.cnf"), "-extensions", "root", "-out", "root.pem");
    ssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "issuing.key", "-subj", "/C=VN/O=Test/CN=Test Issuing", "-out", "issuing.csr");
    ssl("x509", "-req", "-in", "issuing.csr", "-CA", "root.pem", "-CAkey", "root.key", "-set_serial", serial("2b"), "-days", "3000", "-sha256", "-extfile", p("ext.cnf"), "-extensions", "issuing", "-out", "issuing.pem");
    ssl("req", "-new", "-newkey", "rsa:3072", "-nodes", "-keyout", "user.key", "-subj", "/CN=from browser", "-out", "user.csr");
    ssl("x509", "-req", "-in", "user.csr", "-CA", "issuing.pem", "-CAkey", "issuing.key", "-set_serial", serial("3c"), "-days", "1000", "-sha256", "-extfile", p("ext.cnf"), "-extensions", "user", "-out", "user.pem");
    ssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "weak.key", "-subj", "/CN=weak", "-out", "weak.csr");
    ssl("req", "-new", "-newkey", "rsa:3072", "-nodes", "-keyout", "user2.key", "-subj", "/CN=second", "-out", "user2.csr");
    ssl("ca", "-config", p("ext.cnf"), "-gencrl", "-keyfile", "issuing.key", "-cert", "issuing.pem", "-out", "crl1.pem");
    ssl("ca", "-config", p("ext.cnf"), "-gencrl", "-keyfile", "issuing.key", "-cert", "issuing.pem", "-out", "crl2.pem");
    ssl("crl", "-in", "crl1.pem", "-outform", "DER", "-out", "crl1.der");
    ssl("crl", "-in", "crl2.pem", "-outform", "DER", "-out", "crl2.der");
    const read = (n: string) => readFileSync(p(n), "utf8");
    return {
      root: read("root.pem"),
      issuing: read("issuing.pem"),
      userCsr: read("user.csr"),
      userCert: read("user.pem"),
      user2Csr: read("user2.csr"),
      weakCsr: read("weak.csr"),
      crl1: readFileSync(p("crl1.der")).toString("base64"),
      crl2: readFileSync(p("crl2.der")).toString("base64"),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export default defineConfig(async () => {
  const migrations = await readD1Migrations("./migrations");
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            FIXTURES: JSON.stringify(buildFixtures()),
            OCSP_WRAP_KEY: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
          },
        },
      }),
    ],
    test: { include: ["test/**/*.test.ts"], setupFiles: ["./test/setup.ts"] },
  };
});
