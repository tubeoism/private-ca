using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using PrivateCa.Core.Api;
using PrivateCa.Core.Issuance;
using PrivateCa.Core.Keys;
using PrivateCa.Core.Profiles;

namespace PrivateCa.Core.Tests;

[Collection("hierarchy")]
public sealed class CrlAndKeyTests(HierarchyFixture h)
{
    [Fact]
    public void Crl_has_number_entries_and_reasons()
    {
        using var user = h.Factory.IssueFromCsr(h.Issuing, HierarchyFixture.NewCsr(), HierarchyFixture.Alice);
        var serial = SerialNumbers.HexOf(user);
        var crl = new CrlFactory(h.Profiles).Build(h.Issuing, ProfileSet.Issuing, new BigInteger(7),
            [new RevokedEntry(serial, DateTimeOffset.UtcNow.AddMinutes(-1), "keyCompromise")]);

        var loaded = CertificateRevocationListBuilder.Load(crl, out var number);
        Assert.Equal(new BigInteger(7), number);
        Assert.True(loaded.RemoveEntry(SerialNumbers.FromHex(serial)));

        if (!OpenSsl.Available) return;
        var dir = Directory.CreateTempSubdirectory("pca-crl-");
        try
        {
            string P(string n) => Path.Combine(dir.FullName, n);
            File.WriteAllText(P("root.pem"), h.Root.ExportCertificatePem());
            File.WriteAllText(P("issuing.pem"), h.Issuing.ExportCertificatePem());
            File.WriteAllText(P("user.pem"), user.ExportCertificatePem());
            File.WriteAllBytes(P("issuing.crl"), crl);
            var rootCrl = new CrlFactory(h.Profiles).Build(h.Root, ProfileSet.Root, BigInteger.One, []);
            File.WriteAllBytes(P("root.crl"), rootCrl);
            OpenSsl.Run(["crl", "-inform", "DER", "-in", P("issuing.crl"), "-out", P("issuing.crl.pem")], out _);
            OpenSsl.Run(["crl", "-inform", "DER", "-in", P("root.crl"), "-out", P("root.crl.pem")], out _);

            Assert.Equal(0, OpenSsl.Run(["crl", "-in", P("issuing.crl.pem"), "-CAfile", P("issuing.pem"), "-noout"], out var v));
            OpenSsl.Run(["crl", "-in", P("issuing.crl.pem"), "-noout", "-text"], out var text);
            Assert.Contains("X509v3 CRL Number", text);
            Assert.Contains("X509v3 Authority Key Identifier", text);
            Assert.Contains("Key Compromise", text);

            var rc = OpenSsl.Run(["verify", "-crl_check_all", "-CAfile", P("root.pem"), "-untrusted", P("issuing.pem"),
                "-CRLfile", P("issuing.crl.pem"), "-CRLfile", P("root.crl.pem"), P("user.pem")], out var output);
            Assert.NotEqual(0, rc);
            Assert.Contains("certificate revoked", output);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Crl_number_must_be_positive()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new CrlFactory(h.Profiles).Build(h.Issuing, ProfileSet.Issuing, BigInteger.Zero, []));
    }

    [Fact]
    public void Encrypted_key_round_trip_and_wrong_passphrase()
    {
        var dir = Directory.CreateTempSubdirectory("pca-key-");
        try
        {
            var keyPath = Path.Combine(dir.FullName, "issuing.key.pem");
            using (var rsa = h.Issuing.GetRSAPrivateKey()!) KeyFiles.SaveEncrypted(rsa, keyPath, "correct horse battery staple");
            KeyFiles.SaveCertificate(X509CertificateLoader.LoadCertificate(h.Issuing.RawData), Path.Combine(dir.FullName, "issuing"));
            Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", File.ReadAllText(keyPath));

            using var loaded = KeyFiles.LoadCaWithKey(Path.Combine(dir.FullName, "issuing.crt"), keyPath, "correct horse battery staple");
            Assert.True(loaded.HasPrivateKey);
            Assert.Throws<CryptographicException>(() => KeyFiles.LoadRsa(keyPath, "wrong passphrase, quite long"));
            Assert.Throws<IOException>(() => { using var r2 = RSA.Create(2048); KeyFiles.SaveEncrypted(r2, keyPath, "correct horse battery staple"); });
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Short_passphrase_is_rejected()
    {
        using var rsa = RSA.Create(2048);
        Assert.Throws<ArgumentException>(() => KeyFiles.ExportEncryptedPem(rsa, "short"));
    }

    [Fact]
    public void Canonical_string_matches_shared_vector()
    {
        // Same vector is asserted by the Worker tests (worker/test/admin-auth.test.ts).
        var c = AdminCommandSigner.Canonical("post", "/api/admin/crls?x=1", "1766300000", "00112233445566778899aabbccddeeff", Encoding.UTF8.GetBytes("{\"a\":1}"));
        Assert.Equal("PCA-ADMIN-V1\nPOST\n/api/admin/crls?x=1\n1766300000\n00112233445566778899aabbccddeeff\n015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862", c);
    }

    [Fact]
    public void Signature_is_p1363_and_verifies()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signer = new AdminCommandSigner(ec, new FixedTime(DateTimeOffset.FromUnixTimeSeconds(1766300000)));
        var body = Encoding.UTF8.GetBytes("{}");
        var headers = signer.Sign("POST", "/api/admin/status", body);
        Assert.Equal("1766300000", headers[AdminCommandSigner.HeaderTimestamp]);
        var sig = Convert.FromBase64String(headers[AdminCommandSigner.HeaderSignature].Replace('-', '+').Replace('_', '/') + "==".Substring(0, (4 - headers[AdminCommandSigner.HeaderSignature].Length % 4) % 4));
        Assert.Equal(64, sig.Length);
        var canonical = AdminCommandSigner.Canonical("POST", "/api/admin/status", "1766300000", headers[AdminCommandSigner.HeaderNonce], body);
        Assert.True(ec.VerifyData(Encoding.UTF8.GetBytes(canonical), sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.Equal(16, signer.KeyId.Length);
    }
}
