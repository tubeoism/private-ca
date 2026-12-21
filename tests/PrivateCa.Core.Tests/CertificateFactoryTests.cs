using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PrivateCa.Core.Issuance;
using PrivateCa.Core.Profiles;

namespace PrivateCa.Core.Tests;

[Collection("hierarchy")]
public sealed class CertificateFactoryTests(HierarchyFixture h)
{
    private const string PolicyOid = "2.25.102381839789256677817083431752719801419.1";

    [Fact]
    public void Root_matches_profile()
    {
        var r = h.Root;
        Assert.Equal(r.SubjectName.RawData, r.IssuerName.RawData);
        Assert.Equal(4096, r.GetRSAPublicKey()!.KeySize);
        var bc = r.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.True(bc.Critical && bc.CertificateAuthority && bc.HasPathLengthConstraint && bc.PathLengthConstraint == 1);
        var ku = r.Extensions.OfType<X509KeyUsageExtension>().Single();
        Assert.Equal(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, ku.KeyUsages);
        Assert.Null(r.Extensions["2.5.29.31"]); // no CDP on the root
        Assert.InRange((r.NotAfter - r.NotBefore).TotalDays, 365 * 20 - 1, 365 * 20 + 6);
        Assert.Equal(16, r.SerialNumberBytes.Length);
    }

    [Fact]
    public void Issuing_points_at_root_crl_and_carries_policy()
    {
        var i = h.Issuing;
        Assert.Equal(3072, i.GetRSAPublicKey()!.KeySize);
        var bc = i.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.True(bc.CertificateAuthority && bc.PathLengthConstraint == 0);
        var rootHex = SerialNumbers.HexOf(h.Root);
        Assert.Contains($"http://pki.example.com/crl/{rootHex}.crl", CdpUris(i));
        var aia = i.Extensions.OfType<X509AuthorityInformationAccessExtension>().Single();
        Assert.Equal([$"http://pki.example.com/ca/{rootHex}.crt"], aia.EnumerateCAIssuersUris());
        Assert.Contains(PolicyOid, PolicyOids(i));
        Assert.Null(i.Extensions["2.5.29.37"]); // no EKU on CA certificates
    }

    [Fact]
    public void User_certificate_from_csr_matches_profile_and_chains()
    {
        using var cert = h.Factory.IssueFromCsr(h.Issuing, HierarchyFixture.NewCsr(), HierarchyFixture.Alice);

        // Subject comes from the registry, in profile order, never from the CSR.
        var rdns = cert.SubjectName.EnumerateRelativeDistinguishedNames(reversed: false)
            .Select(r => (r.GetSingleElementType().Value, r.GetSingleElementValue())).ToList();
        Assert.Equal(
            [("2.5.4.6", "VN"), ("2.5.4.10", "Example Company Ltd"), ("2.5.4.11", "Finance"), ("2.5.4.97", "0100000000"), ("2.5.4.3", "Nguyen Thi Alice")],
            rdns);

        var ku = cert.Extensions.OfType<X509KeyUsageExtension>().Single();
        Assert.True(ku.Critical);
        Assert.Equal(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, ku.KeyUsages);

        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages
            .Cast<Oid>().Select(o => o.Value).ToHashSet();
        Assert.Equal(new HashSet<string?> { "1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.36", "1.3.6.1.4.1.311.10.3.12", "1.2.840.113583.1.1.5" }, eku);

        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Contains("alice@example.com", san.Format(false));
        Assert.Contains(PolicyOid, PolicyOids(cert));
        var issuingHex = SerialNumbers.HexOf(h.Issuing);
        Assert.Equal([$"http://pki.example.com/crl/{issuingHex}.crl"], CdpUris(cert));
        Assert.Equal(["http://pki.example.com/ocsp"], cert.Extensions.OfType<X509AuthorityInformationAccessExtension>().Single().EnumerateOcspUris());
        Assert.InRange((cert.NotAfter - cert.NotBefore).TotalDays, 365 * 3 - 1, 365 * 3 + 2);

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(h.Root);
        chain.ChainPolicy.ExtraStore.Add(h.Issuing);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.4"));
        chain.ChainPolicy.CertificatePolicy.Add(new Oid(PolicyOid));
        Assert.True(chain.Build(cert), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
    }

    [Fact]
    public void Csr_with_wrong_key_size_is_rejected()
    {
        var ex = Assert.Throws<InvalidDataException>(() => h.Factory.IssueFromCsr(h.Issuing, HierarchyFixture.NewCsr(2048), HierarchyFixture.Alice));
        Assert.Contains("RSA 2048", ex.Message);
    }

    [Fact]
    public void Tampered_csr_is_rejected()
    {
        var pem = HierarchyFixture.NewCsr();
        var der = PemEncoding.Find(pem) is var f ? Convert.FromBase64String(pem[f.Base64Data]) : [];
        der[^5] ^= 0xFF; // corrupt the signature
        var bad = PemEncoding.WriteString("CERTIFICATE REQUEST", der);
        Assert.Throws<InvalidDataException>(() => h.Factory.IssueFromCsr(h.Issuing, bad, HierarchyFixture.Alice));
    }

    [Fact]
    public void Invalid_tax_code_is_rejected()
    {
        var s = HierarchyFixture.Alice with { TaxCode = "12AB" };
        Assert.Throws<InvalidOperationException>(() => h.Factory.IssueFromCsr(h.Issuing, HierarchyFixture.NewCsr(), s));
    }

    [Fact]
    public void Optional_attributes_are_omitted_when_empty()
    {
        var s = HierarchyFixture.Alice with { OrgUnit = null, TaxCode = null };
        using var cert = h.Factory.IssueFromCsr(h.Issuing, HierarchyFixture.NewCsr(), s);
        var oids = cert.SubjectName.EnumerateRelativeDistinguishedNames(false).Select(r => r.GetSingleElementType().Value).ToList();
        Assert.Equal(["2.5.4.6", "2.5.4.10", "2.5.4.3"], oids);
    }

    [Fact]
    public void Issuance_is_refused_when_issuing_ca_has_less_than_three_years_left()
    {
        var later = new FixedTime(DateTimeOffset.UtcNow.AddYears(8));
        var f = new CertificateFactory(h.Profiles, HierarchyFixture.Config, later);
        var ex = Assert.Throws<InvalidOperationException>(() => f.IssueFromCsr(h.Issuing, HierarchyFixture.NewCsr(), HierarchyFixture.Alice));
        Assert.Contains("Replace the issuing CA", ex.Message);
        Assert.True(f.IssuingHealth(h.Issuing).MustReplace);
        Assert.False(h.Factory.IssuingHealth(h.Issuing).MustReplace);
    }

    [Fact]
    public void Ocsp_responder_certificate_has_ocsp_signing_and_nocheck()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=ignored", ec, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        using var cert = h.Factory.IssueOcspResponder(h.Issuing, csr, "Example OCSP Responder G1");
        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value);
        Assert.Equal(["1.3.6.1.5.5.7.3.9"], eku);
        Assert.NotNull(cert.Extensions["1.3.6.1.5.5.7.48.1.5"]);
        Assert.InRange((cert.NotAfter - cert.NotBefore).TotalDays, 89, 91);
    }

    [Fact]
    public void Ocsp_profile_rejects_rsa_csr()
    {
        Assert.Throws<InvalidDataException>(() => h.Factory.IssueOcspResponder(h.Issuing, HierarchyFixture.NewCsr(), "x"));
    }

    [Fact]
    public void Fallback_issuance_exports_a_pkcs12_that_loads_back()
    {
        var (cert, key) = h.Factory.IssueWithGeneratedKey(h.Issuing, HierarchyFixture.Alice);
        using (cert) using (key)
        using (var withKey = cert.CopyWithPrivateKey(key))
        {
            var pw = Keys.KeyFiles.GeneratePassword();
            var p12 = Keys.KeyFiles.ExportPkcs12(withKey, [X509CertificateLoader.LoadCertificate(h.Issuing.RawData), X509CertificateLoader.LoadCertificate(h.Root.RawData)], pw);
            using var loaded = X509CertificateLoader.LoadPkcs12(p12, pw);
            Assert.True(loaded.HasPrivateKey);
            Assert.Equal(cert.Thumbprint, loaded.Thumbprint);
        }
    }

    [Theory]
    [InlineData("https://pki.example.com")]
    [InlineData("http://pki.example.com/")]
    [InlineData("http://pki.example.com/pki")]
    [InlineData("")]
    public void Bad_base_url_blocks_issuance(string url)
    {
        var f = new CertificateFactory(h.Profiles, HierarchyFixture.Config with { BaseUrl = url });
        Assert.Throws<InvalidOperationException>(() => f.IssueFromCsr(h.Issuing, HierarchyFixture.NewCsr(), HierarchyFixture.Alice));
    }

    [Fact]
    public void Openssl_verifies_chain_with_policy_and_purpose()
    {
        if (!OpenSsl.Available) return;
        using var cert = h.Factory.IssueFromCsr(h.Issuing, HierarchyFixture.NewCsr(), HierarchyFixture.Alice);
        var dir = Directory.CreateTempSubdirectory("pca-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "root.pem"), h.Root.ExportCertificatePem());
            File.WriteAllText(Path.Combine(dir.FullName, "issuing.pem"), h.Issuing.ExportCertificatePem());
            File.WriteAllText(Path.Combine(dir.FullName, "user.pem"), cert.ExportCertificatePem());
            var rc = OpenSsl.Run(["verify", "-CAfile", Path.Combine(dir.FullName, "root.pem"), "-untrusted", Path.Combine(dir.FullName, "issuing.pem"),
                "-purpose", "smimesign", "-policy", PolicyOid, "-explicit_policy", "-x509_strict", Path.Combine(dir.FullName, "user.pem")], out var output);
            Assert.True(rc == 0, output);
        }
        finally { dir.Delete(true); }
    }

    private static List<string> CdpUris(X509Certificate2 c)
    {
        var ext = c.Extensions["2.5.29.31"];
        var uris = new List<string>();
        if (ext is not null) Walk(ext.RawData, uris);
        return uris;
    }

    // Collects every [6] (uniformResourceIdentifier) GeneralName anywhere in the structure.
    private static void Walk(ReadOnlyMemory<byte> der, List<string> uris)
    {
        var r = new AsnReader(der, AsnEncodingRules.DER);
        while (r.HasData)
        {
            var tag = r.PeekTag();
            var enc = r.ReadEncodedValue();
            AsnDecoder.ReadEncodedValue(enc.Span, AsnEncodingRules.DER, out var off, out var len, out _);
            if (tag.IsConstructed) Walk(enc.Slice(off, len), uris);
            else if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 6)
                uris.Add(System.Text.Encoding.ASCII.GetString(enc.Span.Slice(off, len)));
        }
    }

    private static List<string> PolicyOids(X509Certificate2 c)
    {
        var ext = c.Extensions["2.5.29.32"] ?? throw new Xunit.Sdk.XunitException("No certificatePolicies.");
        var seq = new AsnReader(ext.RawData, AsnEncodingRules.DER).ReadSequence();
        var list = new List<string>();
        while (seq.HasData) list.Add(seq.ReadSequence().ReadObjectIdentifier());
        return list;
    }
}
