using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using PrivateCa.Core.Profiles;

namespace PrivateCa.Core.Issuance;

/// <summary>
/// Builds certificates strictly from the profiles. Nothing a requester supplies, apart from the
/// public key in a verified CSR, reaches the certificate.
/// </summary>
public sealed class CertificateFactory
{
    private readonly ProfileSet _profiles;
    private readonly DeploymentConfig _config;
    private readonly TimeProvider _time;

    public CertificateFactory(ProfileSet profiles, DeploymentConfig config, TimeProvider? time = null)
    {
        _profiles = profiles;
        _config = config;
        _time = time ?? TimeProvider.System;
    }

    public ProfileSet Profiles => _profiles;

    /// <summary>Creates the self-signed Root CA. The returned certificate carries its private key.</summary>
    public X509Certificate2 CreateRoot(string commonName)
    {
        _config.Validate();
        var profile = _profiles[ProfileSet.Root];
        using var key = RSA.Create(profile.Key.Size ?? 4096);
        var subject = BuildSubject(profile, null, commonName);
        var req = new CertificateRequest(subject, key, Hash(profile), RSASignaturePadding.Pkcs1);
        var now = _time.GetUtcNow();
        var serial = SerialNumbers.New(profile.Serial.RandomBytes);
        AddExtensions(req, profile, issuer: null, issuerSerialHex: null);
        // Self-signed: AKI equals the SKI.
        var ski = req.CertificateExtensions.OfType<X509SubjectKeyIdentifierExtension>().Single();
        if (profile.Extensions.AuthorityKeyIdentifier is not null)
            req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski));

        var gen = X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1);
        using var cert = req.Create(subject, gen, NotBefore(profile, now), profile.Validity.NotAfterFrom(now), serial);
        return cert.CopyWithPrivateKey(key);
    }

    /// <summary>Creates the Issuing CA signed by the Root. The returned certificate carries its private key.</summary>
    public X509Certificate2 CreateIssuing(X509Certificate2 rootWithKey, string commonName)
    {
        _config.Validate();
        RequirePrivateKey(rootWithKey);
        var profile = _profiles[ProfileSet.Issuing];
        using var key = RSA.Create(profile.Key.Size ?? 3072);
        var subject = BuildSubject(profile, null, commonName);
        var req = new CertificateRequest(subject, key, Hash(profile), RSASignaturePadding.Pkcs1);
        AddExtensions(req, profile, rootWithKey, SerialNumbers.HexOf(rootWithKey));
        var (nb, na) = Window(profile, rootWithKey);
        using var cert = req.Create(rootWithKey, nb, na, SerialNumbers.New(profile.Serial.RandomBytes));
        return cert.CopyWithPrivateKey(key);
    }

    /// <summary>Signs a subscriber's CSR under the user document-signing profile.</summary>
    public X509Certificate2 IssueFromCsr(X509Certificate2 issuingWithKey, string csrPem, SubscriberInfo subscriber,
        string profileId = ProfileSet.UserDocumentSigning)
    {
        _config.Validate();
        RequirePrivateKey(issuingWithKey);
        var profile = _profiles[profileId];
        var csr = CsrInspector.Inspect(csrPem, profile);
        return IssueForPublicKey(issuingWithKey, csr.PublicKey, subscriber, profile, null);
    }

    /// <summary>
    /// Fallback issuance: the console generates the key pair for a subscriber who cannot use the
    /// browser flow. The caller must protect the returned key and record that it was admin-generated.
    /// </summary>
    public (X509Certificate2 Certificate, RSA Key) IssueWithGeneratedKey(X509Certificate2 issuingWithKey, SubscriberInfo subscriber)
    {
        _config.Validate();
        RequirePrivateKey(issuingWithKey);
        var profile = _profiles[ProfileSet.UserDocumentSigning];
        var key = RSA.Create(profile.Key.Size ?? 3072);
        var req = new CertificateRequest(new X500DistinguishedName("CN=placeholder"), key, Hash(profile), RSASignaturePadding.Pkcs1);
        var cert = IssueForPublicKey(issuingWithKey, req.PublicKey, subscriber, profile, null);
        return (cert, key);
    }

    /// <summary>Signs the delegated OCSP responder's CSR (key generated inside the Worker).</summary>
    public X509Certificate2 IssueOcspResponder(X509Certificate2 issuingWithKey, string csrPem, string commonName)
    {
        _config.Validate();
        RequirePrivateKey(issuingWithKey);
        var profile = _profiles[ProfileSet.OcspResponder];
        var csr = CsrInspector.Inspect(csrPem, profile);
        return IssueForPublicKey(issuingWithKey, csr.PublicKey, null, profile, commonName);
    }

    /// <summary>Years left on the Issuing CA, and whether policy says it must be replaced now.</summary>
    public (double YearsLeft, bool MustReplace) IssuingHealth(X509Certificate2 issuing)
    {
        var left = (issuing.NotAfter.ToUniversalTime() - _time.GetUtcNow().UtcDateTime).TotalDays / 365.25;
        var threshold = _profiles[ProfileSet.Issuing].ReplaceWhenRemainingYearsBelow ?? 3;
        return (left, left < threshold);
    }

    private X509Certificate2 IssueForPublicKey(X509Certificate2 issuer, PublicKey publicKey, SubscriberInfo? subscriber,
        CertificateProfile profile, string? commonName)
    {
        var subject = BuildSubject(profile, subscriber, commonName);
        var req = new CertificateRequest(subject, publicKey, Hash(profile), RSASignaturePadding.Pkcs1);
        AddExtensions(req, profile, issuer, SerialNumbers.HexOf(issuer), subscriber);
        var (nb, na) = Window(profile, issuer);
        using var rsa = issuer.GetRSAPrivateKey() ?? throw new InvalidOperationException("The issuer key must be RSA.");
        var gen = X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1);
        return req.Create(issuer.SubjectName, gen, nb, na, SerialNumbers.New(profile.Serial.RandomBytes));
    }

    private (DateTimeOffset NotBefore, DateTimeOffset NotAfter) Window(CertificateProfile profile, X509Certificate2 issuer)
    {
        var now = _time.GetUtcNow();
        var nb = NotBefore(profile, now);
        var na = profile.Validity.NotAfterFrom(now);
        var issuerEnd = new DateTimeOffset(issuer.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        if (na > issuerEnd)
        {
            if (profile.Validity.RefuseIfIssuerRemainingShorter)
                throw new InvalidOperationException(
                    $"The issuing CA expires {issuerEnd:yyyy-MM-dd}, before this certificate would ({na:yyyy-MM-dd}). Replace the issuing CA first.");
            if (!profile.Validity.CapAtIssuerNotAfter)
                throw new InvalidOperationException("The certificate would outlive its issuer.");
            na = issuerEnd;
        }
        var issuerStart = new DateTimeOffset(issuer.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        if (nb < issuerStart) nb = issuerStart;
        return (nb, na);
    }

    private static DateTimeOffset NotBefore(CertificateProfile p, DateTimeOffset now) =>
        now.AddMinutes(-p.Validity.NotBeforeBackdateMinutes);

    private static HashAlgorithmName Hash(CertificateProfile p) => p.SignatureHash switch
    {
        "SHA256" => HashAlgorithmName.SHA256,
        "SHA384" => HashAlgorithmName.SHA384,
        _ => throw new InvalidDataException($"Unsupported hash '{p.SignatureHash}'."),
    };

    private static void RequirePrivateKey(X509Certificate2 c)
    {
        if (!c.HasPrivateKey) throw new InvalidOperationException("The issuing certificate's private key is not loaded.");
    }

    private X500DistinguishedName BuildSubject(CertificateProfile profile, SubscriberInfo? s, string? commonName)
    {
        // X500DistinguishedNameBuilder encodes the last attribute added first, so walk the
        // profile backwards to get the DER order the profile lists (C, O, OU, ..., CN).
        var b = new X500DistinguishedNameBuilder();
        foreach (var a in Enumerable.Reverse(profile.Subject.Attributes))
        {
            var value = a.Source switch
            {
                "config:COUNTRY" => _config.Country,
                "config:ORG_NAME" => _config.OrgName,
                "ceremony" or "generated" => commonName,
                "subscriber.org" => s?.Org,
                "subscriber.org_unit" => s?.OrgUnit,
                "subscriber.tax_code" => s?.TaxCode,
                "subscriber.full_name" => s?.FullName,
                _ => throw new InvalidDataException($"Unknown subject source '{a.Source}' in profile {profile.Id}."),
            };
            value = value?.Trim();
            if (string.IsNullOrEmpty(value))
            {
                if (a.Required) throw new InvalidOperationException($"Subject attribute {a.Name} is required but has no value.");
                continue;
            }
            if (a.Pattern is not null && !Regex.IsMatch(value, a.Pattern))
                throw new InvalidOperationException($"Subject attribute {a.Name} value '{value}' does not match the required format.");

            switch (a.Oid)
            {
                case "2.5.4.6": b.AddCountryOrRegion(value); break;
                case "2.5.4.10": b.AddOrganizationName(value); break;
                case "2.5.4.11": b.AddOrganizationalUnitName(value); break;
                case "2.5.4.3": b.AddCommonName(value); break;
                default: b.Add(a.Oid, value, System.Formats.Asn1.UniversalTagNumber.UTF8String); break;
            }
        }
        return b.Build();
    }

    private string Resolve(string template, string? issuerSerialHex)
    {
        var r = template.Replace("{BASE_URL}", _config.BaseUrl, StringComparison.Ordinal)
                        .Replace("{BASE_HOST}", _config.BaseHost, StringComparison.Ordinal)
                        .Replace("{ORG_NAME}", _config.OrgName, StringComparison.Ordinal);
        if (r.Contains("{ISSUER_SERIAL_HEX}", StringComparison.Ordinal))
            r = r.Replace("{ISSUER_SERIAL_HEX}",
                issuerSerialHex ?? throw new InvalidOperationException("Issuer serial needed."), StringComparison.Ordinal);
        if (r.Contains('{') || r.Contains('}'))
            throw new InvalidOperationException($"Unresolved placeholder in '{template}'.");
        return r;
    }

    private void AddExtensions(CertificateRequest req, CertificateProfile profile, X509Certificate2? issuer,
        string? issuerSerialHex, SubscriberInfo? subscriber = null)
    {
        var e = profile.Extensions;
        var list = req.CertificateExtensions;

        if (e.BasicConstraints is { } bc)
            list.Add(new X509BasicConstraintsExtension(bc.Ca, bc.PathLength is not null, bc.PathLength ?? 0, bc.Critical));
        if (e.KeyUsage is { } ku)
            list.Add(new X509KeyUsageExtension(Asn1Extensions.KeyUsage(ku), ku.Critical));
        if (e.ExtendedKeyUsage is { } eku)
        {
            var oids = new OidCollection();
            foreach (var u in eku.Usages) oids.Add(new Oid(u.Oid));
            list.Add(new X509EnhancedKeyUsageExtension(oids, eku.Critical));
        }
        if (e.SubjectAlternativeName is { } san && san.Rfc822Name == "subscriber.email")
        {
            var email = subscriber?.Email?.Trim();
            if (string.IsNullOrEmpty(email) || !email.Contains('@'))
                throw new InvalidOperationException("The subscriber e-mail address is missing or invalid.");
            var sb = new SubjectAlternativeNameBuilder();
            sb.AddEmailAddress(email);
            list.Add(sb.Build(san.Critical));
        }
        if (e.SubjectKeyIdentifier is { } ski)
            list.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, ski.Critical));
        if (e.AuthorityKeyIdentifier is not null && issuer is not null)
            list.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, includeKeyIdentifier: true, includeIssuerAndSerial: false));
        if (e.CertificatePolicies is { } cp)
            list.Add(Asn1Extensions.CertificatePolicies(
                cp.Policies.Select(p => (p.Oid, p.CpsUri is null ? null : Resolve(p.CpsUri, issuerSerialHex))), cp.Critical));
        if (e.CrlDistributionPoints is { } cdp && cdp.Uris.Count > 0)
            list.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(
                cdp.Uris.Select(u => Resolve(u, issuerSerialHex)), cdp.Critical));
        if (e.AuthorityInfoAccess is { } aia && (aia.CaIssuers.Count > 0 || aia.Ocsp.Count > 0))
            list.Add(new X509AuthorityInformationAccessExtension(
                aia.Ocsp.Select(u => Resolve(u, issuerSerialHex)),
                aia.CaIssuers.Select(u => Resolve(u, issuerSerialHex)),
                aia.Critical));
        if (e.OcspNoCheck is { } nc)
            list.Add(Asn1Extensions.Null(nc.Oid, nc.Critical));
    }
}
