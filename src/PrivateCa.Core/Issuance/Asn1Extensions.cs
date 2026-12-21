using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using PrivateCa.Core.Profiles;

namespace PrivateCa.Core.Issuance;

internal static class Asn1Extensions
{
    private const string CertificatePoliciesOid = "2.5.29.32";
    private const string CpsQualifierOid = "1.3.6.1.5.5.7.2.1";

    public static X509Extension CertificatePolicies(IEnumerable<(string Oid, string? CpsUri)> policies, bool critical)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            foreach (var (oid, cps) in policies)
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(oid);
                    if (!string.IsNullOrEmpty(cps))
                    {
                        using (w.PushSequence())
                        using (w.PushSequence())
                        {
                            w.WriteObjectIdentifier(CpsQualifierOid);
                            w.WriteCharacterString(UniversalTagNumber.IA5String, cps);
                        }
                    }
                }
            }
        }
        return new X509Extension(CertificatePoliciesOid, w.Encode(), critical);
    }

    public static X509Extension Null(string oid, bool critical)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteNull();
        return new X509Extension(oid, w.Encode(), critical);
    }

    public static X509KeyUsageFlags KeyUsage(KeyUsageSpec spec)
    {
        var flags = X509KeyUsageFlags.None;
        foreach (var u in spec.Usages)
        {
            flags |= u switch
            {
                "digitalSignature" => X509KeyUsageFlags.DigitalSignature,
                "nonRepudiation" => X509KeyUsageFlags.NonRepudiation,
                "keyEncipherment" => X509KeyUsageFlags.KeyEncipherment,
                "keyCertSign" => X509KeyUsageFlags.KeyCertSign,
                "cRLSign" => X509KeyUsageFlags.CrlSign,
                _ => throw new InvalidDataException($"Unknown key usage '{u}' in profile."),
            };
        }
        return flags;
    }
}
