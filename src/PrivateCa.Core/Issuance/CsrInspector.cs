using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PrivateCa.Core.Profiles;

namespace PrivateCa.Core.Issuance;

public sealed record InspectedCsr(PublicKey PublicKey, string SpkiSha256Hex, int KeySize);

public static class CsrInspector
{
    /// <summary>
    /// Loads a PKCS#10 request, verifies its self-signature and checks the key against the
    /// profile. Subject and requested extensions are ignored: they come from the registry.
    /// </summary>
    public static InspectedCsr Inspect(string csrPem, CertificateProfile profile)
    {
        CertificateRequest req;
        try
        {
            req = CertificateRequest.LoadSigningRequestPem(
                csrPem, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidDataException("The certificate request is malformed or its signature does not verify.", ex);
        }

        var pk = req.PublicKey;
        int size;
        switch (profile.Key.Algorithm)
        {
            case "RSA":
                using (var rsa = pk.GetRSAPublicKey() ?? throw new InvalidDataException("The request does not carry an RSA key."))
                {
                    size = rsa.KeySize;
                    var p = rsa.ExportParameters(false);
                    if (!p.Exponent!.AsSpan().SequenceEqual(new byte[] { 0x01, 0x00, 0x01 }))
                        throw new InvalidDataException("The RSA public exponent must be 65537.");
                }
                if (profile.Key.Size is int want && size != want)
                    throw new InvalidDataException($"The request key is RSA {size}; the profile requires RSA {want}.");
                break;
            case "ECDSA":
                using (var ec = pk.GetECDsaPublicKey() ?? throw new InvalidDataException("The request does not carry an ECDSA key."))
                {
                    size = ec.KeySize;
                    if (profile.Key.Curve == "P-256" && size != 256)
                        throw new InvalidDataException("The request key must be ECDSA P-256.");
                }
                break;
            default:
                throw new InvalidDataException($"Unsupported key algorithm '{profile.Key.Algorithm}'.");
        }

        var spki = pk.ExportSubjectPublicKeyInfo();
        return new InspectedCsr(pk, Convert.ToHexStringLower(SHA256.HashData(spki)), size);
    }

    public static string SpkiSha256Hex(X509Certificate2 cert) =>
        Convert.ToHexStringLower(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));
}
