using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PrivateCa.Core.Profiles;

namespace PrivateCa.Core.Issuance;

public sealed class CrlFactory(ProfileSet profiles, TimeProvider? time = null)
{
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    /// <summary>
    /// Signs a CRL for <paramref name="issuerWithKey"/>. The builder adds the CRL Number and
    /// Authority Key Identifier; every entry carries its reason code.
    /// </summary>
    public byte[] Build(X509Certificate2 issuerWithKey, string profileId, BigInteger crlNumber, IEnumerable<RevokedEntry> revoked)
    {
        if (!issuerWithKey.HasPrivateKey) throw new InvalidOperationException("The CA private key is not loaded.");
        if (crlNumber <= 0) throw new ArgumentOutOfRangeException(nameof(crlNumber));
        var spec = profiles[profileId].Crl ?? throw new InvalidDataException($"Profile {profileId} has no CRL settings.");

        var b = new CertificateRevocationListBuilder();
        foreach (var r in revoked)
            b.AddEntry(SerialNumbers.FromHex(r.SerialHex), r.RevokedAt, RevocationReasons.Parse(r.Reason));

        var now = _time.GetUtcNow();
        return b.Build(issuerWithKey, crlNumber, now.AddDays(spec.NextUpdateDays), HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1, thisUpdate: now.AddMinutes(-5));
    }
}
