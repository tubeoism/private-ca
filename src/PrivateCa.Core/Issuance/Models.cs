using System.Security.Cryptography.X509Certificates;

namespace PrivateCa.Core.Issuance;

/// <summary>Subscriber details as held in the registry. Never taken from a CSR.</summary>
public sealed record SubscriberInfo(string Email, string FullName, string Org, string? OrgUnit, string? TaxCode);

/// <summary>One revoked certificate to place on a CRL.</summary>
public sealed record RevokedEntry(string SerialHex, DateTimeOffset RevokedAt, string Reason);

public static class RevocationReasons
{
    public static readonly IReadOnlyDictionary<string, X509RevocationReason> Map =
        new Dictionary<string, X509RevocationReason>(StringComparer.Ordinal)
        {
            ["unspecified"] = X509RevocationReason.Unspecified,
            ["keyCompromise"] = X509RevocationReason.KeyCompromise,
            ["caCompromise"] = X509RevocationReason.CACompromise,
            ["affiliationChanged"] = X509RevocationReason.AffiliationChanged,
            ["superseded"] = X509RevocationReason.Superseded,
            ["cessationOfOperation"] = X509RevocationReason.CessationOfOperation,
        };

    public static X509RevocationReason Parse(string reason) =>
        Map.TryGetValue(reason, out var r) ? r : throw new ArgumentException($"Unsupported revocation reason '{reason}'.");
}
