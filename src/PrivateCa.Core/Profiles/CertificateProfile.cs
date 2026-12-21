using System.Text.Json;
using System.Text.Json.Serialization;

namespace PrivateCa.Core.Profiles;

/// <summary>A certificate profile as stored in <c>profiles/*.json</c>.</summary>
public sealed class CertificateProfile
{
    public string Id { get; set; } = "";
    public int Version { get; set; }
    public string Status { get; set; } = "";
    public string? Issuer { get; set; }
    public KeySpec Key { get; set; } = new();
    public string SignatureHash { get; set; } = "SHA256";
    public ValiditySpec Validity { get; set; } = new();
    public SerialSpec Serial { get; set; } = new();
    public int? ReplaceWhenRemainingYearsBelow { get; set; }
    public CsrChecksSpec? CsrChecks { get; set; }
    public SubjectSpec Subject { get; set; } = new();
    public ExtensionsSpec Extensions { get; set; } = new();
    public CrlSpec? Crl { get; set; }
}

public sealed class KeySpec
{
    public string Algorithm { get; set; } = "RSA";
    public int? Size { get; set; }
    public string? Curve { get; set; }
    public string? GeneratedBy { get; set; }
    public bool AcceptOnlyFromCsr { get; set; }
}

public sealed class ValiditySpec
{
    public int? Years { get; set; }
    public int? Days { get; set; }
    public int NotBeforeBackdateMinutes { get; set; } = 5;
    public bool CapAtIssuerNotAfter { get; set; }
    public bool RefuseIfIssuerRemainingShorter { get; set; }
    public int? RenewWhenRemainingDays { get; set; }

    public DateTimeOffset NotAfterFrom(DateTimeOffset now)
    {
        if (Years is int y) return now.AddYears(y);
        if (Days is int d) return now.AddDays(d);
        throw new InvalidOperationException("Profile validity has neither years nor days.");
    }
}

public sealed class SerialSpec
{
    public int RandomBytes { get; set; } = 16;
}

public sealed class CsrChecksSpec
{
    public bool VerifySignature { get; set; }
    public bool RejectDuplicateSpkiSha256 { get; set; }
    public bool IgnoreCsrSubjectAndExtensions { get; set; }
}

public sealed class SubjectSpec
{
    public List<SubjectAttributeSpec> Attributes { get; set; } = [];
}

public sealed class SubjectAttributeSpec
{
    public string Name { get; set; } = "";
    public string Oid { get; set; } = "";
    public bool Required { get; set; }
    public string Source { get; set; } = "";
    public string? Pattern { get; set; }
}

public sealed class ExtensionsSpec
{
    public BasicConstraintsSpec? BasicConstraints { get; set; }
    public KeyUsageSpec? KeyUsage { get; set; }
    public EkuSpec? ExtendedKeyUsage { get; set; }
    public SanSpec? SubjectAlternativeName { get; set; }
    public CriticalOnly? SubjectKeyIdentifier { get; set; }
    public CriticalOnly? AuthorityKeyIdentifier { get; set; }
    public PoliciesSpec? CertificatePolicies { get; set; }
    public CdpSpec? CrlDistributionPoints { get; set; }
    public AiaSpec? AuthorityInfoAccess { get; set; }
    public OcspNoCheckSpec? OcspNoCheck { get; set; }
}

public class CriticalOnly
{
    public bool Critical { get; set; }
}

public sealed class BasicConstraintsSpec : CriticalOnly
{
    public bool Ca { get; set; }
    public int? PathLength { get; set; }
}

public sealed class KeyUsageSpec : CriticalOnly
{
    public List<string> Usages { get; set; } = [];
}

public sealed class EkuSpec : CriticalOnly
{
    public List<EkuEntry> Usages { get; set; } = [];
}

public sealed class EkuEntry
{
    public string Oid { get; set; } = "";
    public string? Name { get; set; }
}

public sealed class SanSpec : CriticalOnly
{
    [JsonPropertyName("rfc822Name")]
    public string? Rfc822Name { get; set; }
}

public sealed class PoliciesSpec : CriticalOnly
{
    public List<PolicyEntry> Policies { get; set; } = [];
}

public sealed class PolicyEntry
{
    public string Oid { get; set; } = "";
    public string? CpsUri { get; set; }
}

public sealed class CdpSpec : CriticalOnly
{
    public List<string> Uris { get; set; } = [];
}

public sealed class AiaSpec : CriticalOnly
{
    public List<string> CaIssuers { get; set; } = [];
    public List<string> Ocsp { get; set; } = [];
    public int? OcspFromPhase { get; set; }
    public string? OcspUriWhenEnabled { get; set; }
}

public sealed class OcspNoCheckSpec : CriticalOnly
{
    public string Oid { get; set; } = "1.3.6.1.5.5.7.48.1.5";
}

public sealed class CrlSpec
{
    public int NextUpdateDays { get; set; }
    public int? ResignEveryHours { get; set; }
    public int? AlertWhenRemainingHours { get; set; }
}

/// <summary>Loads the profiles embedded in this assembly (copied from <c>profiles/</c>).</summary>
public sealed class ProfileSet
{
    public const string Root = "root-ca";
    public const string Issuing = "issuing-ca";
    public const string UserDocumentSigning = "user-document-signing";
    public const string OcspResponder = "ocsp-responder";

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
    };

    private readonly Dictionary<string, CertificateProfile> _profiles;

    private ProfileSet(Dictionary<string, CertificateProfile> profiles) => _profiles = profiles;

    public CertificateProfile this[string id] =>
        _profiles.TryGetValue(id, out var p) ? p : throw new KeyNotFoundException($"No certificate profile '{id}'.");

    public IReadOnlyCollection<CertificateProfile> All => _profiles.Values;

    public static ProfileSet LoadEmbedded()
    {
        var asm = typeof(ProfileSet).Assembly;
        var dict = new Dictionary<string, CertificateProfile>(StringComparer.Ordinal);
        foreach (var name in asm.GetManifestResourceNames().Where(n => n.StartsWith("profiles/", StringComparison.Ordinal)))
        {
            using var s = asm.GetManifestResourceStream(name)!;
            var p = JsonSerializer.Deserialize<CertificateProfile>(s, Options)
                    ?? throw new InvalidDataException($"Profile {name} is empty.");
            dict[p.Id] = p;
        }
        foreach (var id in new[] { Root, Issuing, UserDocumentSigning, OcspResponder })
            if (!dict.ContainsKey(id)) throw new InvalidDataException($"Embedded profile '{id}' is missing.");
        return new ProfileSet(dict);
    }

    public static ProfileSet LoadFromJson(IEnumerable<string> jsonDocuments)
    {
        var dict = new Dictionary<string, CertificateProfile>(StringComparer.Ordinal);
        foreach (var json in jsonDocuments)
        {
            var p = JsonSerializer.Deserialize<CertificateProfile>(json, Options)
                    ?? throw new InvalidDataException("Profile is empty.");
            dict[p.Id] = p;
        }
        return new ProfileSet(dict);
    }
}
