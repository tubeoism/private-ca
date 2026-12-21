namespace PrivateCa.Core.Api;

public sealed record SubscriberDto(string Email, string FullName, string Org, string? OrgUnit, string? TaxCode,
    long? Id = null, string? Status = null, string? PreloadedAt = null);

public sealed record ImportRequest(IReadOnlyList<SubscriberDto> Subscribers, bool SendInvites);

public sealed record ImportResult(int Created, int Updated, int Invited);

public sealed record SubscriberList(IReadOnlyList<SubscriberDto> Subscribers);

public sealed record RequestDto(string Id, long SubscriberId, string Email, string FullName, string Org, string? OrgUnit,
    string? TaxCode, string Type, string? CsrPem, string? Reason, string Status, string CreatedAt);

public sealed record RequestList(IReadOnlyList<RequestDto> Requests);

public sealed record RejectRequest(string Note);

public sealed record UploadCertificate(long SubscriberId, string? RequestId, string CertPem, bool AdminGenerated, string? Pkcs12B64);

public sealed record UploadResult(string SerialHex);

public sealed record CertificateDto(string SerialHex, long SubscriberId, string Email, string FullName, string IssuerSerial,
    string Profile, string NotBefore, string NotAfter, string Status, string? RevokedAt, string? RevocationReason);

public sealed record CertificateList(IReadOnlyList<CertificateDto> Certificates);

public sealed record RevokeRequest(string Reason);

public sealed record RevocationEntryDto(string SerialHex, string RevokedAt, string Reason);

public sealed record RevocationList(IReadOnlyList<RevocationEntryDto> Entries, long LastCrlNumber);

public sealed record CaCertUpload(string Role, string CertPem);

public sealed record CrlUpload(string IssuerSerial, string CrlB64);

public sealed record CrlUploadResult(long CrlNumber, string NextUpdate);

public sealed record OcspCsr(string CsrPem);

public sealed record OcspCertUpload(string CertPem);

public sealed record BootstrapRequest(string KeyId, string Label, string PublicKeySpkiB64);

public sealed record AuditEntryDto(long Id, string Ts, string ActorType, string ActorId, string Action, string Entity,
    string? EntityId, string? DetailJson, string Hash);

public sealed record AuditList(IReadOnlyList<AuditEntryDto> Entries, bool ChainVerified);

public sealed record CaStatusDto(string Role, string SerialHex, string Subject, string NotAfter, string Status);

public sealed record CrlStatusDto(string IssuerSerial, long CrlNumber, string NextUpdate);

public sealed record StatusDto(IReadOnlyList<CaStatusDto> CaCerts, IReadOnlyList<CrlStatusDto> Crls, int PendingRequests,
    string? OcspResponderNotAfter);
