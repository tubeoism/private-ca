using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using PrivateCa.Core.Api;
using PrivateCa.Core.Issuance;
using PrivateCa.Core.Keys;
using PrivateCa.Core.Profiles;
using PrivateCa.Core.Registry;

namespace PrivateCa.Core.Operations;

public sealed record CeremonyResult(string CertificatePath, string KeyPath, string SerialHex, string Sha256Fingerprint, string RecordPath);

/// <summary>
/// Everything the admin console does, independent of the UI. Key material stays in memory
/// only while the console is unlocked; every Worker call is signed.
/// </summary>
public sealed class CaOperations : IDisposable
{
    private readonly ProfileSet _profiles;
    private readonly DeploymentConfig _config;
    private readonly TimeProvider _time;
    private readonly WorkerClient? _client;
    private X509Certificate2? _issuing;

    public CaOperations(ProfileSet profiles, DeploymentConfig config, WorkerClient? client, TimeProvider? time = null)
    {
        _profiles = profiles;
        _config = config;
        _client = client;
        _time = time ?? TimeProvider.System;
        Factory = new CertificateFactory(profiles, config, _time);
        Crls = new CrlFactory(profiles, _time);
    }

    public CertificateFactory Factory { get; }
    public CrlFactory Crls { get; }
    public bool IsUnlocked => _issuing is not null;
    public X509Certificate2 Issuing => _issuing ?? throw new InvalidOperationException("Unlock the Issuing CA key first.");
    private WorkerClient Client => _client ?? throw new InvalidOperationException("The Worker connection is not configured.");

    public void UnlockIssuing(string certPath, string keyPath, ReadOnlySpan<char> passphrase)
    {
        Lock();
        _issuing = KeyFiles.LoadCaWithKey(certPath, keyPath, passphrase);
    }

    public void Lock()
    {
        _issuing?.Dispose();
        _issuing = null;
    }

    public void Dispose() => Lock();

    // ------------------------------------------------------------------ key ceremony

    /// <summary>Creates the Root CA into <paramref name="folder"/> (offline media). Refuses to overwrite.</summary>
    public CeremonyResult CreateRoot(string commonName, string folder, ReadOnlySpan<char> passphrase, IEnumerable<string> participants)
    {
        Directory.CreateDirectory(folder);
        using var root = Factory.CreateRoot(commonName);
        var keyPath = Path.Combine(folder, "root-ca.key.pem");
        using (var rsa = root.GetRSAPrivateKey()!) KeyFiles.SaveEncrypted(rsa, keyPath, passphrase);
        var basePath = Path.Combine(folder, "root-ca");
        using var pub = X509CertificateLoader.LoadCertificate(root.RawData);
        KeyFiles.SaveCertificate(pub, basePath);
        var fp = Convert.ToHexString(SHA256.HashData(root.RawData));
        var record = WriteRecord(folder, "root", pub, fp, participants);
        return new(basePath + ".crt", keyPath, SerialNumbers.HexOf(root), fp, record);
    }

    /// <summary>
    /// Creates the Issuing CA under the Root and signs the first (empty) Root CRL. The Root key is
    /// loaded only for this call.
    /// </summary>
    public (CeremonyResult Issuing, string RootCrlPath) CreateIssuing(string rootCertPath, string rootKeyPath, ReadOnlySpan<char> rootPassphrase,
        string commonName, string issuingFolder, ReadOnlySpan<char> issuingPassphrase, IEnumerable<string> participants)
    {
        Directory.CreateDirectory(issuingFolder);
        using var root = KeyFiles.LoadCaWithKey(rootCertPath, rootKeyPath, rootPassphrase);
        using var issuing = Factory.CreateIssuing(root, commonName);
        var keyPath = Path.Combine(issuingFolder, "issuing-ca.key.pem");
        using (var rsa = issuing.GetRSAPrivateKey()!) KeyFiles.SaveEncrypted(rsa, keyPath, issuingPassphrase);
        var basePath = Path.Combine(issuingFolder, "issuing-ca");
        using var pub = X509CertificateLoader.LoadCertificate(issuing.RawData);
        KeyFiles.SaveCertificate(pub, basePath);
        var fp = Convert.ToHexString(SHA256.HashData(issuing.RawData));
        var record = WriteRecord(issuingFolder, "issuing", pub, fp, participants);

        var crl = Crls.Build(root, ProfileSet.Root, BigInteger.One, []);
        var crlPath = Path.Combine(Path.GetDirectoryName(rootCertPath)!, "root-ca-crl-1.crl");
        File.WriteAllBytes(crlPath, crl);
        return (new(basePath + ".crt", keyPath, SerialNumbers.HexOf(issuing), fp, record), crlPath);
    }

    /// <summary>Signs a new Root CRL (yearly, or after revoking an Issuing CA). Returns the CRL bytes.</summary>
    public async Task<byte[]> SignRootCrlAsync(string rootCertPath, string rootKeyPath, string rootPassphrase, CancellationToken ct = default)
    {
        using var root = KeyFiles.LoadCaWithKey(rootCertPath, rootKeyPath, rootPassphrase);
        var serial = SerialNumbers.HexOf(root);
        var rev = await Client.RevocationsAsync(serial, ct).ConfigureAwait(false);
        var crl = Crls.Build(root, ProfileSet.Root, new BigInteger(rev.LastCrlNumber + 1),
            rev.Entries.Select(e => new RevokedEntry(e.SerialHex, DateTimeOffset.Parse(e.RevokedAt, System.Globalization.CultureInfo.InvariantCulture), "caCompromise")));
        await Client.UploadCrlAsync(new CrlUpload(serial, Convert.ToBase64String(crl)), ct).ConfigureAwait(false);
        return crl;
    }

    public async Task PublishHierarchyAsync(string rootCertPath, string issuingCertPath, string? rootCrlPath, CancellationToken ct = default)
    {
        using var root = X509CertificateLoader.LoadCertificateFromFile(rootCertPath);
        using var issuing = X509CertificateLoader.LoadCertificateFromFile(issuingCertPath);
        await Client.PublishCaCertAsync(new CaCertUpload("root", root.ExportCertificatePem()), ct).ConfigureAwait(false);
        if (rootCrlPath is not null && File.Exists(rootCrlPath))
            await Client.UploadCrlAsync(new CrlUpload(SerialNumbers.HexOf(root), Convert.ToBase64String(File.ReadAllBytes(rootCrlPath))), ct).ConfigureAwait(false);
        await Client.PublishCaCertAsync(new CaCertUpload("issuing", issuing.ExportCertificatePem()), ct).ConfigureAwait(false);
    }

    private string WriteRecord(string folder, string role, X509Certificate2 cert, string fp, IEnumerable<string> participants)
    {
        var path = Path.Combine(folder, $"{role}-ca-ceremony-record.txt");
        var sb = new StringBuilder();
        sb.AppendLine($"Key ceremony record: {role} CA");
        sb.AppendLine($"Date (UTC):          {_time.GetUtcNow():yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"Subject:             {cert.Subject}");
        sb.AppendLine($"Serial (hex):        {SerialNumbers.HexOf(cert)}");
        sb.AppendLine($"Valid:               {cert.NotBefore.ToUniversalTime():yyyy-MM-dd} to {cert.NotAfter.ToUniversalTime():yyyy-MM-dd}");
        sb.AppendLine($"SHA-256 fingerprint: {fp}");
        sb.AppendLine($"Key:                 {cert.GetRSAPublicKey()?.KeySize} bit RSA, stored encrypted (AES-256, PBKDF2-SHA256)");
        sb.AppendLine("Participants:");
        foreach (var p in participants.Where(p => !string.IsNullOrWhiteSpace(p))) sb.AppendLine($"  - {p.Trim()}");
        sb.AppendLine();
        sb.AppendLine("Signatures: ______________________   ______________________");
        File.WriteAllText(path, sb.ToString());
        return path;
    }

    // ------------------------------------------------------------------ daily operations

    public async Task<ImportResult> ImportSubscribersAsync(IReadOnlyList<SubscriberInfo> subscribers, bool sendInvites, CancellationToken ct = default) =>
        await Client.ImportAsync(new ImportRequest(subscribers.Select(s => new SubscriberDto(s.Email, s.FullName, s.Org, s.OrgUnit, s.TaxCode)).ToList(), sendInvites), ct).ConfigureAwait(false);

    public static CsvResult ParseCsv(string text) => SubscriberCsv.Parse(text);

    /// <summary>Approves a pending request: signs its CSR under the profile and uploads the certificate.</summary>
    public async Task<string> ApproveAsync(RequestDto request, CancellationToken ct = default)
    {
        if (request.Status != "pending") throw new InvalidOperationException("Only pending requests can be approved.");
        var subscriber = new SubscriberInfo(request.Email, request.FullName, request.Org, request.OrgUnit, request.TaxCode);
        using var cert = Factory.IssueFromCsr(Issuing, request.CsrPem ?? throw new InvalidOperationException("The request has no CSR."), subscriber);
        var r = await Client.UploadCertificateAsync(new UploadCertificate(request.SubscriberId, request.Id, cert.ExportCertificatePem(), false, null), ct).ConfigureAwait(false);
        return r.SerialHex;
    }

    /// <summary>
    /// Fallback flow: generates the key here, uploads the encrypted PKCS#12 for one download
    /// through the portal, and returns the password for the administrator to hand over in person.
    /// </summary>
    public async Task<(string SerialHex, string Password)> IssueWithGeneratedKeyAsync(long subscriberId, SubscriberInfo subscriber, X509Certificate2 root, CancellationToken ct = default)
    {
        var (cert, key) = Factory.IssueWithGeneratedKey(Issuing, subscriber);
        using (cert)
        using (key)
        using (var withKey = cert.CopyWithPrivateKey(key))
        using (var issuingPub = X509CertificateLoader.LoadCertificate(Issuing.RawData))
        {
            var password = KeyFiles.GeneratePassword();
            var p12 = KeyFiles.ExportPkcs12(withKey, [issuingPub, root], password);
            var r = await Client.UploadCertificateAsync(new UploadCertificate(subscriberId, null, cert.ExportCertificatePem(), true, Convert.ToBase64String(p12)), ct).ConfigureAwait(false);
            return (r.SerialHex, password);
        }
    }

    public async Task RevokeAsync(string serialHex, string reason, bool publishCrl = true, CancellationToken ct = default)
    {
        await Client.RevokeAsync(serialHex, reason, ct).ConfigureAwait(false);
        if (publishCrl && IsUnlocked) await PublishIssuingCrlAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Signs and uploads a new Issuing CRL from the registry's revocation list.</summary>
    public async Task<CrlUploadResult> PublishIssuingCrlAsync(CancellationToken ct = default)
    {
        var serial = SerialNumbers.HexOf(Issuing);
        var rev = await Client.RevocationsAsync(serial, ct).ConfigureAwait(false);
        var crl = Crls.Build(Issuing, ProfileSet.Issuing, new BigInteger(rev.LastCrlNumber + 1),
            rev.Entries.Select(e => new RevokedEntry(e.SerialHex, DateTimeOffset.Parse(e.RevokedAt, System.Globalization.CultureInfo.InvariantCulture), e.Reason)));
        return await Client.UploadCrlAsync(new CrlUpload(serial, Convert.ToBase64String(crl)), ct).ConfigureAwait(false);
    }

    /// <summary>Has the Worker generate a new OCSP responder key, signs its CSR and activates it.</summary>
    public async Task<DateTime> RenewOcspResponderAsync(string commonName, CancellationToken ct = default)
    {
        var csr = await Client.NewOcspKeyAsync(ct).ConfigureAwait(false);
        using var cert = Factory.IssueOcspResponder(Issuing, csr.CsrPem, commonName);
        await Client.UploadOcspCertAsync(new OcspCertUpload(cert.ExportCertificatePem()), ct).ConfigureAwait(false);
        return cert.NotAfter;
    }

    /// <summary>Exports the whole audit trail as CSV; returns whether every page's hash chain verified.</summary>
    public async Task<bool> ExportAuditCsvAsync(string path, CancellationToken ct = default)
    {
        var verified = true;
        long after = 0;
        await using var w = new StreamWriter(path, false, new UTF8Encoding(true));
        await w.WriteLineAsync("id,ts,actor_type,actor_id,action,entity,entity_id,detail_json,hash").ConfigureAwait(false);
        while (true)
        {
            var page = await Client.AuditAsync(after, 500, ct).ConfigureAwait(false);
            verified &= page.ChainVerified;
            if (page.Entries.Count == 0) break;
            foreach (var e in page.Entries)
                await w.WriteLineAsync(string.Join(',', e.Id, Csv(e.Ts), Csv(e.ActorType), Csv(e.ActorId), Csv(e.Action), Csv(e.Entity), Csv(e.EntityId), Csv(e.DetailJson), Csv(e.Hash))).ConfigureAwait(false);
            after = page.Entries[^1].Id;
        }
        return verified;
    }

    private static string Csv(string? v) => v is null ? "" : "\"" + v.Replace("\"", "\"\"") + "\"";
}
