using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace PrivateCa.Core.Api;

public sealed class WorkerApiException(int status, string message) : Exception(message)
{
    public int Status { get; } = status;
}

/// <summary>
/// Admin API client. Every call carries the Cloudflare Access service token (when configured)
/// and a per-request signature from <see cref="AdminCommandSigner"/>.
/// </summary>
public sealed class WorkerClient
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.Never,
    };

    private readonly HttpClient _http;
    private readonly AdminCommandSigner? _signer;
    private readonly string? _accessClientId;
    private readonly string? _accessClientSecret;

    public WorkerClient(HttpClient http, Uri apiBase, AdminCommandSigner? signer, string? accessClientId = null, string? accessClientSecret = null)
    {
        if (apiBase.Scheme != Uri.UriSchemeHttps && !apiBase.IsLoopback)
            throw new ArgumentException("The admin API must be reached over HTTPS.");
        _http = http;
        _http.BaseAddress = apiBase;
        _signer = signer;
        _accessClientId = accessClientId;
        _accessClientSecret = accessClientSecret;
    }

    public Task BootstrapAsync(BootstrapRequest r, CancellationToken ct = default) => SendAsync<object>(HttpMethod.Post, "/api/admin/bootstrap", r, ct, sign: false);
    public Task<StatusDto> StatusAsync(CancellationToken ct = default) => SendAsync<StatusDto>(HttpMethod.Get, "/api/admin/status", null, ct);
    public Task<SubscriberList> SubscribersAsync(CancellationToken ct = default) => SendAsync<SubscriberList>(HttpMethod.Get, "/api/admin/subscribers", null, ct);
    public Task<ImportResult> ImportAsync(ImportRequest r, CancellationToken ct = default) => SendAsync<ImportResult>(HttpMethod.Post, "/api/admin/subscribers/import", r, ct);
    public Task SetSubscriberStatusAsync(long id, string status, CancellationToken ct = default) => SendAsync<object>(HttpMethod.Post, $"/api/admin/subscribers/{id}/status", new { status }, ct);
    public Task<RequestList> RequestsAsync(string status = "pending", CancellationToken ct = default) => SendAsync<RequestList>(HttpMethod.Get, $"/api/admin/requests?status={Uri.EscapeDataString(status)}", null, ct);
    public Task RejectAsync(string requestId, string note, CancellationToken ct = default) => SendAsync<object>(HttpMethod.Post, $"/api/admin/requests/{Uri.EscapeDataString(requestId)}/reject", new RejectRequest(note), ct);
    public Task<UploadResult> UploadCertificateAsync(UploadCertificate r, CancellationToken ct = default) => SendAsync<UploadResult>(HttpMethod.Post, "/api/admin/certificates", r, ct);
    public Task<CertificateList> CertificatesAsync(string? status = null, CancellationToken ct = default) => SendAsync<CertificateList>(HttpMethod.Get, "/api/admin/certificates" + (status is null ? "" : $"?status={Uri.EscapeDataString(status)}"), null, ct);
    public Task RevokeAsync(string serialHex, string reason, CancellationToken ct = default) => SendAsync<object>(HttpMethod.Post, $"/api/admin/certificates/{serialHex}/revoke", new RevokeRequest(reason), ct);
    public Task<RevocationList> RevocationsAsync(string issuerSerial, CancellationToken ct = default) => SendAsync<RevocationList>(HttpMethod.Get, $"/api/admin/revocations?issuer_serial={issuerSerial}", null, ct);
    public Task RevokeIssuingCaAsync(string serialHex, CancellationToken ct = default) => SendAsync<object>(HttpMethod.Post, $"/api/admin/ca-certs/{serialHex}/revoke", new { }, ct);
    public Task PublishCaCertAsync(CaCertUpload r, CancellationToken ct = default) => SendAsync<object>(HttpMethod.Post, "/api/admin/ca-certs", r, ct);
    public Task<CrlUploadResult> UploadCrlAsync(CrlUpload r, CancellationToken ct = default) => SendAsync<CrlUploadResult>(HttpMethod.Post, "/api/admin/crls", r, ct);
    public Task<OcspCsr> NewOcspKeyAsync(CancellationToken ct = default) => SendAsync<OcspCsr>(HttpMethod.Post, "/api/admin/ocsp/csr", new { }, ct);
    public Task UploadOcspCertAsync(OcspCertUpload r, CancellationToken ct = default) => SendAsync<object>(HttpMethod.Post, "/api/admin/ocsp/cert", r, ct);
    public Task<AuditList> AuditAsync(long afterId = 0, int limit = 500, CancellationToken ct = default) => SendAsync<AuditList>(HttpMethod.Get, $"/api/admin/audit?after_id={afterId}&limit={limit}", null, ct);
    public Task AddAdminKeyAsync(BootstrapRequest r, CancellationToken ct = default) => SendAsync<object>(HttpMethod.Post, "/api/admin/admin-keys", r, ct);

    private async Task<T> SendAsync<T>(HttpMethod method, string pathAndQuery, object? body, CancellationToken ct, bool sign = true)
    {
        var bytes = body is null ? [] : JsonSerializer.SerializeToUtf8Bytes(body, body.GetType(), Json);
        using var req = new HttpRequestMessage(method, pathAndQuery);
        if (body is not null)
        {
            req.Content = new ByteArrayContent(bytes);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        if (_accessClientId is not null && _accessClientSecret is not null)
        {
            req.Headers.Add("CF-Access-Client-Id", _accessClientId);
            req.Headers.Add("CF-Access-Client-Secret", _accessClientSecret);
        }
        if (sign)
        {
            if (_signer is null) throw new InvalidOperationException("The admin signing key is not loaded.");
            foreach (var (k, v) in _signer.Sign(method.Method, pathAndQuery, bytes)) req.Headers.Add(k, v);
        }

        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            string msg = text;
            try { msg = JsonDocument.Parse(text).RootElement.GetProperty("error").GetString() ?? text; } catch (JsonException) { } catch (KeyNotFoundException) { } catch (InvalidOperationException) { }
            throw new WorkerApiException((int)resp.StatusCode, $"{(int)resp.StatusCode}: {msg}");
        }
        if (typeof(T) == typeof(object)) return default!;
        return JsonSerializer.Deserialize<T>(text, Json) ?? throw new WorkerApiException(500, "Empty response.");
    }
}
