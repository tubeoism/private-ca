using System.Security.Cryptography;
using System.Text;

namespace PrivateCa.Core.Api;

/// <summary>
/// Signs every admin API call with the administrator's ECDSA P-256 key. The Worker verifies the
/// signature against a registered admin key, rejects stale timestamps and replayed nonces, and
/// stores the signature in the audit log for non-repudiation.
/// </summary>
public sealed class AdminCommandSigner(ECDsa key, TimeProvider? time = null)
{
    public const string Scheme = "PCA-ADMIN-V1";
    public const string HeaderKeyId = "X-PCA-Key-Id";
    public const string HeaderTimestamp = "X-PCA-Timestamp";
    public const string HeaderNonce = "X-PCA-Nonce";
    public const string HeaderSignature = "X-PCA-Signature";

    private readonly TimeProvider _time = time ?? TimeProvider.System;

    public string KeyId { get; } = KeyIdFor(key.ExportSubjectPublicKeyInfo());

    public string PublicKeySpkiBase64 { get; } = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());

    public static string KeyIdFor(byte[] spki) => Convert.ToHexStringLower(SHA256.HashData(spki))[..16];

    public static string Canonical(string method, string pathAndQuery, string timestamp, string nonce, ReadOnlySpan<byte> body) =>
        string.Join('\n', Scheme, method.ToUpperInvariant(), pathAndQuery, timestamp, nonce,
            Convert.ToHexStringLower(SHA256.HashData(body)));

    public IReadOnlyDictionary<string, string> Sign(string method, string pathAndQuery, ReadOnlySpan<byte> body)
    {
        var ts = _time.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
        var nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var canonical = Canonical(method, pathAndQuery, ts, nonce, body);
        // IEEE P1363 (r||s), the format WebCrypto verifies.
        var sig = key.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return new Dictionary<string, string>
        {
            [HeaderKeyId] = KeyId,
            [HeaderTimestamp] = ts,
            [HeaderNonce] = nonce,
            [HeaderSignature] = Base64Url(sig),
        };
    }

    private static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
