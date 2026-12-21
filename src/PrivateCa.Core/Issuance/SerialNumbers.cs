using System.Security.Cryptography;

namespace PrivateCa.Core.Issuance;

public static class SerialNumbers
{
    /// <summary>
    /// Random serial whose first byte is 0x01..0x7F, so the DER INTEGER is positive, has no
    /// leading zero byte and its hex form always has exactly <paramref name="length"/> bytes.
    /// </summary>
    public static byte[] New(int length = 16)
    {
        if (length is < 8 or > 20) throw new ArgumentOutOfRangeException(nameof(length));
        var b = RandomNumberGenerator.GetBytes(length);
        b[0] = (byte)RandomNumberGenerator.GetInt32(0x01, 0x80);
        return b;
    }

    public static string ToHex(ReadOnlySpan<byte> serial) => Convert.ToHexStringLower(serial);

    public static byte[] FromHex(string hex) => Convert.FromHexString(hex);

    /// <summary>Lower-case hex of a certificate's serial, as used in CRL/AIA URLs and the registry.</summary>
    public static string HexOf(System.Security.Cryptography.X509Certificates.X509Certificate2 cert) =>
        Convert.ToHexStringLower(cert.SerialNumberBytes.Span);
}
