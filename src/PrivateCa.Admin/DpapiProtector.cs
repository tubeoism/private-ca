using System.Security.Cryptography;
using System.Text;
using PrivateCa.Core.Operations;

namespace PrivateCa.Admin;

/// <summary>Windows DPAPI, current-user scope: only this Windows account can read the value.</summary>
public sealed class DpapiProtector : ISecretProtector
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("private-ca admin console v1");

    public string Protect(string plaintext) =>
        string.IsNullOrEmpty(plaintext) ? "" :
        Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(plaintext), Entropy, DataProtectionScope.CurrentUser));

    public string Unprotect(string protectedText) =>
        string.IsNullOrEmpty(protectedText) ? "" :
        Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(protectedText), Entropy, DataProtectionScope.CurrentUser));
}
