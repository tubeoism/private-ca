using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PrivateCa.Core.Keys;

/// <summary>
/// Encrypted PKCS#8 key files (AES-256-CBC, PBKDF2-SHA256). Used for the Root CA key on USB
/// media, the Issuing CA key and the admin command-signing key.
/// </summary>
public static class KeyFiles
{
    public const int MinPassphraseLength = 20;
    public const int Pbkdf2Iterations = 600_000;
    public const int Pkcs12Iterations = 100_000;

    public static void ValidatePassphrase(ReadOnlySpan<char> passphrase)
    {
        if (passphrase.Length < MinPassphraseLength)
            throw new ArgumentException($"The passphrase must have at least {MinPassphraseLength} characters.");
    }

    public static string ExportEncryptedPem(AsymmetricAlgorithm key, ReadOnlySpan<char> passphrase)
    {
        ValidatePassphrase(passphrase);
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, Pbkdf2Iterations);
        return key.ExportEncryptedPkcs8PrivateKeyPem(passphrase, pbe);
    }

    /// <summary>Writes the key without ever placing the plaintext key on disk. Refuses to overwrite.</summary>
    public static void SaveEncrypted(AsymmetricAlgorithm key, string path, ReadOnlySpan<char> passphrase)
    {
        var pem = ExportEncryptedPem(key, passphrase);
        using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        using var w = new StreamWriter(fs);
        w.Write(pem);
    }

    public static RSA LoadRsa(string path, ReadOnlySpan<char> passphrase)
    {
        var rsa = RSA.Create();
        try { rsa.ImportFromEncryptedPem(File.ReadAllText(path), passphrase); }
        catch (CryptographicException ex) { rsa.Dispose(); throw new CryptographicException("Wrong passphrase or damaged key file.", ex); }
        return rsa;
    }

    public static ECDsa LoadEcdsa(string path, ReadOnlySpan<char> passphrase)
    {
        var ec = ECDsa.Create();
        try { ec.ImportFromEncryptedPem(File.ReadAllText(path), passphrase); }
        catch (CryptographicException ex) { ec.Dispose(); throw new CryptographicException("Wrong passphrase or damaged key file.", ex); }
        return ec;
    }

    /// <summary>Loads a CA certificate (PEM or DER) and attaches its decrypted private key.</summary>
    public static X509Certificate2 LoadCaWithKey(string certPath, string keyPath, ReadOnlySpan<char> passphrase)
    {
        using var cert = X509CertificateLoader.LoadCertificateFromFile(certPath);
        using var rsa = LoadRsa(keyPath, passphrase);
        using var probe = cert.GetRSAPublicKey() ?? throw new CryptographicException("The certificate is not RSA.");
        if (!probe.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(rsa.ExportSubjectPublicKeyInfo()))
            throw new CryptographicException("The key file does not belong to this certificate.");
        return cert.CopyWithPrivateKey(rsa);
    }

    public static void SaveCertificate(X509Certificate2 cert, string basePathWithoutExtension)
    {
        File.WriteAllBytes(basePathWithoutExtension + ".crt", cert.Export(X509ContentType.Cert));
        File.WriteAllText(basePathWithoutExtension + ".cer.pem", cert.ExportCertificatePem());
    }

    /// <summary>
    /// PKCS#12 for the fallback (admin-generated key) flow, AES-256 + SHA-256 MAC. The iteration
    /// count stays below the 300,000 limit that .NET and Windows loaders apply by default.
    /// </summary>
    public static byte[] ExportPkcs12(X509Certificate2 certWithKey, IEnumerable<X509Certificate2> chain, string password)
    {
        var collection = new X509Certificate2Collection { certWithKey };
        foreach (var c in chain) collection.Add(c);
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, Pkcs12Iterations);
        return collection.ExportPkcs12(pbe, password) ?? throw new CryptographicException("PKCS#12 export failed.");
    }

    public static string GeneratePassword(int length = 20)
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
        return RandomNumberGenerator.GetString(alphabet, length);
    }
}
