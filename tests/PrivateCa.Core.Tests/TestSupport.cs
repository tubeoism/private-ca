using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PrivateCa.Core.Issuance;
using PrivateCa.Core.Profiles;

namespace PrivateCa.Core.Tests;

public sealed class FixedTime(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>One Root + Issuing hierarchy shared by the tests (RSA 4096 generation is slow).</summary>
public sealed class HierarchyFixture : IDisposable
{
    public static readonly DeploymentConfig Config = new("http://pki.example.com", "Example Company Ltd", "VN");
    public ProfileSet Profiles { get; } = ProfileSet.LoadEmbedded();
    public CertificateFactory Factory { get; }
    public X509Certificate2 Root { get; }
    public X509Certificate2 Issuing { get; }

    public HierarchyFixture()
    {
        Factory = new CertificateFactory(Profiles, Config);
        Root = Factory.CreateRoot("Example Root CA R1");
        Issuing = Factory.CreateIssuing(Root, "Example Issuing CA G1");
    }

    public static string NewCsr(int bits = 3072, string subject = "CN=whatever the browser put")
    {
        using var rsa = RSA.Create(bits);
        return new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
    }

    public static readonly SubscriberInfo Alice = new("alice@example.com", "Nguyen Thi Alice", "Example Company Ltd", "Finance", "0100000000");

    public void Dispose()
    {
        Root.Dispose();
        Issuing.Dispose();
    }
}

[CollectionDefinition("hierarchy")]
public sealed class HierarchyCollection : ICollectionFixture<HierarchyFixture>;

public static class OpenSsl
{
    public static bool Available { get; } = Probe();

    private static bool Probe()
    {
        try { return Run(["version"], out _) == 0; } catch { return false; }
    }

    public static int Run(string[] args, out string output)
    {
        var psi = new ProcessStartInfo("openssl") { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        return p.ExitCode;
    }
}
