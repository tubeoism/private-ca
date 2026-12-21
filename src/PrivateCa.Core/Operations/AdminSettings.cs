using System.Text.Json;

namespace PrivateCa.Core.Operations;

/// <summary>Protects small secrets at rest (Windows: DPAPI current-user scope).</summary>
public interface ISecretProtector
{
    string Protect(string plaintext);
    string Unprotect(string protectedText);
}

/// <summary>
/// Admin console settings. Paths point at encrypted key files; the only secret kept here is
/// the Cloudflare Access client secret, protected with <see cref="ISecretProtector"/>.
/// </summary>
public sealed class AdminSettings
{
    public string ApiBaseUrl { get; set; } = "";
    public string PublicBaseUrl { get; set; } = "";
    public string OrgName { get; set; } = "";
    public string Country { get; set; } = "VN";
    public string AccessClientId { get; set; } = "";
    public string AccessClientSecretProtected { get; set; } = "";
    public string AdminKeyPath { get; set; } = "";
    public string RootCertPath { get; set; } = "";
    public string IssuingCertPath { get; set; } = "";
    public string IssuingKeyPath { get; set; } = "";
    public string OcspResponderCommonName { get; set; } = "";
    public int CrlResignHours { get; set; } = 24;

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static string DefaultPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "PrivateCa", "settings.json");

    public static AdminSettings Load(string? path = null)
    {
        path ??= DefaultPath;
        return File.Exists(path) ? JsonSerializer.Deserialize<AdminSettings>(File.ReadAllText(path), Options) ?? new() : new();
    }

    public void Save(string? path = null)
    {
        path ??= DefaultPath;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(this, Options));
    }

    public Profiles.DeploymentConfig Deployment => new(PublicBaseUrl.TrimEnd('/'), OrgName.Trim(), Country.Trim().ToUpperInvariant());
}
