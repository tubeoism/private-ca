using System.Text.RegularExpressions;

namespace PrivateCa.Core.Profiles;

/// <summary>
/// Deployment-specific values that end up inside issued certificates. They can never be changed
/// for a certificate once issued, so every issuance validates them first.
/// </summary>
public sealed record DeploymentConfig(string BaseUrl, string OrgName, string Country)
{
    public string BaseHost => new Uri(BaseUrl).Host;

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(BaseUrl))
            throw new InvalidOperationException("The public base URL is not set. Issuance is blocked until it is configured.");
        if (!Uri.TryCreate(BaseUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp)
            throw new InvalidOperationException("The public base URL must be an absolute http:// URL (CRL and AIA are served over plain HTTP).");
        if (uri.AbsolutePath != "/" || BaseUrl.EndsWith('/') || !string.IsNullOrEmpty(uri.Query))
            throw new InvalidOperationException("The public base URL must be scheme and host only, without a path or trailing slash.");
        if (string.IsNullOrWhiteSpace(OrgName))
            throw new InvalidOperationException("The organisation name is not set.");
        if (!Regex.IsMatch(Country ?? "", "^[A-Z]{2}$"))
            throw new InvalidOperationException("The country must be a two-letter ISO 3166 code in capitals.");
    }
}
