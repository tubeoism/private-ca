using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using PrivateCa.Core.Api;
using PrivateCa.Core.Issuance;
using PrivateCa.Core.Operations;
using PrivateCa.Core.Profiles;

namespace PrivateCa.E2E;

/// <summary>
/// Full round trip against a local Worker (wrangler dev, DEV_MODE=1): key ceremony, publication,
/// import, portal request, approval, CRL, OCSP, self-revocation and the fallback PKCS#12.
/// Run with worker/scripts/e2e.sh, which starts the Worker and sets PCA_E2E_URL.
/// </summary>
public sealed class EndToEndTests
{
    private static readonly string? BaseUrl = Environment.GetEnvironmentVariable("PCA_E2E_URL");
    private const string Pass = "correct horse battery staple e2e";

    [Fact]
    public async Task Full_lifecycle()
    {
        if (string.IsNullOrEmpty(BaseUrl)) return; // only under scripts/e2e.sh
        var dir = Directory.CreateTempSubdirectory("pca-e2e-");
        try { await Run(dir.FullName); }
        finally { dir.Delete(true); }
    }

    private static async Task Run(string dir)
    {
        string P(string n) => Path.Combine(dir, n);
        var config = new DeploymentConfig(BaseUrl!, "Example Company Ltd", "VN");

        // Admin key and bootstrap.
        using var adminKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signer = new AdminCommandSigner(adminKey);
        var client = new WorkerClient(new HttpClient(), new Uri(BaseUrl!), signer);
        await client.BootstrapAsync(new BootstrapRequest(signer.KeyId, "e2e admin", signer.PublicKeySpkiBase64));

        using var ops = new CaOperations(ProfileSet.LoadEmbedded(), config, client);

        // Key ceremony.
        var root = ops.CreateRoot("Example Root CA R1", P("usb"), Pass, ["Administrator", "Witness"]);
        var (issuing, rootCrl) = ops.CreateIssuing(root.CertificatePath, root.KeyPath, Pass, "Example Issuing CA G1", P("issuing"), Pass, ["Administrator"]);
        Assert.Contains("Witness", File.ReadAllText(root.RecordPath));
        await ops.PublishHierarchyAsync(root.CertificatePath, issuing.CertificatePath, rootCrl);
        ops.UnlockIssuing(issuing.CertificatePath, issuing.KeyPath, Pass);
        await ops.PublishIssuingCrlAsync();
        // The OCSP URL is in every subscriber certificate, so the responder goes live first.
        await ops.RenewOcspResponderAsync("Example OCSP Responder G1");

        // Import two subscribers.
        var import = await ops.ImportSubscribersAsync(
        [
            new SubscriberInfo("alice@example.com", "Nguyen Thi Alice", "Example Company Ltd", "Finance", "0100000000"),
            new SubscriberInfo("bob@example.com", "Tran Van Bob", "Example Company Ltd", null, null),
        ], sendInvites: true);
        Assert.Equal(2, import.Created);
        Assert.Equal(2, import.Invited);

        // Alice signs in and requests a certificate with a key she generated.
        var alice = new PortalClient(BaseUrl!);
        await alice.SignInAsync("alice@example.com");
        using var aliceKey = RSA.Create(3072);
        var csr = new CertificateRequest("CN=browser", aliceKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
        var created = await alice.PostAsync("/api/portal/requests", new { type = "issue", csr_pem = csr });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        // Admin approves.
        var pending = await client.RequestsAsync();
        var request = Assert.Single(pending.Requests);
        var serial = await ops.ApproveAsync(request);

        // Alice downloads and the certificate matches her key and the profile.
        var dl = await alice.GetJsonAsync($"/api/portal/certificates/{serial}");
        using var cert = X509Certificate2.CreateFromPem(dl.GetProperty("cert_pem").GetString()!);
        Assert.Equal(aliceKey.ExportSubjectPublicKeyInfo(), cert.PublicKey.ExportSubjectPublicKeyInfo());
        Assert.Contains("0100000000", cert.Subject);
        Assert.Equal(2, dl.GetProperty("chain_pem").GetArrayLength());
        await alice.PostAsync($"/api/portal/certificates/{serial}/installed", new { });

        File.WriteAllText(P("user.pem"), cert.ExportCertificatePem());
        File.WriteAllText(P("issuing.pem"), dl.GetProperty("chain_pem")[0].GetString());
        File.WriteAllText(P("root.pem"), dl.GetProperty("chain_pem")[1].GetString());

        // CRL fetched from the CDP URL embedded in the certificate.
        var verifyRc = Verify(P, cert, expectRevoked: false, out var verifyOut);
        Assert.True(verifyRc == 0, verifyOut);

        // OCSP: the responder named in the certificate answers "good".
        Assert.Contains("http://localhost", string.Join(",", cert.Extensions.OfType<X509AuthorityInformationAccessExtension>().Single().EnumerateOcspUris()));
        Assert.Contains(": good", Ocsp(P));

        // Alice revokes with a step-up code; OCSP reflects it at once, the CRL after re-signing.
        await alice.PostAsync("/api/portal/step-up", new { });
        var code = await alice.LastCodeAsync("alice@example.com");
        var revoke = await alice.PostAsync($"/api/portal/certificates/{serial}/revoke", new { code, reason = "keyCompromise" });
        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.Contains(": revoked", Ocsp(P));
        await ops.PublishIssuingCrlAsync();
        Assert.NotEqual(0, Verify(P, cert, expectRevoked: true, out verifyOut));
        Assert.Contains("certificate revoked", verifyOut);

        // Fallback flow for Bob: admin-generated key, PKCS#12 downloadable once.
        var subs = await client.SubscribersAsync();
        var bob = subs.Subscribers.Single(s => s.Email == "bob@example.com");
        using var rootPub = X509CertificateLoader.LoadCertificateFromFile(root.CertificatePath);
        var (bobSerial, bobPassword) = await ops.IssueWithGeneratedKeyAsync(bob.Id!.Value, new SubscriberInfo(bob.Email, bob.FullName, bob.Org, bob.OrgUnit, bob.TaxCode), rootPub);
        var bobPortal = new PortalClient(BaseUrl!);
        await bobPortal.SignInAsync("bob@example.com");
        var bobDl = await bobPortal.GetJsonAsync($"/api/portal/certificates/{bobSerial}");
        var p12 = Convert.FromBase64String(bobDl.GetProperty("pkcs12_b64").GetString()!);
        using var loaded = X509CertificateLoader.LoadPkcs12(p12, bobPassword);
        Assert.True(loaded.HasPrivateKey);
        await bobPortal.PostAsync($"/api/portal/certificates/{bobSerial}/installed", new { });
        var again = await bobPortal.GetJsonAsync($"/api/portal/certificates/{bobSerial}");
        Assert.Equal(JsonValueKind.Null, again.GetProperty("pkcs12_b64").ValueKind);

        // Audit trail exports with an intact hash chain.
        Assert.True(await ops.ExportAuditCsvAsync(P("audit.csv")));
        Assert.Contains("certificate.revoke", File.ReadAllText(P("audit.csv")));
    }

    private static int Verify(Func<string, string> p, X509Certificate2 cert, bool expectRevoked, out string output)
    {
        var cdp = new Uri(BaseUrl!).GetLeftPart(UriPartial.Authority);
        var issuingSerial = SerialNumbers.HexOf(X509Certificate2.CreateFromPem(File.ReadAllText(p("issuing.pem"))));
        var rootSerial = SerialNumbers.HexOf(X509Certificate2.CreateFromPem(File.ReadAllText(p("root.pem"))));
        using var http = new HttpClient();
        File.WriteAllBytes(p("issuing.crl"), http.GetByteArrayAsync($"{cdp}/crl/{issuingSerial}.crl").Result);
        File.WriteAllBytes(p("root.crl"), http.GetByteArrayAsync($"{cdp}/crl/{rootSerial}.crl").Result);
        Run(["crl", "-inform", "DER", "-in", p("issuing.crl"), "-out", p("issuing.crl.pem")], out _);
        Run(["crl", "-inform", "DER", "-in", p("root.crl"), "-out", p("root.crl.pem")], out _);
        _ = expectRevoked;
        return Run(["verify", "-crl_check_all", "-x509_strict", "-purpose", "smimesign", "-CAfile", p("root.pem"), "-untrusted", p("issuing.pem"),
            "-CRLfile", p("issuing.crl.pem"), "-CRLfile", p("root.crl.pem"), p("user.pem")], out output);
    }

    private static string Ocsp(Func<string, string> p)
    {
        File.WriteAllText(p("chain.pem"), File.ReadAllText(p("root.pem")) + File.ReadAllText(p("issuing.pem")));
        var rc = Run(["ocsp", "-issuer", p("issuing.pem"), "-cert", p("user.pem"), "-url", $"{BaseUrl}/ocsp", "-CAfile", p("chain.pem"), "-resp_text"], out var output);
        Assert.True(rc == 0, output);
        Assert.Contains("Response verify OK", output);
        return output;
    }

    private static int Run(string[] args, out string output)
    {
        var psi = new ProcessStartInfo("openssl") { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi)!;
        output = proc.StandardOutput.ReadToEnd() + proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        return proc.ExitCode;
    }
}

internal sealed class PortalClient
{
    private readonly HttpClient _http;
    private readonly string _origin;

    public PortalClient(string baseUrl)
    {
        _origin = baseUrl.TrimEnd('/');
        _http = new HttpClient(new HttpClientHandler { CookieContainer = new CookieContainer() }) { BaseAddress = new Uri(baseUrl) };
    }

    public async Task<HttpResponseMessage> PostAsync(string path, object body)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body) };
        req.Headers.Add("Origin", _origin);
        var r = await _http.SendAsync(req);
        if (!r.IsSuccessStatusCode && (int)r.StatusCode != 201)
            throw new HttpRequestException($"{path}: {(int)r.StatusCode} {await r.Content.ReadAsStringAsync()}");
        return r;
    }

    public async Task<JsonElement> GetJsonAsync(string path)
    {
        var r = await _http.GetAsync(path);
        r.EnsureSuccessStatusCode();
        return JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement.Clone();
    }

    public async Task<string> LastCodeAsync(string email)
    {
        var o = await GetJsonAsync($"/api/dev/outbox?email={Uri.EscapeDataString(email)}");
        var text = o.GetProperty("text").GetString()!;
        return System.Text.RegularExpressions.Regex.Match(text, @"\d{6}").Value;
    }

    public async Task SignInAsync(string email)
    {
        await PostAsync("/api/portal/otp/request", new { email });
        await PostAsync("/api/portal/otp/verify", new { email, code = await LastCodeAsync(email) });
    }
}
