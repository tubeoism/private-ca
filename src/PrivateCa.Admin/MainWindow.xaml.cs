using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Win32;
using PrivateCa.Core.Api;
using PrivateCa.Core.Issuance;
using PrivateCa.Core.Keys;
using PrivateCa.Core.Operations;
using PrivateCa.Core.Profiles;
using PrivateCa.Core.Registry;

namespace PrivateCa.Admin;

public partial class MainWindow : Window
{
    private readonly ISecretProtector _protector = new DpapiProtector();
    private readonly ProfileSet _profiles = ProfileSet.LoadEmbedded();
    private readonly DispatcherTimer _crlTimer = new();
    private AdminSettings _settings;
    private ECDsa? _adminKey;
    private WorkerClient? _client;
    private CaOperations? _ops;
    private CsvResult? _csv;

    public MainWindow()
    {
        InitializeComponent();
        _settings = AdminSettings.Load();
        ShowSettings();
        _crlTimer.Tick += async (_, _) => await Guard("Tự ký lại CRL", async () =>
        {
            var r = await Ops.PublishIssuingCrlAsync();
            Write($"CRL số {r.CrlNumber} đã tải lên, hết hạn {r.NextUpdate}.");
        });
        Closed += (_, _) => LockAll();
    }

    // ------------------------------------------------------------------ helpers

    private CaOperations Ops => _ops ?? throw new InvalidOperationException("Hãy mở khóa trước.");
    private WorkerClient Client => _client ?? throw new InvalidOperationException("Hãy mở khóa khóa admin trước.");

    private void Write(string line) =>
        Log.AppendText($"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {line}{Environment.NewLine}");

    private async Task Guard(string what, Func<Task> action)
    {
        IsEnabled = false;
        try { await action(); }
        catch (Exception ex)
        {
            Write($"{what}: lỗi: {ex.Message}");
            MessageBox.Show(this, ex.Message, what, MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { IsEnabled = true; }
    }

    private bool Confirm(string text) =>
        MessageBox.Show(this, text, "Xác nhận", MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes;

    private static string? PickFile(string filter)
    {
        var d = new OpenFileDialog { Filter = filter };
        return d.ShowDialog() == true ? d.FileName : null;
    }

    private static string? PickFolder()
    {
        var d = new OpenFolderDialog();
        return d.ShowDialog() == true ? d.FolderName : null;
    }

    private static void RequireMatch(PasswordBox a, PasswordBox b)
    {
        if (a.Password != b.Password) throw new InvalidOperationException("Hai mật khẩu không khớp.");
        KeyFiles.ValidatePassphrase(a.Password);
    }

    private static string SelectedTag(ComboBox c) => (c.SelectedItem as ComboBoxItem)?.Tag as string ?? "";

    // ------------------------------------------------------------------ settings

    private void ShowSettings()
    {
        PublicBaseUrl.Text = _settings.PublicBaseUrl;
        OrgName.Text = _settings.OrgName;
        Country.Text = _settings.Country;
        ApiBaseUrl.Text = _settings.ApiBaseUrl;
        AccessClientId.Text = _settings.AccessClientId;
        AdminKeyPath.Text = _settings.AdminKeyPath;
        RootCertPath.Text = _settings.RootCertPath;
        IssuingCertPath.Text = _settings.IssuingCertPath;
        IssuingKeyPath.Text = _settings.IssuingKeyPath;
        OcspCn.Text = _settings.OcspResponderCommonName;
        CrlHours.Text = _settings.CrlResignHours.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        _settings.PublicBaseUrl = PublicBaseUrl.Text.Trim();
        _settings.OrgName = OrgName.Text.Trim();
        _settings.Country = Country.Text.Trim().ToUpperInvariant();
        _settings.ApiBaseUrl = ApiBaseUrl.Text.Trim();
        _settings.AccessClientId = AccessClientId.Text.Trim();
        if (AccessClientSecret.Password.Length > 0)
            _settings.AccessClientSecretProtected = _protector.Protect(AccessClientSecret.Password);
        _settings.AdminKeyPath = AdminKeyPath.Text.Trim();
        _settings.RootCertPath = RootCertPath.Text.Trim();
        _settings.IssuingCertPath = IssuingCertPath.Text.Trim();
        _settings.IssuingKeyPath = IssuingKeyPath.Text.Trim();
        _settings.OcspResponderCommonName = OcspCn.Text.Trim();
        _settings.CrlResignHours = int.TryParse(CrlHours.Text, out var h) && h is >= 1 and <= 144 ? h : 24;
        try
        {
            _settings.Deployment.Validate();
        }
        catch (InvalidOperationException ex)
        {
            MessageBox.Show(this, ex.Message, "Cấu hình chưa hợp lệ", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        _settings.Save();
        AccessClientSecret.Clear();
        Write("Đã lưu cấu hình.");
    }

    private void PickAdminKey_Click(object s, RoutedEventArgs e) { if (PickFile("Khóa PEM|*.pem") is { } f) AdminKeyPath.Text = f; }
    private void PickSettingsRootCert_Click(object s, RoutedEventArgs e) { if (PickFile("Chứng chỉ|*.crt;*.cer;*.pem") is { } f) RootCertPath.Text = f; }
    private void PickIssuingCert_Click(object s, RoutedEventArgs e) { if (PickFile("Chứng chỉ|*.crt;*.cer;*.pem") is { } f) IssuingCertPath.Text = f; }
    private void PickIssuingKey_Click(object s, RoutedEventArgs e) { if (PickFile("Khóa PEM|*.pem") is { } f) IssuingKeyPath.Text = f; }

    private WorkerClient NewClient(AdminCommandSigner? signer) =>
        new(new HttpClient { Timeout = TimeSpan.FromSeconds(60) }, new Uri(_settings.ApiBaseUrl), signer,
            string.IsNullOrEmpty(_settings.AccessClientId) ? null : _settings.AccessClientId,
            string.IsNullOrEmpty(_settings.AccessClientSecretProtected) ? null : _protector.Unprotect(_settings.AccessClientSecretProtected));

    private void CreateAdminKey_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            RequireMatch(NewAdminPass1, NewAdminPass2);
            var d = new SaveFileDialog { FileName = "admin-command.key.pem", Filter = "Khóa PEM|*.pem" };
            if (d.ShowDialog() != true) return;
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            KeyFiles.SaveEncrypted(key, d.FileName, NewAdminPass1.Password);
            _settings.AdminKeyPath = d.FileName;
            AdminKeyPath.Text = d.FileName;
            _settings.Save();
            Write($"Đã tạo khóa admin {AdminCommandSigner.KeyIdFor(key.ExportSubjectPublicKeyInfo())} tại {d.FileName}.");
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Tạo khóa admin", MessageBoxButton.OK, MessageBoxImage.Error); }
        finally { NewAdminPass1.Clear(); NewAdminPass2.Clear(); }
    }

    private async void Bootstrap_Click(object sender, RoutedEventArgs e) => await Guard("Đăng ký khóa admin", async () =>
    {
        using var key = KeyFiles.LoadEcdsa(_settings.AdminKeyPath, NewAdminPass1.Password.Length > 0 ? NewAdminPass1.Password : AdminPass.Password);
        var signer = new AdminCommandSigner(key);
        var label = string.IsNullOrWhiteSpace(AdminLabel.Text) ? Environment.MachineName : AdminLabel.Text.Trim();
        await NewClient(null).BootstrapAsync(new BootstrapRequest(signer.KeyId, label, signer.PublicKeySpkiBase64));
        Write($"Đã đăng ký khóa admin {signer.KeyId} với Worker.");
    });

    // ------------------------------------------------------------------ unlock

    private async void Unlock_Click(object sender, RoutedEventArgs e) => await Guard("Mở khóa", async () =>
    {
        LockAll();
        _settings.Deployment.Validate();
        _adminKey = KeyFiles.LoadEcdsa(_settings.AdminKeyPath, AdminPass.Password);
        var signer = new AdminCommandSigner(_adminKey);
        _client = NewClient(signer);
        _ops = new CaOperations(_profiles, _settings.Deployment, _client);
        if (IssuingPass.Password.Length > 0)
        {
            _ops.UnlockIssuing(_settings.IssuingCertPath, _settings.IssuingKeyPath, IssuingPass.Password);
            var (years, mustReplace) = _ops.Factory.IssuingHealth(_ops.Issuing);
            Write($"Issuing CA còn {years:0.0} năm.{(mustReplace ? " Cần thay Issuing CA ngay: không thể cấp chứng chỉ 3 năm." : "")}");
            _crlTimer.Interval = TimeSpan.FromHours(_settings.CrlResignHours);
            _crlTimer.Start();
        }
        AdminPass.Clear();
        IssuingPass.Clear();
        await _client.StatusAsync();
        LockState.Text = _ops.IsUnlocked ? "Đã mở khóa (admin + Issuing)" : "Đã mở khóa admin (chưa mở Issuing)";
        LockState.Foreground = System.Windows.Media.Brushes.DarkGreen;
        Write($"Kết nối Worker thành công bằng khóa {signer.KeyId}.");
        await LoadRequests();
    });

    private void Lock_Click(object sender, RoutedEventArgs e)
    {
        LockAll();
        Write("Đã khóa: khóa riêng đã được xóa khỏi bộ nhớ.");
    }

    private void LockAll()
    {
        _crlTimer.Stop();
        _ops?.Dispose();
        _ops = null;
        _adminKey?.Dispose();
        _adminKey = null;
        _client = null;
        LockState.Text = "Đang khóa";
        LockState.Foreground = System.Windows.Media.Brushes.Firebrick;
    }

    // ------------------------------------------------------------------ requests

    private async Task LoadRequests() => RequestsGrid.ItemsSource = (await Client.RequestsAsync()).Requests;

    private async void RefreshRequests_Click(object s, RoutedEventArgs e) => await Guard("Tải yêu cầu", LoadRequests);

    private async void Approve_Click(object s, RoutedEventArgs e) => await Guard("Duyệt yêu cầu", async () =>
    {
        if (RequestsGrid.SelectedItem is not RequestDto r) throw new InvalidOperationException("Chọn một yêu cầu.");
        if (!Confirm($"Ký chứng chỉ cho {r.FullName} ({r.Email})?\nTổ chức: {r.Org} {r.OrgUnit}\nMST: {r.TaxCode}\nLoại: {r.Type} {r.Reason}")) return;
        var serial = await Ops.ApproveAsync(r);
        Write($"Đã cấp chứng chỉ {serial} cho {r.Email}.");
        await LoadRequests();
    });

    private async void Reject_Click(object s, RoutedEventArgs e) => await Guard("Từ chối yêu cầu", async () =>
    {
        if (RequestsGrid.SelectedItem is not RequestDto r) throw new InvalidOperationException("Chọn một yêu cầu.");
        if (!Confirm($"Từ chối yêu cầu của {r.FullName}?")) return;
        await Client.RejectAsync(r.Id, RejectNote.Text.Trim());
        Write($"Đã từ chối yêu cầu của {r.Email}.");
        RejectNote.Clear();
        await LoadRequests();
    });

    // ------------------------------------------------------------------ subscribers

    private void PickCsv_Click(object s, RoutedEventArgs e)
    {
        if (PickFile("CSV|*.csv") is not { } f) return;
        _csv = CaOperations.ParseCsv(File.ReadAllText(f));
        CsvSummary.Text = $"{_csv.Subscribers.Count} dòng hợp lệ, {_csv.Errors.Count} lỗi";
        CsvErrors.Text = string.Join(Environment.NewLine, _csv.Errors.Select(x => $"Dòng {x.Line}: {x.Message}"));
        ImportButton.IsEnabled = _csv.Subscribers.Count > 0 && _csv.Errors.Count == 0;
    }

    private async void Import_Click(object s, RoutedEventArgs e) => await Guard("Nạp danh sách", async () =>
    {
        if (_csv is null) return;
        if (!Confirm($"Nạp {_csv.Subscribers.Count} người dùng{(SendInvites.IsChecked == true ? " và gửi thư mời" : "")}?")) return;
        var r = await Ops.ImportSubscribersAsync(_csv.Subscribers, SendInvites.IsChecked == true);
        Write($"Nạp danh sách: thêm {r.Created}, cập nhật {r.Updated}, gửi thư mời {r.Invited}.");
        _csv = null;
        ImportButton.IsEnabled = false;
        await LoadSubscribers();
    });

    private async Task LoadSubscribers() => SubscribersGrid.ItemsSource = (await Client.SubscribersAsync()).Subscribers;

    private async void RefreshSubscribers_Click(object s, RoutedEventArgs e) => await Guard("Tải người dùng", LoadSubscribers);

    private async Task SetStatus(string status)
    {
        if (SubscribersGrid.SelectedItem is not SubscriberDto sub || sub.Id is null) throw new InvalidOperationException("Chọn một người dùng.");
        if (status == "disabled" && !Confirm($"Vô hiệu hóa {sub.FullName}? Yêu cầu đang chờ sẽ bị hủy. Chứng chỉ còn hiệu lực cần thu hồi riêng ở tab Chứng chỉ.")) return;
        await Client.SetSubscriberStatusAsync(sub.Id.Value, status);
        Write($"{sub.Email}: {status}.");
        await LoadSubscribers();
    }

    private async void Disable_Click(object s, RoutedEventArgs e) => await Guard("Vô hiệu hóa", () => SetStatus("disabled"));
    private async void Enable_Click(object s, RoutedEventArgs e) => await Guard("Kích hoạt", () => SetStatus("active"));

    private async void IssueFallback_Click(object s, RoutedEventArgs e) => await Guard("Cấp bằng khóa do admin tạo", async () =>
    {
        if (SubscribersGrid.SelectedItem is not SubscriberDto sub || sub.Id is null) throw new InvalidOperationException("Chọn một người dùng.");
        if (!Confirm($"Tạo khóa thay cho {sub.FullName}? Chỉ dùng khi người dùng không tự tạo khóa được. Thao tác được ghi nhật ký.")) return;
        using var root = X509CertificateLoader.LoadCertificateFromFile(_settings.RootCertPath);
        var (serial, password) = await Ops.IssueWithGeneratedKeyAsync(sub.Id.Value, new SubscriberInfo(sub.Email, sub.FullName, sub.Org, sub.OrgUnit, sub.TaxCode), root);
        Write($"Đã cấp {serial} cho {sub.Email} bằng khóa do admin tạo.");
        MessageBox.Show(this,
            $"Mật khẩu file chứng chỉ của {sub.FullName}:\n\n{password}\n\nGiao trực tiếp cho người dùng, không gửi qua email. Mật khẩu chỉ hiện một lần (Ctrl+C để sao chép).",
            "Mật khẩu file .pfx", MessageBoxButton.OK, MessageBoxImage.Information);
    });

    // ------------------------------------------------------------------ certificates

    private async Task LoadCerts()
    {
        var f = SelectedTag(CertFilter);
        CertsGrid.ItemsSource = (await Client.CertificatesAsync(string.IsNullOrEmpty(f) ? null : f)).Certificates;
    }

    private async void RefreshCerts_Click(object s, RoutedEventArgs e) => await Guard("Tải chứng chỉ", LoadCerts);

    private async void Revoke_Click(object s, RoutedEventArgs e) => await Guard("Thu hồi", async () =>
    {
        if (CertsGrid.SelectedItem is not CertificateDto c) throw new InvalidOperationException("Chọn một chứng chỉ.");
        var reason = SelectedTag(RevokeReason);
        if (!Confirm($"Thu hồi chứng chỉ của {c.FullName} ({c.SerialHex}) với lý do {reason}? Không hoàn tác được.")) return;
        await Ops.RevokeAsync(c.SerialHex, reason, publishCrl: Ops.IsUnlocked);
        Write(Ops.IsUnlocked ? $"Đã thu hồi {c.SerialHex} và tải CRL mới." : $"Đã thu hồi {c.SerialHex}. Mở khóa Issuing để ký CRL mới.");
        await LoadCerts();
    });

    // ------------------------------------------------------------------ CRL / OCSP / status

    private async void Status_Click(object s, RoutedEventArgs e) => await Guard("Trạng thái", async () =>
    {
        var st = await Client.StatusAsync();
        var lines = new List<string> { "CA đã công bố:" };
        lines.AddRange(st.CaCerts.Select(c => $"  {c.Role,-8} {c.SerialHex}  hết hạn {c.NotAfter}  {c.Status}  {c.Subject}"));
        lines.Add("");
        lines.Add("CRL mới nhất:");
        lines.AddRange(st.Crls.Select(c => $"  CA {c.IssuerSerial}  số {c.CrlNumber}  hết hạn {c.NextUpdate}"));
        lines.Add("");
        lines.Add($"Yêu cầu chờ duyệt: {st.PendingRequests}");
        lines.Add($"OCSP responder hết hạn: {st.OcspResponderNotAfter ?? "chưa có"}");
        if (_ops?.IsUnlocked == true)
        {
            var (years, must) = _ops.Factory.IssuingHealth(_ops.Issuing);
            lines.Add($"Issuing CA còn {years:0.0} năm{(must ? " (CẦN THAY NGAY)" : "")}");
        }
        StatusText.Text = string.Join(Environment.NewLine, lines);
    });

    private async void PublishCrl_Click(object s, RoutedEventArgs e) => await Guard("Ký CRL", async () =>
    {
        var r = await Ops.PublishIssuingCrlAsync();
        Write($"CRL số {r.CrlNumber} đã tải lên, hết hạn {r.NextUpdate}.");
    });

    private async void RenewOcsp_Click(object s, RoutedEventArgs e) => await Guard("Gia hạn OCSP", async () =>
    {
        var cn = string.IsNullOrWhiteSpace(_settings.OcspResponderCommonName) ? $"{_settings.OrgName} OCSP Responder" : _settings.OcspResponderCommonName;
        var until = await Ops.RenewOcspResponderAsync(cn);
        Write($"OCSP responder mới có hiệu lực đến {until:yyyy-MM-dd}.");
    });

    // ------------------------------------------------------------------ ceremony

    private void PickRootFolder_Click(object s, RoutedEventArgs e) { if (PickFolder() is { } f) RootFolder.Text = f; }
    private void PickRootCert_Click(object s, RoutedEventArgs e) { if (PickFile("Chứng chỉ|*.crt;*.cer") is { } f) CerRootCert.Text = f; }
    private void PickRootKey_Click(object s, RoutedEventArgs e) { if (PickFile("Khóa PEM|*.pem") is { } f) CerRootKey.Text = f; }
    private void PickIssuingFolder_Click(object s, RoutedEventArgs e) { if (PickFolder() is { } f) IssuingFolder.Text = f; }

    private string[] ParticipantList() => Participants.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private async void CreateRoot_Click(object s, RoutedEventArgs e) => await Guard("Tạo Root CA", async () =>
    {
        RequireMatch(RootPass1, RootPass2);
        var ops = new CaOperations(_profiles, _settings.Deployment, null);
        var pass = RootPass1.Password;
        var cn = RootCn.Text.Trim();
        var folder = RootFolder.Text.Trim();
        var r = await Task.Run(() => ops.CreateRoot(cn, folder, pass, ParticipantList()));
        RootPass1.Clear(); RootPass2.Clear();
        _settings.RootCertPath = r.CertificatePath;
        _settings.Save();
        ShowSettings();
        CerRootCert.Text = r.CertificatePath;
        CerRootKey.Text = r.KeyPath;
        Write($"Root CA tạo xong: sê-ri {r.SerialHex}, SHA-256 {r.Sha256Fingerprint}. Biên bản: {r.RecordPath}");
    });

    private async void CreateIssuing_Click(object s, RoutedEventArgs e) => await Guard("Tạo Issuing CA", async () =>
    {
        RequireMatch(IssPass1, IssPass2);
        var ops = new CaOperations(_profiles, _settings.Deployment, null);
        var (rootCert, rootKey, rootPass) = (CerRootCert.Text.Trim(), CerRootKey.Text.Trim(), CerRootPass.Password);
        var (cn, folder, pass) = (IssuingCn.Text.Trim(), IssuingFolder.Text.Trim(), IssPass1.Password);
        var (issuing, rootCrl) = await Task.Run(() => ops.CreateIssuing(rootCert, rootKey, rootPass, cn, folder, pass, ParticipantList()));
        CerRootPass.Clear(); IssPass1.Clear(); IssPass2.Clear();
        _settings.IssuingCertPath = issuing.CertificatePath;
        _settings.IssuingKeyPath = issuing.KeyPath;
        _settings.Save();
        ShowSettings();
        Write($"Issuing CA tạo xong: sê-ri {issuing.SerialHex}, SHA-256 {issuing.Sha256Fingerprint}. CRL gốc số 1: {rootCrl}");
    });

    private async void Publish_Click(object s, RoutedEventArgs e) => await Guard("Công bố CA", async () =>
    {
        var rootCrl = Path.Combine(Path.GetDirectoryName(_settings.RootCertPath)!, "root-ca-crl-1.crl");
        await Ops.PublishHierarchyAsync(_settings.RootCertPath, _settings.IssuingCertPath, File.Exists(rootCrl) ? rootCrl : null);
        Write("Đã công bố Root, CRL gốc và Issuing lên Worker.");
    });

    private async void RootCrl_Click(object s, RoutedEventArgs e) => await Guard("Ký CRL gốc", async () =>
    {
        var keyPath = PickFile("Khóa Root|*.pem") ?? throw new InvalidOperationException("Chọn file khóa Root trên USB.");
        await Ops.SignRootCrlAsync(_settings.RootCertPath, keyPath, RootCrlPass.Password);
        RootCrlPass.Clear();
        Write("Đã ký và tải CRL gốc mới.");
    });

    // ------------------------------------------------------------------ audit

    private async void ExportAudit_Click(object s, RoutedEventArgs e) => await Guard("Xuất nhật ký", async () =>
    {
        var d = new SaveFileDialog { FileName = $"audit-{DateTime.Now:yyyyMMdd}.csv", Filter = "CSV|*.csv" };
        if (d.ShowDialog() != true) return;
        var ok = await Ops.ExportAuditCsvAsync(d.FileName);
        Write(ok ? $"Đã xuất nhật ký ra {d.FileName}; chuỗi hash nguyên vẹn." : $"Đã xuất {d.FileName} nhưng chuỗi hash KHÔNG khớp: cần điều tra.");
        if (!ok) MessageBox.Show(this, "Chuỗi hash của nhật ký không khớp. Có thể dữ liệu đã bị sửa ngoài luồng.", "Cảnh báo", MessageBoxButton.OK, MessageBoxImage.Warning);
    });
}
