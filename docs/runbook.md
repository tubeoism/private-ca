# Operations runbook

Roles are those in `docs/certificate-policy.md` §1.3. The admin console labels are in Vietnamese;
they are quoted here as they appear.

## First-time setup

| Step | Who | Where | Result |
|---|---|---|---|
| 1 | CA Administrator | Cấu hình | Deployment values saved; validation passes |
| 2 | CA Administrator | Cấu hình → Khóa admin | Encrypted admin key file; registered with the Worker |
| 3 | CA Administrator + Witness | Nghi thức CA → 1, offline PC | Root key on USB (+ backup copy), Root certificate, signed ceremony record |
| 4 | CA Administrator + Witness | Nghi thức CA → 2 | Issuing key and certificate on the admin PC, Root CRL #1 |
| 5 | CA Administrator | Nghi thức CA → 3 | Root, Root CRL, Issuing published |
| 6 | CA Administrator | CRL và OCSP | OCSP responder live, first Issuing CRL published |
| 7 | CA Administrator | Người dùng | Staff list imported, invitations sent |
| 8 | CA Administrator | Group Policy or manual | Root certificate trusted on staff PCs |

The OCSP responder must be live (step 6) before the first approval, because every subscriber
certificate names the OCSP URL.

## Routine

| When | Task | Where |
|---|---|---|
| Each working day | Unlock, review **Yêu cầu chờ duyệt**, approve or reject | Admin console |
| Automatic while unlocked | Issuing CRL re-signed every 24 h and after every revocation | Admin console |
| Within 48 h of an alert | Unlock and **Ký và tải CRL Issuing ngay** | Admin console |
| Every 60 days (alert at 30 days left) | **Gia hạn OCSP responder** | Admin console |
| Monthly | **Xuất nhật ký ra CSV**, confirm the hash chain is intact, store the file off Cloudflare | Admin console |
| Quarterly | Policy Owner samples approvals and revocations against the log | Review |
| Yearly | Bring out the Root USB, **Ký và tải CRL gốc** | Admin console, Root passphrase |
| Year 7 of the Issuing CA | Create a new Issuing CA (ceremony step 4) and publish it; the console refuses issuance once less than 3 years remain | Admin console |

## Events

| Event | Action |
|---|---|
| Staff member leaves | **Người dùng → Vô hiệu hóa**, then **Chứng chỉ → Thu hồi** with *Nghỉ việc / đổi vị trí* |
| Lost or stolen laptop | Subscriber requests re-issue with reason *lost device* (old certificate revoked at once), or the administrator revokes with *Lộ hoặc mất khóa* |
| Subscriber cannot create a key in the browser | **Người dùng → Cấp bằng khóa do admin tạo**; hand the password over in person |
| Unexpected self-revocation e-mail | Confirm with the subscriber; the event and its OTP confirmation are in the audit log |
| Audit chain reported broken | Stop issuing, export the log, compare with the last good export, investigate D1 access |
| Admin PC lost | From another PC with a second registered admin key: deactivate the lost key; revoke the Issuing CA if its key file and passphrase may both be exposed |
| Issuing CA compromise | Revoke the Issuing CA (admin API `POST /api/admin/ca-certs/{serial}/revoke`), sign a new Root CRL, create a new Issuing CA, ask all subscribers to re-issue |
| Root CA compromise or loss of both Root copies | Build a new hierarchy; redistribute the new Root |
| Cloudflare account compromise | Rotate the Access service token and `SESSION_PEPPER`; attackers cannot create certificates (no CA key in the cloud) but can falsify status until restored; renew the OCSP responder |

## Backups

| Item | Copies | Location |
|---|---|---|
| Root key (encrypted) | 2 USB drives | Stored apart, offline |
| Issuing key (encrypted) | Admin PC + 1 offline copy | Separate media |
| Admin key (encrypted) | Admin PC; register a second admin key on a spare PC | |
| Passphrases | Password manager | Never in e-mail or chat |
| D1 | Cloudflare Time Travel; monthly audit export | |
