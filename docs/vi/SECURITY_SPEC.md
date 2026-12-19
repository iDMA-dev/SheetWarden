🌐 [English](../en/SECURITY_SPEC.md) | **Tiếng Việt** · [← Quay lại README](../../README.vi.md) · [Chính sách Bảo mật](../../SECURITY.vi.md)

# Hugo Password Manager — Đặc tả Bảo mật & Mật mã học

Tài liệu đặc tả thiết kế bảo mật của kho mã nguồn này:
1. **Nhánh Production chính (`apps/bitwarden-worker`) — Được hỗ trợ phát hành chính thức:** Server tương thích Bitwarden mã hóa phía client chạy trên Cloudflare Workers + **Cloudflare D1** có tính giao dịch + BYO Google Drive/Sheets của từng người dùng.
2. **Nhánh Thử nghiệm 2SKD (`packages/crypto-core`, `packages/vault-client`, `apps/worker`) — Thử nghiệm / Loại khỏi phạm vi phát hành production:** Giao thức dùng cơ chế dẫn xuất khóa 2 thành phần (2SKD). Bị loại khỏi phạm vi phát hành vì `apps/worker/wrangler.toml` dùng Cloudflare KV (`HUGO_PASS_KV`) nhất quán cuối cùng, thiếu thao tác CAS nguyên tử và ghi checkpoint tách rời sau khi ghi Sheet; **không dùng cho production**.

---

## Phần A: Server Bitwarden BYO Google Sheets (`apps/bitwarden-worker`)

### 1. Mã hóa Đầu cuối phía Client (Lớp 1)
- Các ứng dụng Bitwarden chính chủ (extension, desktop, mobile, CLI) tự dẫn xuất khóa (`PBKDF2-SHA256` 600.000+ vòng hoặc `Argon2id`) và mã hóa đối xứng có xác thực ngay trên thiết bị trước khi gọi `/api/ciphers`, `/api/folders` hoặc `/api/sync`.
- Master Password, `VaultKey`, tiêu đề, URL, username, mật khẩu, TOTP và ghi chú không bao giờ rời thiết bị ở dạng plaintext.

### 2. Dẫn xuất khóa, Xoay vòng khóa & Mã hóa At-Rest (Lớp 2)
- **Tách khóa theo mục đích từ `SERVER_ENC_KEY`:**
  - `SERVER_ENC_KEY` (32 byte, kiểm tra độ mạnh khi khởi động) được mở rộng qua `HKDF-SHA256` (`salt = hugo-bw:hkdf:v2`, `info = purpose:<purpose>`) thành các khóa độc lập cho: `sheet`, `oauth-rt`, `oauth-cs`, `oauth-state`, `oauth-pkce`, `google-at`, `totp`, `regcode`.
  - Phong bì dùng định dạng `v2.gcm.<kid>.<base64url(iv)>.<base64url(ciphertext_and_tag)>` (`AES-256-GCM`, IV CSPRNG 96-bit, thẻ 128-bit).
  - Hỗ trợ xoay vòng khóa qua `SERVER_ENC_KEY_ID` (mặc định `k1`) và `SERVER_ENC_KEY_PREVIOUS` (`<kid>:<base64>,...`). Các bản ghi `v1.gcm.*`, `v2.gcm.<oldKid>.*` (gồm cả `encryptedTotpSecret`) và OAuth secret trong D1 được nâng cấp đồng bộ qua CLI theo [Hướng dẫn Migration](MIGRATION_GUIDE.md).
- **Tách miền JWT (`JWT_SECRET`):**
  - `JWT_SECRET` (tối thiểu 32 byte, >= 10 ký tự phân biệt, không nhận giá trị mẫu) tách khóa ký `HKDF-SHA256` riêng cho `access` (`hugo-bw:jwt:access:v1`) và `register_verify` (`hugo-bw:jwt:register:v1`).
  - Kiểm tra `alg === 'HS256'`, `typ === 'JWT'`, schema Zod, `iss` từ `PUBLIC_BASE_URL`, `aud: 'sheetwarden-api'`, `exp`, `nbf`, `iat` và `jti` dùng 1 lần.
- **Đọc Google Sheet & Cache Fail-Closed:**
  - Ô JSON plaintext, phiên bản phong bì lạ, base64 sai, IV/tag sai, sai AAD, lệch ID cột A, trùng ID/email hoặc lệch `userId` đều ném `StorageIntegrityError` và không fallback.
  - Mọi lệnh ghi Google Sheets API v4 ép `valueInputOption=RAW`.

#### Bảng AAD phân tách miền & Khóa (`apps/bitwarden-worker`)

| Dữ liệu được bảo vệ | Nơi lưu trữ | Thuật toán / Dẫn xuất | AAD / Salt phân tách miền |
| :--- | :--- | :--- | :--- |
| Ô `data_json` `BW_Users` | Google Sheet (`BW_Users`) | `AES-256-GCM` (HKDF `sheet`) | `hugo-bw:sheet:user:v1:<userId>` |
| Ô `data_json` `BW_Ciphers` | Google Sheet (`BW_Ciphers`) | `AES-256-GCM` (HKDF `sheet`) | `hugo-bw:sheet:cipher:v1:<cipherId>` |
| Ô `data_json` `BW_Folders` | Google Sheet (`BW_Folders`) | `AES-256-GCM` (HKDF `sheet`) | `hugo-bw:sheet:folder:v1:<folderId>` |
| Google OAuth Refresh Token | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `oauth-rt`) | `hugo-bw:oauth-rt:v1:<email>` |
| BYO Google OAuth Client Secret | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `oauth-cs`) | `hugo-bw:oauth-cs:v1:<email>` |
| OAuth State Client Secret tạm | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `oauth-state`) | `hugo-bw:oauth-state-cs:v1:<state>` |
| OAuth PKCE `code_verifier` | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `oauth-pkce`) | `hugo-bw:oauth-pkce:v1:<state>` |
| Google User Access Token Cache | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `google-at`) | `hugo-bw:google-at:v2:<sha256(email\|oauthClientId\|spreadsheetId)>` |
| Google SA Access Token Cache | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `google-at`) | `hugo-bw:google-at:v2:sa:<sha256(saEmail\|spreadsheetId)>` |
| Mã đăng ký dự phòng 8 ký tự | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `regcode`) | `hugo-bw:regcode:v1:<email>` |
| Khóa bí mật 2FA TOTP | Google Sheet (`BW_Users`) | `AES-256-GCM` (HKDF `totp`) | `hugo-bw:totp:v1:<userId>` |
| `masterPasswordHash` từ client | Google Sheet (`BW_Users`) | `PBKDF2-SHA256` (100.000 vòng) | `hugo-bw:pw:v1:<salt>` |

### 3. Khóa ghi hai tầng Vault+Sheet, Heartbeat Fencing, Tombstone không dịch dòng & Bảo trì
- **Tách Revision đồng bộ & Khóa hai tầng Vault+Sheet có gia hạn Lease (`src/security/locks.ts`, `src/storage/google-sheets.ts`):**
  - Thao tác CRUD cipher/folder/import chỉ gọi `bumpUserRevision(kv, userId)` cập nhật đơn điệu `bw:revision_date:<userId>` trên D1, không ghi đè `BW_Users`.
  - Mọi thao tác ghi/xóa folder, cipher, import, đăng ký, cập nhật `BW_Users` và đổi Sheet/disconnect đều khóa theo thứ tự từ điển cả `bw:lock:vault:<userId>` và `bw:lock:sheet:<spreadsheetId>` qua `withVaultWriteLock` (bảo vệ cả trường hợp nhiều tài khoản dùng chung 1 Service Account Spreadsheet), gia hạn lease bằng heartbeat định kỳ khi độ trễ Google vượt TTL, và kiểm tra `withWriteGuard(() => lease.assertHeld())` ngay trước khi gửi HTTP ghi (`VaultWriteLockLostError` -> `503`).
  - Thao tác xóa dòng dùng `TOMBSTONE_ROW_ID` (`__DELETED__`) qua `/values:batchUpdate` thay vì `deleteDimension`, nên chỉ số dòng hiện hữu không bao giờ bị xô lệch.
  - Cập nhật bảo mật đọc lại `freshUser`, kiểm tra `assertActiveSheetBinding` (`409`) và `securityStamp` + `authGeneration` (`401`).
- **Chặn ghi Toàn diện khi Bảo trì, Xả ghi Đang chạy & Giới hạn Nguyên tử Google Sheets:** Khi `MAINTENANCE_READ_ONLY=true`, toàn bộ route thay đổi trạng thái (bao gồm `/api/accounts/register`, `GET /portal/auth/google`, `POST /portal/auth/google/start`, `GET /portal/auth/google/callback`, `/portal/api/registration-code`, `/portal/api/owner/verify`, `/portal/api/disconnect` và các route vault/account) đều trả `503` + `Retry-After: 60`, trong khi đăng nhập/đọc `/api/sync` vẫn hoạt động (không ghi ngầm binding D1). `migrateLegacySheetEncryption` và `restoreSheetFromMigrationBackup` lấy khóa `bw:lock:sheet:<spreadsheetId>` để đợi các ghi Worker đang dở hoàn tất trước khi chụp snapshot, rồi kiểm tra lại ID + cell trước mỗi lô (`CONCURRENT_MODIFICATION`). Lưu ý: `/values:batchUpdate` của Google Sheets chỉ nguyên tử trong 1 request đơn lẻ, không nguyên tử giữa bước đọc và bước ghi, nên cấm sửa tay trên giao diện Sheets khi bảo trì.
- **Ràng buộc `authGeneration` & Cô lập `tokenFamilyId`:**
  - Đổi master password, đổi KDF hoặc recovery 2FA tăng `authGeneration`, đổi `securityStamp`, thu hồi mọi thiết bị + chỉ mục `bw:rt:*` và xóa token nhớ 2FA khi tắt/recovery 2FA.
  - Refresh lấy `bw:rt:<hash>` bằng `consumeOnce` và cập nhật thiết bị bằng `compareAndSwap`. Khi phát hiện reuse hoặc xung đột CAS, `revokeDeviceFamilyIfMatching` chỉ thu hồi đúng `tokenFamilyId` khớp, không thu hồi nhầm phiên đăng nhập mới trên cùng `deviceIdentifier`.
- **Chống phát lại TOTP, Rate Limit & Chuỗi băm Audit nguyên tử:**
  - `migrations/0002_security_state.sql` cung cấp bảng `rate_limits` (`ip`, `acct`, `ip_acct`) và `security_audit_logs` trên D1; bộ đếm TOTP dùng `putIfAbsent`; mã đăng ký và `jti` tiêu thụ nguyên tử 1 lần.

### 4. Phong tỏa Phiên chờ Xác minh Chủ cũ & Reconnect Kiểm chứng Quyền ghi
- **Ràng buộc `sub`, Kiểm tra Quyền ghi (`canWriteSheetWithToken`) & Phong tỏa Phiên chờ:** Callback OAuth kiểm tra `email_verified === true`, đối chiếu `id_token`, lưu `bw:binding:sub:<subId>` và thực hiện kiểm tra quyền ghi (`capabilities.canEdit` + `GET`/`PUT BW_Users!A1:C1`) trong khóa `bw:lock:sheet:<spreadsheetId>` trước khi ghi đè thông tin OAuth cũ. Khi binding đã đăng ký thiếu `googleSub`, thông tin OAuth cũ giữ nguyên và phiên Portal bị chặn toàn bộ thao tác nhạy cảm (`403` với `/portal/api/hint`, `/portal/api/disconnect`, danh sách Drive, tạo/chọn Sheet, cấp mã đăng ký) — chỉ cho phép `/portal/api/me`, `/portal/api/owner/kdf`, `/portal/api/owner/verify` và `/portal/api/logout`. `GET /portal/api/owner/kdf` đọc đúng thông số KDF của vault (số vòng PBKDF2 hoặc tham số Argon2id) qua `readActiveSheetUserWithFallback` để giao diện Portal (`/portal/assets/kdf.js`) xác minh được Master Password ngay cả khi OAuth token cũ đã bị thu hồi.
- **Bắt buộc Mã đăng ký 8 ký tự (`ALLOW_SAME_IP_REGISTRATION=false` mặc định):** Đăng ký Bitwarden yêu cầu dán mã 8 ký tự từ Portal vào ô `Name` trừ khi bật tường minh `ALLOW_SAME_IP_REGISTRATION=true`.
- **Portal CSRF, CSP & Đối chiếu Từng mục khi Đổi Sheet:**
  - Asset tách biệt `PORTAL_CSS`/`PORTAL_JS` tuân thủ CSP (`script-src 'self'; style-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'`), không `unsafe-inline`, không `innerHTML =`.
  - Mọi mutation Portal kiểm tra `Origin`, `Sec-Fetch-Site`, `X-Portal-CSRF` và `expiresAt`.
  - Đổi Sheet (hoặc đổi OAuth app trên cùng Sheet đã đăng ký) băm PBKDF2-SHA256 `masterPasswordHash` ngay trên trình duyệt, xác thực với Sheet **hiện tại** trong `withVaultWriteLock`, kiểm tra chủ sở hữu và đối chiếu từng folder + từng cipher (`409` nếu thiếu mục nào hoặc phiên bản cũ hơn).

---

## Phần B: Nhánh Thử nghiệm 2SKD (`packages/crypto-core`, `packages/vault-client`, `apps/worker`)

> **Trạng thái: Thử nghiệm / Không phát hành Production.** Đã loại khỏi phạm vi phát hành vì `apps/worker/wrangler.toml` dùng Cloudflare KV nhất quán cuối cùng, không có CAS nguyên tử và ghi checkpoint tách rời với Sheet. Chỉ giữ làm tài liệu/thư viện nghiên cứu mật mã học ngoại tuyến (`packages/crypto-core`).

---

## Ma trận Mối đe dọa (Nhánh Production — `apps/bitwarden-worker`)

| Kịch bản xâm nhập | Tính bí mật | Tính toàn vẹn | Tính sẵn sàng |
| :--- | :--- | :--- | :--- |
| Kẻ tấn công chỉ đọc Sheet | Được bảo vệ (E2EE + `v2.gcm.*`) | Không bị ảnh hưởng | Không bị ảnh hưởng |
| Kẻ tấn công ghi Sheet (không có `SERVER_ENC_KEY`) | Được bảo vệ (E2EE + `v2.gcm.*`) | Sửa ô/tráo dòng/giả mạo 2FA bị chặn (`StorageIntegrityError`); rollback toàn Sheet tại chỗ không phát hiện được từ riêng Sheet | Xóa dòng gây lỗi đồng bộ/mất dữ liệu nếu thiếu sao lưu |
| Kẻ tấn công Worker / `SERVER_ENC_KEY` | Bí mật lớp 1 vẫn được bảo vệ; metadata & verifier xác thực bị lộ | Tạo được phong bì `v2.gcm.*` lớp 2, không sửa được ciphertext lớp 1 | Có thể từ chối dịch vụ |
| Kẻ tấn công Cloudflare D1 | Token OAuth/PKCE/Google mã hóa bằng `SERVER_ENC_KEY`; đọc được audit/rate-limit ẩn danh | Có thể xóa binding/rate limit nhưng ciphertext Sheet vẫn được `SERVER_ENC_KEY` bảo vệ | Hết hiệu lực phiên; cần kết nối lại Portal |
| Kẻ tấn công máy khách / thiết bị | Lộ khóa vault/token đang mở trên thiết bị | Có thể sửa dữ liệu vault tới khi phiên bị thu hồi | Có thể xóa mục mật khẩu |
