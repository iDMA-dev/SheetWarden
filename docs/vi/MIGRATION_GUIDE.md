🌐 [English](../en/MIGRATION_GUIDE.md) | **Tiếng Việt** · [← Quay lại README](../../README.vi.md) · [Đặc tả Bảo mật](SECURITY_SPEC.md)

# Hướng dẫn Migration & Triển khai — Nâng cấp Bảo mật

Tài liệu này hướng dẫn nâng cấp an toàn hệ thống **Hugo Password Manager (SheetWarden)** nhánh production (`apps/bitwarden-worker`) mà không làm mất dữ liệu.

> **Lưu ý về nhánh thử nghiệm 2SKD:** `apps/worker` (2SKD) đã **loại khỏi phạm vi phát hành production** (do dùng Cloudflare KV nhất quán cuối cùng) và không hỗ trợ nâng cấp/triển khai production.

---

## 1. Migration Cơ sở dữ liệu D1 (`apps/bitwarden-worker`)

Chạy đủ migration D1 ([`0001_init.sql`](../../apps/bitwarden-worker/migrations/0001_init.sql) và [`0002_security_state.sql`](../../apps/bitwarden-worker/migrations/0002_security_state.sql)) trước khi deploy Worker mới:

```bash
# D1 local dev/preview
npx wrangler d1 migrations apply DB --local --config apps/bitwarden-worker/wrangler.local.toml

# D1 production
npx wrangler d1 migrations apply DB --remote --config apps/bitwarden-worker/wrangler.local.toml
```

---

## 2. Cấu hình Secret & Biến Môi trường Bắt buộc

Kiểm tra toàn bộ cấu hình đáp ứng kiểm tra khởi động fail-closed (`src/security/secrets.ts`):

1. **`JWT_SECRET` (bắt buộc, >= 32 byte, >= 10 ký tự phân biệt, không dùng chuỗi mẫu):**
   ```bash
   openssl rand -base64 32 | npx wrangler secret put JWT_SECRET --config apps/bitwarden-worker/wrangler.local.toml
   ```
   Đổi `JWT_SECRET` sẽ vô hiệu hóa toàn bộ access JWT cũ; client Bitwarden sẽ đăng nhập lại.

2. **`SERVER_ENC_KEY` (bắt buộc, khóa 32 byte base64 không tầm thường):**
   Production bắt buộc `ENCRYPT_SHEET_AT_REST=true` (đặt `false` sẽ bị từ chối trừ khi bật `ALLOW_UNENCRYPTED_SHEET_IN_DEV=true` ở local).

3. **`PUBLIC_BASE_URL` (bắt buộc trên production, HTTPS):**
   Cấu hình `PUBLIC_BASE_URL` (ví dụ `https://pass.example.com`) để OAuth redirect URI và JWT `iss` không bao giờ phụ thuộc header `Host` không tin cậy. Tắt/bỏ trống `ALLOW_INSECURE_HTTP` trên production.

4. **`ALLOW_SAME_IP_REGISTRATION` (mặc định `"false"`):**
   Giữ `"false"` ở production để mọi lượt đăng ký mới phải dán mã 8 ký tự từ Portal vào ô `Name` trên Bitwarden.

5. **`ALLOWED_BW_ORIGINS` (tùy chọn):**
   Danh sách origin HTTPS chính xác (cách nhau dấu phẩy) nếu dùng Web Vault riêng. Không dùng wildcard.

---

## 3. Nâng cấp Google Sheet Plaintext Cũ (`apps/bitwarden-worker`)

Bộ đọc lưu trữ fail-closed từ chối ô JSON plaintext khi bật mã hóa. Sheet cũ cần chạy nâng cấp tường minh bằng CLI Node độc lập:

1. Build lại CLI nếu chạy từ mã nguồn (file `.mjs` đã đóng gói sẵn sàng chạy bằng Node):
   ```bash
   npm run build:cli -w @hugo-pass/bitwarden-worker
   node apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs --help
   ```
2. Xuất sẵn bản sao lưu `.json` đã mã hóa từ ứng dụng Bitwarden trước khi thao tác.
3. Chạy CLI migration (`scripts/migrate-sheet-encryption.mjs`) với đầy đủ biến:
   - `GOOGLE_SPREADSHEET_ID`
   - `GOOGLE_SERVICE_ACCOUNT_EMAIL`
   - `GOOGLE_PRIVATE_KEY`
   - `SERVER_ENC_KEY`
   - `CONFIRM_MIGRATION=YES` *(cờ an toàn bắt buộc; thiếu sẽ từ chối chạy)*
4. CLI tự động lưu bản sao lưu `0600` (`sheet-backup-<timestamp>.json`) trước khi mã hóa lên `v2.gcm.<activeId>.*`. Xóa file backup tạm sau khi xác nhận chạy ổn định (không commit lên git).

Với các triển khai BYO Google OAuth nơi mỗi user dùng OAuth token riêng, gọi `migrateLegacySheetEncryption()` với `authMode: 'oauth-refresh'`, `confirmMigration: true` và `rotateToActiveKey: true`.

---

## 4. Xoay vòng `SERVER_ENC_KEY` An toàn với Cửa sổ Chặn ghi (`MAINTENANCE_READ_ONLY=true`)

Xoay vòng khóa trên vault đang hoạt động cần **cửa sổ chặn ghi ngắn có kiểm soát** (`MAINTENANCE_READ_ONLY=true`) để thao tác đồng bộ Bitwarden không ghi đè hoặc lệch dòng với snapshot trong lúc migration. Tuyệt đối không gỡ khóa cũ khỏi `SERVER_ENC_KEY_PREVIOUS` trước khi hoàn tất kiểm chứng (đăng nhập + 2FA + `/api/sync`) trên bản đã migrate!

1. **Sinh khóa 32 byte mới:** `openssl rand -base64 32`.
2. **Cấu hình keyring song song khóa mới và khóa cũ trong `SERVER_ENC_KEY_PREVIOUS`:**
   - `SERVER_ENC_KEY` = `<NEW_BASE64_KEY>`
   - `SERVER_ENC_KEY_ID` = `k2`
   - `SERVER_ENC_KEY_PREVIOUS` = `k1:<OLD_BASE64_KEY>` (danh sách `<kid>:<base64>` cách nhau bởi dấu phẩy)
3. **Bật cửa sổ chặn ghi và đợi xả hết thao tác đang chạy (`MAINTENANCE_READ_ONLY=true`):**
   - Triển khai/bật `MAINTENANCE_READ_ONLY=true`. Thao tác đọc/đăng nhập (`GET /api/sync`, `prelogin`, `connect/token`, `/health`) vẫn hoạt động; toàn bộ endpoint ghi (bao gồm `/api/accounts/register`, `GET /portal/auth/google` và `GET /portal/auth/google/callback`) đều trả `503` kèm `Retry-After: 60`.
   - **Đợi xả xong các ghi đang chạy trước khi chụp snapshot:** Truyền `kv` D1 của Worker vào `migrateLegacySheetEncryption()` để tự động khóa `bw:lock:sheet:<spreadsheetId>` (đợi các request đang chạy hoàn tất), hoặc kiểm tra trên D1 thực tế bảo đảm `active_locks = 0` trước khi chạy CLI độc lập (`MemoryKVStore`):
     ```bash
     npx wrangler d1 execute sheetwarden-db --remote --command "SELECT COUNT(*) AS active_locks FROM kv_store WHERE k LIKE 'bw:lock:sheet:%' AND (expires_at IS NULL OR expires_at > (unixepoch() * 1000))"
     ```
   - Tuyệt đối **không** sửa tay trực tiếp trên giao diện web Google Sheets trong thời gian bảo trì vì API `/values:batchUpdate` chỉ nguyên tử trong 1 HTTP call đơn lẻ, không nguyên tử giữa bước đọc kiểm tra và bước ghi.
4. **Chạy xoay vòng Sheet theo lô có kiểm tra lại trước khi ghi (`BW_Users`, `BW_Folders`, `BW_Ciphers` & khóa TOTP lồng bên trong):**
   - Đặt `ROTATE_TO_ACTIVE_KEY=true` cùng `CONFIRM_MIGRATION=YES` khi chạy `scripts/migrate-sheet-encryption.mjs` (hoặc `rotateToActiveKey: true` trong `migrateLegacySheetEncryption()`).
   - Công cụ ghi từng lô idempotent (mặc định `50` dòng) và đọc kiểm tra lại ID cột A + giá trị cell gốc trước mỗi lô (`CONCURRENT_MODIFICATION` sẽ dừng ngay không ghi đè nếu có thay đổi).
   - Nếu bị ngắt giữa chừng:
     - **Chạy tiếp:** Chạy lại lệnh migration — các dòng đã lên `v2.gcm.k2.*` tự động được bỏ qua.
     - **Khôi phục:** Chạy `node apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs --restore sheet-backup-<timestamp>.json` với `CONFIRM_RESTORE=YES` (hoặc `restoreSheetFromMigrationBackup()`).
   - Giữ bản sao lưu `sheet-backup-<timestamp>.json` ngoại tuyến cho tới khi kiểm chứng xong.
5. **Xoay vòng OAuth binding trong D1 & xóa cache Google token cũ:**
   - Chạy `rotateKvEncryptedSecrets(kv, keyring)` trên D1.
6. **Kiểm chứng trên staging/production TRƯỚC khi mở ghi & gỡ khóa cũ:**
   - Kiểm tra đăng nhập Bitwarden, mã 2FA TOTP và `/api/sync`, sau đó tắt `MAINTENANCE_READ_ONLY=false`.
   - Diễn tập trên bản staging với `SERVER_ENC_KEY_PREVIOUS` đã **gỡ bỏ** (và kiểm tra cả `--restore` / `restoreSheetFromMigrationBackup()`), chờ tối thiểu 1 giờ cho phiên Portal cũ hết hạn rồi mới gỡ `k1:<OLD_BASE64_KEY>` khỏi `SERVER_ENC_KEY_PREVIOUS` ở production.

---

## 5. Thay đổi Hành vi Người dùng cần Lưu ý

- **Bắt buộc Mã đăng ký 8 ký tự:** Người dùng sao chép mã trên Portal và dán vào ô **`Name`** (Tên) khi bấm `"Create account"` trên Bitwarden. Hệ thống tự xóa mã này trước khi lưu hồ sơ.
- **Ràng buộc `sub`, Kiểm tra Quyền ghi khi Reconnect & Phong tỏa Phiên chờ:** Portal gắn chặt mỗi email với `sub` của tài khoản Google (`bw:binding:sub:<subId>`). Reconnect chỉ thay thông tin OAuth đang hoạt động sau khi xác nhận quyền ghi vào Sheet (`capabilities.canEdit` + `PUT BW_Users!A1:C1`). Binding cũ chưa có `sub` giữ nguyên OAuth cũ và khóa mọi thao tác khác trên Portal (`403` với gợi ý mật khẩu, disconnect, Drive, chọn/tạo Sheet, mã đăng ký) cho tới khi xác minh Master Password (`POST /portal/api/owner/verify`).
- **Xác thực khi Chuyển Sheet & Kiểm tra đối chiếu từng mục:** Đổi sang Sheet khác hoặc tạo Sheet mới thay thế yêu cầu nhập Bitwarden Master Password (băm PBKDF2-SHA256 tại trình duyệt), khóa đồng bộ qua `withVaultWriteLock` và từ chối Sheet đích nếu thiếu bất kỳ folder/cipher nào hoặc có phiên bản cũ hơn (`409`).
- **Đổi Master Password / Đổi KDF / Recovery 2FA:** Thu hồi toàn bộ thiết bị và refresh token; client đăng nhập lại. Tắt 2FA xóa mọi token ghi nhớ 2FA.
