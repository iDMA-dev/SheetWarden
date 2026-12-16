🌐 [English](../en/SECURITY_SPEC.md) | **Tiếng Việt** · [← Quay lại README](../../README.vi.md)

# Hugo Password Manager — Đặc tả Bảo mật & Mật mã học

Tài liệu đặc tả kiến trúc bảo mật cho **cả hai** nhánh trong kho mã nguồn này:
1. **Nhánh Production chính (`apps/bitwarden-worker`)**: Server chuẩn Bitwarden Zero-Knowledge chạy trên Cloudflare Workers + Cloudflare D1 + BYO Google Sheets.
2. **Nhánh Thử nghiệm Client riêng (`packages/crypto-core`, `packages/vault-client`, `apps/worker`)**: Giao thức độc lập dùng cơ chế dẫn xuất khóa 2 lớp (Two-Secret Key Derivation — 2SKD).

---

## Phần A: Server Bitwarden BYO Google Sheets (`apps/bitwarden-worker`)

### 1. Mã hóa Zero-Knowledge phía Client
- Các ứng dụng Bitwarden chính chủ (extension trình duyệt, desktop, mobile, CLI) tự thực hiện toàn bộ bước dẫn xuất khóa (`PBKDF2-SHA256` 600.000+ vòng hoặc `Argon2id`) và mã hóa đối xứng có xác thực ngay trên máy người dùng trước khi gọi `/api/ciphers`, `/api/folders` hoặc `/api/sync`.
- Master Password, `VaultKey`, tiêu đề mục, URL, username, mật khẩu, khóa TOTP và ghi chú tuyệt đối không bao giờ rời khỏi thiết bị ở dạng văn bản thuần (plaintext).

### 2. Mật mã hóa Xác thực & Lưu trữ phía Server
- **Kiểm tra Master Password Hash:** Client chỉ gửi bản băm xác thực (`masterPasswordHash`), không gửi Master Password hay khóa giải mã. Server tiếp tục băm kéo giãn bằng `PBKDF2-SHA256` (100.000 vòng) kết hợp muối ngẫu nhiên riêng của từng tài khoản và đối chiếu theo thời gian hằng số (constant-time comparison).
- **Mã hóa lớp 2 khi lưu Sheet (`ENCRYPT_SHEET_AT_REST=true`):** Trước khi ghi bản ghi người dùng, cipher hoặc thư mục lên Google Sheet (`BW_Users`, `BW_Ciphers`, `BW_Folders`), server bọc thêm một lớp `AES-256-GCM` bằng `SERVER_ENC_KEY`.
- **Google OAuth Refresh Token:** Được mã hóa trong Cloudflare D1 bằng `AES-256-GCM` (`SERVER_ENC_KEY`) gắn kèm AAD phân tách theo từng email (`hugo-bw:oauth-rt:v1:<email>`), ngăn chặn việc tráo đổi bản ghi giữa các user.
- **Chống tiêm công thức (Formula Injection):** Mọi lệnh ghi Google Sheets API v4 đều dùng `valueInputOption=RAW`.

### 3. Bảo vệ 2FA Tài khoản, Chống phát lại & Giới hạn tốc độ
- **Khóa bí mật TOTP của tài khoản:** Mã hóa bằng `AES-256-GCM` với AAD `hugo-bw:totp:v1:<userId>`.
- **Chống dùng lại mã TOTP (Anti-Replay):** Mỗi bộ đếm bước thời gian TOTP đã xác thực (`±1` bước) được lưu vào D1 (`bw:totp:used:<userId>:<counter>`) kèm TTL để chặn hành vi dùng lại mã 6 số trong cùng cửa sổ 30 giây.
- **Rate Limiting:** Endpoint đăng nhập và xác thực 2FA đếm số lần thất bại theo IP + email trong D1 (chặn tạm thời sau 5 lần sai trong 15 phút).
- **Dọn dẹp tự động:** Cloudflare Cron (`0 3 * * *`) tự động xóa các session và challenge D1 đã hết hạn hằng ngày.

---

## Phần B: Giao thức thử nghiệm 2SKD (`packages/crypto-core` & `apps/worker`)

### 1. Mô hình mối đe dọa & Cam kết cốt lõi
- **Khi lộ quyền đọc/ghi Google Sheet:** Kẻ tấn công chỉ thấy ID ngẫu nhiên, mốc thời gian và ciphertext `AES-256-GCM` có thẻ xác thực. Mọi hành vi sửa ô, tráo đổi hàng hay hạ phiên bản đều thất bại ngay khi kiểm tra GCM tag / AAD.
- **Khi server Cloudflare Worker bị theo dõi thụ động:** Worker không bao giờ nhận `Master Password`, `Secret Key`, `Master Encryption Key (MEK)` hay `Vault Key`. Server chỉ kiểm tra `clientAuthProof` (băm lại bằng `PBKDF2-SHA256` 100.000 vòng + `serverSalt`).
- **Chống dò mật khẩu Brute-force:** Kẻ tấn công phải bẻ khóa đồng thời cả `Master Password` (qua Argon2id 64 MiB) lẫn `Secret Key` 145-bit (`HP1-...`). Thử sai trực tuyến bị chặn bởi rate limiting (5 lần sai / 15 phút).

### 2. Dẫn xuất khóa hai thành phần (2SKD)
Đầu vào phía client (`packages/crypto-core/src/kdf.ts`):
- `masterPassword` (chuẩn hóa NFKC), `secretKey` (`HP1-XXXXXX-...`), `email` (chữ thường), `kdfSalt` (32 byte CSPRNG), `kdfParams` (`argon2id`, `m: 65536`, `t: 3`, `p: 1`).

Các bước dẫn xuất:
1. `saltInput = HKDF-SHA256(ikm = utf8(email), salt = kdfSalt, info = "hugo-pass:kdf-salt:v1", len = 32)`
2. `argonOut = Argon2id(password = utf8(masterPassword), salt = saltInput, m, t, p, dkLen = 32)`
3. `skKey = HKDF-SHA256(ikm = utf8(secretKey), salt = kdfSalt, info = "hugo-pass:secret-key:v1", len = 32)`
4. `masterKey = HKDF-SHA256(ikm = argonOut || skKey, salt = kdfSalt, info = "hugo-pass:master-key:v1", len = 32)`
5. `masterEncryptionKey = HKDF-SHA256(ikm = masterKey, salt = kdfSalt, info = "hugo-pass:mek:v1", len = 32)` *(chỉ nằm trên RAM thiết bị)*
6. `authKey = HKDF-SHA256(ikm = masterKey, salt = kdfSalt, info = "hugo-pass:auth:v1", len = 32)`
7. `clientAuthProof = base64url(SHA256("hugo-pass:auth-proof:v1:" || authKey))` *(gửi lên Worker)*

Toàn bộ bộ đệm trung gian được xóa sạch khỏi bộ nhớ qua `wipeBytes()`.

### 3. Mã hóa phong bì (Envelope Encryption) & Ràng buộc AAD
- **Thuật toán:** `AES-256-GCM` với IV CSPRNG 96-bit mới cho mỗi lần mã hóa (`v1.gcm.<base64url(iv)>.<base64url(ciphertext_and_tag)>`).
- **Bọc Vault Key:** `VaultKey` (256-bit ngẫu nhiên) được mã hóa bằng `masterEncryptionKey` với AAD `hugo-pass:vault-key:v1:<vaultId>`.
- **Mã hóa từng mục mật khẩu:** Payload JSON đầy đủ được mã hóa bằng `VaultKey` với AAD `hugo-pass:item:v1:<vaultId>:<itemId>:<version>`, giúp chống thay thế chéo vault, tráo đổi dòng và tấn công rollback phiên bản.
