🌐 [English](SECURITY.md) | **Tiếng Việt** · [Đặc tả Bảo mật](docs/vi/SECURITY_SPEC.md) · [Hướng dẫn Migration](docs/vi/MIGRATION_GUIDE.md)

# Chính sách Bảo mật — Hugo Password Manager (SheetWarden)

## Phạm vi Phát hành & Kiến trúc

Kho mã nguồn này gồm hai nhánh:
1. **Nhánh Production chính (`apps/bitwarden-worker`) — Được hỗ trợ phát hành chính thức:** Server tương thích Bitwarden mã hóa phía client chạy trên **Cloudflare D1** có tính giao dịch nguyên tử + Google Drive/Sheets của từng người dùng (`drive.file`).
2. **Nhánh Thử nghiệm 2SKD (`apps/worker`, `packages/crypto-core`, `packages/vault-client`, `packages/shared-types`) — Thử nghiệm / Loại khỏi phạm vi phát hành production:** Cấu hình triển khai của `apps/worker/wrangler.toml` dùng Cloudflare KV (`HUGO_PASS_KV`) vốn nhất quán cuối cùng (eventual consistency), thiếu thao tác CAS nguyên tử và ghi Sheet tách rời khỏi checkpoint KV; **không triển khai `apps/worker` cho môi trường production**.

Xem chi tiết đặc tả mật mã học, bảng AAD và ranh giới tin cậy tại [docs/vi/SECURITY_SPEC.md](docs/vi/SECURITY_SPEC.md).

---

## Các Bất biến Bảo mật Cốt lõi (`apps/bitwarden-worker`)

1. **Không fallback sang Plaintext khi bật mã hóa at-rest:** Bộ đọc lưu trữ fail-closed (`StorageIntegrityError`) trước ô plaintext, phong bì sai cấu trúc, phiên bản khóa không hợp lệ, sai IV/tag, sai AAD, lệch ID cột A, trùng ID bản ghi hoặc sai quyền sở hữu `userId`. Migration Sheet cũ hoặc xoay khóa phải thực hiện tường minh qua CLI theo [docs/vi/MIGRATION_GUIDE.md](docs/vi/MIGRATION_GUIDE.md).
2. **Khóa ghi hai tầng theo Vault & Sheet, gia hạn Heartbeat & Xóa tại chỗ không dịch dòng (`withVaultWriteLock`):** Toàn bộ thao tác ghi/xóa cipher, folder, import, đăng ký, cập nhật `BW_Users` và đổi Sheet/disconnect đều khóa theo thứ tự từ điển cả `bw:lock:vault:${userId}` và `bw:lock:sheet:${spreadsheetId}` (bảo vệ chung cả chế độ Service Account nhiều tài khoản dùng chung Spreadsheet), tự gia hạn lease bằng heartbeat, kiểm tra `lease.assertHeld()` ngay trước mỗi request ghi Google Sheets (`VaultWriteLockLostError` -> `503`), và ghi dấu xóa tại chỗ (`__DELETED__`) thay vì `deleteDimension` gây dịch số dòng. CRUD cipher/folder chỉ cập nhật `bw:revision_date:<userId>` trên D1.
3. **Phân tách khóa mật mã, Cửa sổ Bảo trì, Xả ghi đang chạy & Giới hạn Nguyên tử Google Sheets:** `SERVER_ENC_KEY` dùng `v2.gcm.<kid>.<iv>.<ct>` với HKDF-SHA256 tách khóa theo mục đích, còn `JWT_SECRET` (>= 32 byte) tách miền `access` và `register_verify`. Khi xoay khóa trực tiếp, `MAINTENANCE_READ_ONLY=true` chặn toàn bộ route ghi (`503` + `Retry-After: 60`, bao gồm cả `/api/accounts/register`, `/portal/auth/google` và `/portal/auth/google/callback`), đợi khóa `bw:lock:sheet:<id>` xả hết thao tác đang chạy trước khi chụp snapshot, ghi từng lô idempotent có kiểm tra lại ID + cell trước khi ghi (`CONCURRENT_MODIFICATION`), và hỗ trợ khôi phục qua `--restore <backup.json>` / `restoreSheetFromMigrationBackup()`. Lưu ý: Google Sheets `/values:batchUpdate` chỉ nguyên tử trong 1 API request, không nguyên tử giữa bước đọc và bước ghi, nên cấm sửa tay trên giao diện Sheets khi bảo trì.
4. **Kiểm tra cấu hình Fail-Closed khi khởi động:** Thiếu hoặc yếu `JWT_SECRET` / `SERVER_ENC_KEY`, tắt mã hóa Sheet khi không có `ALLOW_UNENCRYPTED_SHEET_IN_DEV=true`, hoặc `PUBLIC_BASE_URL` / `BACKUP_SERVER_URL` không dùng HTTPS (khi không bật `ALLOW_INSECURE_HTTP=true`) đều bị từ chối.
5. **Vô hiệu hóa phiên khi thay đổi bảo mật & Thu hồi đúng Token Family:** Đổi master password, đổi KDF hoặc recovery 2FA sẽ tăng `authGeneration`, đổi `securityStamp`, thu hồi toàn bộ thiết bị + chỉ mục `bw:rt:*`, và xóa token nhớ 2FA khi tắt/recovery 2FA. Xoay vòng refresh dùng thao tác nguyên tử trên D1 (`consumeOnce` / `compareAndSwap`) và `revokeDeviceFamilyIfMatching` để việc phát lại token cũ chỉ thu hồi đúng `tokenFamilyId` tương ứng, không làm rớt phiên mới đăng nhập lại trên cùng `deviceIdentifier`.
6. **Phong tỏa Phiên chờ Xác minh Chủ cũ & Reconnect Kiểm chứng Quyền ghi:**
   - Luồng OAuth gắn state với cookie HttpOnly `__Host-hugo_oauth_bind` kèm PKCE `S256`, kiểm tra bắt buộc `email_verified === true` cùng `id_token`, ràng buộc tài khoản với Google OIDC `sub` (`bw:binding:sub:<subId>`), và kiểm tra quyền ghi thực tế (`capabilities.canEdit` + `PUT BW_Users!A1:C1`) trước khi ghi đè thông tin OAuth cũ.
   - Khi binding đã đăng ký chưa có `googleSub`, thông tin OAuth cũ được giữ nguyên và phiên Portal bị khóa mọi thao tác khác (`403` với `/portal/api/hint`, `/portal/api/disconnect`, danh sách Drive, tạo/chọn Sheet, cấp mã đăng ký) — chỉ cho phép `/portal/api/me`, `/portal/api/owner/kdf`, `/portal/api/owner/verify` và `/portal/api/logout` cho tới khi xác minh xong Master Password (hỗ trợ cả PBKDF2-SHA256 lẫn Argon2id ngay trên trình duyệt bằng cấu hình KDF đọc qua `/portal/api/owner/kdf`, fallback sang phiên Google mới khi refresh token cũ đã bị thu hồi).
   - Đăng ký Bitwarden mặc định **bắt buộc** dán mã 8 ký tự từ Portal vào ô `Name` (`ALLOW_SAME_IP_REGISTRATION=false`).
   - Mọi request thay đổi trạng thái trên Portal đều kiểm tra `Origin`, `Sec-Fetch-Site` và header `X-Portal-CSRF`. Đổi Sheet (hoặc đổi OAuth app trên cùng Sheet đã đăng ký) yêu cầu băm mật khẩu phía trình duyệt (`masterPasswordHash`), xác thực với Sheet đang hoạt động và đối chiếu từng folder/cipher (`409` nếu thiếu hoặc cũ hơn).
7. **Giới hạn kích thước, xác thực Zod runtime & Rate Limit nguyên tử:** Middleware đếm byte stream trả `413` trước khi parse JSON; chặn key gây prototype pollution (`__proto__`, `constructor`, `prototype`); giới hạn dải thông số KDF; rate limit, chống phát lại TOTP và mã đăng ký thực thi nguyên tử trên Cloudflare D1.

---

## Mô hình Mối đe dọa & Giới hạn Thực tế

### Bảo đảm theo từng Ranh giới Xâm nhập

| Kịch bản xâm nhập | Tính bí mật (Confidentiality) | Tính toàn vẹn (Integrity) | Tính sẵn sàng (Availability) |
| :--- | :--- | :--- | :--- |
| **Lộ quyền đọc Google Sheet** | Được bảo vệ bởi E2EE phía client + `AES-256-GCM` (`v2.gcm.*`) phía server. | Dữ liệu đọc không thay đổi trạng thái. | Không bị ảnh hưởng. |
| **Lộ quyền ghi Google Sheet (không có `SERVER_ENC_KEY`)** | Dữ liệu bí mật trong vault vẫn được giữ kín. | Mọi hành vi tự tạo/sửa dòng mã hóa, tắt 2FA hoặc tráo dòng đều bị từ chối khi giải mã / kiểm tra AAD / kiểm tra ID. **Giới hạn:** Chỉ từ Sheet không thể phát hiện hành vi xóa dòng hoặc khôi phục nguyên snapshot hợp lệ cũ hơn của toàn Sheet. | Kẻ tấn công có quyền ghi Sheet có thể xóa/làm hỏng dòng gây lỗi đồng bộ hoặc mất dữ liệu nếu thiếu bản sao lưu. |
| **Xâm nhập Worker / lộ `SERVER_ENC_KEY`** | Dữ liệu bí mật lớp 1 (`name`, `username`, `password`, `notes`, `uris`, `totp`, `fields`) vẫn được mã hóa đầu cuối bằng khóa dẫn xuất từ Master Password. Metadata nêu bên dưới bị lộ. | Kẻ nắm `SERVER_ENC_KEY` + quyền ghi Sheet có thể tạo phong bì `v2.gcm.*` hợp lệ ở lớp server, nhưng không giải mã được bí mật lớp 1. | Kẻ kiểm soát server có thể từ chối dịch vụ hoặc thu hồi phiên. |
| **Xâm nhập Cloudflare D1** | OAuth secret, PKCE verifier và Google token được mã hóa `AES-256-GCM` bằng `SERVER_ENC_KEY`. Nhật ký audit ẩn danh và bộ đếm rate limit bị lộ. | Thay đổi/xóa bảng D1 có thể buộc kết nối lại hoặc ảnh hưởng rate limit, nhưng ciphertext trên Sheet vẫn có `SERVER_ENC_KEY` bảo vệ. | Xóa D1 sẽ làm mất phiên Portal/thiết bị và yêu cầu kết nối lại Google OAuth. |
| **Chiếm tài khoản Google** | Lớp E2EE phía client và lớp `SERVER_ENC_KEY` vẫn bảo vệ bí mật vault nếu kẻ tấn công không có đồng thời `SERVER_ENC_KEY` và Master Password. | Kẻ tấn công có thể ghi đè hoặc xóa file Google Sheet trên Drive. | Nguy cơ cao mất/ghi đè Sheet; người dùng cần sao lưu bản export mã hóa của Bitwarden. |
| **Chiếm máy khách / thiết bị** | Khóa vault hoặc phiên đang mở khóa trên RAM/bộ nhớ thiết bị bị lộ. | Kẻ tấn công có thể sửa dữ liệu vault và xác thực cho tới khi phiên bị thu hồi. | Có thể xóa mục mật khẩu hoặc đổi thông tin đăng nhập nếu biết Master Password. |

### Các điểm KHÔNG thể bảo đảm tuyệt đối
- **Không Zero-Knowledge về Metadata:** Worker nhìn thấy email chuẩn hóa, Google OIDC `sub`, dấu thời gian, UUID bản ghi, hàm băm ẩn danh của IP trong rate-limit/audit, liên kết OAuth, ID file Drive/Sheet và verifier xác thực (`masterPasswordHash`).
- **Không chống rollback toàn bộ Sheet tại chỗ:** `apps/bitwarden-worker` phát hiện sửa ô/tráo dòng nhờ AAD và luồng đổi Sheet trên Portal từ chối bản sao cũ so với Sheet hiện tại, nhưng nếu kẻ có quyền ghi Drive khôi phục trực tiếp một snapshot cũ hơn vào chính file Sheet đang dùng thì không thể tự phát hiện từ bản thân file Sheet.
- **Xóa bộ nhớ JavaScript mang tính nỗ lực tối đa (Best-Effort):** Hàm `wipeBytes()` xóa các mảng byte `Uint8Array` trung gian trong `crypto-core`, nhưng runtime JavaScript (V8/Workers) không thể bảo đảm xóa sạch chuỗi bất biến (`string`) hoặc bản sao Garbage Collector.

---

## Báo cáo Lỗ hổng Bảo mật

1. **KHÔNG mở GitHub Issue công khai** chứa chi tiết khai thác.
2. Gửi báo cáo riêng tư qua GitHub Security Advisories (`Security` -> `Report a vulnerability`) hoặc liên hệ trực tiếp người duy trì kho mã nguồn.
3. Kèm thông tin thành phần bị ảnh hưởng, bước tái hiện/PoC, mức độ tác động và hướng khắc phục đề xuất.

---

## Quy tắc Quản lý Secret

- Tuyệt đối không commit `.dev.vars`, `wrangler.local.toml`, `*.pem`, file JSON Service Account, `JWT_SECRET`, `SERVER_ENC_KEY`, `SERVER_ENC_KEY_PREVIOUS`, hoặc Cloudflare `database_id` / `account_id`.
- Luôn tạo khóa production ngẫu nhiên mạnh (`openssl rand -base64 32`) qua `wrangler secret put`.
- Tuyệt đối không bật `ALLOW_UNENCRYPTED_SHEET_IN_DEV=true`, `ALLOW_INSECURE_HTTP=true`, hay `ALLOW_SAME_IP_REGISTRATION=true` trên môi trường production nhiều người dùng.
