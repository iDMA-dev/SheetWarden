🌐 [English](../en/AI_AUDIT_BRIEF.md) | **Tiếng Việt** · [← Quay lại README](../../README.vi.md) · [Đặc tả Bảo mật](SECURITY_SPEC.md)

# Hugo Password Manager (SheetWarden) — Hồ sơ Kiểm toán Bảo mật & Kiến trúc (AI Audit Brief)

Tài liệu này tổng hợp các bất biến bảo mật, ranh giới tin cậy, bản đồ mã nguồn cập nhật và các giới hạn thực tế của **Hugo Password Manager** (`iDMA-dev/SheetWarden`).

> **Phạm vi phát hành:** Chỉ **`apps/bitwarden-worker`** (dùng Cloudflare D1 có tính giao dịch) được hỗ trợ phát hành production. Nhánh thử nghiệm 2SKD (`apps/worker`) dùng Cloudflare KV (`HUGO_PASS_KV`) nhất quán cuối cùng và thiếu CAS nguyên tử, nên **đã loại khỏi phạm vi phát hành production**.

---

## 1. Kiến trúc & Ranh giới Tin cậy (`apps/bitwarden-worker`)

```
┌─────────────────────────────────────┐
│   Ứng dụng Bitwarden chính chủ      │
│ (Desktop / Chrome Ext / Mobile/CLI) │
│ • PBKDF2-SHA256 (600k+) hoặc        │
│   Argon2id ngay trên thiết bị       │
│ • E2EE phía client toàn bộ dữ liệu  │
│ • Chỉ gửi masterPasswordHash &      │
│   ciphertext đã mã hóa phía client  │
└──────────────────┬──────────────────┘
                   │ HTTPS (TLS)
                   ▼
┌─────────────────────────────────────┐
│ Cloudflare Worker (apps/bitwarden-  │
│ worker) + Cloudflare D1 (kv_store,  │
│ rate_limits, security_audit_logs)   │
│ • Kiểm tra secret chặt lúc khởi động│
│ • Giới hạn body 413 + schema Zod v4 │
│ • Khóa user D1 + tách revision D1   │
│ • Mã hóa Lớp 2 v2.gcm.<kid> HKDF    │
│ • Xoay vòng refresh theo family     │
│ • OAuth PKCE + OIDC sub + đổi Sheet │
│   xác thực PBKDF2 phía trình duyệt  │
└──────────────────┬──────────────────┘
                   │ HTTPS (Google OAuth drive.file)
                   ▼
┌─────────────────────────────────────┐
│ Google Drive / Sheet của mỗi User   │
│ • Tabs: BW_Users, BW_Ciphers,       │
│   BW_Folders, BW_AuditLogs          │
│ • Ô data_json lưu v2.gcm.<kid>      │
│   bọc payload Bitwarden E2EE        │
└─────────────────────────────────────┘
```

### Ranh giới Tin cậy & Khả năng Bảo vệ Thực tế
1. **Lộ quyền đọc Google Sheet:** Chỉ thấy UUID ngẫu nhiên, timestamp, IP băm ẩn danh (`BW_AuditLogs`) và ciphertext `v2.gcm.<kid>`. Không đọc được bí mật vault hay dữ liệu người dùng.
2. **Lộ quyền ghi Google Sheet (không có `SERVER_ENC_KEY`):** Không thể tự tạo/sửa dòng `BW_Users`, `BW_Ciphers`, `BW_Folders`, thay `masterPasswordHash`, tắt 2FA, đổi `securityStamp` hoặc ép fallback về plaintext (`StorageIntegrityError` fail-closed). **Giới hạn:** Nếu kẻ tấn công xóa dòng hoặc ghi đè nguyên một bản snapshot hợp lệ cũ hơn vào chính file Sheet đó, chỉ riêng Sheet không tự phát hiện được.
3. **Xâm nhập Worker / lộ `SERVER_ENC_KEY` (E2EE Lớp 1):** Nội dung mật khẩu lớp 1 vẫn được mã hóa phía client. Tuy nhiên server nhìn thấy email chuẩn hóa, Google OIDC `sub`, dấu thời gian, UUID, hàm băm IP, liên kết OAuth/Sheet và verifier `masterPasswordHash`.
4. **Xâm nhập Cloudflare D1:** OAuth secret, PKCE verifier và Google token vẫn được mã hóa `v2.gcm.*` bằng `SERVER_ENC_KEY`.

---

## 2. Các Cơ chế Bảo mật Đã Triển khai

- **Lưu trữ Fail-Closed & CLI Migration/Xoay khóa theo lô (`src/storage/google-sheets.ts`, `migration.ts`, `src/cli/migrate-sheet.ts`):** Ô plaintext, base64 sai, IV/tag lỗi, phiên bản phong bì không hợp lệ, lệch ID cột A, trùng ID/email hoặc lệch `userId` đều ném `StorageIntegrityError`. Thao tác xóa dùng tombstone tại chỗ (`__DELETED__`) thay vì `deleteDimension`. CLI (`scripts/migrate-sheet-encryption.mjs`) giữ khóa `bw:lock:sheet:<spreadsheetId>` (xả xong các ghi đang chạy trước khi chụp snapshot), nâng cấp theo lô idempotent có kiểm tra lại ID + cell trước khi ghi (`CONCURRENT_MODIFICATION`), đi kèm `MAINTENANCE_READ_ONLY=true` chặn toàn diện mọi endpoint ghi (kể cả `/api/accounts/register` và OAuth callback), `--restore` / `restoreSheetFromMigrationBackup()` và `rotateKvEncryptedSecrets()`.
- **Tách Revision đồng bộ & Khóa hai tầng Vault+Sheet có gia hạn Lease (`src/app.ts`, `src/security/locks.ts`):** Thao tác CRUD vault chỉ cập nhật `bw:revision_date:<userId>` trên D1 (`bumpUserRevision`), không ghi đè `BW_Users`. Mọi CRUD folder/cipher/import, đăng ký, cập nhật `BW_Users` và đổi Sheet/disconnect đều khóa theo thứ tự từ điển cả `bw:lock:vault:<userId>` lẫn `bw:lock:sheet:<spreadsheetId>`, gia hạn lease bằng heartbeat và kiểm tra `lease.assertHeld()` ngay trước khi gửi HTTP ghi (`VaultWriteLockLostError` -> `503`), đồng thời kiểm tra `assertActiveSheetBinding` (`409`).
- **Xoay vòng khóa & Tách miền HKDF (`src/security/crypto.ts`, `src/security/jwt.ts`):** `SERVER_ENC_KEY` hỗ trợ keyring (`SERVER_ENC_KEY_ID`, `SERVER_ENC_KEY_PREVIOUS`) và tách khóa HKDF (`sheet`, `oauth-rt`, `oauth-cs`, `oauth-state`, `oauth-pkce`, `google-at`, `totp`, `regcode`). `JWT_SECRET` (>= 32 byte) tách miền cho `access` và `register_verify`.
- **Refresh theo Token Family & Security Resets (`src/security/sessions.ts`, `src/app.ts`):** `BwDeviceRecord` gắn `securityStamp`, `authGeneration`, `tokenFamilyId`. Refresh dùng `consumeOnce` + `compareAndSwap` và `revokeDeviceFamilyIfMatching` để phát lại token cũ không thu hồi nhầm phiên đăng nhập mới trên cùng `deviceIdentifier`.
- **Phong tỏa Phiên chờ Xác minh & Reconnect Kiểm chứng Quyền ghi (`src/portal/routes.ts`, `ui.ts`, `assets.ts`, `storage/google-drive.ts`):** Mặc định bắt buộc dán mã 8 ký tự vào ô `Name` khi đăng ký (`ALLOW_SAME_IP_REGISTRATION=false`), ràng buộc Google OIDC `sub` (`bw:binding:sub:<subId>`), kiểm tra quyền ghi thực tế (`capabilities.canEdit` + `PUT BW_Users!A1:C1`) trước khi thay OAuth credentials, khóa mọi hành động Portal khác (`403` với gợi ý mật khẩu, disconnect, Drive, chọn/tạo Sheet, mã đăng ký) cho tới khi xác minh xong Master Password (`POST /portal/api/owner/verify`), OAuth PKCE gắn trình duyệt, CSRF/CSP chặt và đối chiếu từng folder/cipher (`409`) khi chuyển Sheet.
- **Giới hạn Body, Zod v4 & Test SQLite D1 thực tế (`src/security/body-limit.ts`, `validation.ts`, `rate-limit.ts`, `storage/d1-kv.ts`, `tests/d1-real-sqlite.test.ts`):** Giới hạn byte stream trả `413`, chặn prototype pollution, giới hạn KDF, rate limit/audit hash chain nguyên tử trên D1 (`0002_security_state.sql`), kiểm chứng bằng `node:sqlite` (`DatabaseSync`).

---

## 3. Bản đồ Mã nguồn Đầy đủ

### Nhánh Production chính (`apps/bitwarden-worker`)
- [`apps/bitwarden-worker/src/index.ts`](../../apps/bitwarden-worker/src/index.ts) & [`app.ts`](../../apps/bitwarden-worker/src/app.ts) — Entrypoint, các route Bitwarden, `MAINTENANCE_READ_ONLY`, `withVaultWriteLock`, `bumpUserRevision`, refresh theo family.
- [`apps/bitwarden-worker/src/portal/routes.ts`](../../apps/bitwarden-worker/src/portal/routes.ts), [`ui.ts`](../../apps/bitwarden-worker/src/portal/ui.ts), [`assets.ts`](../../apps/bitwarden-worker/src/portal/assets.ts) — Ràng buộc OIDC `sub`, tiền kiểm `drive.file`, `/portal/api/owner/verify`, OAuth PKCE gắn trình duyệt, CSRF, CSP, UI PBKDF2 đổi Sheet + đối chiếu từng mục.
- [`apps/bitwarden-worker/src/security/`](../../apps/bitwarden-worker/src/security/) — `secrets.ts`, `locks.ts` (`withVaultWriteLock`), `crypto.ts`, `jwt.ts`, `body-limit.ts`, `validation.ts`, `cors.ts`, `rate-limit.ts`, `sessions.ts` (`revokeDeviceFamilyIfMatching`), `audit.ts`.
- [`apps/bitwarden-worker/src/storage/`](../../apps/bitwarden-worker/src/storage/) — `google-sheets.ts`, `google-drive.ts`, `schemas.ts`, `errors.ts`, `migration.ts` (`rotateToActiveKey`, kiểm tra lô trước khi ghi, `restoreSheetFromMigrationBackup`, `rotateKvEncryptedSecrets`), `d1-kv.ts`, `memory.ts`.
- [`apps/bitwarden-worker/src/cli/migrate-sheet.ts`](../../apps/bitwarden-worker/src/cli/migrate-sheet.ts) & [`scripts/migrate-sheet-encryption.mjs`](../../apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs) — CLI Node độc lập cho migration & xoay khóa.
- [`apps/bitwarden-worker/migrations/`](../../apps/bitwarden-worker/migrations/) — `0001_init.sql` & `0002_security_state.sql`.
- [`apps/bitwarden-worker/tests/`](../../apps/bitwarden-worker/tests/) — Protocol, BYO multi-user, D1 KV, SQLite D1 thực tế (`d1-real-sqlite.test.ts`), và 26+ kịch bản hồi quy bảo mật.

### Thành phần Thử nghiệm / Không phát hành Production
- [`packages/crypto-core/`](../../packages/crypto-core/) — TOTP RFC 6238, AES-256-GCM, 2SKD Argon2id/HKDF.
- [`packages/shared-types/`](../../packages/shared-types/) — Schema Zod v4.
- [`packages/vault-client/`](../../packages/vault-client/) & [`apps/worker/`](../../apps/worker/) — Nhánh thử nghiệm 2SKD (**loại khỏi phạm vi phát hành production** vì phụ thuộc Cloudflare KV nhất quán cuối cùng).

---

## 4. Giới hạn Kiến trúc Còn lại (Công bố Trung thực)

1. **Rollback toàn Sheet tại chỗ:** Chưa có sổ cái đơn điệu độc lập cho từng snapshot toàn cục; nếu khôi phục trực tiếp file Sheet về bản cũ hơn, chỉ riêng Sheet không phát hiện được.
2. **Metadata phía Server:** Server thấy email chuẩn hóa, Google OIDC `sub`, UUID, dấu thời gian, hàm băm IP và liên kết Sheet.
3. **Vòng đời bộ nhớ JavaScript:** `wipeBytes()` xóa `Uint8Array` theo nỗ lực tối đa; chuỗi bất biến V8 và bản sao Garbage Collector không thể bảo đảm xóa tuyệt đối.
4. **Rủi ro xóa file trên Google Account:** Tài khoản Google bị chiếm quyền có thể xóa file Sheet; cần giữ bản export Bitwarden đã mã hóa.
5. **Phạm vi 2SKD:** Không deploy `apps/worker` lên production với Cloudflare KV.
