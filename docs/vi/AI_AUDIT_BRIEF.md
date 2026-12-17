🌐 [English](../en/AI_AUDIT_BRIEF.md) | **Tiếng Việt** · [← Quay lại README](../../README.vi.md)

# Hugo Password Manager (SheetWarden) — Hồ sơ Quy tắc & Mã nguồn gửi AI Kiểm định

Tài liệu này tổng hợp đầy đủ **quy tắc bảo mật, mô hình tin cậy (trust boundaries), bất biến mật mã học, bản đồ toàn bộ mã nguồn và các điểm đánh đổi thiết kế** của **Hugo Password Manager** (`iDMA-dev/SheetWarden`), giúp bạn gửi trọn bộ cho một AI khác (hoặc chuyên gia bảo mật) đánh giá độc lập, chính xác mà không bị thiếu ngữ cảnh.

---

## 1. Kiến trúc tổng thể & Ranh giới tin cậy (Trust Boundaries)

```
┌─────────────────────────────────────┐
│   Ứng dụng Bitwarden chính chủ      │
│ (Desktop / Chrome Ext / Mobile/CLI) │
│ • Dẫn xuất khóa cục bộ PBKDF2-SHA256│
│   (600.000+ vòng) hoặc Argon2id     │
│ • Mã hóa E2EE toàn bộ mục vault     │
│ • CHỈ gửi masterPasswordHash & các  │
│   chuỗi đã mã hóa đầu-cuối          │
└──────────────────┬──────────────────┘
                   │ HTTPS (TLS)
                   ▼
┌─────────────────────────────────────┐
│ Cloudflare Worker (apps/bitwarden-  │
│ worker) + Cloudflare D1 (kv_store)  │
│ • API không trạng thái + Web Portal │
│ • Băm kéo giãn PBKDF2 (100k vòng)   │
│ • Mã hóa lớp 2 AES-256-GCM          │
│   (ENCRYPT_SHEET_AT_REST=true)      │
│ • Lưu OAuth token mã hóa + 2FA TOTP │
│ • Rate limit, JWT, khóa đăng ký 5p  │
└──────────────────┬──────────────────┘
                   │ HTTPS (Google OAuth drive.file)
                   ▼
┌─────────────────────────────────────┐
│ Google Drive / Sheet riêng của User │
│ • 4 tab: BW_Users, BW_Ciphers,      │
│   BW_Folders, BW_AuditLogs          │
│ • Cột data_json chứa v1.gcm.* bọc   │
│   bên ngoài payload E2EE Bitwarden  │
└─────────────────────────────────────┘
```

### Mô hình tin cậy
1. **Khi lộ file Google Sheet:** Kẻ tấn công chỉ thấy UUID ngẫu nhiên, mốc thời gian, IP đã băm SHA-256 (`BW_AuditLogs`) và chuỗi `v1.gcm.*` (được bọc bởi `SERVER_ENC_KEY` + E2EE Bitwarden). Không có cả 2 khóa thì không thể đọc mật khẩu hay metadata người dùng.
2. **Khi người vận hành Server không được tin cậy (Zero-Knowledge Lớp 1):** Ngay cả khi chủ server có `SERVER_ENC_KEY` và mở được Lớp 2 `v1.gcm.*`, toàn bộ dữ liệu mật khẩu (`name`, `username`, `password`, `notes`, `uris`, `totp`, `fields`, `key`, `sshKey`) vẫn đang bị Bitwarden mã hóa đầu-cuối (`2.<iv>|<ct>|<mac>`) bằng khóa từ Master Password của người dùng. Master Password không bao giờ gửi lên server.
3. **Cô lập theo từng Google Account & BYO OAuth:** Mỗi người dùng tự kết nối thư mục/Sheet Google Drive của riêng họ (`scope: drive.file`) và có thể tự nhập Google Cloud OAuth Client ID & Secret riêng (`hugo-bw:oauth-cs:v1:<email>`).

---

## 2. Toàn bộ Quy tắc Bảo mật & Bất biến Mật mã học

### A. Bitwarden Zero-Knowledge & Xác thực phía Server
- **KDF & Prelogin:** `/identity/accounts/prelogin` và `/identity/accounts/prelogin/password` trả về cả trường KDF phẳng (`kdf`, `kdfIterations`, `kdfMemory`, `kdfParallelism`) lẫn object Bitwarden 2026 `kdfSettings: { kdfType, iterations, memory, parallelism }` + `salt: null`. Email chưa kết nối vẫn trả mặc định PBKDF2 (`0`, `600000`) để chống dò tài khoản (enumeration).
- **Băm mật khẩu xác thực phía Server:** Client chỉ gửi `masterPasswordHash`, được server kéo giãn tiếp bằng `PBKDF2-SHA256` (`100.000` vòng, miền `hugo-bw:pw:v1:<salt>`) + 16 byte muối ngẫu nhiên, so sánh constant-time (`constantTimeEqualStrings`).
- **Tương thích khóa Bitwarden 2026:** Đăng ký lưu đầy đủ `accountKeys` (`publicKey`, `privateKey`, `signedPublicKey`, `signatureKeyPair`, `securityState`) và `keyId`; đồng bộ cipher giữ nguyên `key` và `sshKey` riêng của từng mục.

### B. Mã hóa 2 lớp & Bảng AAD phân tách miền
Mọi mã hóa `AES-256-GCM` phía server dùng IV CSPRNG 96-bit theo định dạng `v1.gcm.<base64url(iv)>.<base64url(ciphertext_and_tag)>` với khóa `SERVER_ENC_KEY` (32 byte):

| Dữ liệu được bảo vệ | Nơi lưu | Thuật toán | Chuỗi AAD / Salt phân tách miền |
| :--- | :--- | :--- | :--- |
| Ô `data_json` (`BW_Users`) | Google Sheet | `AES-256-GCM` | `hugo-bw:sheet:user:v1:<userId>` |
| Ô `data_json` (`BW_Ciphers`) | Google Sheet | `AES-256-GCM` | `hugo-bw:sheet:cipher:v1:<cipherId>` |
| Ô `data_json` (`BW_Folders`) | Google Sheet | `AES-256-GCM` | `hugo-bw:sheet:folder:v1:<folderId>` |
| Google OAuth Refresh Token | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:oauth-rt:v1:<email>` |
| BYO Google OAuth Client Secret | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:oauth-cs:v1:<email>` |
| OAuth State Client Secret tạm thời | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:oauth-state-cs:v1:<state>` |
| Google Access Token cache | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:google-at:v1:<email>` |
| Mã dự phòng đăng ký 8 ký tự | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:regcode:v1:<email>` |
| Khóa bí mật 2FA TOTP | Google Sheet | `AES-256-GCM` | `hugo-bw:totp:v1:<userId>` |
| `masterPasswordHash` từ client | Google Sheet | `PBKDF2-SHA256` (100k) | `hugo-bw:pw:v1:<salt>` |

### C. Chống chiếm đăng ký, 2FA, Rate Limit & An toàn Google Sheet
- **Khóa đăng ký 5 phút (`REG_CODE_TTL_SEC = 300`):** Kết nối Sheet hoặc bấm mở đăng ký trên Portal sẽ mở cửa sổ 300 giây gắn theo dải mạng (`IPv4` hoặc prefix `IPv6 /64` qua `normalizeClientNetworkId`) kèm mã dự phòng 8 ký tự lưu mã hóa trong D1.
  - Cùng dải mạng: đăng ký thẳng không cần mã.
  - Khác dải mạng: phải dán mã 8 ký tự vào ô `Name` hoặc `Master password hint`. Server băm `SHA-256`, so sánh constant-time, xóa mã khỏi `name`/`hint` trước khi lưu `BwUserRecord`, hủy mã ngay sau 1 lần dùng và giới hạn tối đa `5` lần thử sai / `15` phút.
  - JWT xác thực bước 1 (`RegisterVerifyClaims`, TTL `1800s`) giữ nguyên `name` từ bước 1 sang `/register/finish`.
- **Bảo mật Gợi ý Mật khẩu:** Endpoint `/api/accounts/password-hint` công khai không tiết lộ hint; chỉ xem được hint qua Portal đã đăng nhập Google (`GET /portal/api/hint`).
- **2FA TOTP & Chống phát lại:** Hỗ trợ RFC 6238 TOTP (`±1` bước), lưu counter đã dùng vào D1 (`bw:totp:used:<userId>:<counter>`), cấp mã khôi phục (`32` ký tự hex).
- **Bảo mật Session & Cookie:** Cookie Portal dùng `HttpOnly; SameSite=Lax; Path=/` (thêm `Secure` khi HTTPS, TTL `3600s`); OAuth state TTL `600s`; Bitwarden Access JWT (`HS256` ký bằng `JWT_SECRET`, TTL `3600s`) đối chiếu `securityStamp` và trạng thái thiết bị D1 (`30 ngày`).
- **Chống Formula Injection & Dọn dẹp:** Mọi thao tác ghi Google Sheets API v4 ép buộc `valueInputOption=RAW`. Cloudflare Cron (`0 3 * * *`) dọn bản ghi D1 hết hạn hằng ngày.

### D. Quy tắc giữ bí mật trong Repo
- Tuyệt đối không commit `.dev.vars`, `wrangler.local.toml`, `*.pem`, JSON Service Account, `account_id`, D1 `database_id`, `JWT_SECRET`, hay `SERVER_ENC_KEY`.

---

## 3. Bản đồ Toàn bộ Mã nguồn

### Nhánh Production chính (`apps/bitwarden-worker`)
- [`apps/bitwarden-worker/src/index.ts`](../../apps/bitwarden-worker/src/index.ts) — Entrypoint Cloudflare Worker (`fetch` & `scheduled` cron cleanup).
- [`apps/bitwarden-worker/src/app.ts`](../../apps/bitwarden-worker/src/app.ts) — Toàn bộ API chuẩn Bitwarden (`/api/config`, `/prelogin`, `/register/*`, `/connect/token`, `/api/sync`, `/api/ciphers*`, `/api/folders*`, `/api/two-factor*`, `/api/audit`), CORS, middleware xác thực, rate limit.
- [`apps/bitwarden-worker/src/serializers.ts`](../../apps/bitwarden-worker/src/serializers.ts) — Chuẩn hóa JSON trả về cho profile, ciphers (`key`, `sshKey`), folders, sync.
- [`apps/bitwarden-worker/src/types.ts`](../../apps/bitwarden-worker/src/types.ts) — Kiểu dữ liệu biến môi trường, KVStore, bản ghi Bitwarden & Portal.
- [`apps/bitwarden-worker/src/portal/routes.ts`](../../apps/bitwarden-worker/src/portal/routes.ts) — Web Portal, Google OAuth (`drive.file`, BYO OAuth từng user), tạo/chọn thư mục & Sheet, cấp mã đăng ký, API xem hint bảo vệ bằng Google session.
- [`apps/bitwarden-worker/src/portal/ui.ts`](../../apps/bitwarden-worker/src/portal/ui.ts) — Giao diện Web Portal song ngữ (mặc định EN / chuyển đổi VI).
- [`apps/bitwarden-worker/src/security/crypto.ts`](../../apps/bitwarden-worker/src/security/crypto.ts) — Hàm `PBKDF2-SHA256` (100k), `AES-256-GCM` at-rest, giải mã `SERVER_ENC_KEY`, `SHA-256`.
- [`apps/bitwarden-worker/src/security/jwt.ts`](../../apps/bitwarden-worker/src/security/jwt.ts) — Ký/kiểm tra HMAC-SHA256 JWT cho access token & registration verify token.
- [`apps/bitwarden-worker/src/security/rate-limit.ts`](../../apps/bitwarden-worker/src/security/rate-limit.ts) — Bộ đếm giới hạn tốc độ lưu trên D1.
- [`apps/bitwarden-worker/src/storage/google-sheets.ts`](../../apps/bitwarden-worker/src/storage/google-sheets.ts) — Adapter Google Sheets v4 (`BW_Users`, `BW_Ciphers`, `BW_Folders`, `BW_AuditLogs`), bọc Lớp 2 `AES-256-GCM`, ghi `RAW`, xóa dòng từ dưới lên.
- [`apps/bitwarden-worker/src/storage/google-drive.ts`](../../apps/bitwarden-worker/src/storage/google-drive.ts) — Trao đổi/làm mới Google OAuth token và thao tác Drive v3.
- [`apps/bitwarden-worker/src/storage/d1-kv.ts`](../../apps/bitwarden-worker/src/storage/d1-kv.ts) — Adapter Cloudflare D1 `kv_store` kèm TTL & dọn dẹp hết hạn.
- [`apps/bitwarden-worker/src/storage/memory.ts`](../../apps/bitwarden-worker/src/storage/memory.ts) & [`interface.ts`](../../apps/bitwarden-worker/src/storage/interface.ts) — Interface lưu trữ & adapter bộ nhớ phục vụ unit test.
- [`apps/bitwarden-worker/migrations/0001_init.sql`](../../apps/bitwarden-worker/migrations/0001_init.sql) — Schema D1 (`kv_store` + index `idx_kv_expires_at`).
- [`apps/bitwarden-worker/tests/`](../../apps/bitwarden-worker/tests/) — Bộ test Vitest cho giao thức Bitwarden, cô lập đa người dùng BYO và D1 KV.

### Gói dùng chung & Nhánh thử nghiệm
- [`packages/crypto-core/`](../../packages/crypto-core/) — Thư viện TOTP RFC 6238, AES-256-GCM envelope, Argon2id/HKDF 2SKD, kiểm tra domain, tạo mật khẩu, unit tests.
- [`packages/shared-types/`](../../packages/shared-types/), [`packages/vault-client/`](../../packages/vault-client/), [`apps/worker/`](../../apps/worker/) — Nhánh giao thức thử nghiệm 2SKD độc lập.

---

## 4. Các điểm đánh đổi thiết kế cần AI kiểm định kỹ

1. **Phụ thuộc `SERVER_ENC_KEY` để tự khôi phục từ Sheet thô:** Khi bật `ENCRYPT_SHEET_AT_REST=true`, file Google Sheet không thể giải mã nếu mất `SERVER_ENC_KEY`. Người dùng cần export `.json (Encrypted)` từ app Bitwarden để backup độc lập server.
2. **Phạm vi ảnh hưởng nếu lộ Cloudflare D1:** D1 lưu OAuth refresh token đã mã hóa `AES-256-GCM`. Ngay cả khi lộ cả D1 lẫn `SERVER_ENC_KEY`, kẻ tấn công vẫn **không giải mã được mật khẩu vault** nhờ Lớp 1 Zero-Knowledge của Bitwarden.
3. **Giới hạn 100.000 vòng PBKDF2 trên Cloudflare Workers:** Web Crypto của Cloudflare Workers giới hạn PBKDF2 ở 100.000 vòng phía server; tuy nhiên hash gửi lên đã qua KDF mạnh phía client (`600.000+` PBKDF2 hoặc Argon2id).
4. **Endpoint `/api/devices/knowndevice`:** Hiện trả về `true` để tương thích luồng đăng nhập Bitwarden Desktop 2026; nên đánh giá xem có cần kiểm tra chặt hơn theo thiết bị/email hay không.
5. **Chống CSRF trên Portal Cookie vs CORS API:** Portal dùng cookie `SameSite=Lax`; cần rà xem các route POST `/portal/api/*` có cần bổ sung kiểm tra `Origin` hoặc CSRF token tường minh hơn không.
6. **Mô hình 1 tài khoản / 1 Google Sheet:** Đánh giá giới hạn hiệu năng batch và quota Google Sheets API khi vault có hàng nghìn mục.

---

## 5. Prompt mẫu để copy gửi cho AI khác đánh giá

Bạn chỉ cần upload file `hugo-pass-manager-audit.zip` (hoặc gửi link repo public `https://github.com/iDMA-dev/SheetWarden`) và dán nguyên văn prompt sau:

```text
Hãy đóng vai chuyên gia kiểm định bảo mật (Security Auditor) & mật mã học ứng dụng, đánh giá toàn diện dự án Hugo Password Manager (SheetWarden).

Hãy đọc kỹ theo thứ tự:
1. SECURITY.md và docs/en/SECURITY_SPEC.md (hoặc bản tiếng Việt: SECURITY.vi.md, docs/vi/SECURITY_SPEC.md)
2. docs/vi/AI_AUDIT_BRIEF.md (hoặc docs/en/AI_AUDIT_BRIEF.md)
3. Toàn bộ source trong apps/bitwarden-worker/src/ (đặc biệt app.ts, portal/routes.ts, security/crypto.ts, security/jwt.ts, storage/google-sheets.ts, storage/d1-kv.ts)
4. packages/crypto-core/src/

Hãy kiểm tra phản biện và chỉ ra rõ:
1. Các lỗ hổng mật mã học (dùng sai AAD, tái sử dụng IV, rò rỉ timing, phá vỡ cam kết Zero-Knowledge).
2. Lỗ hổng xác thực, session/cookie, CSRF, CORS, cơ chế khóa đăng ký 5 phút / mã 8 ký tự, 2FA TOTP anti-replay hoặc rate limit.
3. Rủi ro liên quan đến Google OAuth / Drive / Sheets API (lộ token, tiêm công thức, lỗi đồng bộ nửa chừng, rò rỉ giữa các user).
4. Vấn đề tương thích hoặc độ tin cậy với Bitwarden client đời mới (2026).
5. Xếp hạng phát hiện theo mức độ (Critical / High / Medium / Low / Informational), ghi rõ file path, số dòng, kịch bản tấn công và cách vá cụ thể.
```
