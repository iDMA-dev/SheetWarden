🌐 [English](./README.md) | **Tiếng Việt**

# Hugo Password Manager

**Hugo Password Manager** là hệ thống backend quản lý mật khẩu mã nguồn mở **Zero-Knowledge (Không biết mật khẩu người dùng)**, tương thích chuẩn **Bitwarden**, chạy serverless trên **Cloudflare Workers + Cloudflare D1** và lưu trữ toàn bộ Vault đã mã hóa của từng người dùng ngay trên **Google Sheet cá nhân của chính họ** (Bring-Your-Own Google Drive Storage).

Bạn có thể kết nối trực tiếp các ứng dụng **Bitwarden mã nguồn mở chính chủ** (**Chrome / Edge / Brave / Firefox Extension, Windows / macOS / Linux Desktop, iOS / Android Mobile, và CLI**) mà không cần cài phần mềm lạ bên thứ ba.

### Tải ứng dụng Bitwarden mã nguồn mở chính chủ

| Nền tảng | Link tải chính thức & Mã nguồn mở |
| :--- | :--- |
| **Tổng hợp tất cả nền tảng** | [bitwarden.com/download](https://bitwarden.com/download/) |
| **Chrome / Edge / Brave / Cốc Cốc** | [Chrome Web Store](https://chromewebstore.google.com/detail/bitwarden-password-manage/nngceckbapebfimnlniiiahkandclblb) |
| **Firefox** | [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/bitwarden-password-manager/) |
| **Desktop (Windows / macOS / Linux)** | [GitHub Releases (`bitwarden/clients`)](https://github.com/bitwarden/clients/releases) |
| **iOS (iPhone / iPad)** | [Apple App Store](https://apps.apple.com/app/bitwarden-password-manager/id1137397744) |
| **Android (Google Play / F-Droid mã nguồn mở)** | [Google Play](https://play.google.com/store/apps/details?id=com.x8bit.bitwarden) · [F-Droid Repo](https://mobileapp.bitwarden.com/fdroid/) |
| **Mã nguồn mở Bitwarden Client** | [github.com/bitwarden/clients](https://github.com/bitwarden/clients) |

> **Bảo vệ đăng ký lần đầu bằng Mã xác nhận trên Portal:** Ngay sau khi kết nối Google Sheet trên Web Portal (`/`), Portal sẽ cấp một **Mã xác nhận 1 lần gồm 8 ký tự** (hiệu lực 15 phút). Khi tạo tài khoản trên Bitwarden lần đầu, hãy dán mã này vào ô **Master password hint** — hệ thống sẽ đối chiếu, tiêu hủy mã ngay lập tức và tự xóa sạch trường hint; các thiết bị sau chỉ cần đăng nhập bình thường.

> **Lưu ý thương hiệu:** Hugo Password Manager là dự án mã nguồn mở độc lập, không liên kết, không được tài trợ hay chứng thực bởi Bitwarden, Inc.

> **Dành cho người không rành kỹ thuật:** Không biết lập trình hay gõ lệnh? Hãy mở **[Hướng dẫn nhờ AI tự cài đặt & cấu hình](./docs/vi/AI_SETUP_GUIDE.md)** — bạn chỉ cần copy 1 đoạn Prompt gửi cho AI (Google Antigravity, Cursor, Claude Code, Windsurf, Copilot...) là xong hoàn toàn!

---

## Dùng chung 1 link Worker hay mỗi người tự tạo Worker riêng?

Vì dữ liệu mật khẩu của mỗi người được lưu vào **Google Sheet trên Google Drive riêng của người đó** và đã mã hóa trên máy người dùng trước khi gửi đi, **Hugo Password Manager hỗ trợ cả 2 mô hình**:

| Mô hình | Cách hoạt động | Chi phí Free Tier & Độ an toàn | Phù hợp với ai? |
| :--- | :--- | :--- | :--- |
| **1. Dùng chung Server công khai / Worker chia sẻ** | Dùng ngay máy chủ công khai ([`https://pass.idma.dev`](https://pass.idma.dev), dự phòng trên tên miền Cloudflare `workers.dev`: [`https://sheetwarden.gafaba.workers.dev`](https://sheetwarden.gafaba.workers.dev)) hoặc 1 Worker URL chung cho cả nhóm. Với **Per-User BYO Google OAuth**, mỗi người tự nhập Google Cloud Client ID & Secret riêng (`drive.file`) và lưu Vault trên **Google Drive của chính mình**. | Chạy gọn trong gói Cloudflare Free (**5 triệu lượt đọc D1/ngày**, **100.000 lượt ghi D1/ngày**, **100.000 request Worker/ngày**). **Không giới hạn số người dùng** (vượt giới hạn 100 email của Google Testing mode và không cần tin tưởng OAuth consent screen của người khác). Chuẩn Zero-Knowledge đảm bảo **chủ server cũng không thể đọc mật khẩu**. | Người dùng cá nhân, cộng đồng, đội nhóm muốn dùng ngay mà vẫn tự chủ OAuth & Google Drive. |
| **2. Tự deploy Worker riêng (Self-host độc lập)** | Mỗi người tự triển khai 1 bản Worker + Cloudflare D1 lên **tài khoản Cloudflare miễn phí của riêng họ** và tạo Google OAuth App riêng. | **Độc lập 100%**, tự kiểm soát hoàn toàn mã nguồn và độ ổn định, không phụ thuộc server của bất kỳ ai. Hoàn toàn miễn phí trên gói Cloudflare Free. | Lập trình viên, người đề cao tự chủ tuyệt đối hoặc công ty triển khai nội bộ. |

---

## Vì sao Hugo Password Manager đáng tin cậy? (Cam kết Zero-Knowledge)

Mọi người đều có thể kiểm tra từng dòng mã nguồn đang chạy trên server:

1. **Mã hóa đầu cuối ngay trên thiết bị (Zero-Knowledge):** Ứng dụng Bitwarden chính chủ mã hóa toàn bộ Vault Key, tiêu đề, đường dẫn website, tên đăng nhập, mật khẩu, ghi chú và mã 2FA **ngay trên trình duyệt hoặc điện thoại của bạn** trước khi gửi lên mạng. Chủ server Cloudflare Worker hay Google đều không thể đọc được mật khẩu.
2. **Dữ liệu nằm trên Google Drive của chính bạn:** Mỗi người dùng tự đăng nhập trên Web Portal (`/`), tự tạo hoặc chọn thư mục & Google Sheet trên **Google Drive cá nhân**, và có thể ngắt kết nối bất kỳ lúc nào (`POST /portal/api/disconnect`).
3. **Quyền Google tối thiểu (`drive.file`) & BYO OAuth Client ID riêng:** Hệ thống chỉ xin quyền `openid email https://www.googleapis.com/auth/drive.file` — hoàn toàn không đọc, không liệt kê và không thể đụng tới các file khác trên Drive của bạn. Người dùng có thể tự nhập **Google Cloud OAuth Client ID & Secret của chính mình** ngay trên Web Portal (được mã hóa `AES-256-GCM` trên server), không cần đi qua màn hình xác thực OAuth của chủ server.
4. **Mã hóa thêm lớp 2 (`ENCRYPT_SHEET_AT_REST`) & Tên miền dự phòng (`BACKUP_SERVER_URL`):** Các dòng trong các tab `BW_Users`, `BW_Ciphers`, `BW_Folders` được bọc thêm lớp mã hóa `AES-256-GCM` trước khi lưu vào Google Sheet; ngoài ra server hỗ trợ khai báo `BACKUP_SERVER_URL` bằng tên miền mặc định `*.workers.dev` của Cloudflare (ví dụ `https://sheetwarden.gafaba.workers.dev` — độc lập hoàn toàn với tên miền riêng `idma.dev`, chạy song song với `https://pass.idma.dev`) dùng chung D1 và Google Sheet để chuyển đổi ngay nếu tên miền chính gặp sự cố.
5. **Không lộ thông tin mật trên GitHub:** Toàn bộ secret (`JWT_SECRET`, `SERVER_ENC_KEY`, `GOOGLE_OAUTH_CLIENT_SECRET`), Cloudflare `account_id` và D1 `database_id` chỉ nằm trong Cloudflare Secrets và file local `wrangler.local.toml` đã được `.gitignore` chặn tuyệt đối.

---

## Kiến trúc hệ thống

```text
┌──────────────────────────────────────────────────────────┐
│  Ứng dụng Bitwarden chính chủ (Mã hóa Zero-Knowledge)    │
│  Chrome / Edge / Firefox • Win / macOS • iOS / Android   │
└────────────────────────────┬─────────────────────────────┘
                             │ Bitwarden REST / Identity API
                             ▼
┌──────────────────────────────────────────────────────────┐
│       Hugo Password Manager (Cloudflare Worker + Hono)   │
│  - Web Portal (/) đăng nhập Google & chọn Thư mục/Sheet  │
│  - Xác thực PBKDF2-SHA256 (100k), JWT & 2FA TOTP         │
│  - Giới hạn đăng nhập sai (Rate Limit) & chống dùng lại  │
├────────────────────────────┬─────────────────────────────┤
│  Cloudflare D1 (`BW_DB`)   │  Google Drive & Sheets API  │
│  - Ánh xạ User -> Sheet    │  - Google Sheet riêng từng  │
│  - Phiên đăng nhập & TTL   │    người dùng               │
│  - Rate limit & Anti-Replay│  - BW_Users / BW_Ciphers /  │
│                            │    BW_Folders / BW_AuditLogs│
└────────────────────────────┴─────────────────────────────┘
```

---

## Cài đặt nhanh cho người biết kỹ thuật (Cloudflare Free Tier)

> Tên kỹ thuật mặc định `sheetwarden` (tên Worker) và `sheetwarden-db` (tên D1 Database) được giữ theo cấu hình trong `apps/bitwarden-worker/wrangler.toml`.

1. **Cài đặt thư viện & chạy kiểm thử:**
   ```bash
   npm install
   npm test
   ```
2. **Tạo Google OAuth 2.0 Web Client (dùng chung cho server hoặc để mỗi người tự nhập trên Portal):**
   - Bật **Google Drive API** và **Google Sheets API** trên Google Cloud Console.
   - Thêm Authorized Redirect URI: `https://<tên-miền-worker>/portal/auth/google/callback` (và link callback của tên miền dự phòng nếu cấu hình `BACKUP_SERVER_URL`).
   - Thêm 3 scope: `openid`, `email`, `https://www.googleapis.com/auth/drive.file`.
   - Nếu chạy chế độ **Per-User BYO OAuth công khai**, có thể để trống `GOOGLE_OAUTH_CLIENT_ID` và `GOOGLE_OAUTH_CLIENT_SECRET` trên server — mỗi người dùng sẽ tự nhập cặp khóa riêng của họ trên `/`.
3. **Tạo file cấu hình local & Database Cloudflare D1:**
   ```bash
   cd apps/bitwarden-worker
   cp wrangler.toml wrangler.local.toml
   npx wrangler login
   npx wrangler d1 create sheetwarden-db
   # Dán database_id (và account_id nếu cần) vừa nhận vào wrangler.local.toml
   npx wrangler d1 migrations apply sheetwarden-db --remote --config wrangler.local.toml
   ```
4. **Nạp các khóa bảo mật (Secrets) lên Cloudflare:**
   ```bash
   openssl rand -base64 48   # -> JWT_SECRET
   openssl rand -base64 32   # -> SERVER_ENC_KEY

   npx wrangler secret put JWT_SECRET --config wrangler.local.toml
   npx wrangler secret put SERVER_ENC_KEY --config wrangler.local.toml
   # Tùy chọn nếu bật Per-User BYO OAuth ngay trên Web Portal:
   # npx wrangler secret put GOOGLE_OAUTH_CLIENT_ID --config wrangler.local.toml
   # npx wrangler secret put GOOGLE_OAUTH_CLIENT_SECRET --config wrangler.local.toml
   ```
5. **Deploy lên Cloudflare:**
   ```bash
   npx wrangler deploy --config wrangler.local.toml
   ```

---

## Tài liệu hướng dẫn (Tiếng Việt)

| Tài liệu | Đối tượng phù hợp | Đường dẫn |
| :--- | :--- | :--- |
| **Hướng dẫn nhờ AI tự cài đặt** | Người không rành kỹ thuật muốn nhờ AI cài đặt & cấu hình từ A–Z | [docs/vi/AI_SETUP_GUIDE.md](./docs/vi/AI_SETUP_GUIDE.md) |
| **Hướng dẫn cấu hình Google OAuth & Deploy thủ công** | Lập trình viên / người tự quản trị Cloudflare & Google Cloud | [docs/vi/SETUP_GOOGLE_SHEETS.md](./docs/vi/SETUP_GOOGLE_SHEETS.md) |
| **Hướng dẫn kết nối App Bitwarden chính chủ** | Người dùng cuối kết nối Google Drive & cài Chrome / Desktop / Mobile / 2FA | [docs/vi/CONNECT_BITWARDEN_CLIENTS.md](./docs/vi/CONNECT_BITWARDEN_CLIENTS.md) |
| **Chính sách Bảo mật & Báo lỗi** | Người kiểm định bảo mật & cộng tác viên | [SECURITY.vi.md](./SECURITY.vi.md) |
| **Đặc tả Bảo mật & Mã hóa** | Chuyên gia bảo mật xem chi tiết Threat Model, KDF, AAD & 2FA | [docs/vi/SECURITY_SPEC.md](./docs/vi/SECURITY_SPEC.md) |
| **Hồ sơ Quy tắc & Mã nguồn cho AI Kiểm định** | Gửi AI khác / chuyên gia đánh giá độc lập toàn bộ kiến trúc & source | [docs/vi/AI_AUDIT_BRIEF.md](./docs/vi/AI_AUDIT_BRIEF.md) |

*(Phiên bản Tiếng Anh bắt đầu tại [README.md](./README.md).)*

---

## Cấu trúc mã nguồn Monorepo

| Thư mục / Gói | Chức năng |
| :--- | :--- |
| `apps/bitwarden-worker` | **Hugo Password Manager** — Cloudflare Worker chuẩn Bitwarden + D1 + Web Portal BYO Google Sheets |
| `packages/crypto-core` | Thư viện mã hóa dùng chung chuẩn Web Crypto / `@noble/hashes` (RFC 6238 TOTP, AES-256-GCM, Argon2id, HKDF) |
| `packages/shared-types` | Định nghĩa schema Zod & kiểu dữ liệu TypeScript dùng chung |
| `packages/vault-client` | SDK client Zero-Knowledge tùy chỉnh (nhánh thử nghiệm client riêng) |
| `apps/worker` | API Cloudflare Worker độc lập (nhánh thử nghiệm client riêng) |

---

## Bật bảo mật 2 lớp (2FA TOTP) cho tài khoản

Sau khi tạo tài khoản trên ứng dụng Bitwarden, chạy công cụ dòng lệnh đi kèm để bật 2FA cho tài khoản đăng nhập:

```bash
npm run setup-2fa -w @hugo-pass/bitwarden-worker
```

---

## Đóng góp mã nguồn

Mọi đóng góp, đánh giá bảo mật và Pull Request đều được hoan nghênh!
Vui lòng chạy `npm run typecheck`, `npm test`, và `npm run dry-run` trước khi gửi PR, đồng thời tuyệt đối không commit `.dev.vars`, `wrangler.local.toml` hay bất kỳ Account ID / token cá nhân nào.

## Giấy phép

[MIT](./LICENSE)
