# Hướng dẫn cấu hình Google OAuth2 (BYO Google Sheet) & Deploy SheetWarden lên Cloudflare

Tài liệu này hướng dẫn từng bước để tự deploy **SheetWarden (`apps/bitwarden-worker`)** lên tài khoản **Cloudflare Workers + D1** của riêng anh: mỗi người dùng tự đăng nhập Google của chính họ trên Web Portal, tự chọn hoặc tạo **thư mục + file Google Sheet riêng** trên Google Drive của họ, rồi dùng app **Bitwarden chính chủ**.

---

## Bước 1: Tạo Google OAuth 2.0 Web Client ID (cho phép từng người dùng tự chọn Drive/Sheet)

1. Mở [Google Cloud Console](https://console.cloud.google.com/) và tạo 1 Project mới (ví dụ: `sheetwarden`).
2. Vào **APIs & Services → Library**, bật cả **2 API** sau:
   - **Google Drive API**
   - **Google Sheets API**
3. Vào **APIs & Services → OAuth consent screen**:
   - Chọn **External** (nếu muốn mở cho nhiều người dùng) hoặc **Internal** (nếu dùng trong Google Workspace nội bộ).
   - Điền App name (`SheetWarden`), User support email.
   - Ở phần **Scopes**, thêm 3 scope tối thiểu:
     - `openid`
     - `email`
     - `https://www.googleapis.com/auth/drive.file` *(chỉ cho phép truy cập file/thư mục do app tạo hoặc người dùng chủ động mở)*
   - Nếu app đang ở trạng thái **Testing**, thêm email những người dùng thử vào mục **Test users** (tối đa 100 người) hoặc bấm **Publish App** để mở rộng.
4. Vào **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   - Application type: **Web application**.
   - **Authorized redirect URIs**: thêm URL callback của Cloudflare Worker:
     `https://sheetwarden.<subdomain>.workers.dev/portal/auth/google/callback`
     *(Nếu test local với `wrangler dev`, thêm thêm `http://localhost:8787/portal/auth/google/callback`).*
5. Lưu lại **Client ID** (`GOOGLE_OAUTH_CLIENT_ID`) và **Client Secret** (`GOOGLE_OAUTH_CLIENT_SECRET`).

---

## Bước 2: Tạo file cấu hình local (không push lên Git) & Cloudflare D1 Database

Trong thư mục `apps/bitwarden-worker`:

1. Copy file mẫu thành `wrangler.local.toml` *(file này đã nằm trong `.gitignore` nên tuyệt đối không bị lộ lên GitHub)*:
   ```bash
   cd apps/bitwarden-worker
   cp wrangler.toml wrangler.local.toml
   ```
2. Đăng nhập Cloudflare:
   ```bash
   npx wrangler login
   ```
3. Tạo Cloudflare D1 Database (gói Free: 5 triệu lượt đọc & 100.000 lượt ghi/ngày):
   ```bash
   npx wrangler d1 create sheetwarden-db
   ```
   Copy `database_id` trả về (và `account_id` nếu cần) dán vào `apps/bitwarden-worker/wrangler.local.toml`, sau đó chạy migration:
   ```bash
   npx wrangler d1 migrations apply sheetwarden-db --remote --config wrangler.local.toml
   ```
4. Sinh `JWT_SECRET` và `SERVER_ENC_KEY`:
   ```bash
   openssl rand -base64 48   # dùng cho JWT_SECRET
   openssl rand -base64 32   # dùng cho SERVER_ENC_KEY
   ```
5. Nạp các Secrets lên Cloudflare:
   ```bash
   npx wrangler secret put JWT_SECRET --config wrangler.local.toml
   npx wrangler secret put SERVER_ENC_KEY --config wrangler.local.toml
   npx wrangler secret put GOOGLE_OAUTH_CLIENT_ID --config wrangler.local.toml
   npx wrangler secret put GOOGLE_OAUTH_CLIENT_SECRET --config wrangler.local.toml
   ```

---

## Bước 3: Deploy Worker

```bash
cd apps/bitwarden-worker
npx wrangler deploy --config wrangler.local.toml
```

Mở trình duyệt vào `https://sheetwarden.<subdomain>.workers.dev/` để thấy ngay **Web Portal kết nối Google Drive** của **SheetWarden**.

---

## (Tùy chọn) Chế độ dùng chung 1 Sheet qua Service Account

Nếu chỉ dùng cá nhân cố định 1 file Sheet không cần OAuth người dùng, đổi `STORAGE_MODE = "google-sheets"` trong `wrangler.local.toml` và nạp 3 secret `GOOGLE_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_SPREADSHEET_ID`, `GOOGLE_PRIVATE_KEY`.
