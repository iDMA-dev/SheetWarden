🌐 [English](../en/SETUP_GOOGLE_SHEETS.md) | **Tiếng Việt** · [← Quay lại README](../../README.vi.md)

# Hướng dẫn thủ công: Cấu hình Google OAuth2 (BYO Google Sheet) & Deploy lên Cloudflare

Tài liệu này hướng dẫn từng bước để tự deploy **Hugo Password Manager** (`apps/bitwarden-worker`) lên tài khoản **Cloudflare Workers + Cloudflare D1** của riêng bạn theo chế độ **Bring-Your-Own Google Sheets**: mỗi người dùng tự đăng nhập Google của chính họ trên Web Portal, tự chọn hoặc tạo **thư mục + file Google Sheet riêng** trên Google Drive của họ, rồi sử dụng app **Bitwarden chính chủ**.

---

## Bước 1: Tạo Google OAuth 2.0 Web Client ID

1. Mở [Google Cloud Console](https://console.cloud.google.com/) và tạo một Project mới (ví dụ: `hugo-password-manager`).
2. Vào **APIs & Services → Library**, bật cả **2 API** sau:
   - **Google Drive API**
   - **Google Sheets API**
3. Vào **APIs & Services → OAuth consent screen**:
   - Chọn **External** (nếu dùng Gmail cá nhân hoặc mở cho nhiều người dùng) hoặc **Internal** (nếu dùng nội bộ trong tổ chức Google Workspace).
   - Điền **App name** là `Hugo Password Manager` và điền **User support email**.
   - Ở phần **Scopes**, thêm đúng 3 scope tối thiểu:
     - `openid`
     - `email`
     - `https://www.googleapis.com/auth/drive.file` *(chỉ cho phép truy cập đúng các file/thư mục do app tạo hoặc người dùng chủ động chọn)*
   - **Lưu ý quan trọng khi dùng chung nhiều người:** Nếu app đang ở trạng thái **Testing**, Google chỉ cho phép tối đa 100 email được liệt kê trong mục **Test users**. Khi muốn mở rộng cho người dùng tự đăng nhập thoải mái, hãy bấm **Publish App**.
4. Vào **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   - Application type: **Web application**.
   - **Authorized redirect URIs**: thêm URL callback của Cloudflare Worker:
     ```text
     https://sheetwarden.<subdomain-cua-ban>.workers.dev/portal/auth/google/callback
     ```
     *(Nếu test local bằng `wrangler dev`, thêm thêm `http://localhost:8787/portal/auth/google/callback`.)*
5. Lưu lại **Client ID** (`GOOGLE_OAUTH_CLIENT_ID`) và **Client Secret** (`GOOGLE_OAUTH_CLIENT_SECRET`).

---

## Bước 2: Tạo cấu hình local (không push Git) & Cloudflare D1 Database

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
3. Tạo Cloudflare D1 Database (gói Free: **5 triệu lượt đọc** & **100.000 lượt ghi/ngày**):
   ```bash
   npx wrangler d1 create sheetwarden-db
   ```
   Copy `database_id` vừa trả về (và `account_id` nếu được yêu cầu) dán vào `apps/bitwarden-worker/wrangler.local.toml`, sau đó chạy migration:
   ```bash
   npx wrangler d1 migrations apply sheetwarden-db --remote --config wrangler.local.toml
   ```
4. Tạo ngẫu nhiên `JWT_SECRET` và `SERVER_ENC_KEY`:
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
   *(Tùy chọn: Nếu muốn giới hạn chỉ cho một vài email cụ thể đăng nhập Portal, điền thêm `ALLOWED_EMAILS = "ban@gmail.com,dongnghiep@gmail.com"` trong `wrangler.local.toml`.)*

---

## Bước 3: Deploy Worker & Kiểm tra

```bash
cd apps/bitwarden-worker
npx wrangler deploy --config wrangler.local.toml
```

Kiểm tra nhanh sau khi deploy:
- Mở `https://sheetwarden.<subdomain-cua-ban>.workers.dev/health` → trả về `{"ok":true,"service":"sheetwarden"}`.
- Mở `https://sheetwarden.<subdomain-cua-ban>.workers.dev/` → hiện **Web Portal kết nối Google Drive** của **Hugo Password Manager**.

> Đảm bảo phần **Authorized redirect URI** trong Google Cloud Console khớp chính xác từng ký tự với `https://<worker-url>/portal/auth/google/callback`.

---

## Tùy chọn: Chế độ dùng cố định 1 Sheet qua Google Service Account

Nếu chỉ dùng cá nhân với 1 Google Sheet cố định mà không cần đăng nhập Google OAuth qua Web Portal, đổi `STORAGE_MODE = "google-sheets"` trong `wrangler.local.toml` và nạp 3 secret `GOOGLE_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_SPREADSHEET_ID`, `GOOGLE_PRIVATE_KEY`.
