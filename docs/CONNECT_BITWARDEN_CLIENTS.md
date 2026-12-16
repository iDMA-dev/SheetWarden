# Hướng dẫn người dùng kết nối Google Sheet & dùng App Bitwarden chính chủ (SheetWarden)

Mỗi người dùng mất khoảng **1 phút** cho 2 bước dưới đây để dữ liệu mật khẩu lưu hoàn toàn vào **Google Drive cá nhân của chính họ**:

---

## Bước 1: Chọn thư mục & file Google Sheet trên Web Portal

1. Mở trình duyệt và truy cập URL Worker của server (ví dụ: `https://sheetwarden.<subdomain>.workers.dev/`).
2. Bấm **"Đăng nhập bằng Google Drive"** → chọn tài khoản Google của bạn và cấp quyền `drive.file`.
3. Chọn **1 trong 3 cách** để chỉ định nơi lưu trữ trên Google Drive của bạn:
   - **Tạo mới Thư mục & Sheet:** Chọn thư mục có sẵn hoặc nhập tên thư mục mới (vd: `SheetWarden_Vault`) + tên file Sheet (vd: `SheetWarden_Vault`) → bấm **Tạo Thư mục & Khởi tạo Sheet**.
   - **Chọn Sheet có sẵn:** Chọn từ danh sách các file Google Sheet khả dụng rồi bấm **Kết nối Sheet đã chọn**.
   - **Nhập Spreadsheet ID:** Dán URL hoặc ID của Google Sheet đã tạo sẵn → bấm **Kiểm tra & Kết nối**.
4. Sau khi trạng thái hiện **"Đã kết nối"**, bấm **Copy Server URL** và **Copy Email** hiển thị ngay bên dưới.

> **Lưu ý:** Dữ liệu trong file Sheet gồm 4 tab `BW_Users`, `BW_Ciphers`, `BW_Folders`, `BW_AuditLogs` đều được mã hóa 2 lớp (Zero-Knowledge từ Bitwarden + AES-256-GCM trên server), nên kể cả khi tải file Sheet về vẫn không đọc được mật khẩu.

---

## Bước 2: Đăng ký & Đăng nhập trên App Bitwarden chính chủ

### A. Chrome / Edge / Brave / Firefox Extension
1. Cài extension **Bitwarden Password Manager** chính chủ từ Chrome Web Store / Edge Add-ons / Firefox Add-ons.
2. Tại màn hình đăng nhập, bấm **`Logging in on: bitwarden.com`** → chọn **Self-hosted**.
3. Dán **Server URL** ở Bước 1 → bấm **Save**.
4. Bấm **Create account**, nhập **đúng Email Google bạn vừa kết nối ở Bước 1** và đặt **Master Password** thật mạnh.
   - Sau khi đăng nhập, nên vào **Settings → Security → Keys → KDF algorithm** chuyển sang **Argon2id**.

### B. Desktop App (macOS & Windows) & Mobile (iOS / Android)
1. Tải **Bitwarden Desktop** cho macOS / Windows hoặc **Bitwarden Mobile** trên App Store / Google Play.
2. Chọn **Self-hosted**, dán cùng **Server URL**, đăng nhập bằng Email & Master Password vừa tạo.
3. Bật mở khóa bằng vân tay / khuôn mặt:
   - **macOS:** **Settings → Account security → Unlock with Touch ID**.
   - **Windows:** **Settings → Account security → Unlock with Windows Hello**.

---

## Bước 3: Bật 2FA cho tài khoản (Khuyên dùng)

Mỗi người dùng có thể tự bật 2FA TOTP (Google Authenticator / Authy / Apple Passwords) cho tài khoản của riêng mình bằng lệnh:

```bash
npm run setup-2fa -w @hugo-pass/bitwarden-worker
```

Nhập URL Worker, Email và Master Password → quét Secret/URI vào app Authenticator → nhập mã 6 số và lưu **Recovery Code** lại ở nơi an toàn.

Ngoài ra, tài khoản mặc định có `premium: true`, nên bạn có thể dán secret TOTP của từng website (Gmail, GitHub, ngân hàng...) thẳng vào mục **Authenticator Key (TOTP)** bên trong từng mật khẩu trên Bitwarden để lấy mã 2FA 6 số tự động.
