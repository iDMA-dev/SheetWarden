🌐 [English](../en/CONNECT_BITWARDEN_CLIENTS.md) | **Tiếng Việt** · [← Quay lại README](../../README.vi.md)

# Hướng dẫn kết nối Google Sheet & sử dụng App Bitwarden chính chủ

Mỗi người dùng chỉ mất khoảng **1 phút** cho các bước dưới đây để toàn bộ mật khẩu được mã hóa cục bộ trên máy và lưu trực tiếp vào **Google Drive cá nhân của chính họ**:

---

## Bước 1: Chọn thư mục & file Google Sheet trên Web Portal

1. Mở trình duyệt và truy cập URL **Hugo Password Manager** — ví dụ máy chủ công khai **`https://pass.idma.dev/`** (tên miền dự phòng `*.workers.dev` của Cloudflare, độc lập với `idma.dev`: **`https://sheetwarden.gafaba.workers.dev/`**) hoặc đường link Worker bạn tự deploy.
2. **Đăng nhập bằng Google OAuth Client ID & Secret của chính bạn (khuyên dùng khi dùng server công khai) hoặc OAuth mặc định của Server (nếu bật):**
   - Trên Web Portal, bấm copy **Authorized Redirect URI** được hiển thị (`https://<server>/portal/auth/google/callback`, kèm **Backup Redirect URI** nếu có, ví dụ `https://sheetwarden.gafaba.workers.dev/portal/auth/google/callback`).
   - Tại [Google Cloud Console](https://console.cloud.google.com/) của bạn, tạo project, bật **Google Drive API** + **Google Sheets API**, cấu hình OAuth Consent Screen (`External`, thêm Gmail của bạn vào **Test users**), và tạo **OAuth Client ID (Web application)** với các Redirect URI vừa copy.
   - Dán **Google OAuth Client ID** và **Google OAuth Client Secret** vào biểu mẫu trên Web Portal → bấm **"Connect with My Google OAuth"** và cấp quyền tối thiểu `drive.file`. *(Nếu server có bật sẵn OAuth dùng chung, bạn cũng có thể bấm nút đăng nhập qua Server OAuth.)*
3. Chọn **1 trong 3 cách** để chỉ định nơi lưu trữ trên Google Drive của bạn:
   - **Tạo mới Thư mục & Sheet:** Chọn thư mục có sẵn hoặc nhập tên thư mục mới (vd: `SheetWarden_Vault`) + tên file Sheet → bấm **Tạo Thư mục & Khởi tạo Sheet**.
   - **Chọn Sheet có sẵn:** Chọn từ danh sách các Google Sheet khả dụng rồi bấm **Kết nối Sheet đã chọn**.
   - **Nhập Spreadsheet ID:** Dán URL hoặc ID của Google Sheet bạn đã tạo sẵn → bấm **Kiểm tra & Kết nối**.
4. Sau khi trạng thái hiện **"Connected" / "Đã kết nối"**, hãy copy:
   - **Server URL** (và lưu thêm **Backup Server URL** như `https://sheetwarden.gafaba.workers.dev` nếu được hiển thị — nếu tên miền chính gặp sự cố, bạn chỉ cần đổi sang link dự phòng là dùng tiếp bình thường vì cùng D1 và Google Sheet),
   - **Email**, và
   - **Mã xác nhận đăng ký 1 lần (`XXXX-XXXX`, hiệu lực 15 phút)** hiển thị ngay dưới Email — dùng để xác minh trong lần tạo tài khoản Bitwarden đầu tiên, chặn người lạ tự đăng ký bằng email của bạn.

> **Lưu ý bảo mật:** Toàn bộ 4 tab `BW_Users`, `BW_Ciphers`, `BW_Folders`, `BW_AuditLogs` bên trong file Google Sheet đều lưu dữ liệu đã mã hóa 2 lớp (Zero-Knowledge ngay từ Bitwarden + lớp bọc `AES-256-GCM` trên server), nên kể cả khi tải file Sheet về vẫn không thể đọc được mật khẩu.

---

## Bước 2: Đăng ký & Đăng nhập trên App Bitwarden mã nguồn mở chính chủ

### Link tải các phiên bản Bitwarden mã nguồn mở chính thức

| Nền tảng | Link tải chính chủ |
| :--- | :--- |
| **Tổng hợp tất cả nền tảng** | [bitwarden.com/download](https://bitwarden.com/download/) |
| **Chrome / Edge / Brave Extension** | [Chrome Web Store](https://chromewebstore.google.com/detail/bitwarden-password-manage/nngceckbapebfimnlniiiahkandclblb) |
| **Firefox Add-on** | [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/bitwarden-password-manager/) |
| **Desktop (Windows / macOS / Linux)** | [GitHub Releases (`bitwarden/clients`)](https://github.com/bitwarden/clients/releases) |
| **iOS App Store** | [Apple App Store](https://apps.apple.com/app/bitwarden-password-manager/id1137397744) |
| **Android (Google Play / F-Droid mã nguồn mở)** | [Google Play](https://play.google.com/store/apps/details?id=com.x8bit.bitwarden) · [F-Droid](https://mobileapp.bitwarden.com/fdroid/) |
| **Mã nguồn mở trên GitHub** | [github.com/bitwarden/clients](https://github.com/bitwarden/clients) |

### A. Chrome / Edge / Brave / Firefox Extension
1. Cài extension **Bitwarden Password Manager** chính chủ từ các link ở bảng trên.
2. Tại màn hình đăng nhập, bấm **`Logging in on: bitwarden.com`** → chọn **Self-hosted**.
3. Dán **Server URL** lấy ở Bước 1 → bấm **Save**.
4. Bấm **Create account**, nhập **đúng Email Google bạn vừa kết nối ở Bước 1**, đặt **Master Password** thật mạnh, và dán **Mã xác nhận 8 ký tự** lấy ở Bước 1 vào ô **Master password hint** *(Gợi ý mật khẩu chính)*.
   - Server sẽ kiểm tra mã, hủy mã ngay lập tức và tự xóa sạch ô hint. Nếu quá 15 phút mà chưa tạo xong, bạn chỉ cần bấm **Tạo mã mới / Generate New Code** trên Web Portal.
   - Sau khi đăng nhập xong, vào **Settings → Security → Keys → KDF algorithm** chuyển sang **Argon2id** (khuyên dùng).

### B. Desktop App (macOS & Windows) & Mobile (iOS / Android)
1. Tải **Bitwarden Desktop** (từ [GitHub Releases](https://github.com/bitwarden/clients/releases) hoặc [bitwarden.com/download](https://bitwarden.com/download/)) hay **Bitwarden Mobile** (App Store / Google Play / F-Droid).
2. Chọn **Self-hosted**, dán cùng **Server URL**, rồi đăng nhập thẳng bằng Email & Master Password vừa tạo *(các máy sau **không cần** mở lại Portal hay nhập lại mã xác nhận)*.
3. Bật mở khóa nhanh bằng sinh trắc học:
   - **macOS:** **Settings → Account security → Unlock with Touch ID**.
   - **Windows:** **Settings → Account security → Unlock with Windows Hello**.
   - **iOS / Android:** **Settings → Account security → Unlock with Face ID / Vân tay**.

---

## Bước 3: Bật bảo mật 2 lớp (2FA TOTP — Khuyên dùng)

Mỗi người dùng có thể tự bật 2FA TOTP (dùng với Google Authenticator, Authy, 1Password hoặc Apple Passwords) cho tài khoản của riêng mình bằng lệnh:

```bash
npm run setup-2fa -w @hugo-pass/bitwarden-worker
```

Nhập URL Worker, Email và Master Password → quét mã URI hoặc Secret Base32 vào app Authenticator → nhập mã 6 số để xác nhận và cất **Recovery Code** tại nơi an toàn ngoại tuyến.

Ngoài ra, mỗi tài khoản mặc định đã bật sẵn quyền `premium: true`, nên bạn có thể dán secret TOTP của từng website (Gmail, GitHub, ngân hàng...) thẳng vào trường **Authenticator Key (TOTP)** bên trong từng mục mật khẩu trên Bitwarden để lấy mã 6 số tự động.
