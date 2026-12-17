🌐 [English](./SECURITY.md) | **Tiếng Việt**

# Chính sách Bảo mật & Kiến trúc An toàn

## Cam kết Zero-Knowledge (Không biết mật khẩu người dùng)

**Hugo Password Manager** được thiết kế sao cho **cả người vận hành server Cloudflare Worker lẫn Google đều không thể đọc được mật khẩu của người dùng**:

1. **Mã hóa hoàn toàn phía Client:** Các ứng dụng Bitwarden chính chủ tự tạo khóa mã hóa đối xứng từ Master Password ngay trên thiết bị người dùng bằng `PBKDF2-SHA256` hoặc `Argon2id`, sau đó mã hóa toàn bộ dữ liệu Vault (`tên mục`, `tên đăng nhập`, `mật khẩu`, `ghi chú`, `URL`, `TOTP`, `trường tùy chỉnh`) trước khi gửi lên Worker.
2. **Băm mật khẩu xác thực phía Server:** Chuỗi hash xác thực từ client gửi lên không bao giờ được lưu nguyên bản; Hugo Password Manager băm kéo giãn thêm lần nữa bằng `PBKDF2-SHA256` (100.000 vòng) kèm muối ngẫu nhiên riêng cho từng tài khoản và kiểm tra bằng phép so sánh constant-time.
3. **Phạm vi quyền Google tối thiểu (`drive.file`) & Per-User BYO OAuth:** Hugo Password Manager chỉ truy cập được duy nhất các Google Sheet do chính Web Portal tạo ra hoặc do người dùng chủ động chọn/cấp quyền. Google OAuth refresh token được mã hóa khi lưu bằng `AES-256-GCM` (`SERVER_ENC_KEY`) gắn kèm AAD (`hugo-bw:oauth-rt:v1:<email>`). Khi người dùng tự nhập Google Cloud OAuth Client ID & Secret riêng trên Web Portal, OAuth Client Secret cũng được mã hóa `AES-256-GCM` gắn kèm AAD (`hugo-bw:oauth-cs:v1:<email>`), còn trạng thái OAuth tạm thời gắn kèm AAD (`hugo-bw:oauth-state-cs:v1:<state>`). Khóa `GOOGLE_OAUTH_CLIENT_SECRET` cấp server là tùy chọn nếu vận hành ở chế độ Per-User BYO OAuth.
4. **Bảo mật 2FA & Chống phát lại (Anti-Replay):**
   - Khóa bí mật TOTP của tài khoản được mã hóa khi lưu trữ (`AES-256-GCM` với AAD `hugo-bw:totp:v1:<userId>`).
   - Mỗi mã TOTP đã dùng được ghi nhận counter vào Cloudflare D1 (`bw:totp:used:<userId>:<counter>`) để chặn tấn công dùng lại mã trong cùng chu kỳ 30 giây.
   - Endpoint đăng nhập và xác thực 2FA áp dụng giới hạn tốc độ theo IP + email (tối đa 5 lần sai trong 15 phút).
5. **Chống tiêm công thức Google Sheet (Formula Injection):** Mọi thao tác ghi qua Google Sheets API v4 đều ép buộc dùng tham số `valueInputOption=RAW`.
6. **Khóa đăng ký 5 phút & Chống chiếm tài khoản (Anti-Hijack):**
   - Sau khi kết nối Google Sheet trên Web Portal, hệ thống chỉ mở **cửa sổ đăng ký 5 phút (`300s`)** gắn theo dải mạng hiện tại (`IPv4` hoặc prefix `IPv6 /64` qua `normalizeClientNetworkId`) để người dùng cùng mạng đăng ký mượt mà không cần nhập thêm mã.
   - Nếu đăng ký từ mạng khác, client bắt buộc phải nhập **mã dự phòng 8 ký tự dùng một lần** hiển thị trên Portal (dán vào ô `Name` hoặc `Master password hint`). Mã được mã hóa khi lưu (`hugo-bw:regcode:v1:<email>`), kiểm tra bằng `SHA-256` + constant-time comparison, tự động xóa khỏi trường `name`/`hint` trước khi lưu user, hủy ngay sau 1 lần dùng và giới hạn tối đa 5 lần thử sai / 15 phút.
7. **Bảo mật Gợi ý Mật khẩu (Password Hint Privacy):** Các endpoint hint công khai không xác thực (`/api/accounts/password-hint`) tuyệt đối không tiết lộ nội dung hint. Chủ tài khoản chỉ xem lại hint qua Web Portal đã xác thực Google (`GET /portal/api/hint`).

## Nguyên tắc giữ bí mật cho cộng tác viên

- **Tuyệt đối không commit** các file `.dev.vars`, `wrangler.local.toml`, `*.pem`, hay file khóa Google Service Account JSON.
- Luôn nạp các khóa bí mật môi trường production qua lệnh `wrangler secret put` (hoặc mục Secrets được mã hóa trên Cloudflare Dashboard).
- Giữ giá trị `account_id` Cloudflare và `database_id` của D1 nằm riêng trong file `wrangler.local.toml` đã được `.gitignore`.

## Báo cáo lỗ hổng bảo mật

Nếu phát hiện lỗ hổng bảo mật, vui lòng báo cáo riêng tư cho nhóm phát triển qua mục **GitHub Security Advisories** trên repository `iDMA-dev/SheetWarden`, không mở Public Issue để tránh rủi ro cho người dùng đang vận hành.

Xem chi tiết đặc tả mật mã học tại [docs/vi/SECURITY_SPEC.md](./docs/vi/SECURITY_SPEC.md) và bộ tài liệu gửi kiểm định AI tại [docs/vi/AI_AUDIT_BRIEF.md](./docs/vi/AI_AUDIT_BRIEF.md).
