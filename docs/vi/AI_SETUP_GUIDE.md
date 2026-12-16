🌐 [English](../en/AI_SETUP_GUIDE.md) | **Tiếng Việt** · [← Quay lại README](../../README.vi.md)

# Hướng dẫn nhờ AI tự cài đặt & cấu hình (Cho người không rành kỹ thuật)

Bạn **hoàn toàn không cần biết lập trình** hay nhớ câu lệnh terminal để sử dụng **Hugo Password Manager**.
Chỉ cần mở một công cụ AI có khả năng chạy lệnh trên máy tính, copy 1 trong 2 đoạn Prompt dưới đây gửi cho AI là AI sẽ tự tải mã nguồn, kiểm tra lỗi, cài đặt database Cloudflare, deploy server riêng và hướng dẫn bạn từng bước bấm chuột để kết nối Google Sheet + Bitwarden.

---

## Nên dùng công cụ AI nào?

Chọn bất kỳ phần mềm AI hỗ trợ chạy lệnh trên máy Windows hoặc macOS:
- **Google Antigravity** (khuyên dùng)
- **Cursor** / **Windsurf**
- **Claude Code** / **OpenAI Codex CLI** / **GitHub Copilot (Agent Mode)**

---

## Chuẩn bị trước (Hoàn toàn miễn phí, không cần thẻ tín dụng)

Bạn chỉ cần chuẩn bị sẵn 2 tài khoản miễn phí:
1. **Tài khoản Cloudflare miễn phí** ([dash.cloudflare.com](https://dash.cloudflare.com)) — dùng để chạy server Worker và database D1 miễn phí (**\$0/tháng** trong gói Free Tier).
2. **Tài khoản Google (Gmail)** — dùng để tạo thư mục & file Google Sheet lưu mật khẩu đã mã hóa trên Google Drive của chính bạn.

*(Nếu máy Windows/Mac chưa cài sẵn Node.js 22+ hoặc Git, AI sẽ tự kiểm tra và cài giúp bạn ở bước đầu tiên.)*

---

## Cách A — Nhờ AI tự deploy link Worker riêng (Độc lập 100%)

Chọn cách này nếu bạn muốn tự sở hữu **1 đường link Cloudflare Worker riêng biệt** trên tài khoản Cloudflare của chính bạn.

1. Mở phần mềm AI (ví dụ Google Antigravity / Cursor), tạo hoặc mở một thư mục trống trên máy tính.
2. Copy toàn bộ đoạn **Prompt mẫu** bên dưới dán vào khung chat AI:

```text
Hãy giúp mình cài đặt và triển khai Hugo Password Manager từ repo mã nguồn mở này:
https://github.com/iDMA-dev/SheetWarden

Mình không rành kỹ thuật, nên bạn hãy tự chạy các câu lệnh giúp mình; ở những bước phải thao tác trên trình duyệt (Google Cloud Console / đăng nhập Cloudflare), hãy hướng dẫn thật chậm, rõ từng nút bấm để mình làm theo.

Hãy thực hiện lần lượt các bước sau:
1. Kiểm tra xem máy mình đã có Node.js (>= 22), Git và npm chưa; nếu thiếu hãy hướng dẫn hoặc cài giúp mình.
2. Clone repo https://github.com/iDMA-dev/SheetWarden (nếu thư mục hiện tại chưa có), chạy `npm install`, `npm run typecheck`, `npm test` và xác nhận tất cả bài test đều pass.
3. Vào thư mục `apps/bitwarden-worker`, copy `wrangler.toml` thành `wrangler.local.toml`, kiểm tra bằng `git check-ignore` để chắc chắn `wrangler.local.toml` không bao giờ bị đẩy lên Git.
4. Hỗ trợ mình đăng nhập Cloudflare (`npx wrangler login`), tạo database D1 (`npx wrangler d1 create sheetwarden-db`), cập nhật `database_id` vào `wrangler.local.toml` và chạy migration (`npx wrangler d1 migrations apply sheetwarden-db --remote --config wrangler.local.toml`).
5. Hướng dẫn mình từng bước trên Google Cloud Console để:
   - Tạo Project mới và bật 2 API: **Google Drive API** + **Google Sheets API**.
   - Cấu hình OAuth Consent Screen với đúng 3 scope: `openid`, `email`, và `https://www.googleapis.com/auth/drive.file` (và thêm email của mình vào Test users nếu app đang ở trạng thái Testing).
   - Tạo OAuth 2.0 Web Client ID với Authorized redirect URI là:
     `https://<tên-worker>.workers.dev/portal/auth/google/callback`
6. Tạo ngẫu nhiên `JWT_SECRET` (48 bytes) và `SERVER_ENC_KEY` (32 bytes) mà KHÔNG in nội dung secret lên màn hình chat, sau đó nạp `JWT_SECRET` và `SERVER_ENC_KEY` lên Cloudflare qua `npx wrangler secret put --config wrangler.local.toml`. (Cặp `GOOGLE_OAUTH_CLIENT_ID` và `GOOGLE_OAUTH_CLIENT_SECRET` là tùy chọn nếu dùng Per-User BYO Google OAuth trực tiếp trên Web Portal; có thể đặt thêm `BACKUP_SERVER_URL` nếu gắn tên miền dự phòng.)
7. Chạy `npx wrangler deploy --config wrangler.local.toml`, kiểm tra `/health`, `/api/config`, và `/` đều trả về HTTP 200, rồi hướng dẫn mình cách nhập OAuth Client ID / Secret trên Web Portal (nếu bật BYO OAuth), kết nối Google Sheet và đăng nhập Extension / App Bitwarden chính chủ.

Quy tắc bảo mật bắt buộc: Không bao giờ lưu secret, Cloudflare account_id, database_id hay OAuth secret vào bất kỳ file nào được Git theo dõi, và không in secret ra khung chat.
```

3. Khi AI dừng lại để bạn bấm nút **"Allow / Cho phép"** trên trình duyệt đăng nhập Cloudflare hoặc dán Client ID / Client Secret vào terminal, bạn chỉ cần làm theo đúng câu hướng dẫn của AI.

---

## Cách B — Kết nối vào link Worker có sẵn của Admin/Team (Chỉ 1 phút)

Nếu bạn muốn dùng ngay máy chủ công khai (**`https://pass.idma.dev`**, dự phòng trên `workers.dev` của Cloudflare: **`https://sheetwarden.gafaba.workers.dev`**) hoặc một link **Hugo Password Manager** có sẵn, bạn **không cần cài đặt Cloudflare hay chạy Wrangler gì cả**. Chỉ cần gửi cho AI đoạn Prompt ngắn sau để AI hướng dẫn bạn tự tạo Google OAuth Client ID riêng và kết nối Bitwarden:

```text
Mình muốn kết nối Hugo Password Manager tại: https://pass.idma.dev (dự phòng: https://sheetwarden.gafaba.workers.dev)
# Hoặc thay bằng link Worker dùng chung của nhóm bạn
Tài liệu tham khảo: https://github.com/iDMA-dev/SheetWarden/blob/main/docs/vi/CONNECT_BITWARDEN_CLIENTS.md

Hãy hướng dẫn mình từng bước thật dễ hiểu để:
1. Tạo Google Cloud OAuth 2.0 Web Client của riêng mình (bật scope drive.file và điền đủ Authorized Redirect URI của cả link chính lẫn link dự phòng hiển thị trên Portal), dán Client ID & Secret vào Web Portal và tạo Thư mục + Google Sheet riêng trên Google Drive cá nhân.
2. Cài đặt Extension Bitwarden chính chủ (Chrome/Edge/Firefox) hoặc App trên Windows/macOS/điện thoại, chuyển chế độ sang Self-hosted với Server URL chính, và tạo tài khoản bằng đúng email Google vừa kết nối.
3. Chuyển KDF sang Argon2id, hướng dẫn bật 2FA TOTP nếu cần, và cách đổi sang Backup Server URL khi tên miền chính bảo trì.
```

---

## Danh sách kiểm tra an toàn (Đọc kỹ trước khi bắt đầu)

Dù đã có AI làm tự động giúp, bạn luôn giữ vững 4 nguyên tắc sau:

- **Không bao giờ gửi Master Password Bitwarden cho AI** hoặc cho bất kỳ ai — app Bitwarden mã hóa mọi thứ ngay trên thiết bị của bạn.
- **Không bao giờ chia sẻ hay upload công khai** file `apps/bitwarden-worker/wrangler.local.toml` hoặc `.dev.vars`.
- **Kiểm tra kỹ màn hình xin quyền Google:** Chỉ đồng ý nếu màn hình Google báo app chỉ xin 3 quyền (`openid`, `email`, và `drive.file` — *Chỉ xem, chỉnh sửa, tạo và xóa các tệp cụ thể trên Google Drive mà bạn sử dụng với ứng dụng này*), **tuyệt đối không** phải quyền toàn bộ Drive.
- **Lưu lại mã khôi phục 2FA (Recovery Code):** Sau khi bật 2FA, ghi ra giấy hoặc cất offline ở nơi an toàn để không bị khóa tài khoản nếu mất điện thoại.
