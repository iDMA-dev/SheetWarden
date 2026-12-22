# AI_HANDOFF.md — Hướng dẫn bàn giao & tiếp nhận dự án trên máy khác

Tài liệu này giúp chủ dự án hoặc bất kỳ AI assistant nào (Antigravity, Codex, Claude Code, Cursor...) trên máy khác đọc và **tiếp nhận ngay dự án SheetWarden / Hugo Pass Manager** mà không cần lịch sử chat cũ và **không chứa bất kỳ secret nào**.

Đọc kèm [`AGENTS.md`](./AGENTS.md) để nắm các security invariant bắt buộc.

---

## 1. Ảnh chụp trạng thái hiện tại (Project Snapshot)

- **Repository:** `https://github.com/iDMA-dev/SheetWarden.git`
- **Branch:** `main`
- **Code commit mới nhất trước tài liệu bàn giao:** `4b33b70` (`security: comprehensive hardening, D1 locking, safe import retry, and BYO OAuth recovery`)
- **Phạm vi production:** `apps/bitwarden-worker` (domain production: `pass.idma.dev`)
- **Track thử nghiệm (ngoài phạm vi release production):** `apps/worker` (2SKD), `packages/vault-client`, `packages/shared-types`
- **Baseline đã kiểm chứng tại commit `4b33b70`:**
  - `npm run typecheck`: **pass** cả 5 workspaces (`crypto-core`, `shared-types`, `vault-client`, `bitwarden-worker`, `worker`)
  - `npm test`: **9/9 test files, 51/51 tests pass** (~10s, gồm suite SQLite D1 thật `apps/bitwarden-worker/tests/d1-real-sqlite.test.ts` 14 tests)
  - `npm run dry-run`: **pass** (`1227.12 KiB / gzip: 221.27 KiB`)
  - `npm run build:portal-kdf -w @hugo-pass/bitwarden-worker && git diff --exit-code apps/bitwarden-worker/src/portal/kdf-bundle.ts`: **pass** (không lệch)
  - Secret scan theo regex CI (`.github/workflows/ci.yml`): **pass** (92 files sạch, không có file local/secret bị track)
  - CLI migration (`node apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs --help`): đã bundle chạy trực tiếp bằng Node `>= 22`

---

## 2. Thiết lập trên máy mới (New Machine Setup Checklist)

1. **Yêu cầu môi trường:**
   - Node.js `>= 22.0.0` (bắt buộc để chạy `node:sqlite` trong test và migration CLI)
   - `git`, `npm`, và tài khoản Cloudflare (nếu deploy/migrate D1)
2. **Lấy code & cài dependency:**
   ```bash
   git clone https://github.com/iDMA-dev/SheetWarden.git
   cd SheetWarden
   npm ci
   ```
   *(Nếu repo đã clone sẵn: `git pull --ff-only origin main && npm ci`)*
3. **Tái tạo file cấu hình local bị gitignore (tuyệt đối KHÔNG commit):**
   - Production deploy config: copy `apps/bitwarden-worker/wrangler.toml` → `apps/bitwarden-worker/wrangler.local.toml`, rồi điền `account_id`, D1 `database_id`, `PUBLIC_BASE_URL` (vd `https://pass.idma.dev`), `GOOGLE_OAUTH_CLIENT_ID`, v.v.
   - Local dev secrets (chỉ khi chạy `wrangler dev`): copy `apps/bitwarden-worker/.dev.vars.example` → `apps/bitwarden-worker/.dev.vars`.
   - Đăng nhập Cloudflare CLI (khi cần deploy hoặc chạy D1 migration): `npx wrangler login`.
4. **Kiểm tra nhanh toàn bộ project trên máy mới:**
   ```bash
   npm run typecheck
   npm test
   npm run build:portal-kdf -w @hugo-pass/bitwarden-worker && git diff --exit-code apps/bitwarden-worker/src/portal/kdf-bundle.ts
   npm run dry-run
   ```

---

## 3. Bản đồ kiến trúc & file quan trọng (`apps/bitwarden-worker`)

| Thành phần | Đường dẫn | Vai trò |
|---|---|---|
| Entrypoint & Worker API | `apps/bitwarden-worker/src/app.ts`, `src/index.ts`, `src/types.ts` | Bitwarden-compatible API, `MAINTENANCE_READ_ONLY`, decoupled `bw:rev:*`, chunked idempotent `/api/ciphers/import` |
| Web Portal & OAuth | `apps/bitwarden-worker/src/portal/routes.ts`, `ui.ts`, `assets.ts` | Browser-bound Google OAuth + PKCE, `googleSub` pinning, write-verified reconnect, pending-sub lockdown, `readActiveSheetUserWithFallback` |
| Browser KDF | `apps/bitwarden-worker/src/portal/kdf-browser.ts` → `kdf-bundle.ts` | Tính `masterPasswordHash` Argon2id & PBKDF2 ngay trên trình duyệt (served tại `GET /portal/assets/kdf.js`) |
| Security primitives | `apps/bitwarden-worker/src/security/{audit,body-limit,cors,crypto,jwt,locks,rate-limit,secrets,sessions,validation}.ts` | HKDF + `v2.gcm.<kid>`, JWT validation, D1 vault+sheet locks + heartbeat + lease fencing, atomic rate limit, body limit, CORS/CSRF, Zod v4 schemas |
| Storage & Migration | `apps/bitwarden-worker/src/storage/{d1-kv,google-drive,google-sheets,memory,migration,schemas,errors,interface}.ts` | Fail-closed Sheet adapter, in-place tombstone deletes (`__DELETED__`), key-rotation migration, backup restore |
| D1 Migrations | `apps/bitwarden-worker/migrations/0001_init.sql`, `0002_security_state.sql` | Schema KV, `rate_limits`, `security_audit_logs` hash-chain |
| Migration CLI | `apps/bitwarden-worker/src/cli/migrate-sheet.ts` → `scripts/migrate-sheet-encryption.mjs` | CLI chạy bằng Node để mã hóa legacy Sheet, xoay khóa `k1 → k2`, và `--restore <file>` |
| Tests trọng tâm | `apps/bitwarden-worker/tests/d1-real-sqlite.test.ts` (14 tests), `security-hardening.test.ts`, `byo-multiuser.test.ts`, `bitwarden-protocol.test.ts`, `d1-kv.test.ts` | Kiểm thử SQLite D1 thật, lock concurrency, Portal UI (`node:vm`), chunked import `429` retry, OAuth mismatch/fallback, soft-delete re-import |
| CI | `.github/workflows/ci.yml` | `npm ci`, `typecheck`, `test`, `build:portal-kdf` drift check, `dry-run`, migration CLI `--help`, `npm audit`, secret scan |

---

## 4. Những gì ĐÃ hoàn thành (Không làm lại / không gây regression)

Toàn bộ các đợt hardening và fix tiền-production đã được hợp nhất vào commit `4b33b70`:

- **Mã hóa at-rest & xoay khóa:** Chặn hoàn toàn plaintext fallback khi `ENCRYPT_SHEET_AT_REST !== "false"`, tách khóa HKDF theo mục đích, envelope `v2.gcm.<kid>.*`, validate Zod + row ID + ownership sau decrypt, CLI Node chạy độc lập kèm `--restore`.
- **Session, device, revision & locking:** Tách `bw:rev:*` khỏi `BW_Users` (tránh sync ghi đè đổi password/2FA/securityStamp); refresh token gắn `authGeneration`/`securityStamp` & token family (reuse revoke cả family, atomic single-winner); khóa ghi D1 theo cả `userId` lẫn `spreadsheetId` có heartbeat + fencing; xóa trên Sheet dùng tombstone `__DELETED__` để không lệch số dòng khi ghi đồng thời.
- **Google OAuth, Portal & CSRF/CORS:** Ràng buộc browser cookie `__Host-hugo_oauth_bind` + PKCE S256 + single-use state + `email_verified === true` + `PUBLIC_BASE_URL` cố định; pin `googleSub`; khóa chặt phiên legacy chưa có `googleSub` (`403` mọi API nhạy cảm tới khi xác minh Master Password xong); reconnect chỉ ghi đè binding khi xác nhận được **quyền ghi** vào Sheet đang hoạt động; strict CSP không `unsafe-inline`.
- **Phục hồi vault BYO bị thu hồi token Google cũ:** `GET /portal/api/owner/kdf` + `kdf.js` (Argon2id & PBKDF2 số vòng tùy chỉnh) dùng `readActiveSheetUserWithFallback` qua kết nối mới để xác minh chủ sở hữu.
- **Import an toàn & thử lại idempotent:** `/api/ciphers/import` batch folder/cipher, chia lô `IMPORT_CHUNK_SIZE = 250`, UUID xác định (`deterministicImportUuid`), truyền thẳng `429` + `Retry-After: 5`, thử lại sau lỗi giữa chừng không trùng item và giữ nguyên liên kết thư mục.
- **Chế độ bảo trì:** `MAINTENANCE_READ_ONLY=true` chặn toàn bộ ghi (gồm `/api/accounts/register`, `GET /portal/auth/google`, `GET /portal/auth/google/callback`) với `503` + `Retry-After`, vẫn cho login/sync.
- **4 bản vá từ đợt recheck cuối (`4b33b70`):**
  1. `readActiveSheetUserWithFallback` truyền thẳng `binding` vào `resolveUserOAuthCredentials` (hết lỗi ghép nhầm BYO `clientId` với Server-OAuth `refreshToken` → `400 unauthorized_client`).
  2. `GET /portal/api/hint` dùng chung `readActiveSheetUserWithFallback` (hết lỗi lệch OAuth client, tự fallback khi token cũ bị thu hồi, bỏ `ensureSchema()` trên route chỉ đọc).
  3. `POST /portal/api/owner/verify` kiểm tra lại `freshBinding.googleSub` sau khi vào `withVaultWriteLock`.
  4. `/api/ciphers/import` đặt `cipher.deletedDate = null` để re-import item từng bị xóa mềm khôi phục khỏi Trash không tạo trùng.
  5. CI kiểm tra `kdf-bundle.ts` không lệch với `kdf-browser.ts`.
  6. Regression tests 13 & 14 trong `d1-real-sqlite.test.ts`.
- **UX mã đăng ký:** Mã 8 ký tự điền vào cột **`Name`** của Bitwarden; **`masterPasswordHint`** giữ nguyên làm gợi ý mật khẩu cá nhân của người dùng.

---

## 5. Việc CÒN LẠI (Quy trình nâng cấp production & nghiệm thu vận hành)

> Xem hướng dẫn chi tiết từng lệnh trong [`docs/vi/MIGRATION_GUIDE.md`](./docs/vi/MIGRATION_GUIDE.md) (EN: [`docs/en/MIGRATION_GUIDE.md`](./docs/en/MIGRATION_GUIDE.md)).

1. **Backup bắt buộc trước khi nâng cấp:**
   - Export vault từ Bitwarden client (giữ bản dự phòng an toàn ngoài repo).
   - Tạo bản sao Google Sheet đang chạy.
   - Export D1 backup trước khi migrate (`npx wrangler d1 export ... --remote --config apps/bitwarden-worker/wrangler.local.toml`).
2. **Áp dụng D1 migration mới (`0002_security_state.sql`):**
   ```bash
   npx wrangler d1 migrations apply sheetwarden-db --remote --config apps/bitwarden-worker/wrangler.local.toml
   ```
3. **Kiểm tra secrets & vars trên Cloudflare Worker (`apps/bitwarden-worker`):**
   - Vars trong `wrangler.local.toml`: `PUBLIC_BASE_URL` (HTTPS cố định, vd `https://pass.idma.dev`), `ENCRYPT_SHEET_AT_REST = "true"`, `SERVER_ENC_KEY_ID`, `ALLOW_SAME_IP_REGISTRATION = "false"`, `MAINTENANCE_READ_ONLY = "false"`.
   - Secrets (`npx wrangler secret put <NAME> --config apps/bitwarden-worker/wrangler.local.toml`): `JWT_SECRET` (≥ 32 bytes entropy), `SERVER_ENC_KEY` (32B base64), `GOOGLE_OAUTH_CLIENT_SECRET` (nếu dùng Server OAuth).
4. **Deploy Worker bản `4b33b70`+:**
   ```bash
   npx wrangler deploy --config apps/bitwarden-worker/wrangler.local.toml
   ```
5. **Nghiệm thu thực tế với Google thật & xoay khóa (trên staging hoặc cửa sổ bảo trì):**
   - **Portal + Google thật:**
     - Đăng nhập tài khoản cũ chưa có `googleSub` → xác nhận bị khóa `403` cho tới khi xác minh Master Password qua `/portal/api/owner/verify`.
     - Phục hồi vault BYO khi quyền Google cũ bị thu hồi (kiểm tra với Argon2id và PBKDF2 khác mặc định nếu có).
     - Đổi OAuth client thất bại (app thiếu quyền ghi / `drive.file`) → xác nhận vault cũ vẫn sync bình thường; đổi sang client có quyền ghi → xác nhận chuyển thành công.
     - Kiểm tra chuyển Sheet (chấp nhận bản đầy đủ, từ chối bản sao cũ thiếu item/folder).
   - **Diễn tập xoay khóa (`k1` → `k2`):**
     - Bật `MAINTENANCE_READ_ONLY = "true"`, deploy, đợi các lượt ghi đang chạy kết thúc (vì CLI dùng lock cục bộ).
     - Chạy CLI `apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs` theo `docs/vi/MIGRATION_GUIDE.md` (có backup tự động và `--restore <file>` nếu cần khôi phục).
     - Tắt `MAINTENANCE_READ_ONLY`, deploy với `SERVER_ENC_KEY_PREVIOUS` còn giữ `k1` để kiểm tra đăng nhập, 2FA, sync.
     - **Chỉ bỏ khóa cũ (`k1`) sau khi** đã kiểm chứng toàn bộ vault (gồm cả 2FA & D1 bindings) đọc/sync bình thường.

---

## 6. Prompt mẫu để dán cho AI trên máy khác

```text
Hãy tiếp nhận dự án SheetWarden / Hugo Pass Manager tại repo này.
Đọc AGENTS.md và AI_HANDOFF.md trước (và docs/vi/MIGRATION_GUIDE.md nếu làm nâng cấp/xoay khóa),
sau đó kiểm tra git status/log mới nhất, chạy npm run typecheck && npm test để xác nhận môi trường máy này sẵn sàng,
rồi báo lại ngắn gọn trạng thái và hỏi anh bước tiếp theo (nâng cấp production, nghiệm thu Google thật, hay sửa tính năng mới).
Tuyệt đối không in/commit secret hoặc file .dev.vars / wrangler.local.toml.
```
