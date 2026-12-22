# AI_HANDOFF.md — Hướng dẫn bàn giao & tiếp nhận dự án trên máy khác

Tài liệu này giúp chủ dự án hoặc bất kỳ AI assistant nào (Antigravity, Codex, Claude Code, Cursor...) trên máy khác đọc và **tiếp nhận ngay dự án SheetWarden / Hugo Pass Manager** mà không cần lịch sử chat cũ và **không chứa bất kỳ secret nào**.

Đọc kèm [`AGENTS.md`](./AGENTS.md) để nắm các security invariant bắt buộc.

---

## 1. Ảnh chụp trạng thái hiện tại (Project Snapshot)

- **Repository:** `https://github.com/iDMA-dev/SheetWarden.git`
- **Branch:** `main`
- **Code commit mới nhất trước tài liệu bàn giao:** `c67e25f` (`security(perf): harden audit/session/binding isolation and optimize KDF, crypto, and D1/Sheets`)
- **Phạm vi production:** `apps/bitwarden-worker` (domain production: `pass.idma.dev`)
- **Track thử nghiệm (ngoài phạm vi release production):** `apps/worker` (2SKD), `packages/vault-client`, `packages/shared-types`
- **Baseline đã kiểm chứng tại commit `c67e25f`:**
  - `npm run typecheck`: **pass** cả 5 workspaces (`crypto-core`, `shared-types`, `vault-client`, `bitwarden-worker`, `worker`)
  - `npm test`: **9/9 test files, 53/53 tests pass** (~10.8s, gồm suite SQLite D1 thật `apps/bitwarden-worker/tests/d1-real-sqlite.test.ts` 16 tests)
  - `npm run dry-run`: **pass** (`1273.95 KiB / gzip: 229.66 KiB`)
  - `npm run build:portal-kdf -w @hugo-pass/bitwarden-worker` (2 lần liên tiếp deterministic) + `git diff --exit-code apps/bitwarden-worker/src/portal/kdf-bundle.ts`: **pass** (không lệch)
  - `npm run build:cli -w @hugo-pass/bitwarden-worker` (`824.6kb`) + `node apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs --help` + `node --check apps/bitwarden-worker/scripts/setup-2fa.mjs`: **pass**
  - Benchmark local 500 cipher decrypt (`parseServerKeyring` + `encryptAtRest` + `decryptAtRest`, batch 40): **5.03 ms** (so với baseline trước tối ưu **20.53 ms**, nhanh hơn **~4.1×**)
  - Secret scan theo regex CI (`.github/workflows/ci.yml`): **pass** (95 files sạch, không có file local/secret bị track)
- **Trạng thái production (`pass.idma.dev`, cập nhật 2026-12-22):**
  - Đã áp dụng sạch cả 3 D1 migrations (`0001_init.sql`, `0002_security_state.sql`, `0003_audit_chain_hardening.sql`) lên database remote `sheetwarden-db` (`No migrations to apply!`, dữ liệu `kv_store` hiện có được giữ nguyên).
  - Đã deploy Worker `sheetwarden` bằng cấu hình local (`wrangler.local.toml`) với `compatibility_date = "2026-04-01"`, `[observability]` (logs + traces enabled), `[placement] mode = "smart"`, và `PUBLIC_BASE_URL = "https://pass.idma.dev"`.
  - Smoke check live trên `https://pass.idma.dev`: `GET /health` (`HTTP/2 200`, `X-Frame-Options: DENY`, strict CSP), `GET /` (`HTTP/2 200`, CSP có `worker-src 'self'` và không có `unsafe-inline`, `X-Frame-Options: DENY`), `GET /portal/assets/kdf.js` (`HTTP/2 200`), `GET /api/config` (`HTTP/2 200`, `vault: https://pass.idma.dev`).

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
| Browser KDF | `apps/bitwarden-worker/src/portal/kdf-browser.ts` → `kdf-bundle.ts` | Tính `masterPasswordHash` Argon2id & PBKDF2 trên Web Worker tách luồng UI (`worker-src 'self'`, fallback main thread; served tại `GET /portal/assets/kdf.js`) |
| Security primitives | `apps/bitwarden-worker/src/security/{audit,body-limit,cors,crypto,jwt,locks,rate-limit,secrets,sessions,validation}.ts` | HKDF + `v2.gcm.<kid>`, JWT validation, D1 vault+sheet locks + heartbeat + lease fencing, atomic rate limit, body limit, CORS/CSRF, Zod v4 schemas |
| Storage & Migration | `apps/bitwarden-worker/src/storage/{d1-kv,google-drive,google-sheets,memory,migration,schemas,errors,interface}.ts` | Fail-closed Sheet adapter, in-place tombstone deletes (`__DELETED__`), key-rotation migration, backup restore |
| D1 Migrations | `apps/bitwarden-worker/migrations/0001_init.sql`, `0002_security_state.sql`, `0003_audit_chain_hardening.sql` | Schema KV, `rate_limits`, `security_audit_logs` hash-chain kèm `idx_audit_subject_id` và `UNIQUE idx_audit_prev_hash` |
| Migration CLI | `apps/bitwarden-worker/src/cli/migrate-sheet.ts` → `scripts/migrate-sheet-encryption.mjs` | CLI chạy bằng Node để mã hóa legacy Sheet, xoay khóa `k1 → k2`, và `--restore <file>` |
| Tests trọng tâm | `apps/bitwarden-worker/tests/d1-real-sqlite.test.ts` (16 tests), `security-hardening.test.ts`, `byo-multiuser.test.ts`, `bitwarden-protocol.test.ts`, `d1-kv.test.ts` | Kiểm thử SQLite D1 thật, lock concurrency, audit isolation/chain, refresh `503` rollback, `X-Forwarded-For` ignore, disconnect lock, Portal UI (`node:vm`), KDF Worker protocol, chunked import `429` retry, OAuth mismatch/fallback, soft-delete re-import |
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

### Đợt hardening bảo mật & tối ưu máy yếu (`c67e25f`, 2026-12-22)

- **Audit isolation & hash chain nguyên tử:** Đổi delimiter `|` sang `JSON.stringify([...])`, ghi `INSERT ... SELECT ... WHERE COALESCE(...) = ?8` kèm retry/backoff & index `0003_audit_chain_hardening.sql`; `/api/audit` chỉ lọc theo `subjectHash` (kể cả fallback Sheet dùng chung); thêm `sanitizeAuditCell` và siết regex `deviceIdentifier`.
- **Tuần tự hóa binding & disconnect bền vững:** Thêm khóa `bw:lock:binding:<email>` và kiểm tra `isPortalSessionStillActive` (`portalGeneration`) bên trong mọi callback `withVaultWriteLock` (`create-vault`, `select-sheet`, `owner/verify`, `disconnect`); `disconnect` thu hồi cả refresh token của session lẫn binding, vô hiệu hóa mọi SID Portal cũ và lưu trạng thái `disconnected`; `resolveStorage` chặn tài khoản OAuth đã ngắt kết nối tự fallback sang Service Account Sheet.
- **Refresh token state machine & rate limiting:** Chu trình `active -> rotating(nonce, leaseUntil)`, từ chối request song song `400` mà không revoke winner, rollback `rotating -> active` + `Retry-After` khi upstream Sheets lỗi tạm thời (`429`/`5xx`/timeout), ghi `bw:rt_used` + `bw:rt` mới trước khi xóa `rotating`; chỉ tin cậy `CF-Connecting-IP` ở production (bỏ qua `X-Forwarded-For` khi `ALLOW_INSECURE_HTTP !== "true"`) và bổ sung rate limit trước upstream Google cùng các route login/refresh/verify-password/password/KDF/2FA.
- **2FA, Maintenance, CSP, UTF-8 & CLI:** Validate Base32 + độ dài ≥ 16 bytes cho key 2FA (`400`), xóa `recoveryCodeHash` khi tắt 2FA; đóng băng append `BW_AuditLogs` lên Sheet khi `MAINTENANCE_READ_ONLY=true`; `body-limit.ts` bắt lỗi UTF-8 (`400`); đổi `?error=`/`?warning=` sang allowlist `error_code`/`warning_code`, bổ sung `X-Frame-Options: DENY` và `worker-src 'self'`; sửa import lỗi, ẩn mật khẩu và kiểm tra bounds KDF/`https://` trong `scripts/setup-2fa.mjs`.
- **Hiệu năng máy cấu hình thấp & Workers Free:** Đưa KDF sang Web Worker tách luồng UI (tự `worker.terminate()`, xóa buffer `pwBytes`/`emailBytes`, single-flight & khóa nút bấm); cache HKDF `CryptoKey` theo keyring (`WeakMap`) và giải mã song song theo batch 40; `D1KVStore` dùng `WeakSet` + lazy fallback (0 câu DDL trên D1 đã migrate, không chia sẻ Promise I/O xuyên request); `getCipherById`/`getFolderById` đọc đúng dòng mục tiêu, `deleteCiphers`/`deleteFolders` chỉ đọc 1 lần, preflight 50.000 ký tự/cell (`413`), cache OAuth access token theo email/context kèm CAS eviction & retry 1 lần khi `401`, lock polling có backoff (`maxAttempts = 25`), và bật `compatibility_date = "2026-04-01"`, `[observability]` (logs+traces), `[placement] mode = "smart"`.
- **Lưu ý import:** `/api/ciphers/import` giữ lại folder deterministic khi chunk cipher lỗi để lần thử lại tái sử dụng idempotent không tạo trùng.

---

## 5. Việc CÒN LẠI (Nghiệm thu vận hành sau deploy `c67e25f`)

> Xem hướng dẫn chi tiết từng lệnh trong [`docs/vi/MIGRATION_GUIDE.md`](./docs/vi/MIGRATION_GUIDE.md) (EN: [`docs/en/MIGRATION_GUIDE.md`](./docs/en/MIGRATION_GUIDE.md)).

### Đã hoàn thành trên production (`pass.idma.dev`, 2026-12-22)
- ✅ Đã áp dụng D1 migrations `0001_init.sql`, `0002_security_state.sql`, `0003_audit_chain_hardening.sql` lên `sheetwarden-db` remote (`No migrations to apply!`).
- ✅ Đã đồng bộ cấu hình phi-secret vào `wrangler.local.toml` (`compatibility_date = "2026-04-01"`, `[observability]` logs+traces, `[placement] mode = "smart"`, `PUBLIC_BASE_URL = "https://pass.idma.dev"`).
- ✅ Đã deploy Worker `c67e25f` lên `pass.idma.dev` và smoke check live thành công (`/health`, `/`, `/portal/assets/kdf.js`, `/api/config`).

### Cần làm tiếp ở phiên sau
1. **Nghiệm thu Web Portal với tài khoản BYO OAuth cũ & Bitwarden client:**
   - Đăng nhập Web Portal lần đầu → hoàn tất xác minh Master Password **1 lần** để ghim `googleSub` cho binding legacy.
   - Kiểm tra đăng nhập, refresh token, 2FA và sync trên Bitwarden client; kiểm tra luồng đổi OAuth client / chuyển Sheet khi có dịp.
2. **Theo dõi Observability & đo thực tế máy yếu:**
   - Xem Cloudflare Workers Observability (logs/traces, CPU time / memory) sau vài ngày chạy thực tế.
   - Thử thao tác KDF trên thiết bị Android/iOS cấu hình thấp thật (Web Worker tách luồng UI đã kiểm thử qua `node:vm`, chưa đo trực tiếp trên điện thoại yếu).
3. **Tùy chọn `preview_urls = false`:**
   - Nếu không sử dụng Preview URLs trên `workers.dev`, thêm `preview_urls = false` vào `apps/bitwarden-worker/wrangler.local.toml`.
4. **Diễn tập xoay khóa (`k1` → `k2`) & chuyển binding `v1.gcm.*` sang `v2.gcm.k2.*`:**
   - Thực hiện trong cửa sổ `MAINTENANCE_READ_ONLY = "true"` sau khi backup đầy đủ Bitwarden vault export, bản sao Google Sheet, và `wrangler d1 export`.
   - Chạy CLI `apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs` theo `docs/vi/MIGRATION_GUIDE.md`; chỉ bỏ khóa cũ (`k1`) sau khi kiểm chứng toàn bộ vault (gồm cả 2FA & D1 bindings) đọc/sync bình thường.

---

## 6. Prompt mẫu để mở đoạn chat mới

```text
Tiếp nhận dự án SheetWarden / Hugo Pass Manager tại repo này.
Hãy đọc AGENTS.md và AI_HANDOFF.md trước để nắm toàn bộ trạng thái mới nhất (commit c67e25f đã deploy lên pass.idma.dev kèm D1 migrations 0001–0003).
Kiểm tra nhanh git status/log mới nhất, rồi tóm tắt ngắn gọn trạng thái và hỏi anh muốn làm tiếp bước nào (nghiệm thu Portal/googleSub, kiểm tra Observability/CI, diễn tập xoay khóa k1->k2, hay sửa tính năng mới).
Tuyệt đối không in/commit secret hoặc file .dev.vars / wrangler.local.toml.
```
